from __future__ import annotations

import io
import json
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

import pytest
from flask import Flask, jsonify

from config.app import SESSION_COOKIE_NAME, create_app
from config.extensions import EXTENSION_KEY, RateLimiter, build_services, get_services
from config.middleware import SecurityMiddleware
from config.security import SessionCookieHelper, csrf_required
from config.settings import Settings, load_settings
from src.accounts.api.v1.serializers.auth import LoginSerializer
from src.accounts.api.v1.serializers.device import (
    DeviceRegistrationSerializer,
    DeviceRevocationSerializer,
)
from src.accounts.api.v1.serializers.device import (
    TestNotificationSerializer as NotificationTestSerializer,
)
from src.core.api.v1.serializers.base import BaseSerializer, SerializerValidationError
from src.core.api.v1.serializers.public import HealthCheckSerializer, WebManifestSerializer
from src.core.api.v1.views.base import SerializerMixin
from src.core.auth import hash_password
from src.core.redactor import to_utc_iso
from src.notifications.services.fcm_token import (
    DeviceManager,
    DeviceSubscriptionError,
    FCMTokenService,
)
from src.notifications.services.firebase_client import (
    FCMHttpV1Transport,
    FirebaseClientService,
    PushSendResult,
)
from src.notifications.services.notification import (
    NotificationService,
    PushDeliveryService,
    RateLimitExceededError,
)
from src.storage.db import Database


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    tmp_path.mkdir(parents=True, exist_ok=True)
    cert = tmp_path / "server.crt"
    key = tmp_path / "server.key"
    cert.touch()
    key.touch()
    base = load_settings(
        environ={
            "ADMIN_USERNAME": "owner",
            "ADMIN_PASSWORD_HASH": hash_password("S3cur3-P@ssword!"),
            "SESSION_SECRET": "a" * 64,
            "AUTH_CONFIG_VERSION": "v1",
            "SESSION_TTL_SECONDS": "3600",
            "APP_ORIGIN": "https://stackwatch.local:8443",
            "TLS_CERT_FILE": str(cert),
            "TLS_KEY_FILE": str(key),
            "STATE_DIRECTORY": str(tmp_path / "state"),
            "SQLITE_PATH": str(tmp_path / "state" / "stackwatch.sqlite3"),
            "LOCAL_ENABLED": "true",
            "LOCAL_TRANSPORT": "local",
            "LOCAL_COMPOSE_DIRECTORY": "/srv/app",
            "LOCAL_COMPOSE_PROJECT": "demo",
            "LOCAL_SERVICES": "web",
            "LOCAL_HEALTH_URL": "http://localhost:8000/health",
            "PRODUCTION_ENABLED": "false",
            "STAGING_ENABLED": "false",
            "FCM_ENABLED": "false",
        }
    )
    return replace(base, **overrides)


def _login_client(app: Flask) -> tuple[Any, str]:
    client = app.test_client()
    response = client.post(
        "/login",
        data={"username": "owner", "password": "S3cur3-P@ssword!"},
        headers={"Host": "stackwatch.local:8443", "Origin": "https://stackwatch.local:8443"},
    )
    assert response.status_code == 302
    with app.app_context():
        cookie = client.get_cookie(SESSION_COOKIE_NAME, domain="stackwatch.local")
        assert cookie is not None
        session = get_services().auth.validate_session(cookie.value)
        assert session is not None
        csrf_token = session.csrf_token
    return client, csrf_token


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------


class TestSerializers:
    def test_serializer_validation_error_string_and_dict(self) -> None:
        str_err = SerializerValidationError("bad input")
        assert str_err.errors == {"detail": "bad input"}
        assert str(str_err) == "bad input"

        dict_err = SerializerValidationError({"token": "required", "platform": "invalid"})
        assert dict_err.errors == {"token": "required", "platform": "invalid"}
        assert "token: required" in str(dict_err)
        assert "platform: invalid" in str(dict_err)

    def test_base_serializer_validation_lifecycle(self) -> None:
        class StrictSerializer(BaseSerializer):
            fields = ("name", "count")

            def validate(self, data: dict[str, Any]) -> dict[str, Any]:
                if not data.get("name"):
                    raise SerializerValidationError({"name": "required"})
                return {"name": str(data["name"]), "count": int(data.get("count", 0))}

        # BaseSerializer default validate passes through raw dict and coerces non-dict to {}
        plain = BaseSerializer(data="not-a-dict")
        assert plain.is_valid() is True
        assert plain.validated_data == {}
        assert plain.errors == {}

        # Accessing validated_data before is_valid raises AssertionError
        unvalidated = StrictSerializer(data={"name": "ok"})
        with pytest.raises(AssertionError, match="Call .is_valid"):
            _ = unvalidated.validated_data

        # Failing validation without raise_exception returns False and populates errors
        invalid = StrictSerializer(data={})
        assert invalid.is_valid() is False
        assert invalid.errors == {"name": "required"}
        with pytest.raises(AssertionError):
            _ = invalid.validated_data

        # Failing validation with raise_exception=True raises SerializerValidationError
        with pytest.raises(SerializerValidationError) as exc_info:
            StrictSerializer(data={}).is_valid(raise_exception=True)
        assert exc_info.value.errors == {"name": "required"}

    def test_base_serializer_representation_variants(self) -> None:
        class FieldedSerializer(BaseSerializer):
            fields = ("id", "label", "missing_attr")

        # Dict with fields filter
        assert FieldedSerializer({"id": 1, "label": "phone", "extra": "ignored"}).data == {
            "id": 1,
            "label": "phone",
            "missing_attr": None,
        }

        # Dict without fields returns shallow copy
        raw_dict = {"a": 1, "b": 2}
        assert BaseSerializer(raw_dict).data == raw_dict

        # Object instance with fields
        obj = SimpleNamespace(id=7, label="tablet")
        assert FieldedSerializer(obj).data == {"id": 7, "label": "tablet", "missing_attr": None}

        # many=True with list and with None
        assert FieldedSerializer([obj, {"id": 8, "label": "web"}], many=True).data == [
            {"id": 7, "label": "tablet", "missing_attr": None},
            {"id": 8, "label": "web", "missing_attr": None},
        ]
        assert FieldedSerializer(None, many=True).data == []

    def test_concrete_v1_serializers(self) -> None:
        login = LoginSerializer(data={"username": "  owner  ", "password": "secret"})
        assert login.is_valid() is True
        assert login.validated_data == {"username": "  owner  ", "password": "secret"}

        reg = DeviceRegistrationSerializer(
            data={
                "fcm_token": "x" * 32,
                "environments": "not-a-list",
                "categories": ["availability"],
            }
        )
        assert reg.is_valid() is True
        assert reg.validated_data["label"] == "My Phone"
        assert reg.validated_data["platform"] == "web"
        assert reg.validated_data["environments"] is None
        assert reg.validated_data["categories"] == ["availability"]

        assert DeviceRevocationSerializer(42).data == {"revoked": True, "device_id": 42}
        assert NotificationTestSerializer({"ok": True, "status": "provider_accepted"}).data["ok"] is True
        assert HealthCheckSerializer("ok").data == {"status": "ok"}
        manifest = WebManifestSerializer([(192, "/assets/mohsinaidev-192.png")]).data
        assert manifest["icons"][0]["sizes"] == "192x192"


# ---------------------------------------------------------------------------
# App Factory, Extensions, RateLimiter, Middleware, Security
# ---------------------------------------------------------------------------


class TestAppExtensionsAndSecurity:
    def test_create_app_rejects_invalid_settings(self, tmp_path: Path) -> None:
        bad_settings = _make_settings(tmp_path, session_secret="too-short")
        with pytest.raises(RuntimeError, match="Invalid stackWatch configuration"):
            create_app(bad_settings)

    def test_create_app_uses_root_templates_and_static(self, tmp_path: Path) -> None:
        app = create_app(_make_settings(tmp_path))
        repo_root = Path(__file__).resolve().parents[1]
        assert app.template_folder == str(repo_root / "templates")
        assert app.static_folder == str(repo_root / "static")
        assert app.config["MAX_CONTENT_LENGTH"] == 256 * 1024

    def test_service_container_mapping_and_http_probe(self, tmp_path: Path) -> None:
        settings = _make_settings(tmp_path)
        fake_probe = MagicMock(return_value=(200, 10, None))
        app = create_app(settings, http_probe=fake_probe)
        container = app.extensions[EXTENSION_KEY]

        assert container["settings"] is settings
        assert container.get("settings") is settings
        assert container.get("nonexistent_key", "fallback") == "fallback"
        with pytest.raises(KeyError):
            _ = container["nonexistent_key"]
        assert container.availability.http_probe is fake_probe

    def test_rate_limiter_sliding_window(self) -> None:
        now = 100.0
        limiter = RateLimiter(monotonic_clock=lambda: now)
        assert limiter.is_limited("bucket", max_calls=2, window_seconds=10) is False
        assert limiter.is_limited("bucket", max_calls=2, window_seconds=10) is False
        assert limiter.is_limited("bucket", max_calls=2, window_seconds=10) is True

        # Advance past window; previous hits expire
        now = 111.0
        assert limiter.is_limited("bucket", max_calls=2, window_seconds=10) is False

    def test_security_middleware_direct_init_and_custom_csp(self, tmp_path: Path) -> None:
        settings = _make_settings(tmp_path)
        mini_app = Flask(__name__)
        from config.settings import validate_settings

        mini_app.extensions[EXTENSION_KEY] = build_services(settings, validate_settings(settings))
        SecurityMiddleware(mini_app, content_security_policy="default-src 'none';")

        @mini_app.route("/ping")
        def ping() -> Any:
            return jsonify({"pong": True})

        client = mini_app.test_client()
        resp = client.get("/ping", headers={"Host": "stackwatch.local:8443"})
        assert resp.status_code == 200
        assert resp.headers["Content-Security-Policy"] == "default-src 'none';"
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert resp.headers["Referrer-Policy"] == "same-origin"

    def test_csrf_required_standalone_returns_401_without_session(self, tmp_path: Path) -> None:
        app = create_app(_make_settings(tmp_path))

        @app.route("/_test_csrf_only", methods=["POST"])
        @csrf_required
        def csrf_only() -> Any:
            return jsonify({"ok": True})

        client = app.test_client()
        resp = client.post(
            "/_test_csrf_only",
            headers={"Host": "stackwatch.local:8443", "Origin": "https://stackwatch.local:8443"},
        )
        assert resp.status_code == 401
        assert resp.get_json() == {"error": "authentication_required"}

    def test_serializer_mixin_requires_serializer_class(self) -> None:
        class IncompleteView(SerializerMixin):
            pass

        with pytest.raises(NotImplementedError, match="must define 'serializer_class'"):
            IncompleteView().get_serializer()

    def test_session_cookie_helper_attributes(self) -> None:
        app = Flask(__name__)
        with app.test_request_context("/"):
            resp = app.make_response("ok")
            SessionCookieHelper.set_cookie(resp, "signed-val", max_age=120, secure=True)
            header = resp.headers["Set-Cookie"]
            assert f"{SESSION_COOKIE_NAME}=signed-val" in header
            assert "HttpOnly" in header
            assert "Secure" in header
            assert "SameSite=Lax" in header


# ---------------------------------------------------------------------------
# Views: Auth, Devices, Public
# ---------------------------------------------------------------------------


class TestWebViews:
    def test_authenticated_get_login_redirects_home(self, tmp_path: Path) -> None:
        app = create_app(_make_settings(tmp_path))

        unauth_resp = app.test_client().get("/login", headers={"Host": "stackwatch.local:8443"})
        assert unauth_resp.status_code == 200

        client, _csrf = _login_client(app)
        resp = client.get("/login", headers={"Host": "stackwatch.local:8443"})
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/")

    def test_device_collection_get_post_delete_and_json_csrf(self, tmp_path: Path) -> None:
        app = create_app(_make_settings(tmp_path))
        client, csrf = _login_client(app)
        headers = {"Host": "stackwatch.local:8443", "Origin": "https://stackwatch.local:8443"}

        # Initially empty
        resp = client.get("/api/devices", headers=headers)
        assert resp.status_code == 200
        assert resp.get_json() == {"devices": []}

        # Register using CSRF token inside JSON payload
        raw_token = "fcm_token_" + ("z" * 30)
        resp = client.post(
            "/api/devices",
            json={
                "fcm_token": raw_token,
                "label": "Work Pixel",
                "platform": "android",
                "environments": ["local"],
                "categories": ["availability"],
                "csrf_token": csrf,
            },
            headers=headers,
        )
        assert resp.status_code == 201
        device = resp.get_json()["device"]
        assert device["label"] == "Work Pixel"
        assert "fcm_token_value" not in device
        assert len(device["token_fingerprint"]) == 12

        # GET /api/devices lists the registered device
        list_resp = client.get("/api/devices", headers=headers)
        assert list_resp.status_code == 200
        assert len(list_resp.get_json()["devices"]) == 1

        # Deleting a non-existent device returns 404
        missing_resp = client.delete(
            "/api/devices/9999",
            headers={**headers, "X-CSRF-Token": csrf},
        )
        assert missing_resp.status_code == 404
        assert missing_resp.get_json() == {"error": "not_found"}

        # Deleting the real device returns 200
        del_resp = client.delete(
            f"/api/devices/{device['id']}",
            headers={**headers, "X-CSRF-Token": csrf},
        )
        assert del_resp.status_code == 200
        assert del_resp.get_json() == {"revoked": True, "device_id": device["id"]}

    def test_certificate_download_validation_branches(self, tmp_path: Path) -> None:
        headers = {"Host": "stackwatch.local:8443"}

        # 1. Unconfigured CA path -> 404
        app_none = create_app(_make_settings(tmp_path / "a", public_ca_cert_file=None))
        assert app_none.test_client().get("/setup/certificate/ca.crt", headers=headers).status_code == 404

        # 2. Unsupported extension -> 404
        bad_ext = tmp_path / "ca.txt"
        bad_ext.write_text("-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n", encoding="utf-8")
        app_ext = create_app(_make_settings(tmp_path / "b", public_ca_cert_file=str(bad_ext)))
        assert app_ext.test_client().get("/setup/certificate/ca.crt", headers=headers).status_code == 404

        # 3. Private key content -> 403
        priv = tmp_path / "leak.pem"
        priv.write_text("-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n", encoding="utf-8")
        app_priv = create_app(_make_settings(tmp_path / "c", public_ca_cert_file=str(priv)))
        assert app_priv.test_client().get("/setup/certificate/ca.crt", headers=headers).status_code == 403

        # 4. Valid CA certificate -> 200 download
        good_ca = tmp_path / "root.crt"
        good_ca.write_text(
            "-----BEGIN CERTIFICATE-----\nVALID\n-----END CERTIFICATE-----\n", encoding="utf-8"
        )
        app_ok = create_app(_make_settings(tmp_path / "d", public_ca_cert_file=str(good_ca)))
        resp = app_ok.test_client().get("/setup/certificate/ca.crt", headers=headers)
        assert resp.status_code == 200
        assert resp.mimetype == "application/x-x509-ca-cert"
        assert b"VALID" in resp.data


# ---------------------------------------------------------------------------
# Services: FCMTokenService, FirebaseClientService, FCMHttpV1Transport, NotificationService
# ---------------------------------------------------------------------------


class TestWebServices:
    def test_device_manager_and_fcm_token_service_edges(self, tmp_path: Path) -> None:
        now = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
        settings = _make_settings(tmp_path, max_devices=2, device_subscription_ttl_seconds=60)
        db = Database(settings.sqlite_path)
        manager = DeviceManager(db, settings, clock=lambda: now)
        service = FCMTokenService(manager)

        # Invalid env/category values fall back to defaults
        registered = service.register_token(
            fcm_token="a" * 30,
            label="Phone",
            platform="web",
            environments=["unknown_env"],
            categories=["unknown_cat"],
        )
        assert registered["environments"] == ["local", "production", "staging"]
        assert len(registered["categories"]) > 0

        # get_token works for existing and missing IDs
        fetched = service.get_token(registered["id"])
        assert fetched is not None
        assert fetched["id"] == registered["id"]
        assert service.get_token(99999) is None

        # Before expiry, device is authorized
        assert len(manager.authorized_devices_for("local", "availability")) == 1

        # After expiry, device is skipped
        now = now + timedelta(seconds=120)
        assert manager.authorized_devices_for("local", "availability") == []

        # Too-short token raises DeviceSubscriptionError
        with pytest.raises(DeviceSubscriptionError):
            service.register_token(fcm_token="short")

    def test_fcm_http_v1_transport_all_paths(self, tmp_path: Path) -> None:
        transport = FCMHttpV1Transport("demo-project", str(tmp_path / "creds.json"))

        # 1. _get_access_token using mocked google.oauth2.service_account
        fake_creds = MagicMock()
        fake_creds.token = "oauth-token-123"
        fake_service_account = MagicMock()
        fake_service_account.Credentials.from_service_account_file.return_value = fake_creds
        fake_oauth2 = ModuleType("google.oauth2")
        fake_oauth2.service_account = fake_service_account  # type: ignore[attr-defined]
        fake_requests_mod = ModuleType("google.auth.transport.requests")
        fake_requests_mod.Request = MagicMock()  # type: ignore[attr-defined]

        with patch.dict(
            sys.modules,
            {
                "google.oauth2": fake_oauth2,
                "google.oauth2.service_account": fake_service_account,
                "google.auth.transport.requests": fake_requests_mod,
            },
        ):
            assert transport._get_access_token() == "oauth-token-123"
            fake_creds.refresh.assert_called_once()

        # 2. Auth error -> retryable
        with patch.object(transport, "_get_access_token", side_effect=RuntimeError("no creds")):
            res = transport.send("tok" * 10, {"data": {}})
            assert res.accepted is False
            assert res.retryable is True
            assert res.error_detail is not None and res.error_detail.startswith("auth_error:")

        # 3. Invalid URL netloc -> non-retryable invalid_fcm_url
        with (
            patch.object(transport, "_get_access_token", return_value="tok"),
            patch(
                "src.notifications.services.firebase_client.urlparse",
                return_value=SimpleNamespace(scheme="http", netloc="evil.example.com"),
            ),
        ):
            res = transport.send("tok" * 10, {"data": {}})
            assert res.accepted is False
            assert res.retryable is False
            assert res.error_detail == "invalid_fcm_url"

        # 4. Success 200
        mock_resp = MagicMock()
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.read.return_value = json.dumps({"name": "projects/demo/messages/1"}).encode("utf-8")
        with (
            patch.object(transport, "_get_access_token", return_value="tok"),
            patch("src.notifications.services.firebase_client.urlopen", return_value=mock_resp),
        ):
            res = transport.send("tok" * 10, {"data": {}})
            assert res.accepted is True
            assert res.provider_message_id == "projects/demo/messages/1"

        # 5. HTTPError 404 UNREGISTERED -> permanent_invalid_token
        http_404 = HTTPError(
            "https://fcm.googleapis.com",
            404,
            "Not Found",
            {},  # type: ignore[arg-type]
            io.BytesIO(b'{"error":{"status":"UNREGISTERED"}}'),
        )
        with (
            patch.object(transport, "_get_access_token", return_value="tok"),
            patch("src.notifications.services.firebase_client.urlopen", side_effect=http_404),
        ):
            res = transport.send("tok" * 10, {"data": {}})
            assert res.permanent_invalid_token is True
            assert res.retryable is False

        # 6. HTTPError 503 -> retryable
        http_503 = HTTPError(
            "https://fcm.googleapis.com",
            503,
            "Unavailable",
            {},  # type: ignore[arg-type]
            io.BytesIO(b"unavailable"),
        )
        with (
            patch.object(transport, "_get_access_token", return_value="tok"),
            patch("src.notifications.services.firebase_client.urlopen", side_effect=http_503),
        ):
            res = transport.send("tok" * 10, {"data": {}})
            assert res.retryable is True
            assert res.error_detail == "http_503"

        # 7. Network exception -> retryable
        with (
            patch.object(transport, "_get_access_token", return_value="tok"),
            patch(
                "src.notifications.services.firebase_client.urlopen", side_effect=TimeoutError("timed out")
            ),
        ):
            res = transport.send("tok" * 10, {"data": {}})
            assert res.retryable is True
            assert res.error_detail == "TimeoutError"

    def test_firebase_client_service_transport_lifecycle(self, tmp_path: Path) -> None:
        # Disabled -> get_transport() is None, send_message returns fcm_unconfigured
        disabled = FirebaseClientService(_make_settings(tmp_path, fcm_enabled=False))
        assert disabled.is_enabled is False
        assert disabled.get_transport() is None
        assert disabled.send_message("t" * 30, {}) == PushSendResult(
            accepted=False, retryable=False, error_detail="fcm_unconfigured"
        )

        # Enabled but missing project/creds -> still None
        incomplete = FirebaseClientService(
            _make_settings(tmp_path, fcm_enabled=True, firebase_project_id=None)
        )
        assert incomplete.get_transport() is None

        # Fully configured -> lazily instantiates FCMHttpV1Transport
        configured = FirebaseClientService(
            _make_settings(
                tmp_path,
                fcm_enabled=True,
                firebase_project_id="proj-1",
                firebase_credentials_file=str(tmp_path / "sa.json"),
            )
        )
        transport = configured.get_transport()
        assert isinstance(transport, FCMHttpV1Transport)
        assert configured.get_transport() is transport

        # Injected transport delegates send_message
        fake_transport = MagicMock()
        fake_transport.send.return_value = PushSendResult(accepted=True, provider_message_id="msg-1")
        injected = FirebaseClientService(_make_settings(tmp_path), transport=fake_transport)
        result = injected.send_message("t" * 30, {"data": {"title": "hi"}})
        assert result.accepted is True
        assert result.provider_message_id == "msg-1"

    def test_push_delivery_and_notification_service_edges(self, tmp_path: Path) -> None:
        now = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
        now_iso = to_utc_iso(now)
        settings = _make_settings(
            tmp_path,
            fcm_enabled=True,
            firebase_project_id="proj-1",
            firebase_credentials_file=str(tmp_path / "sa.json"),
        )
        db = Database(settings.sqlite_path)
        devices = DeviceManager(db, settings, clock=lambda: now)

        # Lazy transport instantiation inside PushDeliveryService
        lazy_push = PushDeliveryService(db, settings, devices, transport=None, clock=lambda: now)
        assert isinstance(lazy_push._get_transport(), FCMHttpV1Transport)

        # Enabled FCM with missing project_id returns None transport
        incomplete_push = PushDeliveryService(
            db,
            _make_settings(tmp_path, fcm_enabled=True, firebase_project_id=""),
            devices,
            transport=None,
            clock=lambda: now,
        )
        assert incomplete_push._get_transport() is None

        # Unconfigured transport skips pending outbox items
        disabled_push = PushDeliveryService(
            db, _make_settings(tmp_path, fcm_enabled=False), devices, transport=None, clock=lambda: now
        )
        db.execute(
            """
            INSERT INTO outbox_notifications(
                dedup_key, environment, category, severity, title, body, link_path,
                status, attempts, max_attempts, next_attempt_at, created_at
            ) VALUES (?, 'local', 'availability', 'critical', 'Down', 'Body', '/', 'pending', 0, 3, ?, ?)
            """,
            ("dedup-skip", now_iso, now_iso),
        )
        stats = disabled_push.process_pending_outbox()
        assert stats["processed"] == 1
        row = db.fetch_one("SELECT status FROM outbox_notifications WHERE dedup_key = 'dedup-skip'")
        assert row is not None and row["status"] == "skipped_disabled"

        # No authorized devices marks outbox item no_authorized_devices
        fake_transport = MagicMock()
        fake_transport.send.return_value = PushSendResult(accepted=True, provider_message_id="ok-1")
        push = PushDeliveryService(db, settings, devices, transport=fake_transport, clock=lambda: now)
        db.execute(
            """
            INSERT INTO outbox_notifications(
                dedup_key, environment, category, severity, title, body, link_path,
                status, attempts, max_attempts, next_attempt_at, created_at
            ) VALUES (?, 'local', 'availability', 'critical', 'Down2', 'Body', '/', 'pending', 0, 3, ?, ?)
            """,
            ("dedup-nodev", now_iso, now_iso),
        )
        notif_service = NotificationService(
            push, RateLimiter(), test_push_max_calls=1, test_push_window_seconds=60
        )
        dispatch_stats = notif_service.dispatch_pending_notifications()
        assert dispatch_stats["processed"] == 1
        row2 = db.fetch_one("SELECT status FROM outbox_notifications WHERE dedup_key = 'dedup-nodev'")
        assert row2 is not None and row2["status"] == "no_authorized_devices"

        # send_test_notification rate limiting and inactive device handling
        assert push.send_test_notification(9999) == {"ok": False, "status": "device_not_active"}

        dev = devices.register_device(fcm_token="k" * 32, label="TestPhone", platform="web")
        first = notif_service.send_test_notification(dev["id"])
        assert first["ok"] is True
        with pytest.raises(RateLimitExceededError):
            notif_service.send_test_notification(dev["id"])
