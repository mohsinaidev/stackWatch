from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from flask import Flask

from config.app import SESSION_COOKIE_NAME, create_app
from config.extensions import get_services
from config.settings import Settings, load_settings
from src.core.api.v1.serializers.base import ErrorSerializer
from src.core.auth import hash_password
from src.core.redactor import to_utc_iso
from src.notifications.services.firebase_client import PushSendResult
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


def _login(app: Flask) -> tuple[Any, dict[str, str], dict[str, str]]:
    client = app.test_client()
    base_headers = {"Host": "stackwatch.local:8443", "Origin": "https://stackwatch.local:8443"}
    resp = client.post(
        "/login",
        data={"username": "owner", "password": "S3cur3-P@ssword!"},
        headers=base_headers,
    )
    assert resp.status_code == 302
    with app.app_context():
        cookie = client.get_cookie(SESSION_COOKIE_NAME, domain="stackwatch.local")
        assert cookie is not None
        session = get_services().auth.validate_session(cookie.value)
        assert session is not None
        csrf_headers = {**base_headers, "X-CSRF-Token": session.csrf_token}
    return client, base_headers, csrf_headers


def test_error_serializer_and_idempotent_seeding(tmp_path: Path) -> None:
    assert ErrorSerializer("not_found").data == {"error": "not_found"}
    assert ErrorSerializer({"error": "validation_error", "details": {"name": "required"}}).data == {
        "error": "validation_error",
        "details": {"name": "required"},
    }

    db_path = tmp_path / "fresh.sqlite3"
    db1 = Database(db_path)
    roles_before = db1.fetch_all("SELECT id, name FROM roles ORDER BY name")
    events_before = db1.fetch_all("SELECT id, name FROM event_definitions ORDER BY name")
    grants_before = db1.fetch_all("SELECT id FROM role_events")

    # Re-opening / re-initializing must keep the exact same seeded catalog without duplicates
    db2 = Database(db_path)
    assert db2.fetch_all("SELECT id, name FROM roles ORDER BY name") == roles_before
    assert db2.fetch_all("SELECT id, name FROM event_definitions ORDER BY name") == events_before
    assert len(db2.fetch_all("SELECT id FROM role_events")) == len(grants_before)
    assert len(roles_before) == 2
    assert len(events_before) == 15
    assert len(grants_before) == 27


def test_accounts_users_and_permissions_roles_apis(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    client, headers, csrf_headers = _login(app)

    # Unauthenticated request returns serialized 401
    unauth = app.test_client().get("/api/v1/permissions/roles", headers=headers)
    assert unauth.status_code == 401
    assert unauth.get_json() == {"error": "authentication_required"}

    # Seeded roles exist
    roles_resp = client.get("/api/v1/permissions/roles", headers=headers)
    assert roles_resp.status_code == 200
    roles = roles_resp.get_json()["roles"]
    assert {r["name"] for r in roles} == {"Admin", "User"}
    admin_role = next(r for r in roles if r["name"] == "Admin")

    # Create, fetch, update, grant/revoke event, and delete custom role
    bad_role = client.post("/api/v1/permissions/roles", json={"name": ""}, headers=csrf_headers)
    assert bad_role.status_code == 400
    assert bad_role.get_json()["error"] == "validation_error"

    create_role = client.post(
        "/api/v1/permissions/roles",
        json={"name": "OnCall", "description": "Pager access"},
        headers=csrf_headers,
    )
    assert create_role.status_code == 201
    role_id = create_role.get_json()["role"]["id"]

    dup_role = client.post("/api/v1/permissions/roles", json={"name": "OnCall"}, headers=csrf_headers)
    assert dup_role.status_code == 409

    get_role = client.get(f"/api/v1/permissions/roles/{role_id}", headers=headers)
    assert get_role.status_code == 200
    assert get_role.get_json()["role"]["name"] == "OnCall"

    patch_role = client.patch(
        f"/api/v1/permissions/roles/{role_id}",
        json={"description": "Updated pager access", "is_active": False},
        headers=csrf_headers,
    )
    assert patch_role.status_code == 200
    assert patch_role.get_json()["role"]["is_active"] is False

    # Grant and revoke event definition on custom role
    grant = client.post(
        f"/api/v1/permissions/roles/{role_id}/events",
        json={"event_name": "http_outage"},
        headers=csrf_headers,
    )
    assert grant.status_code == 201
    event_def_id = grant.get_json()["role_event"]["event_definition_id"]

    role_events = client.get(f"/api/v1/permissions/roles/{role_id}/events", headers=headers)
    assert role_events.status_code == 200
    assert len(role_events.get_json()["role_events"]) == 1

    revoke = client.delete(
        f"/api/v1/permissions/roles/{role_id}/events/{event_def_id}",
        headers=csrf_headers,
    )
    assert revoke.status_code == 200
    assert revoke.get_json() == {
        "revoked": True,
        "role_id": role_id,
        "event_definition_id": event_def_id,
    }

    del_role = client.delete(f"/api/v1/permissions/roles/{role_id}", headers=csrf_headers)
    assert del_role.status_code == 200
    assert del_role.get_json() == {"deleted": True, "role_id": role_id}

    # Accounts users CRUD (never exposes password_hash)
    bad_user = client.post(
        "/api/v1/accounts/users",
        json={"username": "", "email": "not-an-email"},
        headers=csrf_headers,
    )
    assert bad_user.status_code == 400

    create_user = client.post(
        "/api/v1/accounts/users",
        json={
            "username": "ops",
            "email": "ops@example.com",
            "password": "StrongPassword!123",
            "role_id": admin_role["id"],
            "is_active": True,
        },
        headers=csrf_headers,
    )
    assert create_user.status_code == 201
    user_data = create_user.get_json()["user"]
    assert user_data["username"] == "ops"
    assert user_data["is_active"] is True
    assert "password_hash" not in user_data
    user_id = user_data["id"]

    list_users = client.get("/api/v1/accounts/users", headers=headers)
    assert list_users.status_code == 200
    assert len(list_users.get_json()["users"]) == 1

    get_user = client.get(f"/api/v1/accounts/users/{user_id}", headers=headers)
    assert get_user.status_code == 200
    assert get_user.get_json()["user"]["email"] == "ops@example.com"

    patch_user = client.patch(
        f"/api/v1/accounts/users/{user_id}",
        json={"is_active": False},
        headers=csrf_headers,
    )
    assert patch_user.status_code == 200
    assert patch_user.get_json()["user"]["is_active"] is False

    del_user = client.delete(f"/api/v1/accounts/users/{user_id}", headers=csrf_headers)
    assert del_user.status_code == 200
    assert del_user.get_json() == {"deleted": True, "user_id": user_id}


def test_monitoring_and_notifications_apis(tmp_path: Path) -> None:
    now = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
    fake_transport = MagicMock()
    fake_transport.send.return_value = PushSendResult(accepted=True, provider_message_id="msg-42")
    smtp_sent: list[dict[str, Any]] = []

    def fake_smtp(settings: Settings, **kwargs: Any) -> None:
        smtp_sent.append(kwargs)

    settings = _make_settings(
        tmp_path,
        email_enabled=True,
        smtp_host="smtp.example.invalid",
        report_from="alerts@example.invalid",
        report_to="owner@example.invalid",
    )
    app = create_app(
        settings,
        clock=lambda: now,
        fcm_transport=fake_transport,
        smtp_sender=fake_smtp,
    )
    client, headers, csrf_headers = _login(app)

    # Create a user so notifications can reference user_id
    user_resp = client.post(
        "/api/v1/accounts/users",
        json={"username": "alerts-user", "email": "alerts@example.com", "is_active": True},
        headers=csrf_headers,
    )
    assert user_resp.status_code == 201
    user_id = user_resp.get_json()["user"]["id"]

    # 1. Monitoring: event definitions, events, incidents, resolve, uptime, heartbeats
    defs_resp = client.get("/api/v1/monitoring/event-definitions", headers=headers)
    assert defs_resp.status_code == 200
    assert len(defs_resp.get_json()["event_definitions"]) == 15

    event_resp = client.post(
        "/api/v1/monitoring/events",
        json={
            "event_name": "http_5xx_spike",
            "environment": "local",
            "service": "web",
            "severity": "critical",
            "message": "HTTP 502 spike detected",
        },
        headers=csrf_headers,
    )
    assert event_resp.status_code == 201
    event_id = event_resp.get_json()["event"]["id"]

    list_events = client.get("/api/v1/monitoring/events?environment=local&severity=critical", headers=headers)
    assert list_events.status_code == 200
    assert len(list_events.get_json()["events"]) == 1

    get_event = client.get(f"/api/v1/monitoring/events/{event_id}", headers=headers)
    assert get_event.status_code == 200
    assert get_event.get_json()["event"]["event_name"] == "http_5xx_spike"

    # Trigger an incident through RuleEngine, then inspect & resolve via API
    with app.app_context():
        services = get_services()
        incident = services.rules.upsert_incident(
            environment="local",
            service="web",
            category="application_errors",
            severity="critical",
            fingerprint="api-test-fp",
            title="Unhandled API error",
            evidence={"excerpt": "Traceback"},
            source_refs=["logs:local:web"],
        )
        incident_id = int(incident["id"])
        services.db.execute(
            """
            INSERT INTO worker_heartbeats(worker_name, pid, last_heartbeat_at, last_success_at, status, detail)
            VALUES ('supervisor', 1234, ?, ?, 'idle', 'ok')
            """,
            (to_utc_iso(now), to_utc_iso(now)),
        )

    incidents_resp = client.get("/api/v1/monitoring/incidents?status=open&environment=local", headers=headers)
    assert incidents_resp.status_code == 200
    assert len(incidents_resp.get_json()["incidents"]) == 1
    assert incidents_resp.get_json()["incidents"][0]["evidence"] == {"excerpt": "Traceback"}

    incident_detail = client.get(f"/api/v1/monitoring/incidents/{incident_id}", headers=headers)
    assert incident_detail.status_code == 200

    resolved_resp = client.post(
        f"/api/v1/monitoring/incidents/{incident_id}/resolve",
        json={"summary": "Fixed by deploy", "notify_recovery": False},
        headers=csrf_headers,
    )
    assert resolved_resp.status_code == 200
    assert resolved_resp.get_json()["incident"]["status"] == "resolved"

    uptime_resp = client.get("/api/v1/monitoring/uptime?environment=local&hours=12", headers=headers)
    assert uptime_resp.status_code == 200
    assert uptime_resp.get_json()["uptime"][0]["environment"] == "local"

    bad_uptime = client.get("/api/v1/monitoring/uptime?environment=nonexistent", headers=headers)
    assert bad_uptime.status_code == 404

    hb_resp = client.get("/api/v1/monitoring/heartbeats", headers=headers)
    assert hb_resp.status_code == 200
    assert hb_resp.get_json()["heartbeats"][0]["worker_name"] == "supervisor"

    # 2. Notifications: domain notifications CRUD + mark read
    notif_create = client.post(
        "/api/v1/notifications/",
        json={
            "event_id": event_id,
            "user_id": user_id,
            "title": "5xx Alert",
            "body": "Web returned 502",
            "channel": "push",
        },
        headers=csrf_headers,
    )
    assert notif_create.status_code == 201
    notif_data = notif_create.get_json()["notification"]
    assert notif_data["is_read"] is False
    notif_id = notif_data["id"]

    unread_list = client.get(
        f"/api/v1/notifications/?user_id={user_id}&unread_only=true",
        headers=headers,
    )
    assert unread_list.status_code == 200
    assert len(unread_list.get_json()["notifications"]) == 1

    notif_detail = client.get(f"/api/v1/notifications/{notif_id}", headers=headers)
    assert notif_detail.status_code == 200

    mark_read = client.post(f"/api/v1/notifications/{notif_id}/read", headers=csrf_headers)
    assert mark_read.status_code == 200
    assert mark_read.get_json()["notification"]["is_read"] is True

    # 3. Notifications: outbox listing, detail, dispatch
    outbox_list = client.get("/api/v1/notifications/outbox?status=pending", headers=headers)
    assert outbox_list.status_code == 200
    outbox_items = outbox_list.get_json()["outbox"]
    assert len(outbox_items) == 1
    outbox_id = outbox_items[0]["id"]

    outbox_detail = client.get(f"/api/v1/notifications/outbox/{outbox_id}", headers=headers)
    assert outbox_detail.status_code == 200
    assert outbox_detail.get_json()["outbox"]["delivery_attempts"] == []

    dispatch_resp = client.post(
        "/api/v1/notifications/outbox/dispatch",
        json={"limit": 10},
        headers=csrf_headers,
    )
    assert dispatch_resp.status_code == 200
    assert dispatch_resp.get_json()["dispatch"]["processed"] == 1

    # 4. Notifications: daily reports generate, list, detail, deliver
    bad_report = client.post(
        "/api/v1/notifications/reports",
        json={"report_date": "25-12-2026"},
        headers=csrf_headers,
    )
    assert bad_report.status_code == 400

    gen_report = client.post(
        "/api/v1/notifications/reports",
        json={"report_date": "2026-12-24"},
        headers=csrf_headers,
    )
    assert gen_report.status_code == 201
    report_id = gen_report.get_json()["report"]["id"]

    list_reports = client.get("/api/v1/notifications/reports", headers=headers)
    assert list_reports.status_code == 200
    assert len(list_reports.get_json()["reports"]) == 1

    detail_report = client.get(f"/api/v1/notifications/reports/{report_id}", headers=headers)
    assert detail_report.status_code == 200
    assert detail_report.get_json()["report"]["report_date"] == "2026-12-24"

    deliver_report = client.post(
        f"/api/v1/notifications/reports/{report_id}/deliver",
        headers=csrf_headers,
    )
    assert deliver_report.status_code == 200
    result = deliver_report.get_json()
    assert result["ok"] is True
    assert result["status"] == "smtp_accepted"
    assert result["smtp_code"] is None  # Legacy injected sender has no protocol receipt.
    assert result["inbox_delivery"] == "unconfirmed"
    assert result["message_id"] == smtp_sent[0]["message_id"]
    assert len(smtp_sent) == 1

    detail = client.get(f"/api/v1/notifications/reports/{report_id}", headers=headers).get_json()["report"]
    assert detail["inbox_delivery"] == "unconfirmed"
    assert detail["delivery_attempts"][0]["message_id"] == result["message_id"]
