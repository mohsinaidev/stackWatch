from __future__ import annotations

import importlib.util
import os
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from config.app import create_app
from config.security import SESSION_COOKIE_NAME
from config.settings import load_settings
from src.accounts.services.enrollment import EnrollmentClosedError, is_loopback_peer, listener_bind
from src.cli import main
from src.core.auth import hash_password
from src.monitoring.supervisor import LockAcquisitionError
from src.notifications.services.fcm_token import DeviceManager, DeviceSubscriptionError
from src.storage.db import Database

HOST = "stackwatch.local:8443"
REMOTE = {"REMOTE_ADDR": "192.0.2.10"}
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def settings(tmp_path):
    cert = tmp_path / "cert"
    cert.touch()
    return load_settings(
        environ={
            "ADMIN_USERNAME": "owner",
            "ADMIN_PASSWORD_HASH": hash_password("test-password-123"),
            "SESSION_SECRET": "x" * 64,
            "APP_ORIGIN": f"https://{HOST}",
            "TLS_CERT_FILE": str(cert),
            "TLS_KEY_FILE": str(cert),
            "STATE_DIRECTORY": str(tmp_path),
            "SQLITE_PATH": str(tmp_path / "monitor.sqlite3"),
            "LOCAL_ENABLED": "false",
            "PRODUCTION_ENABLED": "false",
            "STAGING_ENABLED": "false",
            "FCM_ENABLED": "true",
            "FIREBASE_PROJECT_ID": "test-project",
            "FIREBASE_WEB_API_KEY": "test-public-key",
            "FIREBASE_APP_ID": "test-app",
            "FIREBASE_MESSAGING_SENDER_ID": "test-sender",
            "FIREBASE_VAPID_PUBLIC_KEY": "test-vapid",
            "FIREBASE_CREDENTIALS_FILE": str(cert),
            "ENROLLMENT_AUTO_CLOSE": "true",
        }
    )


def login(app, remote=REMOTE):
    client = app.test_client()
    response = client.post(
        "/login",
        data={"username": "owner", "password": "test-password-123"},
        headers={"Host": HOST},
        environ_overrides=remote,
    )
    assert response.status_code == 302
    cookie = client.get_cookie(SESSION_COOKIE_NAME, domain="stackwatch.local")
    services = app.extensions["stackwatch"]
    session = services.auth.validate_session(cookie.value)
    return client, cookie.value, {"Host": HOST, "X-CSRF-Token": session.csrf_token}


def test_enroll_logs_out_all_sessions_closes_lan_and_keeps_push_subscription(settings):
    app = create_app(settings)
    services = app.extensions["stackwatch"]
    client, cookie, headers = login(app)
    _, second_cookie, _ = login(app)
    response = client.post(
        "/api/devices", json={"fcm_token": "phone-token-" * 3}, headers=headers, environ_overrides=REMOTE
    )
    assert response.status_code == 201
    assert response.json["enrollment_closed"] is True
    assert client.get_cookie(SESSION_COOKIE_NAME, domain="stackwatch.local") is None
    assert services.auth.validate_session(cookie) is None
    assert services.auth.validate_session(second_cookie) is None
    assert services.devices.authorized_devices_for("local", "availability")
    for path in ("/login", "/healthz", "/api/devices", "/firebase-messaging-sw.js"):
        denied = client.get(
            path, headers={"Host": HOST, "X-Forwarded-For": "127.0.0.1"}, environ_overrides=REMOTE
        )
        assert denied.status_code == 403
    # Loopback owner management still works with a fresh session.
    local, _, _ = login(app, {"REMOTE_ADDR": "127.0.0.1"})
    assert local.get("/api/devices", headers={"Host": HOST}).status_code == 200
    replacement = create_app(settings)
    assert replacement.extensions["stackwatch"].devices.enrollment.closed
    assert replacement.extensions["stackwatch"].auth.validate_session(second_cookie) is None


@pytest.mark.parametrize("fcm_enabled,token", [(False, "valid-token-" * 3), (True, "short")])
def test_failed_enrollment_does_not_close_or_log_out(settings, fcm_enabled, token):
    app = create_app(replace(settings, fcm_enabled=fcm_enabled))
    client, cookie, headers = login(app)
    response = client.post(
        "/api/devices", json={"fcm_token": token}, headers=headers, environ_overrides=REMOTE
    )
    assert response.status_code == 400
    services = app.extensions["stackwatch"]
    assert not services.devices.enrollment.closed
    assert services.auth.validate_session(cookie) is not None
    assert services.devices.list_devices() == []


def test_concurrent_enrollments_have_one_winner(settings):
    manager = DeviceManager(Database(settings.sqlite_path), settings)

    def register(number):
        try:
            manager.register_device(fcm_token=f"token-{number}-" * 5, enroll_and_close=True)
        except EnrollmentClosedError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(register, [1, 2])) == [False, True]
    assert len(manager.list_devices()) == 1
    assert manager.enrollment.closed


def test_revoked_token_cannot_bypass_device_cap(settings):
    manager = DeviceManager(Database(settings.sqlite_path), settings)
    first = manager.register_device(fcm_token="first-token-" * 3)
    manager.revoke_device(first["id"])
    manager.register_device(fcm_token="second-token-" * 3)
    with pytest.raises(DeviceSubscriptionError, match="Maximum active devices"):
        manager.register_device(fcm_token="first-token-" * 3)
    assert len(manager.list_devices()) == 1


def test_reopen_requires_free_slot_and_rotates_sessions(settings):
    app = create_app(settings)
    services = app.extensions["stackwatch"]
    policy = services.devices.enrollment
    device = services.devices.register_device(fcm_token="phone-token-" * 3, enroll_and_close=True)
    _, old_cookie, _ = login(app, {"REMOTE_ADDR": "127.0.0.1"})
    with pytest.raises(EnrollmentClosedError, match="Revoke"):
        policy.set_open(True)
    services.devices.revoke_device(device["id"])
    assert policy.closed  # Revoking alone must never reopen LAN access.
    policy.set_open(True)
    assert not policy.closed
    assert services.auth.validate_session(old_cookie) is None
    login(app)


def test_custom_limit_and_refresh(settings):
    manager = DeviceManager(Database(settings.sqlite_path), replace(settings, max_devices=2))
    manager.register_device(fcm_token="first-token-" * 3, enroll_and_close=True)
    assert not manager.enrollment.closed
    manager.register_device(fcm_token="first-token-" * 3, enroll_and_close=True)
    assert not manager.enrollment.closed
    manager.register_device(fcm_token="second-token-" * 3, enroll_and_close=True)
    assert manager.enrollment.closed


@pytest.mark.parametrize(
    "address,expected",
    [
        ("127.0.0.1", True),
        ("::1", True),
        ("::ffff:127.0.0.1", True),
        ("192.0.2.1", False),
        (None, False),
        ("invalid", False),
    ],
)
def test_peer_check(address, expected):
    assert is_loopback_peer(address) is expected


def test_listener_policy_legacy_upgrade_and_corrupt_database(settings):
    env = {"SQLITE_PATH": str(settings.sqlite_path), "ENROLLMENT_AUTO_CLOSE": "true"}
    assert listener_bind(env) == "0.0.0.0:8443"
    # The cap also applies before a legacy database has a policy row.
    manager = DeviceManager(Database(settings.sqlite_path), replace(settings, enrollment_auto_close=False))
    manager.register_device(fcm_token="phone-token-" * 3)
    assert listener_bind(env) == "127.0.0.1:8443"
    policy = DeviceManager(manager.db, settings).enrollment
    assert policy.closed
    manager.revoke_device(1)
    policy.set_open(True)
    assert listener_bind(env) == "0.0.0.0:8443"
    corrupt = settings.sqlite_path.parent / "broken.sqlite3"
    corrupt.write_text("not a database")
    assert listener_bind({**env, "SQLITE_PATH": str(corrupt)}) == "127.0.0.1:8443"
    assert listener_bind({**env, "ENROLLMENT_AUTO_CLOSE": "false"}) == "0.0.0.0:8443"


def test_local_cli(settings, capsys, tmp_path):
    env = tmp_path / "config.env"
    env.write_text(f"ENROLLMENT_AUTO_CLOSE=true\nSQLITE_PATH={settings.sqlite_path}\nMAX_DEVICES=1\n")
    assert main(["enrollment", "close", "--env-file", str(env)]) == 0
    assert "closed (local access only)" in capsys.readouterr().out
    assert main(["enrollment", "open", "--env-file", str(env)]) == 0
    assert "Enrollment: open" in capsys.readouterr().out
    manager = DeviceManager(Database(settings.sqlite_path), settings)
    manager.register_device(fcm_token="phone-token-" * 3, enroll_and_close=True)
    assert main(["enrollment", "open", "--env-file", str(env)]) == 2
    assert "Revoke" in capsys.readouterr().err


def test_gunicorn_replacement_waits_for_old_supervisor():
    spec = importlib.util.spec_from_file_location("enrollment_gunicorn", ROOT / "gunicorn.conf.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    supervisor = Mock()
    supervisor.start.side_effect = [LockAcquisitionError(), None]
    worker = SimpleNamespace(wsgi=SimpleNamespace(extensions={"stackwatch": {"supervisor": supervisor}}))
    with patch.object(module.time, "sleep"):
        module.post_worker_init(worker)
    assert supervisor.start.call_count == 2


def test_native_gunicorn_rebinds_without_running_collectors(settings, tmp_path):
    manager = DeviceManager(Database(settings.sqlite_path), settings)
    # Both addresses are loopback: this test never exposes a listener to a LAN.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    (tmp_path / "fake_wsgi.py").write_text("""
from types import SimpleNamespace
from flask import Flask
app = Flask(__name__)
app.extensions["stackwatch"] = {"supervisor": SimpleNamespace(start=lambda: None, stop=lambda: None)}
@app.get("/healthz")
def health():
    return "ok"
""")
    env = {
        **os.environ,
        "PYTHONPATH": f"{ROOT}:{tmp_path}",
        "BIND_HOST": "127.0.0.2",
        "PORT": str(port),
        "ENROLLMENT_AUTO_CLOSE": "true",
        "SQLITE_PATH": str(settings.sqlite_path),
        "TLS_CERT_FILE": "",
        "TLS_KEY_FILE": "",
    }
    log = tmp_path / "gunicorn.log"

    def listening(host):
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return True
        except OSError:
            return False

    def wait_for(expected):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                pytest.fail(log.read_text())
            if expected():
                return
            time.sleep(0.05)
        pytest.fail(log.read_text())

    with log.open("w") as output:
        process = subprocess.Popen(
            [sys.executable, "-m", "gunicorn", "-c", str(ROOT / "gunicorn.conf.py"), "fake_wsgi:app"],
            cwd=tmp_path,
            env=env,
            stdout=output,
            stderr=output,
        )
        try:
            wait_for(lambda: listening("127.0.0.2"))
            manager.enrollment.set_open(False)
            wait_for(lambda: listening("127.0.0.1") and not listening("127.0.0.2"))
            manager.enrollment.set_open(True)
            wait_for(lambda: listening("127.0.0.2") and not listening("127.0.0.1"))
        finally:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
