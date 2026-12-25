from datetime import UTC, datetime
from pathlib import Path

import pytest

from config.settings import load_settings
from src.monitoring.rules import RuleEngine
from src.storage.db import Database


@pytest.fixture
def rules(tmp_path: Path) -> RuleEngine:
    settings = load_settings(
        {
            "STATE_DIRECTORY": str(tmp_path),
            "RULE_AUTH_FAIL_THRESHOLD": "3",
        }
    )
    return RuleEngine(
        Database(settings.sqlite_path),
        settings,
        clock=lambda: datetime(2026, 12, 25, 17, tzinfo=UTC),
    )


@pytest.mark.parametrize(
    "path", ["/admin", "/admin/", "/admin/login", "/admin/login/", "/admin/config", "/admin/users/"]
)
@pytest.mark.parametrize("status", [200, 302, 401, 403, 404])
def test_admin_request_alone_does_not_create_a_security_alert(
    rules: RuleEngine, path: str, status: int
) -> None:
    incidents = rules.evaluate_log_batch("local", "django", [{"message": f'"GET {path} HTTP/1.1" {status}'}])
    assert incidents == []
    assert rules.db.fetch_one("SELECT COUNT(*) AS count FROM outbox_notifications")["count"] == 0


def test_admin_failed_login_burst_still_alerts_at_the_configured_threshold(rules: RuleEngine) -> None:
    events = [{"message": '"POST /admin/login/ HTTP/1.1" 401 invalid password'}]
    assert rules.evaluate_log_batch("local", "django", events * 2) == []
    incidents = rules.evaluate_log_batch("local", "django", events * 3)
    assert len(incidents) == 1
    assert incidents[0]["fingerprint"] == "auth_fail_burst:django"
    assert incidents[0]["category"] == "suspicious_activity"
    assert incidents[0]["severity"] == "warning"
    assert rules.db.fetch_one("SELECT COUNT(*) AS count FROM outbox_notifications")["count"] == 1


def test_admin_server_error_burst_still_alerts(rules: RuleEngine) -> None:
    incidents = rules.evaluate_log_batch(
        "local",
        "django",
        [{"message": '"GET /admin/ HTTP/1.1" 500'}] * rules.settings.rule_5xx_threshold,
    )
    assert len(incidents) == 1
    assert incidents[0]["fingerprint"] == "http_5xx_burst:django"
    assert incidents[0]["severity"] == "critical"


@pytest.mark.parametrize(
    "path",
    [
        "/.env",
        "/.env.local",
        "/.git/config",
        "/wp-login.php",
        "/phpmyadmin",
        "/actuator/env",
        "/.aws/credentials",
        "/config.yaml",
    ],
)
@pytest.mark.parametrize(("status", "severity"), [(404, "warning"), (200, "critical")])
def test_other_sensitive_paths_keep_their_alerts(
    rules: RuleEngine, path: str, status: int, severity: str
) -> None:
    incidents = rules.evaluate_log_batch("local", "django", [{"message": f'"GET {path} HTTP/1.1" {status}'}])
    assert len(incidents) == 1
    assert incidents[0]["category"] == "suspicious_activity"
    assert incidents[0]["severity"] == severity
    assert rules.db.fetch_one("SELECT COUNT(*) AS count FROM outbox_notifications")["count"] == 1


@pytest.mark.parametrize(
    "message",
    [
        "[I 261225 18:52:18 environ:1105](B /app/.env not found - "
        "if you're not configuring your environment separately, check this.",
        "INFO Loaded environment from /app/.env",
        "INFO Loaded environment from /app/.env.local",
        "WARNING Cannot read /app/config.yaml",
        "INFO Read 200 settings from /app/.env",
        "WARNING /app/.env not found status=404",
        '"GET /health HTTP/1.1" 200 configuration=/app/.env',
        '"GET /health?next=/.env HTTP/1.1" 200',
    ],
)
def test_filesystem_mentions_do_not_create_sensitive_path_alerts(rules: RuleEngine, message: str) -> None:
    assert rules.evaluate_log_batch("local", "flower", [{"message": message}]) == []
    assert rules.db.fetch_one("SELECT COUNT(*) AS count FROM incidents")["count"] == 0
    assert rules.db.fetch_one("SELECT COUNT(*) AS count FROM outbox_notifications")["count"] == 0


@pytest.mark.parametrize(
    ("message", "severity"),
    [
        ('INFO: client - "GET /.env HTTP/1.1" 404 Not Found', "warning"),
        ('"HEAD /.env.local HTTP/1.1" 200', "critical"),
        ("[W 261225 18:52:18 web:2407] 404 GET /.env (client) 0.30ms", "warning"),
        ('"GET /.env?download=1 HTTP/2.0" 200', "critical"),
        ("GET /.env", "warning"),
    ],
)
def test_sensitive_request_targets_still_alert(rules: RuleEngine, message: str, severity: str) -> None:
    incidents = rules.evaluate_log_batch("local", "flower", [{"message": message}])
    assert len(incidents) == 1
    assert incidents[0]["category"] == "suspicious_activity"
    assert incidents[0]["severity"] == severity
    assert rules.db.fetch_one("SELECT COUNT(*) AS count FROM outbox_notifications")["count"] == 1


def test_exception_mentioning_environment_file_still_alerts(rules: RuleEngine) -> None:
    incidents = rules.evaluate_log_batch(
        "local", "flower", [{"message": "Unhandled exception reading /app/.env"}]
    )
    assert len(incidents) == 1
    assert incidents[0]["category"] == "application_errors"
    assert incidents[0]["severity"] == "critical"
