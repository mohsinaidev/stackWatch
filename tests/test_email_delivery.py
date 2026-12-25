from __future__ import annotations

import io
import smtplib
import sqlite3
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from config.app import create_app
from config.extensions import get_services
from config.settings import Settings, load_settings
from src.collectors.availability import AvailabilityCollector
from src.notifications.services.email_report import DailyReportService
from src.notifications.services.smtp_submission import (
    SMTPAcceptanceUnknown,
    SMTPSubmission,
    default_smtp_sender,
)
from src.storage.db import Database
from tests.test_app_apis import _login, _make_settings


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return replace(
        load_settings(
            {"STATE_DIRECTORY": str(tmp_path), "STAGING_ENABLED": "false", "PRODUCTION_ENABLED": "false"}
        ),
        email_enabled=True,
        smtp_host="smtp.example.invalid",
        smtp_port=587,
        smtp_tls_mode="none",
        report_from="sender@example.invalid",
        report_to="owner@example.invalid",
    )


def protocol_socket(*replies: bytes) -> Mock:
    sock = Mock()
    sock.makefile.return_value = io.BytesIO(b"".join(replies))
    return sock


@pytest.mark.parametrize("tls_mode", ["none", "ssl"])
@pytest.mark.parametrize("quit_reply", [b"221 bye\r\n", b"500 quit failed\r\n", b""])
def test_actual_smtplib_final_reply_and_message_headers(
    settings: Settings,
    tls_mode: str,
    quit_reply: bytes,
) -> None:
    sock = protocol_socket(
        b"220 ready\r\n",
        b"250 server\r\n",
        b"250 sender\r\n",
        b"250 recipient\r\n",
        b"354 send data\r\n",
        b"250 2.0.0 queued\r\n",
        quit_reply,
    )
    cls = "SMTP_SSL" if tls_mode == "ssl" else "SMTP"
    with patch(f"smtplib.{cls}._get_socket", return_value=sock):
        result = default_smtp_sender(
            replace(settings, smtp_tls_mode=tls_mode),
            subject="Report",
            html_body="<b>body</b>",
            text_body="body",
            message_id="<test@stackwatch.invalid>",
        )
    assert result == SMTPSubmission(250, 1, 0)
    wire = b"".join(call.args[0] for call in sock.sendall.call_args_list)
    assert b"Message-ID: <test@stackwatch.invalid>\r\n" in wire
    assert b"Date: " in wire
    assert b"Content-Type: multipart/alternative" in wire
    sock.close.assert_called()


def test_partial_recipient_refusal_is_not_full_success(settings: Settings) -> None:
    sock = protocol_socket(
        b"220 ready\r\n",
        b"250 server\r\n",
        b"250 sender\r\n",
        b"250 recipient\r\n",
        b"550 no such user\r\n",
        b"354 send data\r\n",
        b"250 accepted\r\n",
        b"221 bye\r\n",
    )
    with patch("smtplib.SMTP._get_socket", return_value=sock):
        result = default_smtp_sender(
            replace(settings, report_to="owner@example.invalid, missing@example.invalid"),
            subject="Report",
            html_body="html",
            text_body="text",
        )
    assert result == SMTPSubmission(250, 1, 1)


@pytest.mark.parametrize("failure_at", ["recipient", "data"])
def test_explicit_smtp_rejection_is_failure(settings: Settings, failure_at: str) -> None:
    replies = [b"220 ready\r\n", b"250 server\r\n", b"250 sender\r\n"]
    if failure_at == "recipient":
        replies += [b"550 no recipient\r\n", b"250 reset\r\n"]
        exception = smtplib.SMTPRecipientsRefused
    else:
        replies += [b"250 recipient\r\n", b"354 data\r\n", b"554 rejected\r\n", b"250 reset\r\n"]
        exception = smtplib.SMTPDataError
    sock = protocol_socket(*replies, b"221 bye\r\n")
    with patch("smtplib.SMTP._get_socket", return_value=sock), pytest.raises(exception):
        default_smtp_sender(settings, subject="report", html_body="html", text_body="text")


def test_disconnect_during_data_is_unknown(settings: Settings) -> None:
    sock = protocol_socket(
        b"220 ready\r\n",
        b"250 server\r\n",
        b"250 sender\r\n",
        b"250 recipient\r\n",
        b"354 data\r\n",
    )
    with patch("smtplib.SMTP._get_socket", return_value=sock), pytest.raises(SMTPAcceptanceUnknown):
        default_smtp_sender(settings, subject="report", html_body="html", text_body="text")


def test_disconnect_after_explicit_rejection_stays_rejected(settings: Settings) -> None:
    sock = protocol_socket(
        b"220 ready\r\n",
        b"250 server\r\n",
        b"250 sender\r\n",
        b"250 recipient\r\n",
        b"354 data\r\n",
        b"554 rejected\r\n",
    )
    with patch("smtplib.SMTP._get_socket", return_value=sock), pytest.raises(smtplib.SMTPDataError) as caught:
        default_smtp_sender(settings, subject="report", html_body="html", text_body="text")
    assert caught.value.smtp_code == 554


def test_failure_before_submission_is_not_unknown(settings: Settings) -> None:
    sock = protocol_socket(b"220 ready\r\n")
    with patch("smtplib.SMTP._get_socket", return_value=sock), pytest.raises(smtplib.SMTPServerDisconnected):
        default_smtp_sender(settings, subject="report", html_body="html", text_body="text")


@pytest.mark.parametrize(
    ("submission", "expected", "code"),
    [
        (SMTPSubmission(250, 1, 0), "smtp_accepted", 250),
        (SMTPSubmission(250, 1, 1), "smtp_partially_accepted", 250),
        (None, "smtp_accepted", None),
        (smtplib.SMTPDataError(554, b"rejected"), "delivery_failed", 554),
        (smtplib.SMTPRecipientsRefused({"owner@example.invalid": (550, b"missing")}), "delivery_failed", 550),
        (SMTPAcceptanceUnknown("connection lost"), "delivery_unknown", None),
        (RuntimeError("password=super-secret-value"), "delivery_failed", None),
    ],
)
def test_attempts_persist_receipt_and_honest_status(
    settings: Settings,
    submission: SMTPSubmission | Exception | None,
    expected: str,
    code: int | None,
) -> None:
    db = Database(settings.sqlite_path)

    def sender(cfg: Settings, **kwargs: object) -> SMTPSubmission | None:
        pending = db.fetch_one("SELECT * FROM report_attempts ORDER BY id DESC LIMIT 1")
        assert pending and pending["outcome"] == "submission_pending"
        assert pending["message_id"] == kwargs["message_id"]
        if isinstance(submission, Exception):
            raise submission
        return submission

    service = DailyReportService(db, settings, AvailabilityCollector(db), smtp_sender=sender)
    run = service.generate_daily_report("2026-12-24")
    result = service.deliver_report(run["id"])
    assert result["status"] == expected
    assert result["ok"] == (expected == "smtp_accepted")
    assert result["smtp_code"] == code
    assert result["inbox_delivery"] == "unconfirmed"
    attempt = service.delivery_history(run["id"])[0]
    assert attempt["message_id"] == result["message_id"]
    assert attempt["smtp_code"] == code
    assert attempt["completed_at"]
    assert "super-secret-value" not in str(attempt)
    assert db.fetch_one("SELECT status FROM report_runs WHERE id = ?", (run["id"],)) == {"status": expected}


def test_legacy_attempt_upgrade_is_idempotent_and_does_not_invent_evidence(tmp_path: Path) -> None:
    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute("""CREATE TABLE report_attempts (
            id INTEGER PRIMARY KEY, report_run_id INTEGER, attempted_at TEXT, outcome TEXT, error_detail TEXT)""")
        connection.execute("INSERT INTO report_attempts VALUES (1, 2, '2026-12-24', 'smtp_accepted', NULL)")
    Database(path)
    db = Database(path)
    row = db.fetch_one("SELECT * FROM report_attempts WHERE id = 1")
    assert row and row["outcome"] == "smtp_accepted"
    assert row["smtp_code"] is None and row["message_id"] is None


@pytest.mark.parametrize("partial", [False, True])
def test_authenticated_api_exposes_evidence_and_preserves_security(tmp_path: Path, partial: bool) -> None:
    settings = _make_settings(
        tmp_path,
        email_enabled=True,
        smtp_host="smtp.example.invalid",
        report_from="sender@example.invalid",
        report_to="owner@example.invalid",
    )
    app = create_app(settings, smtp_sender=lambda *a, **kw: SMTPSubmission(250, 1, int(partial)))
    client, headers, csrf = _login(app)
    with app.app_context():
        run = get_services().reports.generate_daily_report("2026-12-24")
    endpoint = f"/api/v1/notifications/reports/{run['id']}"
    assert app.test_client().get(endpoint, headers=headers).status_code == 401
    assert client.post(f"{endpoint}/deliver", headers=headers).status_code == 403
    response = client.post(f"{endpoint}/deliver", headers=csrf)
    assert response.status_code == (400 if partial else 200)
    payload = response.get_json()
    assert payload["smtp_code"] == 250
    assert payload["inbox_delivery"] == "unconfirmed"
    detail = client.get(endpoint, headers=headers).get_json()["report"]
    assert detail["delivery_attempts"][0]["message_id"] == payload["message_id"]
    assert detail["delivery_attempts"][0]["refused_recipients"] == int(partial)
    assert client.get("/api/v1/notifications/reports/9999", headers=headers).status_code == 404


def test_disabled_email_records_no_false_acceptance(settings: Settings) -> None:
    db = Database(settings.sqlite_path)
    sender = Mock()
    service = DailyReportService(
        db, replace(settings, email_enabled=False), AvailabilityCollector(db), smtp_sender=sender
    )
    run = service.generate_daily_report("2026-12-24")
    assert service.deliver_report(run["id"])["status"] == "skipped_disabled"
    attempt = service.delivery_history(run["id"])[0]
    assert attempt["smtp_code"] is None and attempt["message_id"] is None
    sender.assert_not_called()
