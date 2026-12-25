from __future__ import annotations

import json
import re
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

from config.app import create_app
from config.settings import load_settings, validate_settings
from src.ai.investigator import (
    ArchiveAISummarizer,
    LLMResponse,
    classify_ai_error,
    resolve_local_agent_clis,
)
from src.collectors.availability import AvailabilityCollector
from src.core.auth.password import hash_password
from src.core.redactor import to_utc_iso
from src.storage.archive import (
    ARCHIVE_NOTIFICATION_BODY,
    ARCHIVE_NOTIFICATION_TITLE,
    REVIEW_STATUS_AI_REVIEWED,
    REVIEW_STATUS_APPROVED_WITHOUT_AI,
    REVIEW_STATUS_DETERMINISTIC_ONLY,
    REVIEW_STATUS_PENDING_CONFIRMATION,
    RetentionArchiveService,
    normalize_error_signature,
)
from src.storage.db import Database


class MutableClock:
    def __init__(self, initial: datetime) -> None:
        self.current = initial

    def __call__(self) -> datetime:
        return self.current

    def advance(self, **kwargs: Any) -> datetime:
        self.current = self.current + timedelta(**kwargs)
        return self.current


class FakeFCMTransport:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []

    def send(self, token: str, payload: dict[str, Any]) -> Any:
        from src.notifications.services.firebase_client import PushSendResult

        self.sent.append({"token": token, "payload": payload})
        return PushSendResult(accepted=True, provider_message_id=f"msg-{len(self.sent)}")


class RetentionArchiveTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.cert = self.root / "server.crt"
        self.key = self.root / "server.key"
        self.cert.write_text("cert", encoding="utf-8")
        self.key.write_text("key", encoding="utf-8")
        self.clock = MutableClock(datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC))

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _base_env(self, **overrides: str) -> dict[str, str]:
        env = {
            "ADMIN_USERNAME": "owner",
            "ADMIN_PASSWORD_HASH": hash_password("StrongPassword!123"),
            "SESSION_SECRET": "x" * 48,
            "APP_ORIGIN": "https://stackwatch.local:8443",
            "TLS_CERT_FILE": str(self.cert),
            "TLS_KEY_FILE": str(self.key),
            "STATE_DIRECTORY": str(self.root / "state"),
            "LOCAL_ENABLED": "true",
            "LOCAL_TRANSPORT": "local",
            "LOCAL_COMPOSE_DIRECTORY": "/tmp/app",
            "LOCAL_COMPOSE_PROJECT": "demo",
            "LOCAL_SERVICES": "api",
            "LOCAL_HEALTH_URL": "http://127.0.0.1:9999/health",
        }
        env.update(overrides)
        return env

    def _seed_day_data(self, db: Database, day_dt: datetime, *, environment: str = "local") -> None:
        t1 = to_utc_iso(day_dt + timedelta(hours=1))
        t2 = to_utc_iso(day_dt + timedelta(hours=1, minutes=1))
        t3 = to_utc_iso(day_dt + timedelta(hours=1, minutes=2))
        t4 = to_utc_iso(day_dt + timedelta(hours=1, minutes=3))

        for ts, status, code, err in (
            (t1, "up", 200, None),
            (t2, "app_failure", 500, "http_500"),
            (t3, "app_failure", 500, "http_500"),
            (t4, "up", 200, None),
        ):
            db.execute(
                """
                INSERT INTO availability_observations(
                    environment, target_url, observed_at, status, http_status, latency_ms, error_class
                ) VALUES (?, 'http://127.0.0.1:9999/health', ?, ?, ?, 42, ?)
                """,
                (environment, ts, status, code, err),
            )

        for idx, msg in enumerate(
            (
                "500 Internal Server Error for request 1001 access_token=secret123",
                "500 Internal Server Error for request 2002 access_token=secret456",
                "500 Internal Server Error for request 3003 access_token=secret789",
            )
        ):
            db.execute(
                """
                INSERT INTO normalized_events(
                    environment, service, source, event_type, severity,
                    observed_at, message, metadata_json, dedup_key
                ) VALUES (?, 'api', 'compose_logs', 'log_line', 'critical', ?, ?, '{}', ?)
                """,
                (
                    environment,
                    to_utc_iso(day_dt + timedelta(hours=2, minutes=idx)),
                    msg,
                    f"dk-{day_dt.date()}-{idx}",
                ),
            )

        db.execute(
            """
            INSERT INTO docker_events(
                environment, service, container_id, action, image_ref, exit_code, oom_killed, observed_at, raw_excerpt
            ) VALUES (?, 'api', 'abc123', 'die', 'demo:1.0', 137, 1, ?, 'oom')
            """,
            (environment, t2),
        )
        db.execute(
            """
            INSERT INTO deployments(
                environment, service, observed_at, image_tag, outcome, evidence_json
            ) VALUES (?, 'api', ?, 'demo:1.1', 'container_replaced', '{}')
            """,
            (environment, t4),
        )
        resolved_id = db.execute(
            """
            INSERT INTO incidents(
                environment, service, category, severity, fingerprint, title,
                status, occurrence_count, first_seen_at, last_seen_at, resolved_at,
                rule_version, evidence_json, source_refs_json
            ) VALUES (?, 'host', 'resources', 'warning', 'disk_usage:local', 'Root filesystem usage at 88%',
                'resolved', 2, ?, ?, ?, '2.0.0', '{"disk_percent": 88, "mem_percent": 76}', '[]')
            """,
            (environment, t1, t2, t4),
        )
        db.execute(
            """
            INSERT INTO llm_investigations(
                incident_id, created_at, provider, model, status, result_json
            ) VALUES (?, ?, 'codex', 'default', 'completed', '{"observed_facts":["disk"]}')
            """,
            (resolved_id, t2),
        )

    def test_settings_defaults_and_validation(self) -> None:
        settings = load_settings(self._base_env())
        self.assertEqual(settings.retention_days, 3)
        self.assertTrue(settings.archive_enabled)
        self.assertFalse(settings.archive_ai_enabled)
        self.assertEqual(settings.archive_ai_fallback_order, ("codex", "antigravity"))
        self.assertTrue(validate_settings(settings).ok)

        settings_explicit = load_settings(
            self._base_env(ARCHIVE_AI_ENABLED="true", ARCHIVE_AI_FALLBACK_ORDER="agy,codex")
        )
        self.assertTrue(settings_explicit.archive_ai_enabled)
        self.assertEqual(settings_explicit.archive_ai_fallback_order, ("antigravity", "codex"))
        self.assertTrue(validate_settings(settings_explicit).ok)

        bad_settings = load_settings(self._base_env(ARCHIVE_AI_FALLBACK_ORDER="codex,unknown_cli"))
        report = validate_settings(bad_settings)
        self.assertFalse(report.ok)
        self.assertTrue(any("ARCHIVE_AI_FALLBACK_ORDER" in err for err in report.errors))

    def test_error_classification_and_signature_normalization(self) -> None:
        self.assertEqual(classify_ai_error(TimeoutError("timed out")), "timeout")
        self.assertEqual(classify_ai_error("HTTP 429 quota limit reached"), "quota_exhausted")
        self.assertEqual(classify_ai_error("401 Unauthorized: login required"), "auth_failed")
        self.assertEqual(classify_ai_error(ValueError("Malformed JSON")), "invalid_output")
        self.assertEqual(classify_ai_error("No CLI binary unavailable"), "provider_unavailable")
        self.assertEqual(classify_ai_error(RuntimeError("exit code 2")), "cli_error")

        sig1 = normalize_error_signature(
            "2026-12-20T10:00:00Z Error req 1234 from 10.0.0.1 access_token=abc123456"
        )
        sig2 = normalize_error_signature(
            "2026-12-20T10:05:00Z Error req 9876 from 10.0.0.9 access_token=xyz987654"
        )
        self.assertEqual(sig1, sig2)
        self.assertNotIn("abc123456", sig1)

    def test_deterministic_archive_and_idempotent_batch_deletion(self) -> None:
        settings = load_settings(self._base_env(RETENTION_DAYS="3", ARCHIVE_AI_ENABLED="false"))
        db = Database(settings.sqlite_path)
        availability = AvailabilityCollector(db, clock=self.clock)
        service = RetentionArchiveService(db, settings, availability, clock=self.clock)

        expired_day = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
        hot_day = datetime(2026, 12, 24, 0, 0, 0, tzinfo=UTC)
        self._seed_day_data(db, expired_day)
        self._seed_day_data(db, hot_day)

        # Open incident from expired day must NEVER be deleted
        db.execute(
            """
            INSERT INTO incidents(
                environment, service, category, severity, fingerprint, title,
                status, occurrence_count, first_seen_at, last_seen_at,
                rule_version, evidence_json, source_refs_json
            ) VALUES ('local', 'api', 'availability', 'critical', 'still-open', 'Still broken',
                'open', 1, ?, ?, '2.0.0', '{}', '[]')
            """,
            (to_utc_iso(expired_day + timedelta(hours=3)), to_utc_iso(expired_day + timedelta(hours=3))),
        )

        result1 = service.run_retention_cycle(now=self.clock())
        self.assertEqual(result1["archives_created"], 1)
        self.assertEqual(result1["deleted_batches"], ["local:2026-12-20"])
        self.assertEqual(result1["pending_confirmation"], [])

        batches = service.list_batches()
        self.assertEqual(len(batches), 1)
        batch = batches[0]
        self.assertEqual(batch["review_status"], REVIEW_STATUS_DETERMINISTIC_ONLY)
        self.assertTrue(batch["raw_deleted"])
        self.assertEqual(batch["facts"]["logs"]["total_lines"], 3)
        self.assertEqual(batch["facts"]["logs"]["unique_groups"], 1)
        self.assertEqual(batch["facts"]["docker_events"]["oom_events"], 1)
        self.assertEqual(batch["facts"]["resource_peaks"]["disk_percent"], 88)
        self.assertEqual(batch["facts"]["resource_peaks"]["mem_percent"], 76)
        self.assertEqual(batch["facts"]["incidents"]["resolved_recoveries"], 1)
        self.assertEqual(batch["facts"]["deployments"]["total"], 1)
        # Redaction verified on stored examples
        self.assertNotIn("secret123", json.dumps(batch["examples"]))

        # Expired raw rows deleted, llm_investigations cascaded with resolved incident, archive survived
        self.assertEqual(
            db.fetch_one(
                "SELECT COUNT(*) AS cnt FROM availability_observations WHERE observed_at < '2026-12-21T00:00:00Z'"
            )["cnt"],  # type: ignore[index]
            0,
        )
        self.assertEqual(
            db.fetch_one(
                "SELECT COUNT(*) AS cnt FROM normalized_events WHERE observed_at < '2026-12-21T00:00:00Z'"
            )["cnt"],  # type: ignore[index]
            0,
        )
        self.assertEqual(
            db.fetch_one("SELECT COUNT(*) AS cnt FROM llm_investigations")["cnt"],  # type: ignore[index]
            1,  # only hot day's investigation remains
        )
        # Hot day (< 72h) and open incident completely preserved
        self.assertEqual(
            db.fetch_one(
                "SELECT COUNT(*) AS cnt FROM availability_observations WHERE observed_at >= '2026-12-24T00:00:00Z'"
            )["cnt"],  # type: ignore[index]
            4,
        )
        self.assertIsNotNone(db.fetch_one("SELECT id FROM incidents WHERE fingerprint = 'still-open'"))

        # Re-running is strictly idempotent
        result2 = service.run_retention_cycle(now=self.clock())
        self.assertEqual(result2["archives_created"], 0)
        self.assertEqual(result2["deleted_batches"], [])
        self.assertEqual(len(service.list_batches()), 1)

    def test_ordered_codex_to_antigravity_failover_and_tool_isolation(self) -> None:
        settings = load_settings(
            self._base_env(
                RETENTION_DAYS="3",
                ARCHIVE_AI_ENABLED="true",
                ARCHIVE_AI_FALLBACK_ORDER="codex,antigravity",
            )
        )
        db = Database(settings.sqlite_path)
        availability = AvailabilityCollector(db, clock=self.clock)

        fake_codex = self.root / "codex"
        fake_agy = self.root / "agy"
        for path in (fake_codex, fake_agy):
            path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            path.chmod(0o755)

        called_commands: list[list[str]] = []

        def fake_cli_runner(command: list[str], stdin_text: str | None, timeout: int) -> tuple[int, str, str]:
            called_commands.append(command)
            if command[0] == str(fake_codex):
                return (1, "", "Error: 429 quota limit reached for codex")
            payload = {
                "summary": "Brief 5xx burst followed by automatic recovery.",
                "observed_facts": ["3 HTTP 500 log lines in api", "1 OOM docker event"],
                "suspected_causes": ["Container memory limit exceeded during traffic burst"],
                "notable_patterns": ["Repeated 500 responses before container die"],
                "recommendations": ["Inspect api memory limit and heap usage"],
                "confidence": "medium",
            }
            return (0, json.dumps({"result": json.dumps(payload)}), "")

        summarizer = ArchiveAISummarizer(
            settings,
            cli_runner=fake_cli_runner,
            cli_resolver=lambda order, _bin: [("codex", str(fake_codex)), ("antigravity", str(fake_agy))],
        )
        service = RetentionArchiveService(db, settings, availability, summarizer=summarizer, clock=self.clock)

        expired_day = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
        self._seed_day_data(db, expired_day)

        cycle = service.run_retention_cycle(now=self.clock())
        self.assertEqual(cycle["deleted_batches"], ["local:2026-12-20"])
        self.assertEqual(len(called_commands), 2)
        self.assertEqual(called_commands[0][0], str(fake_codex))
        self.assertEqual(called_commands[1][0], str(fake_agy))

        batch = service.list_batches()[0]
        self.assertEqual(batch["review_status"], REVIEW_STATUS_AI_REVIEWED)
        self.assertEqual(batch["ai_provider"], "antigravity")
        self.assertIsNone(batch["ai_error_class"])
        self.assertTrue(batch["raw_deleted"])
        self.assertEqual(batch["ai_review"]["confidence"], "medium")
        self.assertEqual(len(batch["ai_review"]["suspected_causes"]), 1)

        # Verify tool calls are rejected when summarizer receives one
        def bad_tool_provider(messages: list[dict[str, Any]], allowed_tools: list[str]) -> LLMResponse:
            self.assertEqual(allowed_tools, [])
            return LLMResponse(tool_call={"name": "run_approved_diagnostic", "arguments": {}})

        tool_reject_summarizer = ArchiveAISummarizer(settings, provider_call=bad_tool_provider)
        res = tool_reject_summarizer.summarize_batch(
            environment="local",
            period_start_utc="2026-12-20T00:00:00Z",
            period_end_utc="2026-12-21T00:00:00Z",
            services=["api"],
            facts={},
            examples=[],
        )
        self.assertFalse(res.ok)
        self.assertEqual(res.error_class, "invalid_output")

        # Verify resolve_local_agent_clis resolves explicit binary cleanly
        resolved = resolve_local_agent_clis(("codex", "agy"), cli_bin=str(fake_codex))
        self.assertTrue(any(name == "codex" and path == str(fake_codex) for name, path in resolved))

    def test_quota_exhaustion_holds_raw_notifies_once_and_auto_retries(self) -> None:
        settings = load_settings(
            self._base_env(
                RETENTION_DAYS="3",
                ARCHIVE_AI_ENABLED="true",
                ARCHIVE_AI_RETRY_INTERVAL_SECONDS="3600",
                ARCHIVE_GRACE_HOURS="24",
            )
        )
        db = Database(settings.sqlite_path)
        availability = AvailabilityCollector(db, clock=self.clock)

        quota_recovered = False

        def flaky_provider(messages: list[dict[str, Any]], allowed_tools: list[str]) -> LLMResponse:
            self.assertEqual(allowed_tools, [])
            if not quota_recovered:
                raise RuntimeError("API quota limit reached (429)")
            return LLMResponse(
                final_assessment={
                    "summary": "Quota recovered; day summarized cleanly.",
                    "observed_facts": ["3 errors recorded"],
                    "suspected_causes": ["Transient backend restart"],
                    "notable_patterns": [],
                    "recommendations": ["Monitor restarts"],
                    "confidence": "high",
                }
            )

        summarizer = ArchiveAISummarizer(settings, provider_call=flaky_provider)
        service = RetentionArchiveService(db, settings, availability, summarizer=summarizer, clock=self.clock)

        expired_day = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
        self._seed_day_data(db, expired_day)

        # Cycle 1: quota exhausted -> deterministic facts saved, raw rows held, 1 notification queued
        c1 = service.run_retention_cycle(now=self.clock())
        self.assertEqual(c1["archives_created"], 1)
        self.assertEqual(c1["deleted_batches"], [])
        self.assertEqual(c1["pending_confirmation"], ["local:2026-12-20"])
        self.assertEqual(c1["notifications_enqueued"], 1)

        batch = service.list_batches()[0]
        self.assertEqual(batch["review_status"], REVIEW_STATUS_PENDING_CONFIRMATION)
        self.assertEqual(batch["ai_error_class"], "quota_exhausted")
        self.assertFalse(batch["raw_deleted"])
        self.assertIsNotNone(batch["hold_until_utc"])
        # Raw rows still exist
        self.assertEqual(
            db.fetch_one("SELECT COUNT(*) AS cnt FROM normalized_events")["cnt"],  # type: ignore[index]
            3,
        )

        # Notification queued once with exact title/body
        outbox = db.fetch_all(
            "SELECT * FROM outbox_notifications WHERE dedup_key = 'archive_review:local:2026-12-20'"
        )
        self.assertEqual(len(outbox), 1)
        self.assertEqual(outbox[0]["title"], ARCHIVE_NOTIFICATION_TITLE)
        self.assertEqual(outbox[0]["body"], ARCHIVE_NOTIFICATION_BODY)

        # Cycle 2 immediately: no duplicate notification, no premature retry, no auto-delete
        c2 = service.run_retention_cycle(now=self.clock())
        self.assertEqual(c2["ai_calls_made"], 0)
        self.assertEqual(c2["notifications_enqueued"], 0)
        self.assertEqual(c2["deleted_batches"], [])

        # Even after 48 hours without owner response, raw data stays held pending confirmation
        self.clock.advance(hours=48)
        c3 = service.run_retention_cycle(now=self.clock())
        self.assertEqual(c3["ai_calls_made"], 1)
        self.assertEqual(c3["deleted_batches"], [])
        self.assertEqual(
            db.fetch_one("SELECT COUNT(*) AS cnt FROM normalized_events")["cnt"],  # type: ignore[index]
            3,
        )

        # Quota resets -> next retry succeeds, saves AI review, and deletes raw rows
        quota_recovered = True
        self.clock.advance(hours=2)
        c4 = service.run_retention_cycle(now=self.clock())
        self.assertEqual(c4["deleted_batches"], ["local:2026-12-20"])
        updated = service.get_batch(batch["id"])
        assert updated is not None
        self.assertEqual(updated["review_status"], REVIEW_STATUS_AI_REVIEWED)
        self.assertTrue(updated["raw_deleted"])
        self.assertEqual(
            db.fetch_one("SELECT COUNT(*) AS cnt FROM normalized_events")["cnt"],  # type: ignore[index]
            0,
        )

    def test_private_api_auth_csrf_confirm_delete_and_home_ui(self) -> None:
        fcm = FakeFCMTransport()
        settings = load_settings(
            self._base_env(
                RETENTION_DAYS="3",
                ARCHIVE_AI_ENABLED="true",
            )
        )

        def failing_ai(messages: list[dict[str, Any]], allowed_tools: list[str]) -> LLMResponse:
            raise RuntimeError("quota exhausted 429")

        app = create_app(
            settings,
            clock=self.clock,
            fcm_transport=fcm,
            archive_ai_provider_call=failing_ai,
        )
        services = app.extensions["stackwatch"]
        expired_day = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
        hot_day = datetime(2026, 12, 24, 0, 0, 0, tzinfo=UTC)
        self._seed_day_data(services.db, expired_day)
        self._seed_day_data(services.db, hot_day)
        services.archives.run_retention_cycle(now=self.clock())

        client = app.test_client()
        origin = "https://stackwatch.local:8443"

        # Unauthenticated requests blocked
        self.assertEqual(client.get("/api/v1/monitoring/archives", base_url=origin).status_code, 401)
        self.assertEqual(
            client.post("/api/v1/monitoring/archives/1/confirm-delete", base_url=origin).status_code,
            401,
        )

        # Login
        resp = client.post(
            "/login",
            data={"username": "owner", "password": "StrongPassword!123"},
            base_url=origin,
            headers={"Origin": origin},
        )
        self.assertEqual(resp.status_code, 302)

        # Home page shows Archive Review section with pending batch
        home_html = client.get("/", base_url=origin).get_data(as_text=True)
        self.assertIn("Archive Review", home_html)
        self.assertIn("2026-12-20", home_html)
        self.assertIn("Delete Raw", home_html)
        csrf_match = re.search(r'data-csrf="([^"]+)"', home_html)
        assert csrf_match is not None
        csrf = csrf_match.group(1)

        # List archives & detail
        list_resp = client.get("/api/v1/monitoring/archives?pending_only=true", base_url=origin)
        self.assertEqual(list_resp.status_code, 200)
        list_data = list_resp.get_json()
        self.assertEqual(len(list_data["archives"]), 1)
        self.assertEqual(list_data["storage"]["pending_confirmation_count"], 1)
        batch_id = list_data["archives"][0]["id"]

        detail_resp = client.get(f"/api/v1/monitoring/archives/{batch_id}", base_url=origin)
        self.assertEqual(detail_resp.status_code, 200)
        self.assertEqual(detail_resp.get_json()["archive"]["batch_key"], "local:2026-12-20")
        self.assertEqual(client.get("/api/v1/monitoring/archives/9999", base_url=origin).status_code, 404)

        # Missing CSRF rejected on mutation endpoints
        self.assertEqual(
            client.post(
                f"/api/v1/monitoring/archives/{batch_id}/confirm-delete",
                base_url=origin,
                headers={"Origin": origin},
            ).status_code,
            403,
        )

        # Manual retry still keeps pending when AI fails
        retry_resp = client.post(
            f"/api/v1/monitoring/archives/{batch_id}/retry-ai",
            base_url=origin,
            headers={"Origin": origin, "X-CSRF-Token": csrf},
        )
        self.assertEqual(retry_resp.status_code, 200)
        self.assertEqual(
            retry_resp.get_json()["archive"]["review_status"], REVIEW_STATUS_PENDING_CONFIRMATION
        )

        # Confirm deletion without AI deletes ONLY expired batch, preserves hot day and deterministic archive
        confirm_resp = client.post(
            f"/api/v1/monitoring/archives/{batch_id}/confirm-delete",
            base_url=origin,
            headers={"Origin": origin, "X-CSRF-Token": csrf},
        )
        self.assertEqual(confirm_resp.status_code, 200)
        approved = confirm_resp.get_json()["archive"]
        self.assertEqual(approved["review_status"], REVIEW_STATUS_APPROVED_WITHOUT_AI)
        self.assertTrue(approved["raw_deleted"])
        self.assertIsNotNone(approved["approved_without_ai_at"])
        self.assertIsNone(approved["ai_review"])
        self.assertEqual(approved["facts"]["logs"]["total_lines"], 3)

        # Hot day rows untouched
        self.assertEqual(
            services.db.fetch_one("SELECT COUNT(*) AS cnt FROM normalized_events")["cnt"],
            3,
        )

        # 7-day uptime API seamlessly combines archived day (2026-12-20) + live day (2026-12-24)
        uptime_resp = client.get("/api/v1/monitoring/uptime?environment=local&hours=168", base_url=origin)
        self.assertEqual(uptime_resp.status_code, 200)
        uptime_summary = uptime_resp.get_json()["uptime"][0]
        self.assertEqual(uptime_summary["observation_count"], 8)
        self.assertGreater(uptime_summary["healthy_seconds"], 0)
        self.assertGreater(uptime_summary["unplanned_down_seconds"], 0)
        self.assertEqual(len(uptime_summary["outage_intervals"]), 2)

    def test_storage_pressure_pauses_raw_log_writes_while_keeping_alerts_and_probes(self) -> None:
        settings = load_settings(self._base_env(RETENTION_DAYS="3", ARCHIVE_AI_ENABLED="false"))

        def fake_ssh(argv: list[str], timeout: int, max_bytes: int) -> dict[str, object]:
            joined = " ".join(argv)
            if "events" in joined:
                return {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False, "truncated": False}
            if "logs" in joined:
                ts = to_utc_iso(self.clock())
                return {
                    "exit_code": 0,
                    "stdout": f"{ts} Traceback (most recent call last): RuntimeError: db down\n",
                    "stderr": "",
                    "timed_out": False,
                    "truncated": False,
                }
            return {
                "exit_code": 0,
                "stdout": "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 20 80 20% /\nMem: 1000 300 700 0 0 700\n",
                "stderr": "",
                "timed_out": False,
                "truncated": False,
            }

        app = create_app(
            settings,
            clock=self.clock,
            ssh_runner=fake_ssh,
            http_probe=lambda url, timeout: (200, None, 15),
        )
        services = app.extensions["stackwatch"]

        # Simulate storage pressure exceeding MAX_STATE_BYTES
        with patch.object(services.db, "state_bytes", return_value=settings.max_state_bytes + 4096):
            cycle = services.supervisor.run_once()
            self.assertTrue(cycle["storage_pressure"])

        # Raw normalized_events write was skipped, while availability probe AND traceback alert still fired!
        self.assertEqual(services.db.fetch_one("SELECT COUNT(*) AS cnt FROM normalized_events")["cnt"], 0)
        self.assertEqual(
            services.db.fetch_one("SELECT COUNT(*) AS cnt FROM availability_observations")["cnt"],
            1,
        )
        traceback_inc = services.db.fetch_one(
            "SELECT * FROM incidents WHERE category = 'application_errors' AND status = 'open'"
        )
        self.assertIsNotNone(traceback_inc)
        storage_inc = services.db.fetch_one(
            "SELECT * FROM incidents WHERE fingerprint = 'monitor_health:local:raw_log_storage' AND status = 'open'"
        )
        self.assertIsNotNone(storage_inc)

        # Once pressure clears, raw log persistence resumes and raw_log_storage incident auto-resolves
        self.clock.advance(minutes=1)
        with patch.object(services.db, "state_bytes", return_value=1024):
            cycle2 = services.supervisor.run_once()
            self.assertFalse(cycle2["storage_pressure"])

        self.assertEqual(services.db.fetch_one("SELECT COUNT(*) AS cnt FROM normalized_events")["cnt"], 1)
        resolved_storage = services.db.fetch_one(
            "SELECT status FROM incidents WHERE fingerprint = 'monitor_health:local:raw_log_storage'"
        )
        assert resolved_storage is not None
        self.assertEqual(resolved_storage["status"], "resolved")


if __name__ == "__main__":
    unittest.main()
