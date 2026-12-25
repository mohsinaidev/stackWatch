from __future__ import annotations

import json
import sys
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

from config import wsgi
from config.app import create_app
from config.settings import (
    NOTIFICATION_CATEGORIES,
    EnvironmentTarget,
    load_dotenv_file,
    load_settings,
    validate_settings,
)
from src import cli
from src.ai.investigator import (
    AgenticInvestigator,
    LLMResponse,
    LocalAgentCLIProvider,
    _extract_json_object,
    resolve_local_agent_cli,
)
from src.collectors.availability import AvailabilityCollector, default_http_probe
from src.collectors.docker_logs import DOCKER_EVENT_HISTORY_LIMIT, DockerAndLogCollector
from src.collectors.ssh import (
    SSHCollector,
    UnsafeCommandError,
    build_local_commands,
    build_remote_command,
    build_ssh_argv,
)
from src.core.auth import AuthManager, hash_password, verify_password
from src.core.redactor import normalize_event, parse_utc_iso, redact_text, to_utc_iso
from src.monitoring.rules import RuleEngine
from src.monitoring.supervisor import MonitoringSupervisor
from src.notifications.services.email_report import DailyReportService, default_smtp_sender
from src.notifications.services.fcm_token import DeviceManager, DeviceSubscriptionError
from src.notifications.services.firebase_client import FCMHttpV1Transport, PushSendResult
from src.notifications.services.notification import PushDeliveryService
from src.storage.db import Database


class FakeClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current += timedelta(seconds=seconds)


class SequenceFCMTransport:
    def __init__(self, results: list[PushSendResult]) -> None:
        self.results = list(results)
        self.sent: list[tuple[str, dict]] = []

    def send(self, fcm_token: str, payload: dict) -> PushSendResult:
        self.sent.append((fcm_token, payload))
        if not self.results:
            return PushSendResult(accepted=True, provider_message_id="msg/default")
        return self.results.pop(0)


class FullCoverageTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "server.crt").write_text("CERT", encoding="utf-8")
        (self.root / "server.key").write_text("KEY", encoding="utf-8")
        (self.root / "ca.crt").write_text("PUBLIC CA CERT", encoding="utf-8")
        self.clock = FakeClock(datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC))
        self.pw_hash = hash_password("StrongTestPass!2026")
        self.base_env = {
            "ADMIN_USERNAME": "owner",
            "ADMIN_PASSWORD_HASH": self.pw_hash,
            "SESSION_SECRET": "b" * 64,
            "AUTH_CONFIG_VERSION": "1",
            "APP_ORIGIN": "https://stackwatch.local:8443",
            "TLS_CERT_FILE": str(self.root / "server.crt"),
            "TLS_KEY_FILE": str(self.root / "server.key"),
            "PUBLIC_CA_CERT_FILE": str(self.root / "ca.crt"),
            "STATE_DIRECTORY": str(self.root / "state"),
            "SQLITE_PATH": str(self.root / "state" / "sw.sqlite3"),
            "LOCAL_ENABLED": "true",
            "LOCAL_TRANSPORT": "local",
            "LOCAL_DOCKER_CONTEXT": "default",
            "LOCAL_COMPOSE_DIRECTORY": "/srv/demo-app",
            "LOCAL_COMPOSE_PROJECT": "demo-app-backend",
            "LOCAL_COMPOSE_FILES": "/srv/demo-app/docker-compose.yml",
            "LOCAL_SERVICES": "django,celery",
            "LOCAL_HEALTH_URL": "http://localhost:8000/api/v1/health/",
            "PRODUCTION_ENABLED": "true",
            "PRODUCTION_SSH_HOST_ALIAS": "prod-box",
            "PRODUCTION_COMPOSE_DIRECTORY": "/srv/app",
            "PRODUCTION_COMPOSE_PROJECT": "myapp",
            "PRODUCTION_COMPOSE_FILES": "docker-compose.yml",
            "PRODUCTION_SERVICES": "api,worker,proxy",
            "PRODUCTION_HEALTH_URL": "https://prod.example.invalid/health",
            "PRODUCTION_AUDIT_SOURCE": "/var/log/audit/audit.log",
            "STAGING_ENABLED": "false",
            "FCM_ENABLED": "false",
            "EMAIL_ENABLED": "false",
            "LLM_ENABLED": "false",
            "RULE_5XX_THRESHOLD": "2",
            "RULE_404_THRESHOLD": "2",
            "RULE_VALIDATION_THRESHOLD": "2",
            "RULE_AUTH_FAIL_THRESHOLD": "2",
            "RULE_DISK_PERCENT_THRESHOLD": "85",
            "RULE_MEMORY_PERCENT_THRESHOLD": "90",
            "RULE_COOLDOWN_SECONDS": "60",
            "RULE_SUPPRESSIONS": "ignore-me-noise",
            "REPORT_TIMEZONE": "Asia/Karachi",
            "REPORT_SEND_TIME": "08:00",
        }
        self.settings = load_settings(self.base_env)
        self.db = Database(self.settings.sqlite_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # --- 1. CLI & WSGI ---
    def test_cli_and_wsgi(self) -> None:
        with patch("getpass.getpass", side_effect=["ValidPass!99", "ValidPass!99"]):
            self.assertEqual(cli.cmd_hash_password(), 0)
        with patch("getpass.getpass", side_effect=["OnePass!99", "DiffPass!99"]):
            self.assertEqual(cli.cmd_hash_password(), 1)
        with patch("getpass.getpass", side_effect=["short", "short"]):
            self.assertEqual(cli.cmd_hash_password(), 1)

        env_path = self.root / "app.env"
        env_path.write_text(
            "\n".join(f'{k}="{v}"' for k, v in self.base_env.items()) + "\n# comment line\n",
            encoding="utf-8",
        )
        self.assertEqual(cli.main(["validate-config", "--env-file", str(env_path), "--require-tls"]), 0)

        bad_env = self.root / "bad.env"
        bad_env.write_text("ADMIN_USERNAME=\nSESSION_SECRET=short\n", encoding="utf-8")
        self.assertEqual(cli.main(["validate-config", "--env-file", str(bad_env)]), 2)

        with patch("getpass.getpass", side_effect=["ValidPass!99", "ValidPass!99"]):
            self.assertEqual(cli.main(["hash-password"]), 0)

        with patch("config.wsgi.Path") as mock_path:
            mock_env = MagicMock()
            mock_env.is_file.return_value = True
            mock_path.return_value = mock_env
            with patch("config.wsgi.create_app", return_value="APP") as mock_create:
                self.assertEqual(wsgi.get_app(), "APP")
                mock_create.assert_called_once_with(env_file=mock_env)

    # --- 2. Config validation & dotenv parsing ---
    def test_config_dotenv_and_validation_errors(self) -> None:
        self.assertEqual(load_dotenv_file(self.root / "missing.env"), {})
        parsed_env = self.root / "sample.env"
        parsed_env.write_text("# header\n\nKEY1='quoted'\nKEY2=plain\nbadline\n", encoding="utf-8")
        loaded = load_dotenv_file(parsed_env)
        self.assertEqual(loaded, {"KEY1": "quoted", "KEY2": "plain"})

        self.assertEqual(self.settings.rule_memory_percent_threshold, 90)
        self.assertFalse(self.settings.is_trusted_origin("http://stackwatch.local:8443"))
        self.assertFalse(self.settings.is_trusted_origin(""))
        self.assertFalse(self.settings.is_trusted_origin("ftp://stackwatch.local:8443"))

        with self.assertRaises(ValueError):
            load_settings({**self.base_env, "PORT": "0"})

        bad = replace(
            self.settings,
            admin_username="",
            admin_password_hash="plain",
            session_secret="tiny",
            app_origin="http://insecure.local:8080",
            tls_cert_file=str(self.root / "no.crt"),
            tls_key_file=str(self.root / "no.key"),
            public_ca_cert_file=str(self.root / "no-ca.crt"),
            report_timezone="Invalid/Zone",
            report_send_time="99:99",
            fcm_enabled=True,
            email_enabled=True,
            smtp_tls_mode="broken",
            llm_enabled=True,
            llm_provider="custom-api",
            environments={
                "local": EnvironmentTarget(
                    name="local",
                    enabled=True,
                    transport="local",
                    docker_context="-bad",
                    compose_directory="relative/path",
                    compose_project="bad;proj",
                    services=("bad svc",),
                    compose_files=("../evil.yml",),
                    health_url="ftp://bad",
                ),
                "production": EnvironmentTarget(
                    name="production",
                    enabled=True,
                    transport="local",
                    ssh_host_alias="bad;alias",
                ),
                "staging": EnvironmentTarget(
                    name="staging",
                    enabled=True,
                    transport="invalid",
                ),
            },
        )
        rep = validate_settings(bad, require_tls_files=True)
        self.assertFalse(rep.ok)
        self.assertGreater(len(rep.errors), 10)
        self.assertTrue(any("PUBLIC_CA_CERT_FILE" in w for w in rep.warnings))

        missing_cred_fcm = replace(
            self.settings,
            fcm_enabled=True,
            firebase_project_id="p",
            firebase_web_api_key="k",
            firebase_app_id="a",
            firebase_messaging_sender_id="1",
            firebase_vapid_public_key="v",
            firebase_credentials_file=str(self.root / "missing.json"),
        )
        self.assertTrue(any("does not exist" in e for e in validate_settings(missing_cred_fcm).errors))

        missing_cli_llm = replace(
            self.settings,
            llm_enabled=True,
            llm_provider="antigravity",
            llm_cli_bin=str(self.root / "nonexistent-agy"),
        )
        self.assertTrue(any("CLI binary" in e for e in validate_settings(missing_cli_llm).errors))

    # --- 3. Redactor (including ANSI escape stripping) & Auth edge cases ---
    def test_redactor_ansi_and_auth_edges(self) -> None:
        uvicorn_ok = '\x1b[32mINFO\x1b[0m: 127.0.0.1:47642 - "\x1b[1mGET /api/v1/health/ HTTP/1.1\x1b[0m" \x1b[32m200 OK\x1b[0m'
        clean, truncated = redact_text(uvicorn_ok)
        self.assertFalse(truncated)
        self.assertNotIn("\x1b", clean)
        self.assertNotIn("[32m", clean)
        self.assertIn("GET /api/v1/health/ HTTP/1.1", clean)
        self.assertIn("200 OK", clean)

        secrets = (
            "Authorization: Bearer abcdefgh12345678\n"
            "token sk-1234567890abcdefghij\n"
            "google AIzaSy1234567890abcdefghijk\n"
            "gh ghp_1234567890abcdefghijkl\n"
            "aws AKIA1234567890ABCDEF\n"
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk\n"
            "postgres://u:MyPass@db/app\n"
            "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
        )
        redacted, _ = redact_text(secrets)
        for leaked in (
            "abcdefgh12345678",
            "sk-1234567890",
            "AIzaSy1234567890",
            "ghp_1234567890",
            "AKIA1234567890ABCDEF",
            "eyJhbGciOiJIUzI1NiJ9",
            "MyPass",
            "BEGIN PRIVATE KEY",
        ):
            self.assertNotIn(leaked, redacted)

        empty, trunc_empty = redact_text("")
        self.assertEqual((empty, trunc_empty), ("", False))
        long_out, trunc_long = redact_text("x" * 100, max_chars=20)
        self.assertTrue(trunc_long)
        self.assertIn("[TRUNCATED]", long_out)

        naive = datetime(2026, 12, 25, 12, 0, 0)
        self.assertEqual(to_utc_iso(naive), "2026-12-25T12:00:00Z")
        self.assertEqual(parse_utc_iso("2026-12-25T12:00:00").tzinfo, UTC)
        ev = normalize_event(
            environment="local",
            service="django",
            source="compose_logs",
            event_type="log_line",
            message="x" * 50,
            metadata={"s": "password=SecretValue1234", "n": 42, "obj": {"k": "v"}},
            max_chars=10,
        )
        self.assertTrue(ev["metadata"]["truncated"])  # type: ignore[index]
        self.assertIn("[REDACTED]", ev["metadata"]["s"])  # type: ignore[index]

        with self.assertRaises(ValueError):
            hash_password("short")
        self.assertFalse(verify_password("pw", "not-scrypt"))
        self.assertFalse(verify_password("pw", "scrypt$16$8$1$bad$bad"))

        auth = AuthManager(self.settings, clock=self.clock)
        self.assertIsNone(auth.validate_session(None))
        self.assertIsNone(auth.validate_session("no-dot-separator"))
        ok_auth, _, rec, _ = auth.authenticate("owner", "StrongTestPass!2026", client_key="10.0.0.1")
        self.assertTrue(ok_auth)
        assert rec is not None
        self.assertFalse(auth.verify_csrf(rec, None))

    # --- 4. Storage retention & transaction rollback ---
    def test_db_prune_retention_and_rollback(self) -> None:
        old_iso = to_utc_iso(self.clock() - timedelta(days=45))
        new_iso = to_utc_iso(self.clock() - timedelta(days=1))
        self.db.execute(
            "INSERT INTO availability_observations(environment, target_url, observed_at, status) VALUES ('local', 'http://x', ?, 'up')",
            (old_iso,),
        )
        self.db.execute(
            "INSERT INTO availability_observations(environment, target_url, observed_at, status) VALUES ('local', 'http://x', ?, 'up')",
            (new_iso,),
        )
        self.db.execute(
            """INSERT INTO incidents(environment, service, category, severity, fingerprint, title, status,
               occurrence_count, first_seen_at, last_seen_at, resolved_at, rule_version, evidence_json, source_refs_json)
               VALUES ('local', 'api', 'availability', 'warning', 'old-res', 'old', 'resolved', 1, ?, ?, ?, '2', '{}', '[]')""",
            (old_iso, old_iso, old_iso),
        )
        self.db.execute(
            """INSERT INTO incidents(environment, service, category, severity, fingerprint, title, status,
               occurrence_count, first_seen_at, last_seen_at, rule_version, evidence_json, source_refs_json)
               VALUES ('local', 'api', 'availability', 'warning', 'old-open', 'open', 'open', 1, ?, ?, '2', '{}', '[]')""",
            (old_iso, old_iso),
        )
        pruned = self.db.prune_retention(30, now=self.clock())
        self.assertEqual(pruned["availability_observations"], 1)
        self.assertEqual(pruned["resolved_incidents"], 1)
        self.assertIsNotNone(self.db.fetch_one("SELECT id FROM incidents WHERE fingerprint='old-open'"))

        with self.assertRaises(RuntimeError), self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO availability_observations(environment, target_url, observed_at, status) VALUES ('local', 'http://rollback', ?, 'up')",
                (new_iso,),
            )
            raise RuntimeError("boom")
        self.assertIsNone(
            self.db.fetch_one("SELECT id FROM availability_observations WHERE target_url='http://rollback'")
        )

    # --- 5. Availability collector ---
    def test_availability_collector_and_probe_errors(self) -> None:
        self.assertEqual(default_http_probe("file:///etc/passwd"), (None, "invalid_scheme", 0))

        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.__enter__.return_value = mock_resp
        with patch("src.collectors.availability.urlopen", return_value=mock_resp):
            code, err, _ = default_http_probe("http://localhost:8000/health")
            self.assertEqual((code, err), (200, None))

        http_err = HTTPError("http://localhost/x", 503, "Service Unavailable", {}, None)  # type: ignore[arg-type]
        with patch("src.collectors.availability.urlopen", side_effect=http_err):
            self.assertEqual(default_http_probe("http://localhost/x")[:2], (503, "http_503"))

        with patch("src.collectors.availability.urlopen", side_effect=TimeoutError("slow")):
            self.assertEqual(default_http_probe("http://localhost/x")[:2], (None, "timeout"))

        with patch("src.collectors.availability.urlopen", side_effect=URLError("dns failed")):
            self.assertIsNotNone(default_http_probe("http://localhost/x")[1])

        avail = AvailabilityCollector(
            self.db,
            http_probe=lambda u, t: (500, "http_500", 20),
            local_net_check=lambda: True,
            clock=self.clock,
        )
        env_no_url = replace(self.settings.environments["local"], health_url="")
        self.assertIsNone(avail.probe_environment(env_no_url))

        env = self.settings.environments["local"]
        avail.probe_environment(env)
        self.clock.advance(30)
        avail.probe_environment(env)
        self.assertEqual(avail.consecutive_failures("local"), 2)

        # Maintenance window suppresses outage calculation
        self.db.execute(
            "INSERT INTO maintenance_windows(environment, starts_at, ends_at, reason, created_at) VALUES ('local', ?, ?, 'deploy', ?)",
            (
                to_utc_iso(self.clock() - timedelta(minutes=5)),
                to_utc_iso(self.clock() + timedelta(minutes=5)),
                to_utc_iso(self.clock()),
            ),
        )
        summary = avail.compute_uptime_summary(
            "local",
            period_start=self.clock() - timedelta(minutes=2),
            period_end=self.clock() + timedelta(minutes=2),
        )
        self.assertGreater(summary["maintenance_seconds"], 0)

    # --- 6. SSH & local templates ---
    def test_ssh_and_local_templates(self) -> None:
        prod = self.settings.environments["production"]
        for tmpl in (
            "clock_check",
            "compose_ps",
            "docker_events_snapshot",
            "host_resources",
            "compose_images",
            "audit_tail",
        ):
            self.assertTrue(build_remote_command(prod, tmpl))

        with self.assertRaises(UnsafeCommandError):
            build_remote_command(prod, "compose_logs")
        with self.assertRaises(UnsafeCommandError):
            build_remote_command(prod, "compose_logs", service="not-configured")
        with self.assertRaises(UnsafeCommandError):
            build_remote_command(replace(prod, audit_source=""), "audit_tail")

        prod_keys = replace(
            prod, ssh_known_hosts_file="/etc/known_hosts", ssh_identity_file="/etc/id_ed25519"
        )
        argv = build_ssh_argv(prod_keys, "date -u +%s", 10)
        self.assertIn("-i", argv)
        self.assertIn("UserKnownHostsFile=/etc/known_hosts", argv)

        local = self.settings.environments["local"]
        cmds = build_local_commands(local, "host_resources")
        self.assertEqual(len(cmds), 3)
        with self.assertRaises(UnsafeCommandError):
            build_local_commands(replace(local, docker_context="-bad"), "compose_ps")
        with self.assertRaises(UnsafeCommandError):
            build_local_commands(replace(local, compose_directory=""), "compose_ps")

        ssh = SSHCollector(timeout_seconds=5, max_output_bytes=16, clock=self.clock)
        code, out, _, timed_out, truncated = ssh._exec_subprocess(
            [sys.executable, "-c", "print('a'*100); import sys; print('err', file=sys.stderr)"],
            merge_stderr=True,
        )
        self.assertEqual(code, 0)
        self.assertFalse(timed_out)
        self.assertTrue(truncated)
        self.assertLessEqual(len(out), 16)

    # --- 7. Docker, log cursors, resources (disk + memory), and deployments ---
    def test_docker_events_logs_resources_and_deployments(self) -> None:
        env = self.settings.environments["local"]
        event_line = json.dumps(
            {
                "Action": "die",
                "id": "abc123",
                "time": int(self.clock().timestamp()),
                "Actor": {
                    "Attributes": {
                        "com.docker.compose.service": "django",
                        "exitCode": "137",
                        "oomKilled": "true",
                        "image": "demo-app:latest",
                    }
                },
            }
        )
        overflow_lines = "\n".join(event_line for _ in range(DOCKER_EVENT_HISTORY_LIMIT)) + "\nnot-json"
        responses = [
            {"exit_code": 1, "stdout": "", "stderr": "docker down", "timed_out": True},
            {"exit_code": 0, "stdout": overflow_lines, "stderr": "", "truncated": False},
            {"exit_code": 1, "stdout": "", "stderr": "log fail"},
            {"exit_code": 0, "stdout": "plain line without timestamp\n", "stderr": ""},
            {
                "exit_code": 0,
                "stdout": (
                    "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
                    "/dev/nvme0n1p2 1000 900 100 90% /\n"
                    "Mem: 16000 12000 1000 200 3000 1600\n"
                ),
                "stderr": "",
            },
            {
                "exit_code": 0,
                "stdout": "Mem: 1000 850 150\n",
                "stderr": "",
            },
            {"exit_code": 1, "stdout": "", "stderr": "df failed"},
        ]
        idx = {"i": 0}

        def fake_runner(argv, timeout, max_b):
            r = responses[idx["i"]]
            idx["i"] += 1
            return r

        dl = DockerAndLogCollector(
            self.db, SSHCollector(runner=fake_runner, clock=self.clock), clock=self.clock
        )
        fail_ev = dl.collect_docker_events(env)
        self.assertFalse(fail_ev["ok"])
        self.assertTrue(fail_ev["gap_detected"])

        full_ev = dl.collect_docker_events(env)
        self.assertTrue(full_ev["ok"])
        self.assertEqual(full_ev["malformed_lines"], 1)
        self.assertEqual(full_ev["gap_reason"], "docker_256_event_buffer_limit_reached")

        self.assertFalse(dl.collect_service_logs(env, "django")["ok"])
        ok_log = dl.collect_service_logs(env, "django")
        self.assertEqual(len(ok_log["events"]), 1)

        res_full = dl.collect_resources(env)
        self.assertEqual(res_full["disk_percent"], 90)
        self.assertEqual(res_full["mem_percent"], 90)

        res_short = dl.collect_resources(env)
        self.assertEqual(res_short["mem_percent"], 85)

        self.assertFalse(dl.collect_resources(env)["ok"])

        # Deployment confidence levels
        d1 = dl.record_deployment(
            environment="local", service="django", operator_identity="ci-bot", operator_source="ci_record"
        )
        d2 = dl.record_deployment(
            environment="local", service="django", operator_identity="someone", operator_source="slack"
        )
        d3 = dl.record_deployment(environment="local", service="django")
        self.assertTrue(
            self.db.fetch_one("SELECT operator_confidence FROM deployments WHERE id=?", (d1,))[  # type: ignore[index]
                "operator_confidence"
            ].startswith("verified_account")
        )
        self.assertEqual(
            self.db.fetch_one("SELECT operator_confidence FROM deployments WHERE id=?", (d2,))[  # type: ignore[index]
                "operator_confidence"
            ],
            "unverified_hint",
        )
        self.assertEqual(
            self.db.fetch_one("SELECT operator_confidence FROM deployments WHERE id=?", (d3,))[  # type: ignore[index]
                "operator_confidence"
            ],
            "unknown",
        )

    # --- 8. Rules covering ALL 7 NOTIFICATION_CATEGORIES + ANSI logs ---
    def test_rules_all_seven_categories_and_ansi_logs(self) -> None:
        rules = RuleEngine(self.db, self.settings, clock=self.clock)
        self.assertEqual(len(NOTIFICATION_CATEGORIES), 7)

        # ANSI-colored Uvicorn logs are cleanly redacted first so status regexes work
        ansi_events = [
            {"message": "ignore-me-noise 500 error"},
            {"message": redact_text('\x1b[33m"GET /.env HTTP/1.1" \x1b[31m404\x1b[0m')[0]},
            {"message": redact_text('"GET /.git/config HTTP/1.1" \x1b[32m200 OK\x1b[0m')[0]},
            {"message": "Traceback (most recent call last): Boom"},
            {"message": "Celery task failed: retry exhausted"},
            {"message": redact_text("status=500 internal error")[0]},
            {"message": redact_text("status=502 bad gateway")[0]},
            {"message": redact_text("status=404 missing")[0]},
            {"message": redact_text("status=404 missing2")[0]},
            {"message": "validation error 422 bad payload"},
            {"message": "unprocessable entity 400 bad"},
            {"message": "authentication failed user=alice"},
            {"message": "invalid password user=bob"},
        ]
        touched = rules.evaluate_log_batch("local", "django", ansi_events)
        self.assertGreaterEqual(len(touched), 7)

        # Docker events: exec_* ignored, unhealthy/healthy, stop/kill/restart/die/start recovery, oom
        self.assertIsNone(
            rules.evaluate_docker_event({"environment": "local", "service": "redis", "action": "exec_die"})
        )
        oom = rules.evaluate_docker_event(
            {"environment": "local", "service": "celery", "action": "oom", "oom_killed": True}
        )
        assert oom and oom["category"] == "resources"
        unh = rules.evaluate_docker_event(
            {"environment": "local", "service": "django", "action": "health_status: unhealthy"}
        )
        assert unh and unh["severity"] == "critical"
        hlth = rules.evaluate_docker_event(
            {"environment": "local", "service": "django", "action": "health_status: healthy"}
        )
        assert hlth and hlth["status"] == "resolved"
        die_crit = rules.evaluate_docker_event(
            {"environment": "local", "service": "django", "action": "die", "exit_code": 137}
        )
        assert die_crit and die_crit["severity"] == "critical"
        stopped = rules.evaluate_docker_event({"environment": "local", "service": "django", "action": "stop"})
        assert stopped and stopped["category"] == "availability"
        restarted = rules.evaluate_docker_event(
            {"environment": "local", "service": "django", "action": "restart"}
        )
        assert restarted and restarted["category"] == "availability"
        started = rules.evaluate_docker_event(
            {"environment": "local", "service": "django", "action": "start"}
        )
        assert started and started["status"] == "resolved"

        # Availability outage + recovery
        self.assertIsNone(
            rules.evaluate_availability(
                environment="local",
                status="network_uncertain",
                consecutive_failures=5,
                error_class="dns",
                local_network_ok=False,
            )
        )
        outage = rules.evaluate_availability(
            environment="local",
            status="app_failure",
            consecutive_failures=2,
            error_class="http_502",
            local_network_ok=True,
        )
        assert outage and outage["category"] == "availability"
        rec = rules.evaluate_availability(
            environment="local",
            status="up",
            consecutive_failures=0,
            error_class=None,
            local_network_ok=True,
        )
        assert rec and rec["status"] == "resolved"

        # Deployments (informational with force_notify=True)
        dep = rules.evaluate_deployment_change(
            environment="local",
            service="django",
            container_id="newcid1234567890",
            image_ref="demo-app:v2",
            reason="container_replaced",
        )
        assert dep["category"] == "deployments"

        # Disk & memory threshold + recovery
        disk = rules.evaluate_disk_usage("local", 96)
        assert disk and disk["severity"] == "critical"
        disk_rec = rules.evaluate_disk_usage("local", 60)
        assert disk_rec and disk_rec["status"] == "resolved"

        mem = rules.evaluate_memory_usage("local", 92)
        assert mem and mem["severity"] == "warning"
        mem_rec = rules.evaluate_memory_usage("local", 55)
        assert mem_rec and mem_rec["status"] == "resolved"

        # Monitor health failure + recovery
        mh = rules.evaluate_monitor_health(
            environment="local", component="docker_events", ok=False, error_detail="timeout"
        )
        assert mh and mh["category"] == "monitor_health"
        mh_rec = rules.evaluate_monitor_health(environment="local", component="docker_events", ok=True)
        assert mh_rec and mh_rec["status"] == "resolved"

        # Cooldown grouping & escalation
        g1 = rules.upsert_incident(
            environment="local",
            service="worker",
            category="application_errors",
            severity="warning",
            fingerprint="grp",
            title="Warn issue",
            evidence={},
            source_refs=[],
        )
        for _ in range(4):
            self.clock.advance(20)
            rules.upsert_incident(
                environment="local",
                service="worker",
                category="application_errors",
                severity="warning",
                fingerprint="grp",
                title="Warn issue",
                evidence={},
                source_refs=[],
            )
        esc = rules.upsert_incident(
            environment="local",
            service="worker",
            category="application_errors",
            severity="critical",
            fingerprint="grp",
            title="Esc issue",
            evidence={},
            source_refs=[],
        )
        self.assertEqual(esc["id"], g1["id"])
        self.assertEqual(esc["severity"], "critical")

        # Verify every single one of the 7 categories produced an outbox notification!
        cats = {
            r["category"] for r in self.db.fetch_all("SELECT DISTINCT category FROM outbox_notifications")
        }
        self.assertEqual(cats, set(NOTIFICATION_CATEGORIES))

    # --- 9. Supervisor full lifecycle & deployment/monitor_health ---
    def test_supervisor_full_cycle_and_lifecycle(self) -> None:
        settings = replace(
            self.settings,
            environments={
                "local": self.settings.environments["local"],
                "production": replace(self.settings.environments["production"], enabled=False),
                "staging": replace(self.settings.environments["staging"], enabled=False),
            },
            llm_enabled=True,
            llm_provider="antigravity",
        )
        # Legacy cursor provides the baseline; the current snapshot detects replacement.
        self.db.execute(
            """INSERT INTO collection_cursors(source_key, environment, service, cursor_value, container_id, updated_at)
               VALUES ('logs:local:django', 'local', 'django', '2026-12-25T09:00:00Z', 'oldcid111111', '2026-12-25T09:00:00Z')"""
        )

        def fake_runner(argv, timeout, max_b):
            cmd = " ".join(argv)
            if "ps" in argv:
                return {
                    "exit_code": 0,
                    "stdout": json.dumps(
                        {"Service": "django", "ID": "newcid222222", "State": "running", "Image": "app:v2"}
                    ),
                    "stderr": "",
                }
            if "events" in cmd:
                return {
                    "exit_code": 0,
                    "stdout": json.dumps(
                        {
                            "Action": "start",
                            "id": "newcid222222",
                            "time": int(self.clock().timestamp()),
                            "Actor": {
                                "Attributes": {"com.docker.compose.service": "django", "image": "app:v2"}
                            },
                        }
                    ),
                    "stderr": "",
                }
            if "logs" in cmd:
                return {
                    "exit_code": 0,
                    "stdout": "2026-12-25T10:00:00Z Traceback (most recent call last): err\n",
                    "stderr": "",
                }
            return {
                "exit_code": 0,
                "stdout": "/dev/sda1 1000 960 40 96% /\nMem: 16000 15000 500 0 500 500\n",
                "stderr": "",
            }

        dl = DockerAndLogCollector(
            self.db, SSHCollector(runner=fake_runner, clock=self.clock), clock=self.clock
        )
        avail = AvailabilityCollector(
            self.db,
            http_probe=lambda u, t: (502, "http_502", 50),
            local_net_check=lambda: True,
            clock=self.clock,
        )
        rules = RuleEngine(self.db, settings, clock=self.clock)
        devices = DeviceManager(self.db, settings, clock=self.clock)
        push = PushDeliveryService(self.db, settings, devices, clock=self.clock)
        reports = DailyReportService(self.db, settings, avail, clock=self.clock)
        agent = AgenticInvestigator(
            self.db,
            settings,
            provider_call=lambda m, t: LLMResponse(
                final_assessment={
                    "observed_facts": ["err"],
                    "evidence_refs": ["logs"],
                    "possible_causes": ["bug"],
                    "confidence": "medium",
                    "recommendations": ["check"],
                }
            ),
            clock=self.clock,
        )
        sup = MonitoringSupervisor(
            db=self.db,
            settings=settings,
            availability=avail,
            docker_logs=dl,
            rules=rules,
            push=push,
            reports=reports,
            agent=agent,
            clock=self.clock,
        )
        summary = sup.run_once()
        self.assertTrue(summary["environments"]["local"]["docker_events_ok"])
        self.assertTrue(summary["environments"]["local"]["resources_ok"])
        self.assertIsNotNone(self.db.fetch_one("SELECT id FROM deployments WHERE service='django'"))
        self.assertIsNotNone(self.db.fetch_one("SELECT id FROM incidents WHERE category='deployments'"))

        # Concurrent run_once guard
        sup._cycle_lock.acquire()
        try:
            self.assertEqual(sup.run_once()["status"], "already_running")
        finally:
            sup._cycle_lock.release()

        # Collector exception raises monitor_health incident
        with patch.object(dl, "collect_docker_events", side_effect=RuntimeError("docker crashed")):
            err_sum = sup.run_once()
            self.assertIn("docker crashed", err_sum["environments"]["local"]["collection_error"])
        self.assertIsNotNone(
            self.db.fetch_one("SELECT id FROM incidents WHERE category='monitor_health' AND status='open'")
        )

        # start() and stop() lifecycle
        with patch.object(sup, "run_once", return_value={"ok": True}):
            sup.start()
            self.assertTrue(sup.lock.held)
            sup.start()  # idempotent
            sup.stop(timeout=2.0)
            self.assertFalse(sup.lock.held)

    # --- 10. Devices & FCM transport + outbox retry/invalid paths ---
    def test_devices_and_fcm_delivery(self) -> None:
        s = replace(self.settings, device_subscription_ttl_seconds=120, max_devices=2)
        devices = DeviceManager(self.db, s, clock=self.clock)

        with self.assertRaises(DeviceSubscriptionError):
            devices.register_device(fcm_token="short")

        d1 = devices.register_device(fcm_token="a" * 30, environments=["unknown"], categories=["unknown"])
        self.assertEqual(d1["environments"], ["local", "production", "staging"])
        # Re-registering updates existing row rather than consuming slot
        d1_upd = devices.register_device(fcm_token="a" * 30, label="Renamed")
        self.assertEqual(d1_upd["id"], d1["id"])
        self.assertEqual(d1_upd["label"], "Renamed")
        d2 = devices.register_device(fcm_token="b" * 30)
        with self.assertRaises(DeviceSubscriptionError):
            devices.register_device(fcm_token="c" * 30)

        # Expired device excluded from authorized list
        self.clock.advance(200)
        self.assertEqual(devices.authorized_devices_for("local", "availability"), [])

        # Reset clock so device is active again
        self.clock.advance(-200)
        push_disabled = PushDeliveryService(self.db, s, devices, clock=self.clock)
        self.assertEqual(push_disabled.send_test_notification(999)["status"], "device_not_active")
        self.assertEqual(push_disabled.send_test_notification(d1["id"])["status"], "fcm_unconfigured")

        rules = RuleEngine(self.db, s, clock=self.clock)
        rules.upsert_incident(
            environment="local",
            service="api",
            category="availability",
            severity="critical",
            fingerprint="f1",
            title="Outage 1",
            evidence={},
            source_refs=[],
        )
        # Disabled transport -> skipped_disabled
        push_disabled.process_pending_outbox()
        self.assertEqual(
            self.db.fetch_one("SELECT status FROM outbox_notifications ORDER BY id DESC LIMIT 1")["status"],  # type: ignore[index]
            "skipped_disabled",
        )

        # Retryable -> retrying -> permanent invalid -> failed
        rules.upsert_incident(
            environment="local",
            service="api",
            category="availability",
            severity="critical",
            fingerprint="f2",
            title="Outage 2",
            evidence={},
            source_refs=[],
        )
        tr = SequenceFCMTransport(
            [
                PushSendResult(accepted=False, retryable=True, error_detail="http_503"),
                PushSendResult(accepted=False, retryable=True, error_detail="http_503"),
                PushSendResult(accepted=False, permanent_invalid_token=True, error_detail="UNREGISTERED"),
                PushSendResult(accepted=False, retryable=False, error_detail="http_400"),
            ]
        )
        push = PushDeliveryService(self.db, s, devices, transport=tr, clock=self.clock)
        self.assertEqual(push.process_pending_outbox()["retrying"], 1)
        self.clock.advance(60)
        self.assertEqual(push.process_pending_outbox()["failed"], 1)

        # test_notification permanent invalid marks device invalid
        tr_inv = SequenceFCMTransport([PushSendResult(accepted=False, permanent_invalid_token=True)])
        push_inv = PushDeliveryService(self.db, s, devices, transport=tr_inv, clock=self.clock)
        self.assertFalse(push_inv.send_test_notification(d2["id"])["ok"])

        # Direct FCMHttpV1Transport checks
        fcm = FCMHttpV1Transport("demo-proj", str(self.root / "missing.json"))
        with patch.object(fcm, "_get_access_token", side_effect=RuntimeError("no creds")):
            res_auth = fcm.send("tok", {})
            self.assertFalse(res_auth.accepted)
            self.assertTrue(res_auth.retryable)

        mock_ok = MagicMock()
        mock_ok.read.return_value = b'{"name": "projects/demo/messages/1"}'
        mock_ok.__enter__.return_value = mock_ok
        with (
            patch.object(fcm, "_get_access_token", return_value="access-tok"),
            patch("src.notifications.services.firebase_client.urlopen", return_value=mock_ok),
        ):
            self.assertTrue(fcm.send("tok", {"data": {}}).accepted)

        err_unreg = HTTPError(
            "https://fcm.googleapis.com/v1/projects/demo/messages:send",
            404,
            "Not Found",
            {},  # type: ignore[arg-type]
            BytesIO(b'{"error":{"status":"UNREGISTERED"}}'),
        )
        with (
            patch.object(fcm, "_get_access_token", return_value="access-tok"),
            patch("src.notifications.services.firebase_client.urlopen", side_effect=err_unreg),
        ):
            self.assertTrue(fcm.send("tok", {"data": {}}).permanent_invalid_token)

        with (
            patch.object(fcm, "_get_access_token", return_value="access-tok"),
            patch("src.notifications.services.firebase_client.urlopen", side_effect=TimeoutError("net")),
        ):
            self.assertTrue(fcm.send("tok", {"data": {}}).retryable)

    # --- 11. Email reports & SMTP modes ---
    def test_email_report_modes_and_failures(self) -> None:
        s_ssl = replace(
            self.settings,
            email_enabled=True,
            smtp_host="smtp.example.invalid",
            smtp_port=465,
            smtp_tls_mode="ssl",
            smtp_username="u",
            smtp_password="p",
            report_from="a@example.invalid",
            report_to="b@example.invalid",
        )
        with patch("src.notifications.services.smtp_submission.ReceiptSMTPSSL") as mock_ssl:
            mock_ssl.return_value.data_reply = (250, b"OK")
            mock_ssl.return_value.send_message.return_value = {}
            default_smtp_sender(s_ssl, subject="s", html_body="<b>h</b>", text_body="t")
            mock_ssl.return_value.send_message.assert_called_once()

        s_tls = replace(s_ssl, smtp_port=587, smtp_tls_mode="starttls")
        with patch("src.notifications.services.smtp_submission.ReceiptSMTP") as mock_smtp:
            mock_smtp.return_value.data_reply = (250, b"OK")
            mock_smtp.return_value.send_message.return_value = {}
            default_smtp_sender(s_tls, subject="s", html_body="<b>h</b>", text_body="t")
            mock_smtp.return_value.starttls.assert_called_once()

        avail = AvailabilityCollector(self.db, clock=self.clock)
        rep_off = DailyReportService(self.db, self.settings, avail, clock=self.clock)
        # Seed incident, deployment, gap, and AI note for rich report rendering
        rules = RuleEngine(self.db, self.settings, clock=self.clock)
        inc = rules.upsert_incident(
            environment="local",
            service="django",
            category="application_errors",
            severity="critical",
            fingerprint="rep-inc",
            title="Report incident",
            evidence={},
            source_refs=[],
        )
        self.db.execute(
            """INSERT INTO deployments(environment, service, observed_at, outcome, operator_confidence, evidence_json)
               VALUES ('local', 'django', ?, 'container_replaced', 'unknown', '{}')""",
            (to_utc_iso(self.clock()),),
        )
        self.db.execute(
            """INSERT INTO collection_cursors(source_key, environment, service, cursor_value, updated_at, gap_detected, gap_reason)
               VALUES ('logs:local:django', 'local', 'django', '0', ?, 1, 'truncated')""",
            (to_utc_iso(self.clock()),),
        )
        self.db.execute(
            """INSERT INTO llm_investigations(incident_id, created_at, provider, model, status, tool_steps_used, input_tokens, output_tokens, result_json)
               VALUES (?, ?, 'antigravity', 'default', 'completed', 0, 10, 10, '{"confidence":"high","possible_causes":["oom"]}')""",
            (inc["id"], to_utc_iso(self.clock())),
        )
        run = rep_off.generate_daily_report("2026-12-25")
        self.assertIn("Report incident", run["html_body"])
        self.assertIn("Collection Gaps", run["html_body"])
        self.assertIn("Local Agent Triage Notes", run["html_body"])
        self.assertEqual(rep_off.deliver_report(999)["status"], "not_found")
        self.assertEqual(rep_off.deliver_report(int(run["id"]))["status"], "skipped_disabled")

        rep_fail = DailyReportService(
            self.db,
            s_tls,
            avail,
            smtp_sender=lambda cfg, **kw: (_ for _ in ()).throw(RuntimeError("smtp down")),
            clock=self.clock,
        )
        self.assertEqual(rep_fail.deliver_report(int(run["id"]))["status"], "delivery_failed")

    # --- 12. AI investigator edge cases & read-only tools ---
    def test_ai_investigator_edges_and_tools(self) -> None:
        self.assertIsNone(resolve_local_agent_cli("unsupported"))
        self.assertIsNone(resolve_local_agent_cli("antigravity", cli_bin=str(self.root / "missing")))

        with self.assertRaises(ValueError):
            _extract_json_object("")
        with self.assertRaises(ValueError):
            _extract_json_object("not json at all")
        parsed_fence = _extract_json_object(
            '```json\n{"observed_facts":["x"],"evidence_refs":[],"possible_causes":[],"confidence":"low","recommendations":[]}\n```'
        )
        self.assertEqual(parsed_fence["confidence"], "low")

        fake_bin = self.root / "agy"
        fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_bin.chmod(0o755)
        prov = LocalAgentCLIProvider(
            agent_name="antigravity",
            binary_path=str(fake_bin),
            runner=lambda cmd, stdin, t: (1, "", "boom"),
        )
        with self.assertRaises(RuntimeError):
            prov([{"role": "user", "content": "hi"}], [])

        rules = RuleEngine(self.db, self.settings, clock=self.clock)
        inc = rules.upsert_incident(
            environment="local",
            service="django",
            category="application_errors",
            severity="critical",
            fingerprint="ai-1",
            title="AI test",
            evidence={},
            source_refs=[],
        )
        llm_cfg = replace(
            self.settings,
            llm_enabled=True,
            llm_provider="antigravity",
            llm_cli_bin=str(fake_bin),
            llm_max_calls_per_incident=1,
            llm_max_tool_steps=2,
        )
        ssh = SSHCollector(
            runner=lambda a, t, m: {"exit_code": 0, "stdout": "ok", "stderr": ""}, clock=self.clock
        )
        step = {"n": 0}

        def tool_then_done(msgs, tools):
            if step["n"] == 0:
                step["n"] += 1
                return LLMResponse(tool_call={"name": "get_availability_history", "arguments": {}})
            return LLMResponse(
                final_assessment={
                    "observed_facts": ["a"],
                    "evidence_refs": ["b"],
                    "possible_causes": ["c"],
                    "confidence": "weird",
                    "recommendations": ["d"],
                }
            )

        agent = AgenticInvestigator(self.db, llm_cfg, ssh=ssh, provider_call=tool_then_done, clock=self.clock)
        res = agent.investigate_incident(int(inc["id"]))
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["assessment"]["confidence"], "uncertain")
        # Per-incident budget exhausted on second call
        self.assertEqual(agent.investigate_incident(int(inc["id"]))["status"], "incident_budget_exhausted")
        self.assertEqual(agent.investigate_incident(999)["status"], "incident_not_found")
        self.assertIn("error", agent.execute_read_only_tool("evil_tool", {}, inc))
        self.assertIn(
            "exit_code",
            agent.execute_read_only_tool("run_approved_diagnostic", {"template": "compose_ps"}, inc),
        )
        self.assertIn(
            "error",
            agent.execute_read_only_tool("run_approved_diagnostic", {"template": "rm_rf"}, inc),
        )

    # --- 13. Web app edge routes (CA cert guards, logout, CSRF, rate limit, 404s) ---
    def test_web_app_edge_routes(self) -> None:
        app = create_app(self.settings, clock=self.clock)
        client = app.test_client()
        origin = self.settings.app_origin

        self.assertEqual(client.get("/setup/certificate", base_url=origin).status_code, 200)
        ca_resp = client.get("/setup/certificate/ca.crt", base_url=origin)
        self.assertEqual(ca_resp.status_code, 200)
        self.assertIn(b"PUBLIC CA CERT", ca_resp.data)

        # Bad login shows error
        bad_login = client.post(
            "/login",
            base_url=origin,
            data={"username": "owner", "password": "wrong"},
            headers={"Origin": origin},
        )
        self.assertEqual(bad_login.status_code, 200)
        self.assertIn("alert-danger", bad_login.get_data(as_text=True))

        # Good login -> home -> invalid CSRF -> bad device -> revoke 404 -> rate limit -> logout
        client.post(
            "/login",
            base_url=origin,
            data={"username": "owner", "password": "StrongTestPass!2026"},
            headers={"Origin": origin},
        )
        home_html = client.get("/", base_url=origin).get_data(as_text=True)
        import re

        csrf = re.search(r'data-csrf="([^"]+)"', home_html).group(1)  # type: ignore[union-attr]

        self.assertEqual(
            client.post("/api/devices", base_url=origin, json={"fcm_token": "x" * 25}).status_code, 403
        )
        self.assertEqual(
            client.post(
                "/api/devices",
                base_url=origin,
                headers={"X-CSRF-Token": csrf, "Origin": origin},
                json={"fcm_token": "short"},
            ).status_code,
            400,
        )
        self.assertEqual(
            client.delete(
                "/api/devices/999",
                base_url=origin,
                headers={"X-CSRF-Token": csrf, "Origin": origin},
            ).status_code,
            404,
        )
        # Rate limit on test push (4th call within 60s -> 429)
        for _ in range(3):
            client.post(
                "/api/devices/1/test",
                base_url=origin,
                headers={"X-CSRF-Token": csrf, "Origin": origin},
            )
        self.assertEqual(
            client.post(
                "/api/devices/1/test",
                base_url=origin,
                headers={"X-CSRF-Token": csrf, "Origin": origin},
            ).status_code,
            429,
        )
        self.assertEqual(
            client.post(
                "/logout",
                base_url=origin,
                data={"csrf_token": csrf},
                headers={"Origin": origin},
            ).status_code,
            302,
        )

        # Reject private key download
        priv_ca = self.root / "priv.crt"
        priv_ca.write_text("-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----", encoding="utf-8")
        app_priv = create_app(replace(self.settings, public_ca_cert_file=str(priv_ca)), clock=self.clock)
        self.assertEqual(
            app_priv.test_client().get("/setup/certificate/ca.crt", base_url=origin).status_code, 403
        )

        app_noca = create_app(replace(self.settings, public_ca_cert_file=""), clock=self.clock)
        self.assertEqual(
            app_noca.test_client().get("/setup/certificate/ca.crt", base_url=origin).status_code, 404
        )


if __name__ == "__main__":
    unittest.main()
