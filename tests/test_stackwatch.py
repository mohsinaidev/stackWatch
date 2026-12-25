from __future__ import annotations

import importlib.util
import json
import os
import py_compile
import re
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from jinja2 import Environment, FileSystemLoader

from config.app import create_app
from config.settings import EnvironmentTarget, load_settings, validate_settings
from src.ai.investigator import (
    AgenticInvestigator,
    LLMResponse,
    LocalAgentCLIProvider,
    resolve_local_agent_cli,
)
from src.collectors.availability import AvailabilityCollector
from src.collectors.docker_logs import DockerAndLogCollector
from src.collectors.ssh import (
    SSHCollector,
    UnsafeCommandError,
    build_local_commands,
    build_remote_command,
    build_ssh_argv,
)
from src.core.auth import AuthManager, hash_password, verify_password
from src.core.redactor import escape_html, redact_text
from src.monitoring.rules import RuleEngine
from src.monitoring.supervisor import LockAcquisitionError, ProcessLock
from src.notifications.services.email_report import DailyReportService, compute_reporting_period
from src.notifications.services.fcm_token import DeviceManager
from src.notifications.services.firebase_client import PushSendResult
from src.notifications.services.notification import PushDeliveryService
from src.storage.db import Database


class FakeClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current += timedelta(seconds=seconds)


class FakeFCMTransport:
    def __init__(self, mode: str = "accept") -> None:
        self.mode = mode
        self.sent: list[tuple[str, dict]] = []

    def send(self, fcm_token: str, payload: dict) -> PushSendResult:
        self.sent.append((fcm_token, payload))
        if self.mode == "accept":
            return PushSendResult(accepted=True, provider_message_id="projects/demo/messages/123")
        if self.mode == "invalid":
            return PushSendResult(accepted=False, permanent_invalid_token=True, error_detail="UNREGISTERED")
        return PushSendResult(accepted=False, retryable=True, error_detail="http_503")


class StackWatchTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for name in ("server.crt", "server.key"):
            (self.root / name).touch()
        self.clock = FakeClock(datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC))
        self.pw_hash = hash_password("StrongTestPass!2026")
        self.base_env = {
            "ADMIN_USERNAME": "owner",
            "ADMIN_PASSWORD_HASH": self.pw_hash,
            "SESSION_SECRET": "a" * 64,
            "AUTH_CONFIG_VERSION": "1",
            "APP_ORIGIN": "https://stackwatch.local:8443",
            "TLS_CERT_FILE": str(self.root / "server.crt"),
            "TLS_KEY_FILE": str(self.root / "server.key"),
            "STATE_DIRECTORY": str(self.root / "state"),
            "SQLITE_PATH": str(self.root / "state" / "sw.sqlite3"),
            "LOCAL_ENABLED": "true",
            "LOCAL_TRANSPORT": "local",
            "LOCAL_COMPOSE_DIRECTORY": "/srv/demo-app",
            "LOCAL_COMPOSE_PROJECT": "demo-app-backend",
            "LOCAL_COMPOSE_FILES": "/srv/demo-app/docker-compose.yml",
            "LOCAL_SERVICES": "django,celery",
            "LOCAL_HEALTH_URL": "http://localhost:8000/api/v1/health/",
            "PRODUCTION_ENABLED": "true",
            "PRODUCTION_SSH_HOST_ALIAS": "prod-box",
            "PRODUCTION_COMPOSE_DIRECTORY": "/srv/app",
            "PRODUCTION_COMPOSE_PROJECT": "myapp",
            "PRODUCTION_SERVICES": "api,worker,proxy",
            "PRODUCTION_HEALTH_URL": "https://prod.example.invalid/health",
            "STAGING_ENABLED": "false",
            "FCM_ENABLED": "false",
            "EMAIL_ENABLED": "false",
            "LLM_ENABLED": "false",
            "REPORT_TIMEZONE": "Asia/Karachi",
        }
        self.settings = load_settings(self.base_env)
        self.db = Database(self.settings.sqlite_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # 1. Stateless ENV-only session auth (no session tables) + domain tables
    def test_stateless_auth_lifecycle_and_zero_auth_tables(self) -> None:
        tables = set(self.db.table_names())
        for forbidden in ("sessions", "login_attempts", "enrollments"):
            self.assertNotIn(forbidden, tables)
        for required in ("roles", "users", "event_definitions", "role_events", "events", "notifications"):
            self.assertIn(required, tables)

        self.assertTrue(verify_password("StrongTestPass!2026", self.pw_hash))
        self.assertFalse(verify_password("wrong", self.pw_hash))

        auth = AuthManager(self.settings, clock=self.clock, max_failures_per_window=3)
        for _ in range(3):
            ok, tok, rec, _ = auth.authenticate("owner", "wrongpass", client_key="10.0.0.5")
            self.assertFalse(ok)
            self.assertIsNone(tok)
        ok, _, _, msg = auth.authenticate("owner", "StrongTestPass!2026", client_key="10.0.0.5")
        self.assertFalse(ok)
        self.assertIn("Too many", msg)

        ok, signed, rec, _ = auth.authenticate("owner", "StrongTestPass!2026", client_key="10.0.0.6")
        self.assertTrue(ok)
        assert signed and rec
        self.assertTrue(auth.verify_csrf(rec, rec.csrf_token))
        self.assertFalse(auth.verify_csrf(rec, "bad-csrf"))
        self.assertIsNotNone(auth.validate_session(signed))
        # Tampered cookie fails verification
        self.assertIsNone(auth.validate_session(signed[:-1] + ("A" if signed[-1] != "A" else "B")))

        # Config version bump immediately invalidates signed cookies
        bumped = load_settings({**self.base_env, "AUTH_CONFIG_VERSION": "2"})
        auth_v2 = AuthManager(bumped, clock=self.clock)
        self.assertIsNone(auth_v2.validate_session(signed))

        # Expiry invalidates cookie
        self.clock.advance(self.settings.session_ttl_seconds + 10)
        self.assertIsNone(auth.validate_session(signed))

    # 2. Simplified trusted hosts (auto-derived from APP_ORIGIN + loopback, or '*')
    def test_simplified_trusted_hosts(self) -> None:
        self.assertTrue(self.settings.is_trusted_host("stackwatch.local:8443"))
        self.assertTrue(self.settings.is_trusted_host("localhost:8443"))
        self.assertTrue(self.settings.is_trusted_host("127.0.0.1"))
        self.assertFalse(self.settings.is_trusted_host("evil.example"))
        self.assertTrue(self.settings.is_trusted_origin("https://stackwatch.local:8443"))
        self.assertFalse(self.settings.is_trusted_origin("https://evil.example"))
        self.assertFalse(self.settings.is_trusted_origin("null"))

        wildcard = load_settings({**self.base_env, "TRUSTED_HOSTS": "*"})
        self.assertTrue(wildcard.is_trusted_host("192.168.1.99:8443"))
        self.assertTrue(wildcard.is_trusted_origin("https://192.168.1.99:8443"))
        self.assertFalse(wildcard.is_trusted_origin("http://192.168.1.99:8443"))

    # 3. Minimal web UI: login + allow notifications only (no fancy dashboard routes)
    def test_minimal_web_flow_and_removed_dashboard_routes(self) -> None:
        credential = self.root / "sender.json"
        credential.write_text(json.dumps({"private_key": "SERVER_SECRET_MUST_NOT_REACH_BROWSER"}))
        settings = replace(
            self.settings,
            fcm_enabled=True,
            firebase_project_id="example-project",
            firebase_web_api_key="public-example-key",
            firebase_app_id="example-app",
            firebase_messaging_sender_id="12345",
            firebase_vapid_public_key="public-example-vapid",
            firebase_credentials_file=str(credential),
        )
        transport = FakeFCMTransport(mode="accept")
        app = create_app(settings, fcm_transport=transport, clock=self.clock)
        client = app.test_client()
        origin = settings.app_origin

        # Anonymous requests redirect to login or return 401
        self.assertEqual(client.get("/", base_url=origin).status_code, 302)
        self.assertEqual(client.get("/api/devices", base_url=origin).status_code, 401)
        self.assertEqual(client.get("/healthz", base_url=origin).status_code, 200)

        # Untrusted host returns 400; cross-origin POST returns 403
        self.assertEqual(client.get("/login", base_url="https://untrusted.example").status_code, 400)
        self.assertEqual(
            client.post(
                "/login",
                base_url=origin,
                data={"username": "owner", "password": "StrongTestPass!2026"},
                headers={"Origin": "https://other.example"},
            ).status_code,
            403,
        )

        # Login succeeds with signed Secure cookie
        login = client.post(
            "/login",
            base_url=origin,
            data={"username": "owner", "password": "StrongTestPass!2026"},
            headers={"Origin": origin},
        )
        self.assertEqual(login.status_code, 302)
        self.assertIn("Secure", login.headers["Set-Cookie"])

        # Home page has Allow Notifications button and matching Firebase SDK without leaking credentials
        home = client.get("/", base_url=origin)
        self.assertEqual(home.status_code, 200)
        body = home.get_data(as_text=True)
        self.assertIn("avatar-wrapper", body)
        self.assertIn("badge", body)
        self.assertIn('id="turnOnNotificationsBtn"', body)
        self.assertIn("Allow Server Notifications", body)
        self.assertIn("bell-icon", body)
        self.assertNotIn("Connected Devices", body)
        self.assertNotIn("MOBILE PUSH ALERTS", body)
        self.assertIn("firebasejs/10.14.1/firebase-messaging-compat.js", body)
        self.assertNotIn("SERVER_SECRET_MUST_NOT_REACH_BROWSER", body)
        csrf = re.search(r'data-csrf="([^"]+)"', body).group(1)  # type: ignore[union-attr]

        # Old fancy dashboard routes are gone
        for removed in (
            "/incidents",
            "/logs",
            "/reports",
            "/notifications",
            "/enroll",
            "/api/incidents",
            "/api/status",
        ):
            self.assertEqual(client.get(removed, base_url=origin).status_code, 404)

        # Register mobile device, send test notification, then revoke
        reg = client.post(
            "/api/devices",
            base_url=origin,
            headers={"X-CSRF-Token": csrf, "Origin": origin},
            json={"fcm_token": "mobile-token-" + ("x" * 24), "label": "My iPhone", "platform": "ios-pwa"},
        )
        self.assertEqual(reg.status_code, 201)
        assert reg.json is not None
        dev_id = reg.json["device"]["id"]

        test_push = client.post(
            f"/api/devices/{dev_id}/test",
            base_url=origin,
            headers={"X-CSRF-Token": csrf, "Origin": origin},
        )
        self.assertEqual(test_push.status_code, 200)
        assert test_push.json is not None
        self.assertTrue(test_push.json["ok"])
        self.assertEqual(len(transport.sent), 1)

        revoked = client.delete(
            f"/api/devices/{dev_id}",
            base_url=origin,
            headers={"X-CSRF-Token": csrf, "Origin": origin},
        )
        self.assertEqual(revoked.status_code, 200)

        # Manifest & branding icons work
        manifest = client.get("/manifest.webmanifest", base_url=origin).json
        assert manifest is not None
        self.assertEqual(len(manifest["icons"]), 2)
        for icon in manifest["icons"]:
            self.assertTrue(icon["src"].startswith("/assets/"))
            asset_resp = client.get(icon["src"], base_url=origin)
            self.assertEqual(asset_resp.status_code, 200)
            asset_resp.close()
        sw = client.get("/firebase-messaging-sw.js", base_url=origin).get_data(as_text=True)
        self.assertIn("firebasejs/10.14.1/firebase-messaging-compat.js", sw)
        self.assertNotIn("SERVER_SECRET_MUST_NOT_REACH_BROWSER", sw)

    # 4. Local Docker + SSH safety templates and timeout cleanup
    def test_local_and_ssh_safety_templates_and_timeout(self) -> None:
        local_env = self.settings.environments["local"]
        (argv,) = build_local_commands(local_env, "compose_logs", service="django")
        self.assertEqual(argv[:4], ["docker", "--context", "default", "compose"])
        self.assertIn("demo-app-backend", argv)

        prod_env = self.settings.environments["production"]
        cmd = build_remote_command(prod_env, "compose_logs", service="api", tail_lines=50)
        ssh_argv = build_ssh_argv(prod_env, cmd, 10)
        self.assertIn("StrictHostKeyChecking=yes", ssh_argv)
        self.assertIn("BatchMode=yes", ssh_argv)

        bad_env = EnvironmentTarget(name="production", enabled=True, ssh_host_alias="host;rm -rf /")
        with self.assertRaises(UnsafeCommandError):
            build_ssh_argv(bad_env, "date -u +%s", 10)
        with self.assertRaises(UnsafeCommandError):
            build_remote_command(prod_env, "arbitrary_shell")
        with self.assertRaises(UnsafeCommandError):
            build_local_commands(replace(local_env, name="staging"), "compose_ps")

        ssh = SSHCollector(timeout_seconds=1, max_output_bytes=128)
        code, _, _, timed_out, _ = ssh._exec_subprocess([sys.executable, "-c", "import time; time.sleep(10)"])
        self.assertTrue(timed_out)
        self.assertEqual(code, -1)

    # 5. Collectors, rules, log-excerpt push notifications, and durable outbox
    def test_collectors_rules_and_mobile_log_push(self) -> None:
        env = self.settings.environments["production"]
        responses = [
            {
                "exit_code": 0,
                "stdout": "2026-12-25T10:00:01Z INFO started\n2026-12-25T10:00:02Z Traceback (most recent call last): ValueError password=Secret99\n",
                "stderr": "",
                "truncated": False,
            },
            {
                "exit_code": 0,
                "stdout": "2026-12-25T10:00:02Z Traceback (most recent call last): ValueError password=Secret99\n2026-12-25T10:00:05Z INFO recovered\n",
                "stderr": "",
                "truncated": False,
            },
        ]
        idx = {"i": 0}

        def fake_runner(argv, timeout, max_b):
            r = responses[idx["i"]]
            idx["i"] += 1
            return r

        dl = DockerAndLogCollector(self.db, SSHCollector(runner=fake_runner), clock=self.clock)
        self.clock.advance(10)
        r1 = dl.collect_service_logs(env, "api", container_id="c1")
        self.assertEqual(len(r1["events"]), 2)
        self.clock.advance(10)
        r2 = dl.collect_service_logs(env, "api", container_id="c2")
        self.assertEqual(len(r2["events"]), 1)
        self.assertTrue(r2["container_replaced"])
        self.assertTrue(r2["caught_up"])

        rules = RuleEngine(self.db, self.settings, clock=self.clock)
        touched = rules.evaluate_log_batch("production", "api", r1["events"])
        self.assertEqual(len(touched), 1)
        self.assertEqual(touched[0]["severity"], "critical")

        # Outbox notification includes redacted log excerpt (secret stripped)
        outbox = self.db.fetch_one("SELECT * FROM outbox_notifications ORDER BY id DESC LIMIT 1")
        assert outbox is not None
        self.assertIn("Traceback", outbox["body"])
        self.assertNotIn("Secret99", outbox["body"])
        self.assertIn("[REDACTED]", outbox["body"])

        devices = DeviceManager(self.db, self.settings, clock=self.clock)
        devices.register_device(
            fcm_token="valid-token-" + ("z" * 24),
            label="Phone",
            platform="ios-pwa",
            environments=["production"],
        )
        transport = FakeFCMTransport(mode="accept")
        push = PushDeliveryService(self.db, self.settings, devices, transport=transport, clock=self.clock)
        stats = push.process_pending_outbox()
        self.assertEqual(stats["accepted_by_provider"], 1)
        self.assertIn("Traceback", transport.sent[0][1]["data"]["body"])

    # 6. Uptime uncertainty, unknown gaps, and local-network loss separation
    def test_uptime_uncertainty_unknown_and_local_network_loss(self) -> None:
        env = self.settings.environments["production"]
        seq = [
            (200, None, 50, True),
            (200, None, 55, True),
            (None, "connection_error", 10, False),
            (502, "http_502", 120, True),
            (502, "http_502", 130, True),
            (200, None, 60, True),
        ]
        state = {"i": 0}
        avail = AvailabilityCollector(
            self.db,
            http_probe=lambda url, t: seq[state["i"]][:3],
            local_net_check=lambda: seq[state["i"]][3],
            clock=self.clock,
        )
        t0 = self.clock()
        for i in range(len(seq)):
            state["i"] = i
            avail.probe_environment(env)
            self.clock.advance(60)
        self.clock.advance(900)
        summary = avail.compute_uptime_summary("production", period_start=t0, period_end=self.clock())
        self.assertGreater(summary["local_network_uncertain_seconds"], 0)
        self.assertGreater(summary["unknown_seconds"], 0)
        self.assertEqual(len(summary["outage_intervals"]), 1)
        self.assertTrue(summary["outage_intervals"][0]["confirmed"])

    # 7. Local CLI Agent AI triage (Antigravity `agy` & Codex `codex`, no API key required)
    def test_local_agent_cli_ai_triage_codex_and_antigravity(self) -> None:
        rules = RuleEngine(self.db, self.settings, clock=self.clock)
        inc = rules.upsert_incident(
            environment="production",
            service="api",
            category="application_errors",
            severity="critical",
            fingerprint="fp-agent",
            title="Crash in api",
            evidence={"excerpt": "Traceback: DB timeout"},
            source_refs=["logs:production:api"],
        )

        # Disabled -> zero calls
        calls = {"n": 0}

        def _counting_provider(_m: object, _t: object) -> LLMResponse:
            calls["n"] += 1
            return LLMResponse()

        agent_off = AgenticInvestigator(
            self.db,
            self.settings,
            provider_call=_counting_provider,
            clock=self.clock,
        )
        self.assertEqual(agent_off.investigate_incident(int(inc["id"]))["status"], "disabled")
        self.assertEqual(calls["n"], 0)

        # Fake executable binaries so validation & resolution work on any machine
        fake_agy = self.root / "agy"
        fake_codex = self.root / "codex"
        for bin_path in (fake_agy, fake_codex):
            bin_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            bin_path.chmod(0o755)

        self.assertEqual(
            resolve_local_agent_cli("antigravity", cli_bin=str(fake_agy)), ("antigravity", str(fake_agy))
        )
        self.assertEqual(
            resolve_local_agent_cli("codex", cli_bin=str(fake_codex)), ("codex", str(fake_codex))
        )

        # Validate settings passes with NO LLM_API_KEY when using local agent
        agy_settings = load_settings(
            {
                **self.base_env,
                "LLM_ENABLED": "true",
                "LLM_PROVIDER": "antigravity",
                "LLM_CLI_BIN": str(fake_agy),
            }
        )
        self.assertTrue(validate_settings(agy_settings).ok)

        captured_cmds: list[list[str]] = []

        def fake_agy_runner(cmd: list[str], stdin_text: str | None, timeout: int) -> tuple[int, str, str]:
            captured_cmds.append(cmd)
            payload = {
                "result": json.dumps(
                    {
                        "observed_facts": ["Traceback DB timeout in api"],
                        "evidence_refs": ["logs:production:api"],
                        "possible_causes": ["Postgres connection pool exhausted"],
                        "confidence": "medium",
                        "recommendations": ["Inspect DB connections"],
                    }
                )
            }
            return 0, json.dumps(payload), ""

        agent_agy = AgenticInvestigator(self.db, agy_settings, cli_runner=fake_agy_runner, clock=self.clock)
        res = agent_agy.investigate_incident(int(inc["id"]))
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["provider"], "antigravity")
        self.assertIn("--print", captured_cmds[0])
        self.assertIn("--json-schema", captured_cmds[0])

        # Codex CLI invocation uses read-only sandbox + ephemeral + output-schema
        codex_cmds: list[list[str]] = []

        def fake_codex_runner(cmd: list[str], stdin_text: str | None, timeout: int) -> tuple[int, str, str]:
            codex_cmds.append(cmd)
            self.assertIsNotNone(stdin_text)
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_text(
                json.dumps(
                    {
                        "observed_facts": ["Worker OOM"],
                        "evidence_refs": ["docker_events:production"],
                        "possible_causes": ["Memory leak"],
                        "confidence": "high",
                        "recommendations": ["Raise memory limit"],
                    }
                ),
                encoding="utf-8",
            )
            return 0, "", ""

        codex_provider = LocalAgentCLIProvider(
            agent_name="codex",
            binary_path=str(fake_codex),
            runner=fake_codex_runner,
        )
        codex_resp = codex_provider([{"role": "user", "content": "incident"}], [])
        self.assertIsNotNone(codex_resp.final_assessment)
        self.assertIn("exec", codex_cmds[0])
        self.assertIn("read-only", codex_cmds[0])
        self.assertIn("--ephemeral", codex_cmds[0])

    # 8. Redaction, HTML escaping, process lock, daily Gmail/SMTP report, and Gunicorn hooks
    def test_redaction_lock_report_and_gunicorn_hooks(self) -> None:
        hostile = "DATABASE_URL=postgres://admin:SuperSecret99@db.local/app <script>alert(1)</script>"
        redacted, _ = redact_text(hostile)
        self.assertNotIn("SuperSecret99", redacted)
        self.assertIn("&lt;script&gt;", escape_html(redacted))

        lock1 = ProcessLock(self.root / "state" / "supervisor.lock")
        lock2 = ProcessLock(self.root / "state" / "supervisor.lock")
        lock1.acquire()
        with self.assertRaises(LockAcquisitionError):
            lock2.acquire()
        lock1.release()

        start_utc, end_utc = compute_reporting_period("2026-12-24", "Asia/Karachi")
        self.assertEqual(start_utc.isoformat(), "2026-12-23T19:00:00+00:00")
        self.assertEqual(end_utc.isoformat(), "2026-12-24T19:00:00+00:00")

        sent_emails: list[dict] = []
        email_settings = load_settings(
            {
                **self.base_env,
                "EMAIL_ENABLED": "true",
                "SMTP_HOST": "smtp.gmail.com",
                "REPORT_FROM": "sender@example.invalid",
                "REPORT_TO": "owner@example.invalid",
            }
        )
        rep = DailyReportService(
            self.db,
            email_settings,
            AvailabilityCollector(self.db, clock=self.clock),
            smtp_sender=lambda cfg, **kw: sent_emails.append(kw),
            clock=self.clock,
        )
        run1 = rep.generate_daily_report("2026-12-24")
        run2 = rep.generate_daily_report("2026-12-24")
        self.assertEqual(run1["id"], run2["id"])
        self.assertTrue(rep.deliver_report(int(run1["id"]))["ok"])
        self.assertEqual(len(sent_emails), 1)

        # Gunicorn hook check
        gconf = Path(__file__).resolve().parents[1] / "gunicorn.conf.py"
        spec = importlib.util.spec_from_file_location("stackwatch_gunicorn_test", gconf)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sup = Mock()
        worker = SimpleNamespace(wsgi=SimpleNamespace(extensions={"stackwatch": {"supervisor": sup}}))
        mod.post_worker_init(worker)
        sup.start.assert_called_once()
        mod.worker_exit(None, worker)
        sup.stop.assert_called_once()

        # Templates & Python modules compile cleanly
        repo_root = Path(__file__).resolve().parents[1]
        templates_dir = repo_root / "templates"
        jenv = Environment(loader=FileSystemLoader(str(templates_dir)), autoescape=True)
        for tpl_path in templates_dir.glob("*"):
            jenv.get_template(tpl_path.name)
        for folder in ("config", "src"):
            for py_file in (repo_root / folder).rglob("*.py"):
                py_compile.compile(str(py_file), doraise=True)

        # gen_certs.sh creates chmod-600 keys and public CA
        cert_dir = self.root / "certs_test"
        script = Path(__file__).resolve().parents[1] / "scripts" / "gen_certs.sh"
        subprocess.run(
            ["bash", str(script), str(cert_dir), "stackwatch.local", "127.0.0.1"],
            check=True,
            capture_output=True,
        )
        self.assertTrue((cert_dir / "ca.crt").is_file())
        self.assertEqual(os.stat(cert_dir / "server.key").st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
