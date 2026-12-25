#!/usr/bin/env python3
"""Isolated RAM benchmark and cgroup v2 memory-cap verifier for stackWatch.

Runs the real Gunicorn + Flask + MonitoringSupervisor stack inside an isolated
temporary environment (separate .env, TLS certs, SQLite database, lockfile, and
loopback port) under a dedicated systemd user cgroup v2 unit so the benchmark
harness and mock HTTP health server are excluded from memory accounting.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.core.auth.password import hash_password  # noqa: E402
from src.core.redactor import to_utc_iso  # noqa: E402

CSRF_RE = re.compile(r'data-csrf="([^"]+)"')
MIB = 1024 * 1024


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _bytes_to_mib(raw: int | None) -> float | None:
    if raw is None:
        return None
    return round(raw / MIB, 2)


def _generate_ephemeral_tls(cert_dir: Path) -> tuple[Path, Path]:
    cert_dir.mkdir(parents=True, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )
    cert_path = cert_dir / "server.crt"
    key_path = cert_dir / "server.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    os.chmod(key_path, 0o600)
    return cert_path, key_path


class _MockHealthHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b'{"status":"ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class MockHealthServer:
    def __init__(self) -> None:
        self.port = _free_port()
        self._server = ThreadingHTTPServer(("127.0.0.1", self.port), _MockHealthHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3)

    def url(self, env_name: str) -> str:
        return f"http://127.0.0.1:{self.port}/health/{env_name}"


@dataclass
class ProcessMem:
    pid: int
    rss_mb: float
    pss_mb: float
    pss_anon_mb: float
    pss_file_mb: float


@dataclass
class MemorySnapshot:
    phase: str
    elapsed_s: float
    process_count: int
    master_rss_mb: float | None
    worker_rss_mb: float | None
    total_rss_mb: float
    total_pss_mb: float
    total_pss_anon_mb: float
    cgroup_current_mb: float | None
    cgroup_peak_mb: float | None
    cgroup_anon_mb: float | None
    cgroup_file_mb: float | None
    sqlite_disk_mb: float


@dataclass
class CapTestResult:
    memory_max_mb: int
    standard_workload_ok: bool
    concurrent_4_logins_ok: bool
    systemd_result: str
    cgroup_peak_mb: float | None
    oom_kill_count: int
    max_reclaim_events: int
    note: str


def _read_smaps_rollup(pid: int) -> ProcessMem | None:
    rollup_path = Path(f"/proc/{pid}/smaps_rollup")
    try:
        text = rollup_path.read_text(encoding="utf-8")
    except OSError:
        return None
    metrics: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        parts = rest.strip().split()
        if parts and parts[0].isdigit():
            metrics[key] = int(parts[0])
    if "Rss" not in metrics:
        return None
    return ProcessMem(
        pid=pid,
        rss_mb=round(metrics.get("Rss", 0) / 1024, 2),
        pss_mb=round(metrics.get("Pss", 0) / 1024, 2),
        pss_anon_mb=round(metrics.get("Pss_Anon", 0) / 1024, 2),
        pss_file_mb=round(metrics.get("Pss_File", 0) / 1024, 2),
    )


def _cgroup_dir_for_unit(unit: str) -> Path | None:
    proc = subprocess.run(
        ["systemctl", "--user", "show", unit, "-p", "ControlGroup", "--value"],
        capture_output=True,
        text=True,
        check=False,
    )
    rel = proc.stdout.strip()
    if not rel:
        return None
    path = Path("/sys/fs/cgroup") / rel.lstrip("/")
    return path if path.is_dir() else None


def _read_cgroup_pids(cg_dir: Path | None) -> list[int]:
    if cg_dir is None:
        return []
    procs_file = cg_dir / "cgroup.procs"
    try:
        return [int(line) for line in procs_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    except OSError:
        return []


def _read_cgroup_memory(cg_dir: Path | None) -> dict[str, int | None]:
    result: dict[str, int | None] = {
        "current": None,
        "peak": None,
        "anon": None,
        "file": None,
        "oom_kill": None,
        "max_events": None,
    }
    if cg_dir is None:
        return result
    for key, filename in (("current", "memory.current"), ("peak", "memory.peak")):
        try:
            raw = (cg_dir / filename).read_text(encoding="utf-8").strip()
            if raw.isdigit():
                result[key] = int(raw)
        except OSError:
            pass
    try:
        for line in (cg_dir / "memory.stat").read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] in {"anon", "file"} and parts[1].isdigit():
                result[parts[0]] = int(parts[1])
    except OSError:
        pass
    try:
        for line in (cg_dir / "memory.events").read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                if parts[0] == "oom_kill":
                    result["oom_kill"] = int(parts[1])
                elif parts[0] == "max":
                    result["max_events"] = int(parts[1])
    except OSError:
        pass
    return result


def _sqlite_disk_mb(state_dir: Path) -> float:
    total = 0
    for suffix in ("stackwatch.sqlite3", "stackwatch.sqlite3-wal", "stackwatch.sqlite3-shm"):
        candidate = state_dir / suffix
        if candidate.is_file():
            total += candidate.stat().st_size
    return round(total / MIB, 2)


def _systemd_show(unit: str) -> dict[str, str]:
    proc = subprocess.run(
        [
            "systemctl",
            "--user",
            "show",
            unit,
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "Result",
            "-p",
            "MainPID",
            "-p",
            "MemoryCurrent",
            "-p",
            "MemoryPeak",
            "--no-pager",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    info: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k] = v
    return info


class IsolatedBenchEnv:
    def __init__(self, mock_health: MockHealthServer, *, work_dir: Path | None = None) -> None:
        self._tempdir: tempfile.TemporaryDirectory[str] | None = None
        if work_dir is None:
            self._tempdir = tempfile.TemporaryDirectory(prefix="stackwatch-ram-bench-")
            self.root = Path(self._tempdir.name)
        else:
            work_dir.mkdir(parents=True, exist_ok=True)
            self.root = work_dir.resolve()
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.certs_dir = self.root / "certs"
        self.cert_path, self.key_path = _generate_ephemeral_tls(self.certs_dir)
        self.port = _free_port()
        self.origin = f"https://127.0.0.1:{self.port}"
        self.username = "benchowner"
        self.password = f"BenchPass-{secrets.token_hex(8)}"
        self.password_hash = hash_password(self.password)
        self.session_secret = secrets.token_hex(32)
        self.sqlite_path = self.state_dir / "stackwatch.sqlite3"
        self.mock_health = mock_health
        self._write_env_file()

    def _write_env_file(self) -> None:
        env_lines = [
            f"ADMIN_USERNAME={self.username}",
            f"ADMIN_PASSWORD_HASH={self.password_hash}",
            f"SESSION_SECRET={self.session_secret}",
            "AUTH_CONFIG_VERSION=1",
            "SESSION_TTL_SECONDS=43200",
            f"APP_ORIGIN={self.origin}",
            "BIND_HOST=127.0.0.1",
            f"PORT={self.port}",
            "TRUSTED_HOSTS=127.0.0.1,localhost",
            f"TLS_CERT_FILE={self.cert_path}",
            f"TLS_KEY_FILE={self.key_path}",
            f"STATE_DIRECTORY={self.state_dir}",
            f"SQLITE_PATH={self.sqlite_path}",
            "RETENTION_DAYS=30",
            "HTTP_CHECK_INTERVAL_SECONDS=10",
            "LOG_CHECK_INTERVAL_SECONDS=10",
            "LOCAL_ENABLED=false",
            "PRODUCTION_ENABLED=true",
            f"PRODUCTION_HEALTH_URL={self.mock_health.url('production')}",
            "STAGING_ENABLED=true",
            f"STAGING_HEALTH_URL={self.mock_health.url('staging')}",
            "FCM_ENABLED=false",
            "EMAIL_ENABLED=false",
            "LLM_ENABLED=false",
            "REPORT_TIMEZONE=UTC",
            "REPORT_SEND_TIME=23:59",
        ]
        env_path = self.root / ".env"
        env_path.write_text("\n".join(env_lines) + "\n", encoding="utf-8")
        os.chmod(env_path, 0o600)

    def cleanup(self) -> None:
        if self._tempdir is not None:
            self._tempdir.cleanup()


class ManagedGunicorn:
    def __init__(self, bench_env: IsolatedBenchEnv, *, memory_max_mb: int | None = None) -> None:
        self.bench_env = bench_env
        self.memory_max_mb = memory_max_mb
        self.unit = f"stackwatch-bench-{uuid.uuid4().hex[:10]}.service"
        self.started_monotonic = 0.0
        self.gunicorn_bin = str(REPO_ROOT / ".venv" / "bin" / "gunicorn")
        self.gunicorn_conf = str(REPO_ROOT / "gunicorn.conf.py")

    def start(self) -> None:
        self.started_monotonic = time.monotonic()
        cmd = [
            "systemd-run",
            "--user",
            f"--unit={self.unit}",
            f"--working-directory={self.bench_env.root}",
            f"--setenv=PYTHONPATH={REPO_ROOT}",
            "-p",
            "MemoryAccounting=yes",
            "-p",
            "MemorySwapMax=0",
            "-p",
            "OOMPolicy=kill",
            "-p",
            "Restart=no",
        ]
        if self.memory_max_mb is not None:
            cmd.extend(["-p", f"MemoryMax={self.memory_max_mb}M"])
        cmd.extend(
            [
                "--",
                self.gunicorn_bin,
                "-c",
                self.gunicorn_conf,
                "config.wsgi:get_app()",
            ]
        )
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to start {self.unit}: {proc.stderr.strip()}")

    def wait_ready(self, timeout_s: float = 20.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            state = _systemd_show(self.unit)
            if state.get("ActiveState") == "failed" or state.get("Result") == "oom-kill":
                return False
            try:
                resp = requests.get(
                    f"{self.bench_env.origin}/healthz",
                    verify=str(self.bench_env.cert_path),
                    timeout=1.5,
                )
                if resp.status_code == 200:
                    return True
            except requests.RequestException:
                pass
            time.sleep(0.2)
        return False

    def snapshot(self, phase: str) -> MemorySnapshot:
        cg_dir = _cgroup_dir_for_unit(self.unit)
        cg_mem = _read_cgroup_memory(cg_dir)
        state = _systemd_show(self.unit)
        main_pid = int(state.get("MainPID", "0") or "0")
        pids = _read_cgroup_pids(cg_dir)
        procs = [pm for pid in pids if (pm := _read_smaps_rollup(pid)) is not None]

        master_rss = next((p.rss_mb for p in procs if p.pid == main_pid), None)
        worker_rss_list = [p.rss_mb for p in procs if p.pid != main_pid]
        worker_rss = round(sum(worker_rss_list), 2) if worker_rss_list else None

        return MemorySnapshot(
            phase=phase,
            elapsed_s=round(time.monotonic() - self.started_monotonic, 2),
            process_count=len(procs),
            master_rss_mb=master_rss,
            worker_rss_mb=worker_rss,
            total_rss_mb=round(sum(p.rss_mb for p in procs), 2),
            total_pss_mb=round(sum(p.pss_mb for p in procs), 2),
            total_pss_anon_mb=round(sum(p.pss_anon_mb for p in procs), 2),
            cgroup_current_mb=_bytes_to_mib(cg_mem["current"]),
            cgroup_peak_mb=_bytes_to_mib(cg_mem["peak"]),
            cgroup_anon_mb=_bytes_to_mib(cg_mem["anon"]),
            cgroup_file_mb=_bytes_to_mib(cg_mem["file"]),
            sqlite_disk_mb=_sqlite_disk_mb(self.bench_env.state_dir),
        )

    def cgroup_events_and_peak(self) -> tuple[str, float | None, int, int]:
        cg_dir = _cgroup_dir_for_unit(self.unit)
        cg_mem = _read_cgroup_memory(cg_dir)
        state = _systemd_show(self.unit)
        peak_bytes = cg_mem["peak"]
        if peak_bytes is None and state.get("MemoryPeak", "").isdigit():
            peak_bytes = int(state["MemoryPeak"])
        return (
            state.get("Result", "unknown"),
            _bytes_to_mib(peak_bytes),
            int(cg_mem["oom_kill"] or 0),
            int(cg_mem["max_events"] or 0),
        )

    def stop(self) -> tuple[str, float | None, int, int]:
        # Capture live cgroup events and peak before stopping tears down the cgroup
        live_res, live_peak, live_oom, live_max = self.cgroup_events_and_peak()
        subprocess.run(["systemctl", "--user", "stop", self.unit], capture_output=True, check=False)
        final_state = _systemd_show(self.unit)
        final_result = final_state.get("Result", live_res)
        systemd_peak = (
            _bytes_to_mib(int(final_state["MemoryPeak"]))
            if final_state.get("MemoryPeak", "").isdigit()
            else None
        )
        peaks = [p for p in (live_peak, systemd_peak) if p is not None]
        final_peak = max(peaks) if peaks else None
        subprocess.run(
            ["systemctl", "--user", "reset-failed", self.unit],
            capture_output=True,
            check=False,
        )
        return final_result, final_peak, live_oom, live_max


def _login_session(bench_env: IsolatedBenchEnv) -> tuple[requests.Session, str]:
    session = requests.Session()
    session.verify = str(bench_env.cert_path)
    resp = session.post(
        f"{bench_env.origin}/login",
        data={"username": bench_env.username, "password": bench_env.password},
        headers={"Origin": bench_env.origin},
        allow_redirects=False,
        timeout=15,
    )
    if resp.status_code != 302:
        raise RuntimeError(f"Login failed with status {resp.status_code}")
    home = session.get(f"{bench_env.origin}/", timeout=15)
    if home.status_code != 200:
        raise RuntimeError(f"Home page failed with status {home.status_code}")
    match = CSRF_RE.search(home.text)
    if not match:
        raise RuntimeError("Could not extract CSRF token from /")
    return session, match.group(1)


def _seed_30day_dataset(sqlite_path: Path) -> dict[str, int]:
    """Populate realistic 30-day steady-state history plus expired rows to prune."""
    now = datetime.now(UTC)
    yesterday_start = (now - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    conn = sqlite3.connect(str(sqlite_path), timeout=15.0)
    conn.execute("PRAGMA busy_timeout = 10000;")

    avail_rows: list[tuple[Any, ...]] = []
    # Yesterday: full 24h at 30s intervals (2,880 rows per env x 2 envs = 5,760 rows)
    for env_name in ("production", "staging"):
        url = f"http://127.0.0.1/health/{env_name}"
        for step in range(2880):
            ts = to_utc_iso(yesterday_start + timedelta(seconds=step * 30))
            status = "app_failure" if (env_name == "staging" and 500 <= step < 504) else "up"
            code = 503 if status == "app_failure" else 200
            avail_rows.append(
                (env_name, url, ts, status, code, 14, None if code == 200 else "http_503", 1, 0)
            )

    # Days 2..29: 1-minute resolution across 28 days x 2 envs = 80,640 rows
    for env_name in ("production", "staging"):
        url = f"http://127.0.0.1/health/{env_name}"
        start_28d = yesterday_start - timedelta(days=28)
        for step in range(28 * 1440):
            ts = to_utc_iso(start_28d + timedelta(minutes=step))
            avail_rows.append((env_name, url, ts, "up", 200, 12, None, 1, 0))

    # Expired rows (>30 days old) so prune_retention() has real deletion work
    expired_base = now - timedelta(days=32)
    for step in range(2000):
        ts = to_utc_iso(expired_base + timedelta(seconds=step * 10))
        avail_rows.append(("production", "http://127.0.0.1/health/production", ts, "up", 200, 11, None, 1, 0))

    log_rows: list[tuple[Any, ...]] = []
    for idx in range(10000):
        ts = to_utc_iso(now - timedelta(minutes=idx * 4))
        env_name = "production" if idx % 2 == 0 else "staging"
        log_rows.append(
            (
                env_name,
                "api",
                "compose_logs",
                "log_line",
                "info" if idx % 25 else "error",
                ts,
                f"GET /api/v1/orders/{idx} status=200 latency_ms=18 request_id=req-{idx:06d}",
                '{"container_id":"abc123"}',
                f"bench-dedup-{idx:06d}",
                0,
            )
        )
    for idx in range(1000):
        ts = to_utc_iso(expired_base + timedelta(seconds=idx))
        log_rows.append(
            (
                "production",
                "api",
                "compose_logs",
                "log_line",
                "info",
                ts,
                f"expired log line {idx}",
                "{}",
                f"bench-expired-{idx:06d}",
                0,
            )
        )

    docker_rows: list[tuple[Any, ...]] = []
    for idx in range(1000):
        ts = to_utc_iso(now - timedelta(minutes=idx * 40))
        docker_rows.append(
            ("production", "api", f"cid{idx:05d}", "start", "app:v1", 0, 0, ts, '{"Action":"start"}', 0)
        )

    incident_rows: list[tuple[Any, ...]] = []
    for idx in range(150):
        is_open = idx < 10
        is_expired = idx >= 130
        seen_at = to_utc_iso(
            expired_base + timedelta(minutes=idx)
            if is_expired
            else (yesterday_start + timedelta(minutes=(idx * 9) % 1400))
        )
        incident_rows.append(
            (
                "production" if idx % 2 == 0 else "staging",
                "api",
                "application_errors" if idx % 3 else "availability",
                "warning" if idx % 4 else "critical",
                f"fp-bench-{idx}",
                f"Synthetic benchmark incident #{idx}",
                "open" if is_open else "resolved",
                3,
                seen_at,
                seen_at,
                None,
                None if is_open else seen_at,
                seen_at,
                "2.0.0",
                '{"sample":"ok"}',
                "[]",
                0,
            )
        )

    with conn:
        conn.executemany(
            """
            INSERT INTO availability_observations(
                environment, target_url, observed_at, status, http_status,
                latency_ms, error_class, local_network_ok, is_demo
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            avail_rows,
        )
        conn.executemany(
            """
            INSERT INTO normalized_events(
                environment, service, source, event_type, severity,
                observed_at, message, metadata_json, dedup_key, is_demo
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            log_rows,
        )
        conn.executemany(
            """
            INSERT INTO docker_events(
                environment, service, container_id, action, image_ref,
                exit_code, oom_killed, observed_at, raw_excerpt, is_demo
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            docker_rows,
        )
        conn.executemany(
            """
            INSERT INTO incidents(
                environment, service, category, severity, fingerprint, title, status,
                occurrence_count, first_seen_at, last_seen_at, acknowledged_at,
                resolved_at, last_notified_at, rule_version, evidence_json,
                source_refs_json, is_demo
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            incident_rows,
        )
    conn.close()
    return {
        "availability_observations": len(avail_rows),
        "normalized_events": len(log_rows),
        "docker_events": len(docker_rows),
        "incidents": len(incident_rows),
    }


def _wait_for_supervisor_cycles(sqlite_path: Path, min_observations: int, timeout_s: float = 35.0) -> int:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if sqlite_path.is_file():
            try:
                conn = sqlite3.connect(str(sqlite_path), timeout=5.0)
                count = int(conn.execute("SELECT COUNT(*) FROM availability_observations").fetchone()[0])
                conn.close()
                if count >= min_observations:
                    return count
            except sqlite3.Error:
                pass
        time.sleep(0.5)
    return 0


def _run_concurrent_logins(bench_env: IsolatedBenchEnv, concurrency: int = 4) -> tuple[int, int]:
    def _single_login() -> bool:
        try:
            resp = requests.post(
                f"{bench_env.origin}/login",
                data={"username": bench_env.username, "password": bench_env.password},
                headers={"Origin": bench_env.origin},
                verify=str(bench_env.cert_path),
                allow_redirects=False,
                timeout=20,
            )
            return resp.status_code == 302
        except requests.RequestException:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(lambda _: _single_login(), range(concurrency)))
    return sum(1 for ok in results if ok), concurrency


def _measure_subprocess_peak(name: str, argv: list[str]) -> dict[str, Any]:
    """Measure subprocess peak RSS without inheriting parent fork() ru_maxrss."""
    time_bin = shutil.which("/usr/bin/time") or shutil.which("time")
    if time_bin and Path(time_bin).name == "time":
        with tempfile.NamedTemporaryFile(prefix="sw-time-", delete=False) as tmp:
            metric_path = Path(tmp.name)
        try:
            proc = subprocess.run(
                [time_bin, "-f", "%M", "-o", str(metric_path), *argv],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            raw = metric_path.read_text(encoding="utf-8").strip().splitlines()
            max_rss_kb = int(raw[-1]) if raw and raw[-1].isdigit() else None
            return {
                "name": name,
                "command": " ".join(argv),
                "exit_code": proc.returncode,
                "max_rss_mb": round(max_rss_kb / 1024, 2) if max_rss_kb is not None else None,
            }
        finally:
            metric_path.unlink(missing_ok=True)

    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _, wait_status, rusage = os.wait4(proc.pid, 0)
    exit_code = os.waitstatus_to_exitcode(wait_status)
    return {
        "name": name,
        "command": " ".join(argv),
        "exit_code": exit_code,
        "max_rss_mb": round(rusage.ru_maxrss / 1024, 2),
    }


def run_profile(mock_health: MockHealthServer, soak_seconds: int) -> dict[str, Any]:
    bench_env = IsolatedBenchEnv(mock_health)
    server = ManagedGunicorn(bench_env)
    snapshots: list[MemorySnapshot] = []
    soak_samples: list[MemorySnapshot] = []
    seeded_counts: dict[str, int] = {}
    try:
        server.start()
        if not server.wait_ready():
            raise RuntimeError("Gunicorn failed to become ready in isolated profile run.")
        time.sleep(1.0)
        snapshots.append(server.snapshot("1_cold_boot_idle"))

        # Wait for at least 2 real supervisor cycles across 2 envs (4 observations)
        _wait_for_supervisor_cycles(bench_env.sqlite_path, min_observations=4, timeout_s=30.0)
        snapshots.append(server.snapshot("2_after_live_monitoring_cycles"))

        # Authenticated single login (scrypt N=16384, r=8, p=1) + API reads
        session, csrf_token = _login_session(bench_env)
        for path in (
            "/api/v1/monitoring/heartbeats",
            "/api/v1/monitoring/incidents",
            "/api/v1/monitoring/uptime",
            "/api/v1/devices",
        ):
            r = session.get(f"{bench_env.origin}{path}", timeout=15)
            r.raise_for_status()
        snapshots.append(server.snapshot("3_after_login_scrypt_and_api_reads"))

        # Seed realistic 30-day retention DB + trigger prune + full 24h daily report
        seeded_counts = _seed_30day_dataset(bench_env.sqlite_path)
        yesterday_iso = (datetime.now(UTC) - timedelta(days=1)).date().isoformat()
        report_resp = session.post(
            f"{bench_env.origin}/api/v1/notifications/reports",
            json={"report_date": yesterday_iso},
            headers={"Origin": bench_env.origin, "X-CSRF-Token": csrf_token},
            timeout=30,
        )
        report_resp.raise_for_status()
        for path in (
            "/api/v1/monitoring/uptime",
            "/api/v1/monitoring/incidents",
            "/api/v1/notifications/reports",
        ):
            r = session.get(f"{bench_env.origin}{path}", timeout=20)
            r.raise_for_status()
        # Allow a live supervisor cycle to execute prune_retention() on the 30-day DB
        time.sleep(11.0)
        snapshots.append(server.snapshot("4_after_30day_db_prune_and_daily_report"))

        # Worst-case 4 concurrent scrypt logins (matches gunicorn threads=4)
        ok_count, total_count = _run_concurrent_logins(bench_env, concurrency=4)
        if ok_count != total_count:
            raise RuntimeError(f"Expected 4/4 concurrent logins to succeed, got {ok_count}/{total_count}")
        snapshots.append(server.snapshot("5_after_4_concurrent_scrypt_logins"))

        # Sustained soak across multiple supervisor cycles and API traffic
        soak_start = time.monotonic()
        soak_samples.append(server.snapshot("soak_t0"))
        request_count = 0
        sample_idx = 0
        while (time.monotonic() - soak_start) < soak_seconds:
            for path in (
                "/healthz",
                "/",
                "/api/v1/monitoring/heartbeats",
                "/api/v1/monitoring/incidents",
                "/api/v1/monitoring/uptime",
            ):
                resp = session.get(f"{bench_env.origin}{path}", timeout=15)
                resp.raise_for_status()
                request_count += 1
            time.sleep(1.5)
            elapsed_soak = time.monotonic() - soak_start
            if elapsed_soak >= (sample_idx + 1) * max(10, soak_seconds // 5):
                sample_idx += 1
                soak_samples.append(server.snapshot(f"soak_t{int(elapsed_soak)}s"))

        soak_samples.append(server.snapshot(f"soak_end_{soak_seconds}s"))
        snapshots.append(server.snapshot("6_after_sustained_soak"))

        result_str, final_peak_mb, oom_kills, max_events = server.stop()
        return {
            "seeded_rows": seeded_counts,
            "soak_seconds": soak_seconds,
            "soak_http_requests": request_count,
            "systemd_result": result_str,
            "overall_cgroup_peak_mb": final_peak_mb,
            "oom_kills": oom_kills,
            "max_reclaim_events": max_events,
            "phases": [asdict(s) for s in snapshots],
            "soak_samples": [asdict(s) for s in soak_samples],
        }
    finally:
        server.stop()
        bench_env.cleanup()


def run_cap_test(mock_health: MockHealthServer, memory_max_mb: int) -> CapTestResult:
    bench_env = IsolatedBenchEnv(mock_health)
    server = ManagedGunicorn(bench_env, memory_max_mb=memory_max_mb)
    standard_ok = False
    concurrent_ok = False
    pre_burst_peak: float | None = None
    note = ""
    try:
        server.start()
        if not server.wait_ready(timeout_s=15.0):
            res, peak, oom, max_ev = server.stop()
            return CapTestResult(
                memory_max_mb=memory_max_mb,
                standard_workload_ok=False,
                concurrent_4_logins_ok=False,
                systemd_result=res,
                cgroup_peak_mb=peak,
                oom_kill_count=oom,
                max_reclaim_events=max_ev,
                note="Failed during boot / startup before /healthz became ready.",
            )

        # Standard single-owner 24/7 workload: live cycle + login + 24h daily report + API reads
        _wait_for_supervisor_cycles(bench_env.sqlite_path, min_observations=2, timeout_s=20.0)
        session, csrf_token = _login_session(bench_env)
        _seed_30day_dataset(bench_env.sqlite_path)
        yesterday_iso = (datetime.now(UTC) - timedelta(days=1)).date().isoformat()
        report_resp = session.post(
            f"{bench_env.origin}/api/v1/notifications/reports",
            json={"report_date": yesterday_iso},
            headers={"Origin": bench_env.origin, "X-CSRF-Token": csrf_token},
            timeout=25,
        )
        report_resp.raise_for_status()
        uptime_resp = session.get(f"{bench_env.origin}/api/v1/monitoring/uptime", timeout=20)
        uptime_resp.raise_for_status()
        standard_ok = True
        _, pre_burst_peak, _, _ = server.cgroup_events_and_peak()

        # Now stress with worst-case 4 concurrent scrypt logins (matches gunicorn threads=4)
        ok_count, total_count = _run_concurrent_logins(bench_env, concurrency=4)
        concurrent_ok = ok_count == total_count
        if not concurrent_ok:
            note = (
                f"Standard 24/7 workload passed; 4-way concurrent login burst got {ok_count}/{total_count}."
            )
        else:
            note = "Passed full 30-day report workload and 4-way concurrent scrypt login burst."
    except Exception as exc:
        note = f"Stopped during workload: {type(exc).__name__}: {str(exc)[:140]}"
    finally:
        res, peak, oom, max_ev = server.stop()
        bench_env.cleanup()

    peaks = [p for p in (pre_burst_peak, peak) if p is not None]
    best_peak = max(peaks) if peaks else None
    if res == "oom-kill" or oom > 0:
        if not standard_ok:
            note = f"Kernel OOM-killed under standard workload ({memory_max_mb} MiB, 0 swap)."
        elif not concurrent_ok:
            note = f"Standard workload passed (peak {pre_burst_peak} MiB), then kernel OOM-killed during 4-way concurrent scrypt burst ({memory_max_mb} MiB, 0 swap)."

    return CapTestResult(
        memory_max_mb=memory_max_mb,
        standard_workload_ok=standard_ok,
        concurrent_4_logins_ok=concurrent_ok,
        systemd_result=res,
        cgroup_peak_mb=best_peak,
        oom_kill_count=oom,
        max_reclaim_events=max_ev,
        note=note,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated RAM benchmark for stackWatch.")
    parser.add_argument(
        "--soak-seconds",
        type=int,
        default=60,
        help="Duration of sustained multi-cycle soak phase in seconds (default: 60).",
    )
    parser.add_argument(
        "--caps",
        type=str,
        default="64,80,96,112,128,160,192,256",
        help="Comma-separated cgroup v2 MemoryMax caps (MiB, zero swap) to verify.",
    )
    parser.add_argument(
        "--skip-caps",
        action="store_true",
        help="Skip the hard cgroup v2 MemoryMax pass/fail cap matrix.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write structured JSON benchmark results.",
    )
    args = parser.parse_args()

    if not shutil.which("systemd-run"):
        print("ERROR: systemd-run is required for isolated cgroup v2 memory measurement.", file=sys.stderr)
        return 1

    mock_health = MockHealthServer()
    mock_health.start()
    try:
        print("==> Running isolated stackWatch memory profile (Gunicorn + Supervisor + 30-day SQLite)...")
        profile = run_profile(mock_health, soak_seconds=args.soak_seconds)

        print("\nPhase-by-phase memory measurements (MiB):")
        print(
            f"{'Phase':<42} {'MasterRSS':>9} {'WorkerRSS':>9} {'TotPSS':>8} "
            f"{'CgCurr':>8} {'CgPeak':>8} {'CgAnon':>8} {'CgFile':>8} {'DB':>6}"
        )
        for p in profile["phases"]:
            print(
                f"{p['phase']:<42} {str(p['master_rss_mb']):>9} {str(p['worker_rss_mb']):>9} "
                f"{p['total_pss_mb']:>8.2f} {str(p['cgroup_current_mb']):>8} "
                f"{str(p['cgroup_peak_mb']):>8} {str(p['cgroup_anon_mb']):>8} "
                f"{str(p['cgroup_file_mb']):>8} {p['sqlite_disk_mb']:>6.2f}"
            )

        print(f"\nOverall profile cgroup peak: {profile['overall_cgroup_peak_mb']} MiB")

        soak_first = profile["soak_samples"][0]
        soak_last = profile["soak_samples"][-1]
        pss_delta = round(soak_last["total_pss_mb"] - soak_first["total_pss_mb"], 2)
        print(
            f"Soak stability ({profile['soak_seconds']}s, {profile['soak_http_requests']} HTTP requests): "
            f"PSS {soak_first['total_pss_mb']} -> {soak_last['total_pss_mb']} MiB (delta {pss_delta:+.2f} MiB)"
        )

        subprocess_benchmarks: list[dict[str, Any]] = []
        if shutil.which("ssh"):
            subprocess_benchmarks.append(_measure_subprocess_peak("ssh-client", ["ssh", "-V"]))
        if shutil.which("docker"):
            subprocess_benchmarks.append(
                _measure_subprocess_peak("docker-ps", ["docker", "--context", "default", "ps"])
            )
            subprocess_benchmarks.append(
                _measure_subprocess_peak(
                    "docker-stats",
                    ["docker", "--context", "default", "stats", "--no-stream", "--format", "{{json .}}"],
                )
            )
        if subprocess_benchmarks:
            print("\nShort-lived collector subprocess Max RSS:")
            for sub in subprocess_benchmarks:
                print(f"  - {sub['name']}: max_rss={sub['max_rss_mb']} MiB (exit={sub['exit_code']})")

        cap_results: list[CapTestResult] = []
        if not args.skip_caps:
            caps = [int(x.strip()) for x in args.caps.split(",") if x.strip()]
            print("\n==> Running hard cgroup v2 MemoryMax cap matrix (MemorySwapMax=0)...")
            print(
                f"{'Cap(MiB)':>8} {'Standard24/7':>13} {'4xLoginBurst':>13} "
                f"{'Result':>10} {'Peak(MiB)':>10} {'OOMs':>5}  Note"
            )
            for cap in caps:
                res = run_cap_test(mock_health, cap)
                cap_results.append(res)
                print(
                    f"{res.memory_max_mb:>8} "
                    f"{'PASS' if res.standard_workload_ok else 'FAIL':>13} "
                    f"{'PASS' if res.concurrent_4_logins_ok else 'FAIL':>13} "
                    f"{res.systemd_result:>10} {str(res.cgroup_peak_mb):>10} "
                    f"{res.oom_kill_count:>5}  {res.note}"
                )

        report = {
            "measured_at_utc": to_utc_iso(datetime.now(UTC)),
            "python_version": sys.version.split()[0],
            "profile": profile,
            "subprocesses": subprocess_benchmarks,
            "cgroup_cap_matrix": [asdict(r) for r in cap_results],
        }
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(f"\nWrote JSON results to {args.json_out}")
    finally:
        mock_health.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
