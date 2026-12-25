"""Standalone, stdlib-only Docker recorder and read-only journal export helper."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import selectors
import signal
import sqlite3
import subprocess
import threading
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

MAX_RECORD_BYTES = 65536
DEFAULT_MAX_RECORDS = 100000


def encode(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def process_token(pid: int) -> str:
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return f"{boot}:{fields[19]}" if fields[0] != "Z" else ""
    except (OSError, IndexError):
        return ""


class EventJournal:
    def __init__(self, path: Path, project: str, *, max_records: int = DEFAULT_MAX_RECORDS) -> None:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", project) or max_records < 2:
            raise ValueError("A safe Compose project and at least two journal records are required")
        self.path = path
        self.project = project
        self.max_records = max_records
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        with self.connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS records (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_key TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL
                );
            """)
            existing = dict(connection.execute("SELECT key, value FROM state"))
            if existing.get("project", project) != project:
                raise ValueError("Journal belongs to another Compose project")
            connection.executemany(
                "INSERT OR IGNORE INTO state VALUES (?, ?)",
                [
                    ("project", project),
                    ("source_id", uuid.uuid4().hex),
                    ("status", "stopped"),
                ],
            )
        os.chmod(path, 0o640)

    @contextlib.contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=5)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            with connection:
                yield connection
        finally:
            connection.close()

    def state(self, **updates: str) -> dict[str, str]:
        with self.connect() as connection:
            connection.executemany("INSERT OR REPLACE INTO state VALUES (?, ?)", updates.items())
            return dict(connection.execute("SELECT key, value FROM state"))

    def append(self, record: dict[str, Any], event_key: str) -> bool:
        payload = encode(record)
        if len(payload.encode()) > MAX_RECORD_BYTES:
            raise ValueError("Journal record exceeds its byte limit")
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT 1 FROM records WHERE event_key = ?", (event_key,)).fetchone():
                return False
            inserted = connection.execute(
                "INSERT INTO records(event_key, payload) VALUES (?, ?)", (event_key, payload)
            )
            if record["kind"] == "event":
                connection.execute(
                    "INSERT OR REPLACE INTO state VALUES ('last_event_time', ?)", (record["docker_time"],)
                )
            # Sequence numbers remain monotonic after pruning. Readers detect a retention gap.
            connection.execute(
                "DELETE FROM records WHERE sequence <= ?",
                (int(inserted.lastrowid or 0) - self.max_records,),
            )
        return True

    def gap(self, reason: str) -> None:
        now = time.time_ns()
        self.append({"kind": "gap", "reason": reason, "observed_ns": now}, f"gap:{now}:{uuid.uuid4().hex}")

    def capture_event(self, payload: dict[str, Any]) -> bool:
        actor = payload.get("Actor") or {}
        attrs = actor.get("Attributes") or {}
        if attrs.get("com.docker.compose.project") != self.project:
            return False
        service = attrs.get("com.docker.compose.service")
        action = payload.get("Action") or payload.get("status")
        container_id = payload.get("id") or actor.get("ID")
        nano = payload.get("timeNano")
        if nano is None:
            nano = int(payload["time"]) * 1_000_000_000
        if type(nano) is not int or nano <= 0 or not isinstance(service, str) or not service:
            raise ValueError("Event has no valid timestamp or service")
        if not isinstance(action, str) or not action or not isinstance(container_id, str) or not container_id:
            raise ValueError("Event has no action or container ID")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", service) or not re.fullmatch(
            r"[a-f0-9]{12,64}", container_id
        ):
            raise ValueError("Invalid event identity")
        # Docker exec actions can include command arguments; do not retain those arguments.
        if action.startswith("exec_"):
            action = action.split(":", 1)[0]
        if not re.fullmatch(r"[a-z_]+(?:: (?:healthy|unhealthy|starting))?", action):
            raise ValueError("Invalid Docker event action")
        exit_code = attrs.get("exitCode")
        replica = int(attrs.get("com.docker.compose.container-number", 1))
        if not 1 <= replica <= 1000000:
            raise ValueError("Invalid Compose replica number")
        event = {
            "kind": "event",
            "service": service[:64],
            "container_id": container_id[:64],
            "action": action[:128],
            "image_ref": "",
            "replica": replica,
            "oneoff": str(attrs.get("com.docker.compose.oneoff", "false")).lower() == "true",
            "exit_code": int(exit_code)
            if exit_code is not None and str(exit_code).lstrip("-").isdigit()
            else None,
            "oom_killed": action == "oom" or str(attrs.get("oomKilled", "")).lower() == "true",
            "observed_ns": nano,
            "docker_time": f"{nano // 1_000_000_000}.{nano % 1_000_000_000:09d}",
        }
        # Keep only required fields, never arbitrary Docker labels or environment values.
        key = hashlib.sha256(encode(event).encode()).hexdigest()
        return self.append(event, f"event:{key}")


def read_journal(
    path: Path, project: str, after: str = "", *, max_bytes: int = 262144, limit: int = 200
) -> dict[str, Any]:
    if not 1024 <= max_bytes <= 1048576 or not 1 <= limit <= 1000:
        raise ValueError("Invalid journal export bounds")
    requested_source, _, raw_sequence = after.partition(":")
    sequence = int(raw_sequence) if after else 0
    if sequence < 0 or (after and not re.fullmatch(r"[a-f0-9]{32}", requested_source)):
        raise ValueError("Invalid journal cursor")
    # Read mode must never initialize, create, prune or otherwise mutate the journal.
    with contextlib.closing(
        sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
    ) as connection:
        connection.execute("BEGIN")
        state = dict(connection.execute("SELECT key, value FROM state"))
        if state["project"] != project:
            raise ValueError("Journal project mismatch")
        first, last = connection.execute("SELECT MIN(sequence), MAX(sequence) FROM records").fetchone()
        reset = bool(after and requested_source != state["source_id"])
        if reset:
            sequence = 0
        if last is not None and sequence > last:
            raise ValueError("Journal cursor is beyond the recorded sequence")
        token = process_token(int(state["pid"])) if state.get("pid") else ""
        active = state.get("status") == "running" and bool(token) and token == state.get("process_token")
        result: dict[str, Any] = {
            "version": 1,
            "source_id": state["source_id"],
            "project": project,
            "first_sequence": first or 0,
            "last_sequence": last or 0,
            "next_sequence": sequence,
            "reset": reset,
            "retention_gap": bool(first and sequence < first - 1),
            "recorder_active": active,
            "records": [],
            "caught_up": False,
        }
        used_bytes = len(encode(result).encode()) + 32
        for number, payload in connection.execute(
            "SELECT sequence, payload FROM records WHERE sequence > ? ORDER BY sequence LIMIT ?",
            (sequence, limit),
        ):
            item = {"sequence": number, "record": json.loads(payload)}
            item_bytes = len(encode(item).encode()) + 1
            if used_bytes + item_bytes > max_bytes:
                if not result["records"]:
                    raise ValueError("A journal record cannot fit the configured export byte cap")
                break
            result["records"].append(item)
            used_bytes += item_bytes
            result["next_sequence"] = number
        result["caught_up"] = result["next_sequence"] >= (last or 0)
        return result


def capture(journal: EventJournal, socket: str, stop: threading.Event) -> None:
    if not socket.startswith("/") or "\x00" in socket:
        raise ValueError("Recorder requires an absolute local Unix Docker socket")
    # This process runs on the monitored host; no remote Docker context or host is accepted.
    journal.gap("recorder_started_history_before_capture_unverified")
    connected = False
    while not stop.is_set():
        state = journal.state(
            status="connecting", pid=str(os.getpid()), process_token=process_token(os.getpid())
        )
        argv = [
            "docker",
            "--host",
            f"unix://{socket}",
            "events",
            "--filter",
            "type=container",
            "--filter",
            f"label=com.docker.compose.project={journal.project}",
            "--format",
            "{{json .}}",
        ]
        if state.get("last_event_time"):
            argv.extend(["--since", state["last_event_time"]])
        child_env = dict(os.environ)
        for key in ("DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
            child_env.pop(key, None)
        process = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            env=child_env,
        )
        assert process.stdout is not None
        try:
            journal.state(status="running")
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                buffer = bytearray()
                discarding = False
                while not stop.is_set():
                    if not selector.select(timeout=1):
                        if process.poll() is not None:
                            break
                        continue
                    chunk = os.read(process.stdout.fileno(), 8192)
                    if not chunk:
                        if buffer:
                            journal.gap("incomplete_docker_event")
                        break
                    buffer.extend(chunk)
                    while b"\n" in buffer:
                        line, _, remainder = buffer.partition(b"\n")
                        buffer = bytearray(remainder)
                        if len(line) > MAX_RECORD_BYTES and not discarding:
                            journal.gap("docker_event_exceeds_line_limit")
                        if discarding or len(line) > MAX_RECORD_BYTES:
                            discarding = False
                            continue
                        try:
                            payload = json.loads(line)
                            if not isinstance(payload, dict):
                                raise ValueError("Expected a Docker event object")
                            if journal.capture_event(payload):
                                connected = True
                        except (ValueError, TypeError, KeyError, AttributeError):
                            journal.gap("malformed_docker_event")
                    if len(buffer) > MAX_RECORD_BYTES:
                        journal.gap("docker_event_exceeds_line_limit")
                        buffer.clear()
                        discarding = True
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            process.stdout.close()
            journal.state(status="stopped" if stop.is_set() else "disconnected")
        if not stop.is_set():
            if connected:
                journal.gap("docker_stream_disconnected_history_uncertain")
                connected = False
            stop.wait(5)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("capture", "read"))
    parser.add_argument("--path", type=Path, required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--after", default="")
    parser.add_argument("--max-bytes", type=int, default=262144)
    parser.add_argument("--max-records", type=int, default=DEFAULT_MAX_RECORDS)
    parser.add_argument("--socket", default="/var/run/docker.sock")
    args = parser.parse_args()
    if args.operation == "read":
        print(encode(read_journal(args.path, args.project, args.after, max_bytes=args.max_bytes)))
        return 0
    args.path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    with args.path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        stop = threading.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: stop.set())
        capture(EventJournal(args.path, args.project, max_records=args.max_records), args.socket, stop)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
