from __future__ import annotations

import json
import os
import signal
import sqlite3
import subprocess
import sys
import time
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from config.settings import EnvironmentTarget, load_settings, validate_settings
from src.collectors.docker_logs import DockerAndLogCollector
from src.collectors.event_journal import EventJournal, encode, process_token, read_journal
from src.collectors.ssh import SSHCollector, UnsafeCommandError, build_remote_command
from src.monitoring.rules import RuleEngine
from src.monitoring.supervisor import MonitoringSupervisor
from src.storage.db import Database


def docker_event(number: int, *, action: str = "start", container: str | None = None) -> dict:
    return {
        "Action": action,
        "id": container or f"{number:064x}",
        "timeNano": 1_798_192_800_000_000_000 + number,
        "Actor": {
            "Attributes": {
                "com.docker.compose.project": "example",
                "com.docker.compose.service": "django",
                "image": "not-retained",
                "private-label": "must-not-be-stored",
            }
        },
    }


class JournalHarness:
    def __init__(self, root: Path, *, max_records: int = 100000, limit: int = 200) -> None:
        self.journal = EventJournal(root / "host/journal.sqlite3", "example", max_records=max_records)
        self.journal.state(status="running", pid=str(os.getpid()), process_token=process_token(os.getpid()))
        self.db = Database(root / "monitor.sqlite3")
        self.target = EnvironmentTarget(
            name="local",
            enabled=True,
            transport="local",
            compose_directory="/srv/example",
            compose_project="example",
            services=("django",),
            event_journal_path=str(self.journal.path),
        )
        self.limit = limit
        self.snapshot = "a" * 64
        self.offline = False
        self.runner = Mock(side_effect=self.run)
        self.collector = DockerAndLogCollector(
            self.db, SSHCollector(runner=self.runner), clock=lambda: datetime(2026, 12, 25, 10, tzinfo=UTC)
        )

    def run(self, argv: list[str], timeout: int, max_bytes: int) -> dict:
        if self.offline:
            return {"exit_code": 1, "stdout": "", "stderr": "offline"}
        if "read" in argv:
            cursor = argv[argv.index("--after") + 1]
            return {
                "exit_code": 0,
                "stdout": encode(read_journal(self.journal.path, "example", cursor, limit=self.limit)),
            }
        if "ps" in argv:
            return {
                "exit_code": 0,
                "stdout": encode({"Service": "django", "ID": self.snapshot, "State": "running"}),
            }
        return {"exit_code": 0, "stdout": ""}

    def collect(self) -> dict:
        return self.collector.collect_docker_events(self.target)

    def count(self, table: str) -> int:
        return self.db.fetch_one(f"SELECT COUNT(*) AS n FROM {table}")["n"]

    def supervisor(self) -> MonitoringSupervisor:
        settings = load_settings({"STATE_DIRECTORY": str(self.db.path.parent), "LLM_ENABLED": "false"})
        settings = replace(settings, environments={"local": self.target}, archive_enabled=False)
        reports = Mock()
        reports.generate_daily_report.return_value = None
        return MonitoringSupervisor(
            db=self.db,
            settings=settings,
            docker_logs=self.collector,
            rules=RuleEngine(self.db, settings),
            availability=Mock(),
            push=Mock(),
            reports=reports,
            agent=Mock(),
            clock=lambda: datetime(2026, 12, 25, 10, tzinfo=UTC),
        )


def test_recovers_more_than_docker_buffer_and_deduplicates_reconnects(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path)
    h.offline = True
    assert not h.collect()["ok"]
    for number in range(1, 601):
        assert h.journal.capture_event(docker_event(number, action="restart"))
    h.offline = False
    received = []
    while True:
        result = h.collect()
        received.extend(result["events"])
        if result["caught_up"]:
            break
    assert len(received) == 600
    assert h.count("docker_events") == 600
    assert h.count("normalized_events") == 600
    assert h.collect()["events"] == []
    assert h.count("docker_events") == 600
    assert not h.journal.capture_event(docker_event(600, action="restart"))


def test_partial_replay_survives_monitor_restart(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path, limit=2)
    for number in range(1, 6):
        h.journal.capture_event(docker_event(number, action="die"))
    assert len(h.collect()["events"]) == 2
    h.collector = DockerAndLogCollector(h.db, SSHCollector(runner=h.runner))
    assert len(h.collect()["events"]) == 2
    assert len(h.collect()["events"]) == 1
    assert h.count("docker_events") == 5


def test_storage_pressure_preserves_the_unread_journal(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path)
    h.journal.capture_event(docker_event(1))
    result = h.collector.collect_docker_events(h.target, persist_events=False)
    assert result["error"] == "journal_replay_paused_max_state_bytes"
    assert h.db.fetch_one("SELECT * FROM collection_cursors WHERE source_key='docker_journal:local'") is None
    assert h.runner.call_count == 0
    assert len(h.collect()["events"]) == 1


def test_recorder_restarts_keep_the_source_and_overlap_identity(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path)
    h.journal.capture_event(docker_event(1))
    source = h.journal.state()["source_id"]
    reopened = EventJournal(h.journal.path, "example")
    assert reopened.state()["source_id"] == source
    assert not reopened.capture_event(docker_event(1))
    reopened.capture_event(docker_event(2))
    assert len(read_journal(reopened.path, "example")["records"]) == 2


def test_intermediate_replacements_are_recorded_in_order_without_snapshot_jump(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path, limit=1)
    sup = h.supervisor()
    h.journal.capture_event(docker_event(1, container="a" * 64))
    sup.run_once()
    assert h.count("deployments") == 0
    # The laptop is disconnected while B is created and then replaced by C.
    h.journal.capture_event(docker_event(2, container="b" * 64))
    h.journal.capture_event(docker_event(3, container="c" * 64))
    h.snapshot = "c" * 64
    sup.run_once()
    assert h.count("deployments") == 1
    assert (
        h.db.fetch_one(
            "SELECT container_id FROM collection_cursors WHERE source_key = 'lifecycle:local:django'"
        )["container_id"]
        == "b" * 64
    )
    sup.run_once()
    sup.run_once()
    rows = h.db.fetch_all("SELECT evidence_json FROM deployments ORDER BY id")
    assert [json.loads(row["evidence_json"])["container_id"] for row in rows] == ["b" * 64, "c" * 64]
    assert (
        h.db.fetch_one("SELECT COUNT(*) AS n FROM outbox_notifications WHERE category = 'deployments'")["n"]
        == 2
    )


def test_replica_starts_and_oneoff_jobs_are_not_replacements(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path)
    a, b, job, replacement = [docker_event(i) for i in range(1, 5)]
    b["Actor"]["Attributes"]["com.docker.compose.container-number"] = "2"
    job["Actor"]["Attributes"]["com.docker.compose.oneoff"] = "True"
    for raw in (a, b, job):
        h.journal.capture_event(raw)
    assert h.collect()["deployments"] == []
    h.journal.capture_event(replacement)
    assert len(h.collect()["deployments"]) == 1
    assert h.count("docker_events") == 4


def test_historical_gap_warning_does_not_resolve_on_next_success(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path)
    h.journal.gap("docker_stream_disconnected_history_uncertain")
    supervisor = h.supervisor()
    supervisor.run_once()
    supervisor.run_once()
    gaps = h.db.fetch_all("SELECT status FROM incidents WHERE fingerprint LIKE 'docker_history_gap:%'")
    assert gaps == [{"status": "open"}]
    assert (
        h.db.fetch_one("SELECT COUNT(*) AS n FROM normalized_events WHERE event_type='history_gap'")["n"] == 1
    )


def test_retention_loss_stays_in_history_after_later_success(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path, max_records=3)
    h.journal.capture_event(docker_event(1))
    h.collect()
    for number in range(2, 10):
        h.journal.capture_event(docker_event(number))
    result = h.collect()
    assert result["caught_up"]
    assert any(gap["reason"] == "journal_retention_exceeded" for gap in result["history_gaps"])
    assert h.collect()["history_gaps"] == []
    assert (
        h.db.fetch_one("SELECT message FROM normalized_events WHERE event_type = 'history_gap'")["message"]
        == "journal_retention_exceeded"
    )


def test_source_replacement_and_recorder_outage_are_visible(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path)
    h.journal.capture_event(docker_event(1))
    h.collect()
    h.journal = EventJournal(tmp_path / "replacement.sqlite3", "example")
    h.journal.capture_event(docker_event(2))
    result = h.collect()
    assert result["recorder_active"] is False
    assert any(gap["reason"] == "journal_source_replaced" for gap in result["history_gaps"])
    assert h.count("docker_events") == 2


def test_batch_events_deployments_and_cursor_rollback_together(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path)
    h.journal.capture_event(docker_event(1))
    h.collect()
    cursor = h.db.fetch_one(
        "SELECT cursor_value FROM collection_cursors WHERE source_key='docker_journal:local'"
    )
    h.journal.capture_event(docker_event(2))
    with (
        patch.object(h.collector, "record_deployment", side_effect=RuntimeError("interrupted")),
        pytest.raises(RuntimeError, match="interrupted"),
    ):
        h.collect()
    assert h.count("docker_events") == 1
    assert h.count("deployments") == 0
    assert (
        h.db.fetch_one("SELECT cursor_value FROM collection_cursors WHERE source_key='docker_journal:local'")
        == cursor
    )
    assert len(h.collect()["deployments"]) == 1


@pytest.mark.parametrize(
    "mutation", ["truncated", "partial", "wrong_project", "unordered", "skip", "hole", "rewind"]
)
def test_invalid_exports_do_not_advance_the_cursor(tmp_path: Path, mutation: str) -> None:
    h = JournalHarness(tmp_path)
    h.journal.capture_event(docker_event(1))
    h.journal.capture_event(docker_event(2))
    batch = read_journal(h.journal.path, "example")
    response = {"exit_code": 0, "stdout": encode(batch)}
    if mutation == "truncated":
        response["truncated"] = True
    elif mutation == "partial":
        response["stdout"] = "{partial"
    else:
        if mutation == "wrong_project":
            batch["project"] = "another-project"
        elif mutation == "unordered":
            batch["records"].reverse()
        elif mutation == "skip":
            batch["records"].pop()
        elif mutation == "hole":
            batch["records"].pop(0)
        elif mutation == "rewind":
            batch["next_sequence"] = -1
        response["stdout"] = encode(batch)
    h.collector.ssh._runner = Mock(return_value=response)
    assert h.collect()["ok"] is False
    assert h.count("docker_events") == 0
    assert h.db.fetch_one("SELECT * FROM collection_cursors WHERE source_key='docker_journal:local'") is None


def test_export_is_bounded_and_read_only(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path)
    for number in range(1, 21):
        h.journal.capture_event(docker_event(number))
    original = h.journal.path.read_bytes()
    after = ""
    sequences = []
    for _ in range(30):
        batch = read_journal(h.journal.path, "example", after, max_bytes=1024)
        assert len(encode(batch).encode()) + 1 <= 1024
        sequences.extend(item["sequence"] for item in batch["records"])
        after = f"{batch['source_id']}:{batch['next_sequence']}"
        if batch["caught_up"]:
            break
    assert len(sequences) == len(set(sequences)) == 20
    assert h.journal.path.read_bytes() == original
    with pytest.raises(sqlite3.OperationalError):
        read_journal(tmp_path / "missing.sqlite3", "example")
    assert not (tmp_path / "missing.sqlite3").exists()


def test_recorder_persists_only_required_fields_and_filters_project(tmp_path: Path) -> None:
    journal = EventJournal(tmp_path / "journal.sqlite3", "example")
    raw = docker_event(1, action="exec_create: print token=must-not-be-stored")
    assert journal.capture_event(raw)
    text = encode(read_journal(journal.path, "example"))
    assert "must-not-be-stored" not in text
    assert "not-retained" not in text
    assert "private-label" not in text
    assert "exec_create" in text
    raw["Actor"]["Attributes"]["com.docker.compose.project"] = "another-project"
    assert not journal.capture_event(raw)
    with pytest.raises(ValueError, match="another Compose project"):
        EventJournal(journal.path, "different")


def test_template_permits_only_read_mode_and_valid_cursors(tmp_path: Path) -> None:
    h = JournalHarness(tmp_path)
    remote = replace(h.target, name="example", transport="ssh", ssh_host_alias="example-host")
    cmd = build_remote_command(remote, "event_journal", journal_cursor="a" * 32 + ":1")
    assert " read " in cmd and " capture " not in cmd
    assert "--project example" in cmd
    with pytest.raises(UnsafeCommandError):
        build_remote_command(remote, "event_journal", journal_cursor="bad; command")
    with pytest.raises(UnsafeCommandError):
        build_remote_command(replace(remote, event_journal_reader="relative/script.py"), "event_journal")
    settings = load_settings({"STATE_DIRECTORY": str(tmp_path / "settings")})
    report = validate_settings(
        replace(settings, environments={"local": replace(h.target, event_journal_path="relative/path")})
    )
    assert any("EVENT_JOURNAL_PATH" in error for error in report.errors)


def test_standalone_recorder_runs_independently_and_stops_cleanly(tmp_path: Path) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_docker = fake_bin / "docker"
    lines = "\n".join(encode(docker_event(i)) for i in range(1, 4)) + "\n"
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys,time\nsys.stdout.write('X'*65537+'\\n')\nsys.stdout.write({lines!r})\nsys.stdout.flush()\ntime.sleep(30)\n"
    )
    fake_docker.chmod(0o755)
    path = tmp_path / "independent/journal.sqlite3"
    script = Path(__file__).resolve().parents[1] / "src/collectors/event_journal.py"
    env = {**os.environ, "PATH": str(fake_bin) + os.pathsep + os.environ.get("PATH", "")}
    process = subprocess.Popen(
        [
            sys.executable,
            str(script),
            "capture",
            "--path",
            str(path),
            "--project",
            "example",
            "--socket",
            "/tmp/fake-docker.sock",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        end = time.monotonic() + 8
        while time.monotonic() < end:
            if path.exists():
                try:
                    batch = read_journal(path, "example")
                    if len([item for item in batch["records"] if item["record"]["kind"] == "event"]) == 3:
                        break
                except (sqlite3.Error, KeyError):
                    pass
            time.sleep(0.05)
        else:
            raise AssertionError("Standalone recorder did not persist the fake stream")
        assert batch["recorder_active"] is True
        second = subprocess.run(
            [sys.executable, str(script), "capture", "--path", str(path), "--project", "example"],
            env=env,
            capture_output=True,
            timeout=3,
        )
        assert second.returncode != 0
        assert process.poll() is None
        assert any(
            item["record"].get("reason") == "docker_event_exceeds_line_limit" for item in batch["records"]
        )
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=8) == 0
        assert not read_journal(path, "example")["recorder_active"]
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=8)
