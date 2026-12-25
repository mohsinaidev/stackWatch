from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from config.settings import EnvironmentTarget
from src.collectors.ssh import SSHCollector
from src.core.redactor import normalize_event, redact_text, to_utc_iso
from src.storage.db import Database, json_dumps


class JournalReplay:
    def __init__(self, db: Database, ssh: SSHCollector, clock: Callable[[], datetime]) -> None:
        self.db, self.ssh, self.clock = db, ssh, clock

    def collect(
        self, environment: EnvironmentTarget, record_deployment: Callable[..., int]
    ) -> dict[str, Any]:
        source_key = f"docker_journal:{environment.name}"
        cursor = self.db.fetch_one(
            "SELECT cursor_value FROM collection_cursors WHERE source_key = ?", (source_key,)
        )
        after = str(cursor["cursor_value"]) if cursor else ""
        result = self.ssh.run_template(environment, "event_journal", journal_cursor=after)
        if result.exit_code != 0 or result.truncated:
            return {"ok": False, "events": [], "error": "event_journal_unavailable_or_incomplete"}
        try:
            batch = json.loads(result.stdout)
            events, gaps = self._validate(batch, environment, after)
        except (ValueError, TypeError, KeyError, OverflowError, AttributeError):
            return {"ok": False, "events": [], "error": "invalid_event_journal_batch"}
        imported, deployments, new_gaps = [], [], []
        now_iso = to_utc_iso(self.clock())
        with self.db.transaction() as connection:
            # Resetting/replacing a journal is a new history source, never seamless continuity.
            if batch["reset"]:
                connection.execute(
                    "DELETE FROM collection_cursors WHERE source_key LIKE ?",
                    (f"lifecycle:{environment.name}:%",),
                )
            for gap in gaps:
                key = "journal-gap:" + hashlib.sha256(json_dumps(gap).encode()).hexdigest()
                if connection.execute(
                    "SELECT id FROM normalized_events WHERE dedup_key = ?", (key,)
                ).fetchone():
                    continue
                connection.execute(
                    """INSERT INTO normalized_events(environment, service, source, event_type, severity, observed_at, message, metadata_json, dedup_key, is_demo)
                       VALUES (?, 'docker', 'event_journal', 'history_gap', 'warning', ?, ?, ?, ?, 0)""",
                    (environment.name, gap.get("observed_at", now_iso), gap["reason"], json_dumps(gap), key),
                )
                new_gaps.append(gap)
            for event in events:
                key = f"journal:{environment.name}:{batch['source_id']}:{event['sequence']}"
                if connection.execute(
                    "SELECT id FROM normalized_events WHERE dedup_key = ?", (key,)
                ).fetchone():
                    continue
                normalized = normalize_event(
                    environment=environment.name,
                    service=event["service"],
                    source="event_journal",
                    event_type="docker_lifecycle",
                    message=f"{event['service']}: {event['action']}",
                    observed_at=datetime.fromtimestamp(event["observed_ns"] // 1_000_000_000, UTC),
                    metadata=event,
                )
                connection.execute(
                    """INSERT INTO normalized_events(environment, service, source, event_type, severity, observed_at, message, metadata_json, dedup_key, is_demo)
                       VALUES (?, ?, 'event_journal', 'docker_lifecycle', 'informational', ?, ?, ?, ?, 0)""",
                    (
                        environment.name,
                        event["service"],
                        event["observed_at"],
                        normalized["message"],
                        json_dumps(normalized["metadata"]),
                        key,
                    ),
                )
                connection.execute(
                    """INSERT INTO docker_events(environment, service, container_id, action, image_ref, exit_code, oom_killed, observed_at, raw_excerpt, is_demo)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)""",
                    (
                        environment.name,
                        event["service"],
                        event["container_id"],
                        event["action"],
                        event["image_ref"],
                        event["exit_code"],
                        int(event["oom_killed"]),
                        event["observed_at"],
                        json_dumps(normalized["metadata"]),
                    ),
                )
                if event["action"] == "start" and not event["oneoff"]:
                    identity_key = f"lifecycle:{environment.name}:{event['service']}"
                    if event["replica"] != 1:
                        identity_key += f":{event['replica']}"
                    previous = connection.execute(
                        "SELECT container_id FROM collection_cursors WHERE source_key = ?", (identity_key,)
                    ).fetchone()
                    if previous and previous["container_id"] != event["container_id"]:
                        record_deployment(
                            environment=environment.name,
                            service=event["service"],
                            image_tag=event["image_ref"] or None,
                            outcome="container_replaced",
                            observed_at=datetime.fromtimestamp(event["observed_ns"] // 1_000_000_000, UTC),
                            evidence={
                                "previous_container_id": previous["container_id"],
                                "container_id": event["container_id"],
                                "journal_key": key,
                            },
                            connection=connection,
                        )
                        deployments.append(event)
                    connection.execute(
                        """INSERT INTO collection_cursors(source_key, environment, service, cursor_value, container_id, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(source_key) DO UPDATE SET
                           cursor_value=excluded.cursor_value, container_id=excluded.container_id, updated_at=excluded.updated_at""",
                        (
                            identity_key,
                            environment.name,
                            event["service"],
                            event["observed_at"],
                            event["container_id"],
                            now_iso,
                        ),
                    )
                imported.append(event)
            next_cursor = f"{batch['source_id']}:{batch['next_sequence']}"
            connection.execute(
                """INSERT INTO collection_cursors(source_key, environment, service, cursor_value, updated_at, gap_detected, gap_reason)
                   VALUES (?, ?, 'docker', ?, ?, ?, ?) ON CONFLICT(source_key) DO UPDATE SET
                   cursor_value=excluded.cursor_value, updated_at=excluded.updated_at,
                   gap_detected=excluded.gap_detected, gap_reason=excluded.gap_reason""",
                (
                    source_key,
                    environment.name,
                    next_cursor,
                    now_iso,
                    int(not batch["caught_up"] or not batch["recorder_active"]),
                    None
                    if batch["caught_up"] and batch["recorder_active"]
                    else "journal_backlog_or_recorder_inactive",
                ),
            )
        return {
            "ok": True,
            "events": imported,
            "deployments": deployments,
            "history_gaps": new_gaps,
            "caught_up": batch["caught_up"],
            "recorder_active": batch["recorder_active"],
            "error": ""
            if batch["caught_up"] and batch["recorder_active"]
            else "journal_backlog_or_recorder_inactive",
        }

    @staticmethod
    def _validate(
        batch: dict[str, Any], environment: EnvironmentTarget, after: str
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        if (
            batch["version"] != 1
            or batch["project"] != environment.compose_project
            or not re.fullmatch(r"[a-f0-9]{32}", batch["source_id"])
        ):
            raise ValueError("Journal source mismatch")
        first, last, next_seq = batch["first_sequence"], batch["last_sequence"], batch["next_sequence"]
        if (
            any(type(value) is not int or value < 0 for value in (first, last, next_seq))
            or next_seq > last
            or first > last
            or bool(first) != bool(last)
        ):
            raise ValueError("Invalid journal bounds")
        if any(
            type(batch[field]) is not bool
            for field in ("reset", "retention_gap", "recorder_active", "caught_up")
        ):
            raise ValueError("Invalid journal flags")
        requested_source, _, raw_seq = after.partition(":")
        expected_reset = bool(after and requested_source != batch["source_id"])
        previous = int(raw_seq) if after and not expected_reset else 0
        if (
            batch["reset"] != expected_reset
            or next_seq < previous
            or batch["caught_up"] != (next_seq == last)
        ):
            raise ValueError("Journal cursor moved backwards")
        gaps: list[dict[str, Any]] = []
        common = {"environment": environment.name, "source_id": batch["source_id"]}
        if expected_reset:
            gaps.append({**common, "reason": "journal_source_replaced", "previous_source": requested_source})
        if first and previous < first - 1:
            gaps.append(
                {
                    **common,
                    "reason": "journal_retention_exceeded",
                    "after_sequence": previous,
                    "first_available": first,
                }
            )
        records = batch["records"]
        if not isinstance(records, list) or len(records) > 1000:
            raise ValueError("Invalid record list")
        events = []
        for item in records:
            seq, record = item["sequence"], item["record"]
            if type(seq) is not int or seq != max(previous + 1, first) or seq > next_seq:
                raise ValueError("Unordered journal records")
            previous = seq
            if record["kind"] == "gap":
                reason = redact_text(str(record["reason"]), max_chars=300)[0]
                ns = record["observed_ns"]
                if type(ns) is not int or ns <= 0:
                    raise ValueError("Invalid history gap timestamp")
                gaps.append(
                    {
                        **common,
                        "reason": reason,
                        "sequence": seq,
                        "observed_at": to_utc_iso(datetime.fromtimestamp(ns // 1_000_000_000, UTC)),
                    }
                )
                continue
            if record["kind"] != "event":
                raise ValueError("Unknown record kind")
            service, container_id, action = record["service"], record["container_id"], record["action"]
            if (
                not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", service)
                or not isinstance(container_id, str)
                or not re.fullmatch(r"[a-f0-9]{12,64}", container_id)
                or not isinstance(action, str)
                or not re.fullmatch(r"[a-z_]+(?:: (?:healthy|unhealthy|starting))?", action)
            ):
                raise ValueError("Invalid lifecycle event")
            ns = record["observed_ns"]
            replica, oneoff = record.get("replica", 1), record.get("oneoff", False)
            if type(replica) is not int or not 1 <= replica <= 1000000 or type(oneoff) is not bool:
                raise ValueError("Invalid Compose instance identity")
            if (
                type(ns) is not int
                or ns <= 0
                or type(record["oom_killed"]) is not bool
                or (record["exit_code"] is not None and type(record["exit_code"]) is not int)
            ):
                raise ValueError("Invalid lifecycle event values")
            if environment.services and service not in environment.services:
                continue
            events.append(
                {
                    "environment": environment.name,
                    "service": service,
                    "container_id": container_id,
                    "action": action,
                    "image_ref": redact_text(str(record["image_ref"]), max_chars=512)[0],
                    "exit_code": record["exit_code"],
                    "oom_killed": record["oom_killed"],
                    "observed_ns": ns,
                    "observed_at": to_utc_iso(datetime.fromtimestamp(ns // 1_000_000_000, UTC)),
                    "sequence": seq,
                    "replica": replica,
                    "oneoff": oneoff,
                }
            )
        if records and previous != next_seq or not records and next_seq != previous:
            raise ValueError("Journal skipped unreturned records")
        return events, gaps
