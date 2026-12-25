from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from config.settings import EnvironmentTarget
from src.core.redactor import parse_utc_iso, to_utc_iso, utc_now
from src.storage.db import Database


@dataclass(frozen=True)
class ProbeOutcome:
    environment: str
    target_url: str
    observed_at: str
    status: str  # up | app_failure | timeout | network_uncertain
    http_status: int | None
    latency_ms: int
    error_class: str | None
    local_network_ok: bool


def default_http_probe(url: str, timeout_seconds: int = 8) -> tuple[int | None, str | None, int]:
    if urlparse(url).scheme not in {"http", "https"}:
        return None, "invalid_scheme", 0
    started_monotonic = time.monotonic()
    http_request = Request(url, headers={"User-Agent": "stackWatch/0.2 (availability-probe)"})
    try:
        with urlopen(http_request, timeout=timeout_seconds) as response:  # nosec B310
            latency_ms = int((time.monotonic() - started_monotonic) * 1000)
            return int(response.status), None, latency_ms
    except HTTPError as error:
        latency_ms = int((time.monotonic() - started_monotonic) * 1000)
        return int(error.code), f"http_{error.code}", latency_ms
    except TimeoutError:
        latency_ms = int((time.monotonic() - started_monotonic) * 1000)
        return None, "timeout", latency_ms
    except URLError as error:
        latency_ms = int((time.monotonic() - started_monotonic) * 1000)
        reason = str(error.reason).lower()
        if "timed out" in reason:
            return None, "timeout", latency_ms
        return None, "connection_error", latency_ms
    except Exception as error:
        latency_ms = int((time.monotonic() - started_monotonic) * 1000)
        return None, type(error).__name__, latency_ms


class AvailabilityCollector:
    def __init__(
        self,
        db: Database,
        *,
        http_probe: Callable[[str, int], tuple[int | None, str | None, int]] = default_http_probe,
        local_net_check: Callable[[], bool] | None = None,
        clock: Callable[[], datetime] = utc_now,
        timeout_seconds: int = 8,
    ) -> None:
        self.db = db
        self.http_probe = http_probe
        self.local_net_check = local_net_check or (lambda: True)
        self.clock = clock
        self.timeout_seconds = timeout_seconds

    def probe_environment(self, environment: EnvironmentTarget) -> ProbeOutcome | None:
        if not environment.enabled or not environment.health_url:
            return None
        now = self.clock()
        http_status, error_class, latency_ms = self.http_probe(environment.health_url, self.timeout_seconds)

        local_network_available = True
        if http_status is not None and 200 <= http_status < 400:
            status = "up"
        elif http_status is not None:
            status = "app_failure"
        else:
            local_network_available = bool(self.local_net_check())
            if not local_network_available:
                status = "network_uncertain"
                error_class = "local_network_unavailable"
            elif error_class == "timeout":
                status = "timeout"
            else:
                status = "app_failure"

        outcome = ProbeOutcome(
            environment=environment.name,
            target_url=environment.health_url,
            observed_at=to_utc_iso(now),
            status=status,
            http_status=http_status,
            latency_ms=latency_ms,
            error_class=error_class,
            local_network_ok=local_network_available,
        )
        self.db.execute(
            """
            INSERT INTO availability_observations(
                environment, target_url, observed_at, status, http_status,
                latency_ms, error_class, local_network_ok, is_demo
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (
                outcome.environment,
                outcome.target_url,
                outcome.observed_at,
                outcome.status,
                outcome.http_status,
                outcome.latency_ms,
                outcome.error_class,
                1 if outcome.local_network_ok else 0,
            ),
        )
        return outcome

    def consecutive_failures(self, environment: str, limit: int = 10) -> int:
        rows = self.db.fetch_all(
            """
            SELECT status, local_network_ok
            FROM availability_observations
            WHERE environment = ?
            ORDER BY observed_at DESC, id DESC
            LIMIT ?
            """,
            (environment, limit),
        )
        count = 0
        for row in rows:
            if row["status"] in {"app_failure", "timeout"} and int(row["local_network_ok"]) == 1:
                count += 1
            else:
                break
        return count

    def compute_uptime_summary(
        self,
        environment: str,
        *,
        period_start: datetime,
        period_end: datetime,
        expected_interval_seconds: int = 60,
        confirm_threshold: int = 2,
        include_archives: bool = True,
    ) -> dict[str, Any]:
        total_seconds = max(1.0, (period_end - period_start).total_seconds())
        if include_archives:
            archived_rows = self.db.fetch_all(
                """
                SELECT period_start_utc, period_end_utc, facts_json
                FROM archive_batches
                WHERE environment = ? AND raw_deleted_at IS NOT NULL
                  AND period_end_utc > ? AND period_start_utc < ?
                ORDER BY period_start_utc ASC
                """,
                (environment, to_utc_iso(period_start), to_utc_iso(period_end)),
            )
            if archived_rows:
                return self._compute_with_archives(
                    environment=environment,
                    period_start=period_start,
                    period_end=period_end,
                    archived_rows=archived_rows,
                    expected_interval_seconds=expected_interval_seconds,
                    confirm_threshold=confirm_threshold,
                )
        rows = self.db.fetch_all(
            """
            SELECT * FROM availability_observations
            WHERE environment = ? AND observed_at >= ? AND observed_at <= ?
            ORDER BY observed_at ASC, id ASC
            """,
            (environment, to_utc_iso(period_start), to_utc_iso(period_end)),
        )
        maintenance_rows = self.db.fetch_all(
            """
            SELECT * FROM maintenance_windows
            WHERE environment = ? AND ends_at >= ? AND starts_at <= ?
            """,
            (environment, to_utc_iso(period_start), to_utc_iso(period_end)),
        )
        maintenance_windows = [
            (parse_utc_iso(window["starts_at"]), parse_utc_iso(window["ends_at"]), window["reason"])
            for window in maintenance_rows
        ]

        def in_maintenance(timestamp: datetime) -> bool:
            return any(start <= timestamp <= end for start, end, _ in maintenance_windows)

        max_gap = expected_interval_seconds * 2.5
        healthy_seconds = 0.0
        unplanned_down_seconds = 0.0
        maintenance_seconds = 0.0
        local_network_uncertain_seconds = 0.0
        unknown_seconds = 0.0
        outages: list[dict[str, Any]] = []

        if not rows:
            return {
                "environment": environment,
                "period_start_utc": to_utc_iso(period_start),
                "period_end_utc": to_utc_iso(period_end),
                "total_seconds": int(total_seconds),
                "coverage_pct": 0.0,
                "observed_uptime_pct": None,
                "healthy_seconds": 0,
                "unplanned_down_seconds": 0,
                "maintenance_seconds": 0,
                "local_network_uncertain_seconds": 0,
                "unknown_seconds": int(total_seconds),
                "sampling_uncertainty_seconds": expected_interval_seconds,
                "outage_intervals": [],
                "observation_count": 0,
            }

        first_timestamp = parse_utc_iso(rows[0]["observed_at"])
        if (first_timestamp - period_start).total_seconds() > max_gap:
            unknown_seconds += (first_timestamp - period_start).total_seconds()

        current_outage: dict[str, Any] | None = None
        consecutive_failures = 0

        for index, row in enumerate(rows):
            timestamp = parse_utc_iso(row["observed_at"])
            if index + 1 < len(rows):
                next_timestamp = parse_utc_iso(rows[index + 1]["observed_at"])
                elapsed_seconds = max(0.0, (next_timestamp - timestamp).total_seconds())
                if elapsed_seconds > max_gap:
                    slice_seconds = float(expected_interval_seconds)
                    unknown_seconds += elapsed_seconds - slice_seconds
                else:
                    slice_seconds = elapsed_seconds
            else:
                tail_seconds = max(0.0, (period_end - timestamp).total_seconds())
                if tail_seconds > max_gap:
                    slice_seconds = float(expected_interval_seconds)
                    unknown_seconds += tail_seconds - slice_seconds
                else:
                    slice_seconds = min(tail_seconds, float(expected_interval_seconds))

            status = row["status"]
            local_network_available = int(row["local_network_ok"]) == 1

            if in_maintenance(timestamp):
                maintenance_seconds += slice_seconds
                consecutive_failures = 0
                if current_outage is not None:
                    current_outage["ended_at"] = row["observed_at"]
                    outages.append(current_outage)
                    current_outage = None
            elif not local_network_available or status == "network_uncertain":
                local_network_uncertain_seconds += slice_seconds
                consecutive_failures = 0
            elif status == "up":
                healthy_seconds += slice_seconds
                consecutive_failures = 0
                if current_outage is not None:
                    current_outage["ended_at"] = row["observed_at"]
                    current_outage["recovered"] = True
                    outages.append(current_outage)
                    current_outage = None
            else:
                unplanned_down_seconds += slice_seconds
                consecutive_failures += 1
                if current_outage is None:
                    current_outage = {
                        "started_at": row["observed_at"],
                        "ended_at": None,
                        "recovered": False,
                        "observations": 1,
                        "confirmed": consecutive_failures >= confirm_threshold,
                        "error_class": row["error_class"],
                        "uncertainty_seconds": expected_interval_seconds,
                    }
                else:
                    current_outage["observations"] += 1
                    if consecutive_failures >= confirm_threshold:
                        current_outage["confirmed"] = True

        if current_outage is not None:
            outages.append(current_outage)

        observed_non_maintenance = healthy_seconds + unplanned_down_seconds
        monitored_total = healthy_seconds + unplanned_down_seconds + maintenance_seconds
        coverage_pct = round(min(100.0, (monitored_total / total_seconds) * 100.0), 2)
        uptime_pct = (
            round((healthy_seconds / observed_non_maintenance) * 100.0, 2)
            if observed_non_maintenance > 0
            else None
        )

        return {
            "environment": environment,
            "period_start_utc": to_utc_iso(period_start),
            "period_end_utc": to_utc_iso(period_end),
            "total_seconds": int(total_seconds),
            "coverage_pct": coverage_pct,
            "observed_uptime_pct": uptime_pct,
            "healthy_seconds": int(healthy_seconds),
            "unplanned_down_seconds": int(unplanned_down_seconds),
            "maintenance_seconds": int(maintenance_seconds),
            "local_network_uncertain_seconds": int(local_network_uncertain_seconds),
            "unknown_seconds": int(unknown_seconds),
            "sampling_uncertainty_seconds": expected_interval_seconds,
            "outage_intervals": outages,
            "observation_count": len(rows),
        }

    def _compute_with_archives(
        self,
        *,
        environment: str,
        period_start: datetime,
        period_end: datetime,
        archived_rows: list[dict[str, Any]],
        expected_interval_seconds: int,
        confirm_threshold: int,
    ) -> dict[str, Any]:
        total_seconds = max(1.0, (period_end - period_start).total_seconds())
        healthy_seconds = 0.0
        unplanned_down_seconds = 0.0
        maintenance_seconds = 0.0
        local_network_uncertain_seconds = 0.0
        unknown_seconds = 0.0
        observation_count = 0
        outages: list[dict[str, Any]] = []

        cursor = period_start
        for archive_row in archived_rows:
            batch_start = parse_utc_iso(str(archive_row["period_start_utc"]))
            batch_end = parse_utc_iso(str(archive_row["period_end_utc"]))
            overlap_start = max(cursor, batch_start)
            overlap_end = min(period_end, batch_end)
            if overlap_end <= overlap_start:
                continue

            if overlap_start > cursor:
                live_gap = self.compute_uptime_summary(
                    environment,
                    period_start=cursor,
                    period_end=overlap_start,
                    expected_interval_seconds=expected_interval_seconds,
                    confirm_threshold=confirm_threshold,
                    include_archives=False,
                )
                healthy_seconds += float(live_gap["healthy_seconds"])
                unplanned_down_seconds += float(live_gap["unplanned_down_seconds"])
                maintenance_seconds += float(live_gap["maintenance_seconds"])
                local_network_uncertain_seconds += float(live_gap["local_network_uncertain_seconds"])
                unknown_seconds += float(live_gap["unknown_seconds"])
                observation_count += int(live_gap["observation_count"])
                outages.extend(live_gap["outage_intervals"])

            try:
                facts = json.loads(str(archive_row["facts_json"]))
            except json.JSONDecodeError:
                facts = {}
            uptime = facts.get("uptime", {}) if isinstance(facts, dict) else {}
            batch_span = max(1.0, (batch_end - batch_start).total_seconds())
            scale = min(1.0, (overlap_end - overlap_start).total_seconds() / batch_span)

            healthy_seconds += float(uptime.get("healthy_seconds", 0)) * scale
            unplanned_down_seconds += float(uptime.get("unplanned_down_seconds", 0)) * scale
            maintenance_seconds += float(uptime.get("maintenance_seconds", 0)) * scale
            local_network_uncertain_seconds += float(uptime.get("local_network_uncertain_seconds", 0)) * scale
            unknown_seconds += float(uptime.get("unknown_seconds", 0)) * scale
            observation_count += round(int(uptime.get("observation_count", 0)) * scale)
            for interval in uptime.get("outage_intervals", []):
                if isinstance(interval, dict):
                    outages.append(interval)

            cursor = overlap_end

        if cursor < period_end:
            live_tail = self.compute_uptime_summary(
                environment,
                period_start=cursor,
                period_end=period_end,
                expected_interval_seconds=expected_interval_seconds,
                confirm_threshold=confirm_threshold,
                include_archives=False,
            )
            healthy_seconds += float(live_tail["healthy_seconds"])
            unplanned_down_seconds += float(live_tail["unplanned_down_seconds"])
            maintenance_seconds += float(live_tail["maintenance_seconds"])
            local_network_uncertain_seconds += float(live_tail["local_network_uncertain_seconds"])
            unknown_seconds += float(live_tail["unknown_seconds"])
            observation_count += int(live_tail["observation_count"])
            outages.extend(live_tail["outage_intervals"])

        observed_non_maintenance = healthy_seconds + unplanned_down_seconds
        monitored_total = healthy_seconds + unplanned_down_seconds + maintenance_seconds
        coverage_pct = round(min(100.0, (monitored_total / total_seconds) * 100.0), 2)
        uptime_pct = (
            round((healthy_seconds / observed_non_maintenance) * 100.0, 2)
            if observed_non_maintenance > 0
            else None
        )
        return {
            "environment": environment,
            "period_start_utc": to_utc_iso(period_start),
            "period_end_utc": to_utc_iso(period_end),
            "total_seconds": int(total_seconds),
            "coverage_pct": coverage_pct,
            "observed_uptime_pct": uptime_pct,
            "healthy_seconds": int(round(healthy_seconds)),
            "unplanned_down_seconds": int(round(unplanned_down_seconds)),
            "maintenance_seconds": int(round(maintenance_seconds)),
            "local_network_uncertain_seconds": int(round(local_network_uncertain_seconds)),
            "unknown_seconds": int(round(unknown_seconds)),
            "sampling_uncertainty_seconds": expected_interval_seconds,
            "outage_intervals": outages,
            "observation_count": observation_count,
        }
