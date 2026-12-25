from __future__ import annotations

import json
import smtplib
from collections.abc import Callable
from datetime import UTC, datetime, time, timedelta
from email.utils import make_msgid
from typing import Any
from zoneinfo import ZoneInfo

from config.settings import Settings
from src.collectors.availability import AvailabilityCollector
from src.core.redactor import escape_html, redact_text, to_utc_iso, utc_now
from src.monitoring.choices import EventSeverity
from src.notifications.choices import NotificationChannel
from src.notifications.services.smtp_submission import (
    SMTPAcceptanceUnknown,
    SMTPSubmission,
    default_smtp_sender,
)
from src.storage.db import Database, json_dumps


def compute_reporting_period(
    report_date_str: str,
    timezone_name: str = "Asia/Karachi",
) -> tuple[datetime, datetime]:
    timezone = ZoneInfo(timezone_name)
    report_date = datetime.strptime(report_date_str, "%Y-%m-%d").date()
    start_local = datetime.combine(report_date, time(0, 0, 0), tzinfo=timezone)
    end_local = start_local + timedelta(days=1)
    return start_local.astimezone(UTC), end_local.astimezone(UTC)


class DailyReportService:
    channel = NotificationChannel.EMAIL

    def __init__(
        self,
        db: Database,
        settings: Settings,
        availability: AvailabilityCollector,
        smtp_sender: Callable[..., SMTPSubmission | None] | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.db = db
        self.settings = settings
        self.availability = availability
        self.smtp_sender = smtp_sender or default_smtp_sender
        self.clock = clock

    def generate_daily_report(self, report_date_str: str | None = None) -> dict[str, Any]:
        timezone_name = self.settings.report_timezone
        timezone = ZoneInfo(timezone_name)
        if report_date_str is None:
            local_yesterday = (self.clock().astimezone(timezone) - timedelta(days=1)).date()
            report_date_str = local_yesterday.isoformat()

        run_key = f"daily:{report_date_str}:{timezone_name}"
        existing = self.db.fetch_one("SELECT * FROM report_runs WHERE report_run_key = ?", (run_key,))
        if existing is not None:
            return existing

        start_utc, end_utc = compute_reporting_period(report_date_str, timezone_name)
        start_iso = to_utc_iso(start_utc)
        end_iso = to_utc_iso(end_utc)

        environment_summaries: dict[str, Any] = {}
        for environment_name in self.settings.environments:
            environment_summaries[environment_name] = self.availability.compute_uptime_summary(
                environment_name,
                period_start=start_utc,
                period_end=end_utc,
                expected_interval_seconds=self.settings.http_check_interval_seconds,
                confirm_threshold=self.settings.http_failure_confirm_threshold,
            )

        incidents = self.db.fetch_all(
            """
            SELECT * FROM incidents
            WHERE last_seen_at >= ? AND first_seen_at <= ?
            ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'warning' THEN 2 ELSE 3 END, last_seen_at DESC
            """,
            (start_iso, end_iso),
        )
        unresolved = self.db.fetch_all(
            "SELECT * FROM incidents WHERE status IN ('open', 'acknowledged') ORDER BY last_seen_at DESC"
        )
        deployments = self.db.fetch_all(
            """
            SELECT * FROM deployments
            WHERE observed_at >= ? AND observed_at <= ?
            ORDER BY observed_at DESC
            """,
            (start_iso, end_iso),
        )
        gaps = self.db.fetch_all(
            "SELECT * FROM collection_cursors WHERE gap_detected = 1 ORDER BY updated_at DESC"
        )
        ai_notes = self.db.fetch_all(
            """
            SELECT li.*, i.title AS incident_title
            FROM llm_investigations li
            JOIN incidents i ON i.id = li.incident_id
            WHERE li.created_at >= ? AND li.created_at <= ? AND li.status = 'completed'
            ORDER BY li.created_at DESC
            """,
            (start_iso, end_iso),
        )

        by_category: dict[str, int] = {}
        for incident in incidents:
            category = str(incident["category"])
            by_category[category] = by_category.get(category, 0) + 1

        summary = {
            "report_date": report_date_str,
            "timezone": timezone_name,
            "period_start_utc": start_iso,
            "period_end_utc": end_iso,
            "environments": environment_summaries,
            "incidents_count": len(incidents),
            "unresolved_count": len(unresolved),
            "deployments_count": len(deployments),
            "incidents_by_category": by_category,
            "collection_gaps_count": len(gaps),
            "ai_investigations_count": len(ai_notes),
        }

        subject = f"stackWatch Daily Report — {report_date_str} ({timezone_name})"
        html_body = self._render_html(summary, incidents, unresolved, deployments, gaps, ai_notes)
        text_body = self._render_text(summary, incidents, unresolved, deployments, gaps, ai_notes)

        run_id = self.db.execute(
            """
            INSERT INTO report_runs(
                report_run_key, report_date, timezone, period_start_utc, period_end_utc,
                subject, html_body, text_body, summary_json, status, created_at, is_demo
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'generated', ?, 0)
            """,
            (
                run_key,
                report_date_str,
                timezone_name,
                start_iso,
                end_iso,
                subject,
                html_body,
                text_body,
                json_dumps(summary),
                to_utc_iso(self.clock()),
            ),
        )
        return self.db.fetch_one("SELECT * FROM report_runs WHERE id = ?", (run_id,)) or {}

    def deliver_report(self, report_run_id: int) -> dict[str, Any]:
        report_run = self.db.fetch_one("SELECT * FROM report_runs WHERE id = ?", (report_run_id,))
        if not report_run:
            return {"ok": False, "status": "not_found"}
        now_iso = to_utc_iso(self.clock())

        if not self.settings.email_enabled:
            self.db.execute(
                "INSERT INTO report_attempts(report_run_id, attempted_at, outcome, error_detail) VALUES (?, ?, 'skipped_disabled', ?)",
                (report_run_id, now_iso, "EMAIL_ENABLED=false"),
            )
            return {"ok": False, "status": "skipped_disabled"}

        message_id = make_msgid(domain="stackwatch.invalid")
        with self.db.transaction() as connection:
            attempt_id = connection.execute(
                """INSERT INTO report_attempts(report_run_id, attempted_at, outcome, message_id)
                   VALUES (?, ?, 'submission_pending', ?)""",
                (report_run_id, now_iso, message_id),
            ).lastrowid
            connection.execute(
                "UPDATE report_runs SET status = 'submission_pending' WHERE id = ?", (report_run_id,)
            )

        smtp_code = accepted = refused = None
        error_detail = None
        try:
            submission = self.smtp_sender(
                self.settings,
                subject=report_run["subject"],
                html_body=report_run["html_body"],
                text_body=report_run["text_body"],
                message_id=message_id,
            )
            status = "smtp_accepted"
            if submission is not None:
                smtp_code = submission.smtp_code
                accepted = submission.accepted_recipients
                refused = submission.refused_recipients
                if refused:
                    status = "smtp_partially_accepted"
        except Exception as error:
            error_detail, _ = redact_text(f"{type(error).__name__}: {error}", max_chars=300)
            status = "delivery_unknown" if isinstance(error, SMTPAcceptanceUnknown) else "delivery_failed"
            if isinstance(error, smtplib.SMTPResponseException):
                smtp_code = error.smtp_code
            elif isinstance(error, smtplib.SMTPRecipientsRefused):
                accepted = 0
                refused = len(error.recipients)
                codes = {reply[0] for reply in error.recipients.values()}
                if len(codes) == 1:
                    smtp_code = codes.pop()

        with self.db.transaction() as connection:
            connection.execute(
                """UPDATE report_attempts SET outcome = ?, error_detail = ?, completed_at = ?,
                   smtp_code = ?, accepted_recipients = ?, refused_recipients = ? WHERE id = ?""",
                (
                    "failed" if status == "delivery_failed" else status,
                    error_detail,
                    to_utc_iso(self.clock()),
                    smtp_code,
                    accepted,
                    refused,
                    attempt_id,
                ),
            )
            connection.execute("UPDATE report_runs SET status = ? WHERE id = ?", (status, report_run_id))
        result: dict[str, Any] = {
            "ok": status == "smtp_accepted",
            "status": status,
            "message_id": message_id,
            "smtp_code": smtp_code,
            "accepted_recipients": accepted,
            "refused_recipients": refused,
            "inbox_delivery": "unconfirmed",
        }
        if error_detail:
            result["error"] = error_detail
        return result

    def delivery_history(self, report_run_id: int) -> list[dict[str, Any]]:
        return self.db.fetch_all(
            """SELECT id, attempted_at, completed_at, outcome, message_id, smtp_code,
                      accepted_recipients, refused_recipients, error_detail
               FROM report_attempts WHERE report_run_id = ? ORDER BY id DESC LIMIT 20""",
            (report_run_id,),
        )

    @staticmethod
    def _render_html(
        summary: dict[str, Any],
        incidents: list[dict[str, Any]],
        unresolved: list[dict[str, Any]],
        deployments: list[dict[str, Any]],
        gaps: list[dict[str, Any]],
        ai_notes: list[dict[str, Any]],
    ) -> str:
        environment_rows = []
        for environment_name, stats in summary["environments"].items():
            uptime_text = (
                f"{stats['observed_uptime_pct']:.2f}%"
                if stats["observed_uptime_pct"] is not None
                else "No observed checks"
            )
            environment_rows.append(
                "<tr>"
                f"<td style='padding:10px;border-bottom:1px solid #e2e5df;font-weight:700;color:#07172f;'>{escape_html(environment_name.title())}</td>"
                f"<td style='padding:10px;border-bottom:1px solid #e2e5df;color:#07172f;'>{escape_html(uptime_text)}</td>"
                f"<td style='padding:10px;border-bottom:1px solid #e2e5df;color:#07172f;'>{stats['coverage_pct']:.1f}%</td>"
                f"<td style='padding:10px;border-bottom:1px solid #e2e5df;color:#07172f;'>{len(stats['outage_intervals'])}</td>"
                f"<td style='padding:10px;border-bottom:1px solid #e2e5df;color:#52606d;'>{stats['unknown_seconds']}s</td>"
                "</tr>"
            )

        incident_items = []
        for incident in incidents[:25]:
            badge_bg = (
                "#fee2e2"
                if incident["severity"] == EventSeverity.CRITICAL.value
                else ("#fef3c7" if incident["severity"] == EventSeverity.WARNING.value else "#e0f2fe")
            )
            badge_fg = (
                "#991b1b"
                if incident["severity"] == EventSeverity.CRITICAL.value
                else ("#92400e" if incident["severity"] == EventSeverity.WARNING.value else "#075985")
            )
            incident_items.append(
                "<li style='margin:0 0 10px 0;'>"
                f"<span style='display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:700;background:{badge_bg};color:{badge_fg};'>"
                f"{escape_html(str(incident['severity']).upper())}</span> "
                f"<strong>[{escape_html(str(incident['environment']))}/{escape_html(str(incident['service']))}]</strong> "
                f"{escape_html(str(incident['title']))} "
                f"<span style='color:#64748b;font-size:12px;'>(status: {escape_html(str(incident['status']))}, count: {int(incident['occurrence_count'])})</span>"
                "</li>"
            )
        incidents_html = (
            "<ul style='padding-left:18px;margin:8px 0 0 0;'>" + "".join(incident_items) + "</ul>"
            if incident_items
            else "<p style='color:#007a4d;margin:8px 0 0 0;'>Quiet period: no incidents recorded during checked intervals.</p>"
        )

        deployment_items = []
        for deployment in deployments[:15]:
            operator = deployment["operator_identity"] or "Unknown operator"
            deployment_items.append(
                "<li style='margin:0 0 8px 0;'>"
                f"<strong>{escape_html(str(deployment['environment']))}/{escape_html(str(deployment['service']))}</strong> — "
                f"{escape_html(str(deployment['outcome']))} "
                f"(ref: {escape_html(str(deployment['image_digest'] or deployment['image_tag'] or 'n/a'))}, "
                f"operator: {escape_html(str(operator))} [{escape_html(str(deployment['operator_confidence']))}])"
                "</li>"
            )
        deployments_html = (
            "<ul style='padding-left:18px;margin:8px 0 0 0;'>" + "".join(deployment_items) + "</ul>"
            if deployment_items
            else "<p style='color:#64748b;margin:8px 0 0 0;'>No deployment records observed in this period.</p>"
        )

        gap_html = ""
        if gaps:
            gap_lines = "".join(
                f"<li>{escape_html(str(gap['source_key']))}: {escape_html(str(gap['gap_reason'] or 'gap recorded'))}</li>"
                for gap in gaps[:10]
            )
            gap_html = (
                "<h2 style='font-size:16px;color:#003361;margin:22px 0 8px 0;'>Collection Gaps</h2>"
                f"<ul style='padding-left:18px;margin:0;color:#92400e;'>{gap_lines}</ul>"
            )

        ai_html = ""
        if ai_notes:
            ai_lines = []
            for note in ai_notes[:5]:
                parsed = json.loads(note["result_json"]) if note["result_json"] else {}
                causes = ", ".join(parsed.get("possible_causes", [])) or "No causes returned"
                ai_lines.append(
                    f"<li><strong>{escape_html(str(note['incident_title']))}</strong> "
                    f"({escape_html(str(note['provider']))}, confidence: {escape_html(str(parsed.get('confidence', 'unknown')))}): "
                    f"{escape_html(causes)}</li>"
                )
            ai_html = (
                "<h2 style='font-size:16px;color:#003361;margin:22px 0 8px 0;'>Local Agent Triage Notes</h2>"
                f"<ul style='padding-left:18px;margin:0;'>{''.join(ai_lines)}</ul>"
            )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>stackWatch Daily Report</title>
</head>
<body style="margin:0;padding:0;background-color:#f6f8fa;font-family:Arial,Helvetica,sans-serif;color:#07172f;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f6f8fa;">
    <tr><td align="center" style="padding:28px 12px;">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:620px;background:#ffffff;border:1px solid #e2e5df;border-radius:14px;overflow:hidden;">
        <tr><td style="padding:28px 32px;background-color:#003361;background-image:linear-gradient(125deg,#001429 0%,#001429 36%,#00264b 36%,#00386d 100%);">
          <p style="margin:0 0 10px 0;font-size:11px;font-weight:700;letter-spacing:1.6px;color:#53e7bd;text-transform:uppercase;">STACKWATCH DAILY DIGEST</p>
          <h1 style="margin:0 0 8px 0;font-size:26px;line-height:32px;color:#ffffff;">{escape_html(summary["report_date"])}</h1>
          <p style="margin:0;font-size:13px;color:#c6d2df;">Period: {escape_html(summary["period_start_utc"])} to {escape_html(summary["period_end_utc"])} ({escape_html(summary["timezone"])})</p>
        </td></tr>
        <tr><td style="padding:24px 28px;font-size:14px;line-height:22px;">
          <h2 style="font-size:16px;color:#003361;margin:0 0 10px 0;">Environment Availability &amp; Coverage</h2>
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;font-size:13px;">
            <tr style="background:#f1f5f9;">
              <th align="left" style="padding:8px 10px;border-bottom:1px solid #cbd5e1;">Env</th>
              <th align="left" style="padding:8px 10px;border-bottom:1px solid #cbd5e1;">Observed Uptime</th>
              <th align="left" style="padding:8px 10px;border-bottom:1px solid #cbd5e1;">Coverage</th>
              <th align="left" style="padding:8px 10px;border-bottom:1px solid #cbd5e1;">Outages</th>
              <th align="left" style="padding:8px 10px;border-bottom:1px solid #cbd5e1;">Unknown</th>
            </tr>
            {"".join(environment_rows)}
          </table>
          <h2 style="font-size:16px;color:#003361;margin:22px 0 8px 0;">Incidents ({len(incidents)} in period, {len(unresolved)} unresolved)</h2>
          {incidents_html}
          <h2 style="font-size:16px;color:#003361;margin:22px 0 8px 0;">Deployments ({len(deployments)})</h2>
          {deployments_html}
          {gap_html}
          {ai_html}
        </td></tr>
        <tr><td style="padding:18px 28px;border-top:1px solid #e2e5df;font-size:11px;color:#82909c;">
          Generated locally by stackWatch ({escape_html(summary["timezone"])}).
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""

    @staticmethod
    def _render_text(
        summary: dict[str, Any],
        incidents: list[dict[str, Any]],
        unresolved: list[dict[str, Any]],
        deployments: list[dict[str, Any]],
        gaps: list[dict[str, Any]],
        ai_notes: list[dict[str, Any]],
    ) -> str:
        lines = [
            f"stackWatch Daily Report — {summary['report_date']} ({summary['timezone']})",
            f"UTC Window: {summary['period_start_utc']} to {summary['period_end_utc']}",
            "",
            "ENVIRONMENT AVAILABILITY & COVERAGE",
        ]
        for environment_name, stats in summary["environments"].items():
            uptime_text = (
                f"{stats['observed_uptime_pct']:.2f}%"
                if stats["observed_uptime_pct"] is not None
                else "No checks"
            )
            lines.append(
                f"- {environment_name}: uptime={uptime_text}, coverage={stats['coverage_pct']:.1f}%, "
                f"outages={len(stats['outage_intervals'])}, unknown={stats['unknown_seconds']}s"
            )
        lines.extend(["", f"INCIDENTS ({len(incidents)} in period, {len(unresolved)} unresolved)"])
        if not incidents:
            lines.append("- Quiet period: no incidents triggered during checked intervals.")
        else:
            for incident in incidents[:25]:
                lines.append(
                    f"- [{incident['severity'].upper()}] {incident['environment']}/{incident['service']}: "
                    f"{incident['title']} (status={incident['status']}, count={incident['occurrence_count']})"
                )
        lines.extend(["", f"DEPLOYMENTS ({len(deployments)})"])
        if not deployments:
            lines.append("- None observed.")
        else:
            for deployment in deployments[:15]:
                operator = deployment["operator_identity"] or "Unknown operator"
                lines.append(
                    f"- {deployment['environment']}/{deployment['service']}: {deployment['outcome']} "
                    f"(ref={deployment['image_digest'] or deployment['image_tag'] or 'n/a'}, operator={operator} [{deployment['operator_confidence']}])"
                )
        if gaps:
            lines.extend(["", "COLLECTION GAPS"])
            for gap in gaps[:10]:
                lines.append(f"- {gap['source_key']}: {gap['gap_reason']}")
        if ai_notes:
            lines.extend(["", "LOCAL AGENT TRIAGE NOTES"])
            for note in ai_notes[:5]:
                parsed = json.loads(note["result_json"]) if note["result_json"] else {}
                lines.append(
                    f"- {note['incident_title']} ({note['provider']}): confidence={parsed.get('confidence', 'unknown')}, "
                    f"causes={', '.join(parsed.get('possible_causes', []))}"
                )
        return "\n".join(lines) + "\n"
