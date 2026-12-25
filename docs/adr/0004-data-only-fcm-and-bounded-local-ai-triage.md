# ADR 0004: Data-only FCM payloads, honest delivery states, and post-push AI triage

- Status: Accepted
- Scope: `src/stackwatch/notifications/fcm.py`, `src/stackwatch/web/static/js/fcm.js`, `src/stackwatch/ai/investigator.py`, `src/stackwatch/monitoring/supervisor.py`

## Context

Small alerting tools often run into three avoidable bugs:

1. Sending both `notification` and `data` blocks in Web Push FCM payloads causes browsers and service workers to pop up duplicate notifications.
2. Marking a push as "delivered" is misleading because FCM HTTP v1 only confirms Google accepted the message into its queue.
3. Running AI triage before sending an alert adds 10 to 45 seconds of delay (or outright failures) right when a server crashes, and handing raw logs to an unconstrained agent risks prompt injection or leaking secrets.

## Decision

1. Send data-only FCM payloads (`data` + `webpush.headers.Urgency`) so the foreground listener and background service worker render one notification with a shared `tag`.
2. Record successful FCM HTTP v1 responses as `provider_accepted` (never `delivered` or `read`), and mark devices `invalid_token` on permanent `UNREGISTERED` or `INVALID_ARGUMENT` errors.
3. Run `PushDeliveryService.process_pending_outbox()` before `AgenticInvestigator.investigate_incident()` on every supervisor cycle.
4. Keep `LLM_ENABLED=false` by default. When turned on, run local `agy` or `codex` CLIs in read-only sandboxed mode with pre-redacted context, strict JSON schema checks, per-incident and 24-hour call budgets, token caps, and a safe fallback on bad or timed-out output.

## Consequences

- Crash and outage notifications reach FCM without waiting for optional AI triage.
- Audit records in `outbox_notifications` and `delivery_attempts` match exactly what the push provider confirmed.
- AI failures or exhausted budgets never drop or corrupt an incident record.
- Foreground and background clients both depend on the registered service worker (`/firebase-messaging-sw.js`) to display notifications consistently.
