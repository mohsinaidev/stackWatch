# ADR 0004: Data-only FCM payloads, accurate delivery states, and AI triage after push

- Status: Accepted
- Scope: `src/stackwatch/notifications/fcm.py`, `src/stackwatch/web/static/js/fcm.js`, `src/stackwatch/ai/investigator.py`, `src/stackwatch/monitoring/supervisor.py`

## Context

Three problems shaped how alerts are sent:

1. With Web Push, if an FCM message has a `notification` block, the Firebase SDK can display it automatically. A service worker that also calls `showNotification` then shows it twice.
2. A successful FCM HTTP v1 response only means Google accepted the message. Calling that "delivered" would overstate what we know.
3. Running AI triage before sending an alert would hold the alert back by up to the triage timeout (45 seconds by default) per incident, or lose it if triage failed. Passing raw logs to an agent also risks prompt injection and leaking secrets.

## Decision

1. Send data-only FCM payloads (`data` plus `webpush.headers.Urgency`). Both the foreground listener and the background service worker render the notification themselves, using a shared `tag` so it appears once.
2. Record a successful FCM response as `provider_accepted`, never `delivered` or `read`. Mark a device `invalid_token` when FCM returns HTTP 400 or 404 with `UNREGISTERED` or `INVALID_ARGUMENT`.
3. Call `PushDeliveryService.process_pending_outbox()` before `AgenticInvestigator.investigate_incident()` in every cycle.
4. Leave `LLM_ENABLED=false` by default. When it is on, run a local `agy` or `codex` CLI in its sandboxed mode (`codex exec --sandbox read-only`, `agy --sandbox`) with mostly redacted context, a JSON shape check on the answer, per-incident and 24-hour call limits, an estimated token budget, and a fallback when output is invalid or the CLI times out.

## Consequences

- An incident's alert is sent before triage starts. Triage still runs on the supervisor thread, so a slow CLI delays the next cycle.
- `delivery_attempts` records the provider's answer for each device. The outbox row's status is a summary: `provider_accepted` means at least one device accepted, and `skipped_disabled` and `no_authorized_devices` are decided locally.
- `INVALID_ARGUMENT` also covers malformed payloads, so a payload bug could mark healthy devices invalid. Checking the error details before invalidating would be safer.
- A retry re-sends to every subscribed device, so after a partial failure some devices can get the same alert twice.
- Triage failures and spent budgets do not drop or change the incident.
- The answer check is lenient: a missing `confidence` becomes `uncertain`, extra keys are ignored, and long lists are cut. Token counts are estimated (characters divided by 4) after the call. Incident `evidence` is passed as stored, and some of it (such as raw collector errors) is not redacted.
- How read-only the CLI really is depends on the vendor's sandbox. It runs as the service user and may be able to read files that user can read, including `.env` and SSH keys.
- Notifications depend on the registered service worker (`/firebase-messaging-sw.js`) in both the foreground and the background.
