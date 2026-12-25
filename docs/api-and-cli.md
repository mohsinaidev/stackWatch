# HTTP API and CLI reference

stackWatch has local setup and enrollment CLI commands and a small Flask app for sign-in, Root CA download, and push device registration.

## CLI

Run commands as `uv run stackwatch <command>` (`src/cli.py`).

### `hash-password`

Prompts for a password without echoing it, requires at least 8 characters, and prints a salted `scrypt` hash (`N=16384`, `r=8`, `p=1`, `dklen=32`, 16-byte random salt) as a line you can paste into `.env`:

```bash
uv run stackwatch hash-password
# Output format:
# ADMIN_PASSWORD_HASH='scrypt$16384$8$1$<salt_b64>$<derived_key_b64>'
```

Exits `0` on success and `1` if the two entries differ or the password is too short. Ctrl-C exits with `130`.

### `validate-config`

Loads settings and runs the same validation as startup, without network calls. It does create `STATE_DIRECTORY` if missing, writes and removes a temporary probe file there, and looks up the `agy`/`codex` binaries on `PATH` when AI triage is on.

```bash
uv run stackwatch validate-config --env-file .env --require-tls
```

| Flag | Default | Description |
| --- | --- | --- |
| `--env-file` | `.env` | `.env` file to load. Process environment variables still take precedence |
| `--require-tls` | off | Requires `TLS_CERT_FILE` and `TLS_KEY_FILE` to exist. Validation already requires them because `APP_ORIGIN` must be HTTPS, so this flag is a belt-and-braces check |

Exits `0` when valid (warnings go to stdout) and `2` when there are errors (printed to stderr).

### `enrollment status|open|close`

```bash
uv run stackwatch enrollment status --env-file .env
uv run stackwatch enrollment close --env-file .env
uv run stackwatch enrollment open --env-file .env
```

Requires `ENROLLMENT_AUTO_CLOSE=true`. Reads/updates local SQLite without contacting
a monitored server; creates the database/schema if missing. Opening requires a free
active-device slot. Both mutations invalidate older login cookies; native Gunicorn
applies the listener change. Exits `0` on success, `2` if disabled or opening is refused.
See the [enrollment runbook](operations.md#one-device-enrollment-then-laptop-only-access-native-gunicorn).

## Request handling and security headers

Every request goes through `load_request_context` and `apply_security_headers` in `src/web/app.py`.

- Request bodies are limited to `MAX_CONTENT_LENGTH = 262144` bytes (256 KiB).
- A request whose `Host` is not in `trusted_hosts` gets `400 Bad Request`.
- Closed automatic enrollment returns `403` for every actual non-loopback peer. Forwarded address headers are ignored. Do not expose a local reverse proxy/tunnel for this mode.
- For methods other than `GET`, `HEAD`, and `OPTIONS`, an `Origin` header, when present, must use the scheme of `APP_ORIGIN` and a trusted hostname (the port is not compared). `Origin: null` and other origins get `403 Forbidden`. Requests without an `Origin` header are not checked here and rely on the CSRF token.
- The `sw_session` cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` when `APP_ORIGIN` is HTTPS. It is signed with HMAC-SHA256 using `SESSION_SECRET` and must carry the current `AUTH_CONFIG_VERSION`.
- Authenticated state-changing requests need the session's CSRF token. `/logout`, `DELETE /api/devices/<id>`, and the test endpoint accept it as the `X-CSRF-Token` header, a `csrf_token` form field, or a `csrf_token` JSON field; `POST /api/devices` accepts the header or the JSON field. A missing or wrong token returns `403` with `{"error": "invalid_csrf_token"}`. `POST /login` has no CSRF token.
- After 5 failed logins within 300 seconds from one `request.remote_addr`, that address is locked out for a while. The counters are in process memory and reset on restart; behind a reverse proxy, all clients share the proxy's address.
- Every response sets:
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: same-origin`
  - `Content-Security-Policy` with `default-src 'self'`; scripts from `'self'` and `https://www.gstatic.com`; styles from `'self'` and `'unsafe-inline'`; connections to `'self'`, `https://fcmregistrations.googleapis.com`, and `https://firebaseinstallations.googleapis.com`; images from `'self'` and `data:`; and `frame-ancestors 'none'`.

## Routes

### Daily email delivery evidence

The authenticated `POST /api/v1/notifications/reports/<id>/deliver` uses the
session and CSRF protections above. A complete SMTP acceptance returns HTTP 200:

```json
{
  "ok": true,
  "status": "smtp_accepted",
  "message_id": "<unique-reference@stackwatch.invalid>",
  "smtp_code": 250,
  "accepted_recipients": 1,
  "refused_recipients": 0,
  "inbox_delivery": "unconfirmed"
}
```

`smtp_code: 250` is the final SMTP DATA reply, after transmitting the message.
HTTP 200 is stackWatch's API result; neither code proves inbox placement or reading.
A partial recipient refusal returns HTTP 400 with `smtp_partially_accepted` and
both recipient counts. Some recipients already have an accepted submission:
resending the whole report can duplicate their email. Rejection returns HTTP 400
with `delivery_failed`. A connection loss during DATA returns HTTP 400 with
`delivery_unknown`; check the provider using the Message-ID before retrying.
The ordinary successful QUIT reply (221) is not a delivery acknowledgment.

`GET /api/v1/notifications/reports/<id>` returns `inbox_delivery: unconfirmed`
and the latest 20 `delivery_attempts`, newest first. Each attempt includes its
Message-ID, start/completion times, outcome, SMTP code, counts, and redacted
error detail. A persisted `submission_pending` without completion after a monitor
crash also requires a provider check before resending. The list endpoint includes
the report status and `inbox_delivery`; use the detail endpoint for attempt evidence.

New installations and existing SQLite databases receive the additional nullable
attempt columns on startup. Older attempts and legacy injected test senders have
null codes/counts; no SMTP reply is invented for them. Existing `smtp_accepted`
history retains its original meaning. `skipped_disabled` is not an email submission.

SMTP acceptance alone cannot update `inbox_delivery` to confirmed. See the
[email verification procedure](operations.md#verifying-email-submission-and-receipt).

### Public

| Method | Path | Purpose | Status codes |
| --- | --- | --- | --- |
| `GET` | `/healthz` | Liveness check, returns `{"status": "ok"}` | `200` |
| `GET` | `/manifest.webmanifest` | PWA manifest (`application/manifest+json`) | `200` |
| `GET` | `/firebase-messaging-sw.js` | Service worker with the public Firebase web config (`Service-Worker-Allowed: /`, `Cache-Control: no-store`) | `200` |
| `GET` | `/setup/certificate` | Instructions for installing the local Root CA on iPhone | `200` |
| `GET` | `/setup/certificate/ca.crt` | Serves `PUBLIC_CA_CERT_FILE` as `stackwatch-root-ca.crt` (`.crt`/`.cer`/`.pem` only; refuses files containing `PRIVATE KEY`) | `200`, `403`, `404` |
| `GET`, `POST` | `/login` | Sign-in form (`username`, `password`). Sets `sw_session` and redirects to `/` on success | `200`, `302` |

### Signed in

| Method | Path | Auth / CSRF | Purpose |
| --- | --- | --- | --- |
| `GET` | `/` | Session (otherwise redirect to `/login`) | Home page with the notification bell and CSRF token |
| `POST` | `/logout` | Session + CSRF | Deletes the `sw_session` cookie in this browser and redirects to `/login`. Sessions are stateless, so a copied cookie stays valid until it expires or `AUTH_CONFIG_VERSION` changes |

### Device API

Unauthenticated calls get `401` with `{"error": "authentication_required"}`. Responses never include the raw FCM token, only a 12-character SHA-256 `token_fingerprint`.

#### `GET /api/devices`

Returns every device that has not been revoked, newest first. That includes devices with status `invalid_token` and devices whose subscription has expired.

```json
{
  "devices": [
    {
      "id": 1,
      "label": "My iPhone",
      "platform": "ios-pwa",
      "token_fingerprint": "<12-char-sha256-prefix>",
      "environments": ["local", "production"],
      "categories": [
        "application_errors",
        "availability",
        "deployments",
        "monitor_health",
        "recovery",
        "resources",
        "suspicious_activity"
      ],
      "status": "active",
      "created_at": "2026-12-25T10:00:00Z",
      "last_seen_at": "2026-12-25T10:00:00Z",
      "subscription_expires_at": null,
      "revoked_at": null
    }
  ]
}
```

#### `POST /api/devices`

Registers a device, or refreshes the existing one with the same token hash. Needs the CSRF token in `X-CSRF-Token` or in the JSON body.

```json
{
  "fcm_token": "<device-registration-token-20-to-4096-chars>",
  "label": "My iPhone",
  "platform": "ios-pwa",
  "environments": ["production", "staging"],
  "categories": ["availability", "recovery", "resources"]
}
```

- `label` defaults to `"My Phone"` and `platform` to `"web"`.
- `environments` defaults to the enabled environments (all three if none are enabled). Valid values are `local`, `production`, and `staging`. Unknown values are dropped; if none are left, all three are used.
- `categories` defaults to all seven. Unknown values are dropped; if none are left, all seven are used.
- Returns `201 Created` with `{"device": { ... }}` for both a new device and a refresh. New registrations and reactivations enforce `MAX_DEVICES` (default `1`); an active-token refresh uses its existing slot.
- With `ENROLLMENT_AUTO_CLOSE=true`, successful registration also returns `"enrollment_closed": true` when full, clears the browser cookie and invalidates older sessions. Registration and closure share one transaction. Disabled FCM returns `400` with `{"error":"fcm_disabled"}`. Saving a token is not proof of delivery. Closed enrollment denies LAN requests; fresh authenticated loopback management can still refresh a device subject to the cap.
- Returns `400` with `{"error": "..."}` if the token is not 20 to 4096 characters, or if a new or reactivated token would exceed `MAX_DEVICES`.
- Returns `403` with `{"error": "invalid_csrf_token"}` on a CSRF failure.

#### `DELETE /api/devices/<device_id>`

Sets `status = 'revoked'` and a UTC `revoked_at`, so the device gets no more pushes. Needs a CSRF token.

- `200 OK`: `{"revoked": true, "device_id": 1}`. Revoking an already revoked device also returns `200` and updates `revoked_at`.
- `404 Not Found`: `{"error": "not_found"}` when the ID does not exist.

#### `POST /api/devices/<device_id>/test`

Sends one test push over FCM HTTP v1. Needs a CSRF token. Each `device_id` is limited to 3 calls per 60 seconds; the counter is in memory and is checked before the device is looked up. Expired subscriptions are not checked here, so they still receive the test.

- `200 OK` when FCM accepts the message:
  ```json
  {
    "ok": true,
    "status": "provider_accepted",
    "provider_message_id": "projects/<project-id>/messages/<message-id>",
    "error_detail": null
  }
  ```
- `400 Bad Request`: `{"ok": false, "status": "device_not_active" | "fcm_unconfigured" | "failed", ...}`. An unknown ID also returns `device_not_active`. `error_detail` can contain raw exception text, for example from an OAuth error.
- `429 Too Many Requests`: `{"error": "rate_limited"}`

### Archive review API

All endpoints require an authenticated owner session; `POST` endpoints also require a valid CSRF token (`X-CSRF-Token` header or `csrf_token` field). Push notification delivery never authorizes deletion.

| Method | Path | Auth / CSRF | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/monitoring/archives` | Session | Lists permanent archive batches (supports `environment`, `review_status`, `pending_only=true`, `limit`) alongside current `storage` metrics (`state_bytes`, `max_state_bytes`, `storage_pressure`, `pending_confirmation_count`) |
| `GET` | `/api/v1/monitoring/archives/<batch_id>` | Session | Returns one archive batch with its deterministic facts, redacted examples, AI review (if any), and raw deletion state |
| `POST` | `/api/v1/monitoring/archives/<batch_id>/retry-ai` | Session + CSRF | Retries tool-free AI review through the configured `codex` / `antigravity` fallback chain; deletes the batch's raw rows if review succeeds |
| `POST` | `/api/v1/monitoring/archives/<batch_id>/confirm-delete` | Session + CSRF | Explicitly approves deleting that batch's raw rows without AI analysis, setting `review_status = "approved_without_ai"` while keeping the deterministic archive permanently |
