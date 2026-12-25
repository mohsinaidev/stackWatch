# HTTP API and CLI reference

stackWatch has two local CLI commands for setup and validation, plus a small Flask web app for sign-in, Root CA download, and push device registration.

## CLI commands

Entrypoint: `uv run stackwatch <command>` (`src/stackwatch/cli.py`).

### `hash-password`

Prompts interactively without echoing characters, requires at least 8 characters, generates a salted `scrypt` digest (`N=16384`, `r=8`, `p=1`, `dklen=32`, 16-byte random salt), and prints a line you can paste straight into `.env`:

```bash
uv run stackwatch hash-password
# Output format:
# ADMIN_PASSWORD_HASH='scrypt$16384$8$1$<salt_b64>$<derived_key_b64>'
```

Exit codes: `0` on success, `1` if the passwords do not match or fail validation.

### `validate-config`

Loads settings and runs fail-closed validation with zero network calls:

```bash
uv run stackwatch validate-config --env-file .env --require-tls
```

| Flag | Default | Description |
| --- | --- | --- |
| `--env-file` | `.env` | Path to the `.env` file loaded underneath process environment variables |
| `--require-tls` | `false` | Requires `TLS_CERT_FILE` and `TLS_KEY_FILE` to exist on disk |

Exit codes: `0` when valid (warnings still print to stdout), `2` when one or more errors print to stderr.

## HTTP security contract

Every HTTP request passes through `load_request_context` and `apply_security_headers` in `src/stackwatch/web/app.py`:

- Request bodies cap at `MAX_CONTENT_LENGTH = 262144` bytes (256 KiB).
- Requests whose normalized `Host` header is outside `trusted_hosts` get `400 Bad Request`.
- Non-`GET`/`HEAD`/`OPTIONS` requests with an `Origin` header must match the scheme of `APP_ORIGIN` and a trusted host. `Origin: null` and mismatched origins get `403 Forbidden`.
- The session cookie (`sw_session`) sets `HttpOnly`, `SameSite=Lax`, and `Secure` when `APP_ORIGIN` uses `https://`. It is signed with HMAC-SHA256 using `SESSION_SECRET` and checked against `AUTH_CONFIG_VERSION`.
- Logged-in state-changing requests need the session's `csrf_token` in the `X-CSRF-Token` header, `csrf_token` form field, or `csrf_token` JSON body field. Missing or invalid tokens return `403` with `{"error": "invalid_csrf_token"}`.
- Login throttling locks out a client IP (`request.remote_addr`) temporarily after 5 failed attempts within 300 seconds.
- Every response sets these security headers:
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: same-origin`
  - `Content-Security-Policy`: `default-src 'self'`, scripts limited to `'self'` and `https://www.gstatic.com`, styles limited to `'self'` and `'unsafe-inline'`, connections limited to `'self'`, `https://fcmregistrations.googleapis.com`, and `https://firebaseinstallations.googleapis.com`, images limited to `'self'` and `data:`, and `frame-ancestors 'none'`.

## Routes

### Public routes

| Method | Path | Purpose | Status codes |
| --- | --- | --- | --- |
| `GET` | `/healthz` | Liveness check returning `{"status": "ok"}` | `200` |
| `GET` | `/manifest.webmanifest` | Standalone PWA web manifest (`application/manifest+json`) | `200` |
| `GET` | `/firebase-messaging-sw.js` | Service worker rendered with public-only Firebase web config (`Service-Worker-Allowed: /`, `Cache-Control: no-store`) | `200` |
| `GET` | `/setup/certificate` | Browser instructions for installing the local Root CA on iPhone | `200` |
| `GET` | `/setup/certificate/ca.crt` | Downloads `PUBLIC_CA_CERT_FILE` as `stackwatch-root-ca.crt` (only `.crt`/`.cer`/`.pem`, refuses any file containing `PRIVATE KEY`) | `200`, `403`, `404` |
| `GET`, `POST` | `/login` | Sign-in form (`username`, `password`); sets `sw_session` cookie and redirects to `/` on success | `200`, `302` |

### Authenticated web routes

| Method | Path | Auth / CSRF | Purpose |
| --- | --- | --- | --- |
| `GET` | `/` | Session cookie (redirects to `/login`) | Home screen with the notification opt-in bell and CSRF token |
| `POST` | `/logout` | Session cookie + CSRF | Clears `sw_session` cookie and redirects to `/login` |

### Authenticated device subscription API

Unauthenticated API calls return `401` with `{"error": "authentication_required"}`. Raw FCM tokens never come back in API responses; the API only returns a 12-character SHA-256 `token_fingerprint`.

#### `GET /api/devices`

Returns active and non-revoked devices, newest first.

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

Registers a new device or refreshes an existing one matching the same SHA-256 token hash. Requires `X-CSRF-Token` or `csrf_token` in the JSON body.

Request body:

```json
{
  "fcm_token": "<device-registration-token-20-to-4096-chars>",
  "label": "My iPhone",
  "platform": "ios-pwa",
  "environments": ["production", "staging"],
  "categories": ["availability", "recovery", "resources"]
}
```

- `label` defaults to `"My Phone"` and `platform` defaults to `"web"`.
- `environments` defaults to enabled environment names (or all three if none are enabled). Allowed values: `local`, `production`, `staging`.
- `categories` defaults to all seven notification categories.
- Returns `201 Created` with `{"device": { ... }}`.
- Returns `400 Bad Request` with `{"error": "..."}` if the token length is outside `20..4096` characters or `MAX_DEVICES` is reached.
- Returns `403 Forbidden` with `{"error": "invalid_csrf_token"}` on CSRF failure.

#### `DELETE /api/devices/<device_id>`

Marks the device `status = 'revoked'` with a UTC `revoked_at` timestamp so it stops receiving pushes. Requires a CSRF token.

- `200 OK`: `{"revoked": true, "device_id": 1}`
- `404 Not Found`: `{"error": "not_found"}`

#### `POST /api/devices/<device_id>/test`

Sends one test push to an active device over FCM HTTP v1. Requires a CSRF token and allows at most 3 calls per 60 seconds per `device_id`.

- `200 OK` (provider accepted):
  ```json
  {
    "ok": true,
    "status": "provider_accepted",
    "provider_message_id": "projects/<project-id>/messages/<message-id>",
    "error_detail": null
  }
  ```
- `400 Bad Request`: `{"ok": false, "status": "device_not_active" | "fcm_unconfigured" | "failed", ...}`
- `429 Too Many Requests`: `{"error": "rate_limited"}`
