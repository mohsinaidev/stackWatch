# HTTP API and CLI reference

stackWatch has two CLI commands for setup and a small Flask app for sign-in, Root CA download, and push device registration.

## CLI

Run commands as `uv run stackwatch <command>` (`src/stackwatch/cli.py`).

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

## Request handling and security headers

Every request goes through `load_request_context` and `apply_security_headers` in `src/stackwatch/web/app.py`.

- Request bodies are limited to `MAX_CONTENT_LENGTH = 262144` bytes (256 KiB).
- A request whose `Host` is not in `trusted_hosts` gets `400 Bad Request`.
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
- Returns `201 Created` with `{"device": { ... }}` for both a new device and a refresh. A refresh reactivates a revoked device without checking `MAX_DEVICES`.
- Returns `400` with `{"error": "..."}` if the token is not 20 to 4096 characters, or if a new token would exceed `MAX_DEVICES`.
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
