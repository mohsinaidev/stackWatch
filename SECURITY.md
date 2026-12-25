# Security policy

stackWatch is a small single-owner monitor that watches local or remote Docker stacks over read-only SSH and sends redacted crash and outage alerts to registered phones.

## Supported versions

Only the current `main` branch receives security fixes.

| Version | Supported |
| --- | --- |
| Latest (`main`) | Yes |
| Older snapshots | No (upgrade to latest) |

## Reporting a vulnerability

Do not open a public issue for security reports.

Instead, open a private security advisory on GitHub under Security > Advisories > "Report a vulnerability". Include a description of the issue and its impact, steps to reproduce it, and the commit or version you tested.

Target response timeline:

| Step | Target |
| --- | --- |
| Initial acknowledgement | Within 48 hours |
| Severity triage | Within 5 business days |
| Fix or mitigation | Within 30 days (critical), 90 days (others) |

## What stackWatch protects against

- Credentials stay out of SQLite. Single-owner login uses `ADMIN_USERNAME` and a salted `scrypt` `ADMIN_PASSWORD_HASH` from `.env`, with stateless signed cookies. Bumping `AUTH_CONFIG_VERSION` logs out all active sessions at once.
- Session cookies use `HttpOnly`, `SameSite=Lax`, and `Secure` on HTTPS origins. State-changing requests check CSRF tokens, match `Origin` against `APP_ORIGIN`, and validate `Host` against trusted hosts.
- Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, and a restrictive `Content-Security-Policy`.
- Log excerpts, alert bodies, and incident evidence pass through `stackwatch.core.redactor` to strip terminal color codes and scrub secrets before anything is stored or pushed.
- Read-only outage detection only: local Docker and remote SSH collectors run exclusively against a strict allowlist of seven reviewed, read-only command templates that never modify files, data, or container state on target servers, with `StrictHostKeyChecking=yes`, `BatchMode=yes`, safe identifier regexes, 256 KiB output caps, and timeouts with process-group cleanup. Any additional templates added to `src/stackwatch/collectors/ssh.py` must uphold the same strictly read-only contract.
- Availability probes only accept `http` and `https` URLs, and FCM HTTP v1 requests verify `https://fcm.googleapis.com` before sending.
- An OS-level `flock` lockfile (`state/supervisor.lock`) keeps two monitoring loops from overlapping and causing duplicate alert storms.

## Threat model and known limitations

- Browser Web Push and `Secure` cookies need trusted HTTPS. Devices have to trust your local Root CA (or `mkcert` for local desktop use). Keep `certs/ca.key` and `certs/server.key` on the host machine.
- Anyone who reads `.env`, `SESSION_SECRET`, or the Firebase service account JSON gets full monitoring and notification access. Keep all of those out of Git with `chmod 600` permissions.
- Binding to `0.0.0.0` exposes the app on every network interface. Use a firewall or bind to a specific LAN or VPN interface on untrusted networks.
- When `LLM_ENABLED=true`, read-only local CLI agents (`agy` or `codex`) run under strict timeout, token, and daily call caps. Treat their triage notes as hints and verify before taking action.

## Security best practices

### Do

- Keep `.env`, `LOCAL_ACCESS.md`, `LOCAL_SETUP.md`, `certs/`, `credentials/`, and `state/` out of Git (enforced by `.gitignore` and `.gitleaks.toml`).
- Lock down secret files with `chmod 600`.
- Restrict dedicated remote monitoring SSH keys on target servers with `authorized_keys` options (`restrict`, `from="<MONITOR_IP>"`, and a `command="..."` allowlist wrapper) so read-only access is enforced server-side as well.
- Run `make ci` and `make security` (`gitleaks`, `bandit`, and `pip-audit`) before pushing changes.
- Rotate `SESSION_SECRET`, bump `AUTH_CONFIG_VERSION`, and regenerate `ADMIN_PASSWORD_HASH` if credentials leak.

### Don't

- Never commit real API keys, Firebase service account files, SMTP app passwords, TLS private keys, or LAN access credentials.
- Never run the login flow over plain HTTP or expose stackWatch straight to the public internet without TLS and network restrictions.
