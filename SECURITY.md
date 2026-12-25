# Security policy

stackWatch is a single-owner monitor. It runs read-only commands against local or remote Docker hosts and sends redacted crash and outage alerts to registered devices.

## Supported versions

Security fixes go into `main` and ship in the next tagged release. Older releases are not patched; upgrade to the latest one.

| Version | Supported |
| --- | --- |
| Latest tagged release and `main` | Yes |
| Older releases | No |

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private reporting instead (Security > Advisories > "Report a vulnerability") and include what you found, how to reproduce it, and the commit or version you tested.

The project has a single maintainer, so response times are best effort. Reports are acknowledged as soon as possible, and confirmed critical issues are fixed before other work.

## What the code does to protect you

- Login credentials are not stored in SQLite. The owner account is `ADMIN_USERNAME` plus a salted `scrypt` `ADMIN_PASSWORD_HASH` from `.env`, and sessions are stateless HMAC-signed cookies. Changing `AUTH_CONFIG_VERSION` and restarting invalidates every existing session.
- The session cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` on HTTPS origins. Authenticated state-changing endpoints require a CSRF token. The `Host` header must be a trusted host, and when an `Origin` header is present it must use the scheme of `APP_ORIGIN` and a trusted hostname.
- Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, and a restrictive `Content-Security-Policy`.
- Log excerpts, incident titles, and push bodies go through `stackwatch.core.redactor`, which strips terminal control codes and replaces common secret patterns. This is pattern matching, so treat it as a safety net. Some structured evidence fields (for example raw collector error text on `monitor_health` incidents) are stored without redaction.
- Collectors can only run seven read-only command templates. Identifiers are checked against allowlist regexes and shell-quoted, SSH runs with `StrictHostKeyChecking=yes` and `BatchMode=yes`, and every command has a timeout with process-group cleanup and an output cap (256 KiB stdout and 32 KiB stderr by default). New templates in `src/stackwatch/collectors/ssh.py` must stay read-only.
- Availability probes accept only `http` and `https` URLs, and the FCM sender only posts to `https://fcm.googleapis.com`.
- An `flock` lock on `state/supervisor.lock` stops two supervisors that share a state directory from polling at the same time.

## Threat model and known limitations

- The monitoring account needs Docker access on each target, and Docker access is root-equivalent. The commands stackWatch sends are read-only, but the key itself is powerful. Restrict it on the server side with `authorized_keys` options and a forced-command wrapper (see [docs/operations.md](docs/operations.md#enforcing-read-only-access-on-the-target-server)), or route Docker reads through a read-only socket proxy.
- Anyone who can read `.env`, `SESSION_SECRET`, the SSH key, or the Firebase service account JSON gets full control of monitoring and notifications. Keep these out of Git and `chmod 600` them.
- Logout clears the cookie in that browser only. A copied cookie stays valid until it expires (`SESSION_TTL_SECONDS`, 12 hours by default) or until you change `AUTH_CONFIG_VERSION` and restart.
- Login throttling and the test-push rate limit are kept in memory, reset on restart, and key on `request.remote_addr`. Behind a reverse proxy, every client shares the proxy's address.
- `TRUSTED_HOSTS=*` turns off the Host check and reduces the Origin check to a scheme comparison. Prefer listing hostnames and IPs.
- Web Push and `Secure` cookies need trusted HTTPS, so devices must trust your local Root CA (or `mkcert` on a desktop). Keep `certs/ca.key` and `certs/server.key` on the host.
- Binding to `0.0.0.0` listens on every interface. On untrusted networks, use a firewall or bind to a specific LAN or VPN interface.
- The SQLite file is created `0600`, but its `-wal` and `-shm` files follow the process umask. The sample systemd unit sets `UMask=0077`; do the same if you run it another way.
- With `LLM_ENABLED=true`, a local `agy` or `codex` CLI runs on the monitor host with a timeout and call limits. Read-only behaviour depends on that CLI's own sandbox, and the CLI can see files the service user can read. Treat its notes as hints.

## Practices for operators and contributors

- Keep `.env`, `LOCAL_ACCESS.md`, `LOCAL_SETUP.md`, `certs/`, `credentials/`, and `state/` out of Git. `.gitignore` covers them. `.gitleaks.toml` allowlists these paths, so gitleaks will not flag secrets in them if they are force-added.
- Use a dedicated SSH key for monitoring and restrict it with `restrict`, `from="<MONITOR_IP>"`, and a `command="..."` wrapper.
- Run `make ci` and `make security` before pushing. Note that `make security` runs Bandit at medium severity while CI runs it at high severity.
- If credentials leak, rotate `SESSION_SECRET`, change `AUTH_CONFIG_VERSION`, generate a new `ADMIN_PASSWORD_HASH`, and restart.
- Never commit API keys, Firebase service account files, SMTP app passwords, TLS private keys, or LAN access notes.
- Do not run the login flow over plain HTTP or expose stackWatch directly to the internet.
