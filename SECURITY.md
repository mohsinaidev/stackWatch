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

- **Local-first, one-way alert architecture:** stackWatch runs on a private host with no inbound internet exposure, no remote agents, and no HTTP API endpoints that execute SSH or Docker commands. Push notifications travel strictly outbound (`stackWatch -> https://fcm.googleapis.com -> device`) and are read-only—devices cannot send commands back through Firebase or trigger actions on monitored servers.
- Login credentials are not stored in SQLite. The owner account is `ADMIN_USERNAME` plus a salted `scrypt` `ADMIN_PASSWORD_HASH` from `.env`, and sessions are stateless HMAC-signed cookies. Changing `AUTH_CONFIG_VERSION` and restarting invalidates every existing session.
- With `ENROLLMENT_AUTO_CLOSE=true`, a persistent SQLite generation also revokes old cookies on closure/reopening. At the device limit (default one), enrollment closes, non-loopback HTTP is denied and native Gunicorn rebinds to laptop loopback. This keeps Wi-Fi and outbound FCM active. See [operations](docs/operations.md#one-device-enrollment-then-laptop-only-access-native-gunicorn): exposed local proxies/tunnels bypass the peer check, and container publishing needs host-side restrictions.
- The session cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` on HTTPS origins. Authenticated state-changing endpoints require a CSRF token. The `Host` header must be a trusted host, and when an `Origin` header is present it must use the scheme of `APP_ORIGIN` and a trusted hostname.
- Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, and a restrictive `Content-Security-Policy`.
- Log excerpts, incident titles, and push bodies go through `src.core.redactor`, which strips terminal control codes and replaces common secret patterns. This is pattern matching, so treat it as a safety net. Some structured evidence fields (for example raw collector error text on `monitor_health` incidents) are stored without redaction.
- Collectors can only run eight read-only command templates, including an optional pinned journal reader. Identifiers are checked against allowlist regexes and shell-quoted, SSH runs with `StrictHostKeyChecking=yes` and `BatchMode=yes`, and every command has a timeout with process-group cleanup and an output cap (256 KiB stdout and 32 KiB stderr by default). New templates in `src/collectors/ssh.py` must stay read-only.
- Availability probes accept only `http` and `https` URLs, and the FCM sender only posts to `https://fcm.googleapis.com`.
- An `flock` lock on `state/supervisor.lock` stops two supervisors that share a state directory from polling at the same time.

## Threat model and known limitations

- The monitoring account needs Docker access on each target, and Docker access is root-equivalent. The commands stackWatch sends are read-only, but the key itself is powerful. Restrict it on the server side with `authorized_keys` options and a forced-command wrapper (see [docs/operations.md](docs/operations.md#enforcing-read-only-access-on-the-target-server)), or route Docker reads through a read-only socket proxy.
- Before enabling a remote target, follow the [server-enforced read-only SSH requirement](docs/ssh-read-only.md). A local-only dashboard cannot make an administrative key safe. The wrapper is not shipped or installed by this repository; remote installation and verification are manual-only.
- Anyone who can read `.env`, `SESSION_SECRET`, the SSH key, or the Firebase service account JSON gets full control of monitoring and notifications. Keep these out of Git and `chmod 600` them.
- Logout clears the cookie in that browser only. A copied cookie stays valid until it expires (`SESSION_TTL_SECONDS`, 12 hours by default) or until you change `AUTH_CONFIG_VERSION` and restart.
- Login throttling and the test-push rate limit are kept in memory, reset on restart, and key on `request.remote_addr`. Behind a reverse proxy, every client shares the proxy's address.
- `TRUSTED_HOSTS=*` turns off the Host check and reduces the Origin check to a scheme comparison. Prefer listing hostnames and IPs.
- Web Push and `Secure` cookies need trusted HTTPS, so devices must trust your local Root CA (or `mkcert` on a desktop). Keep `certs/ca.key` and `certs/server.key` on the host, and move `certs/ca.key` out of the runtime `./certs` mount once server certificates are signed so the container never sees the Root CA private key.
- In the supplied container configuration, `STACKWATCH_SSH_KEY_FILE` selects one read-only key-file mount. No SSH directory, personal SSH config, other keys or agent socket is mounted. When unset, the mount is `/dev/null`, exposing no SSH credentials. Startup copies only that key with `0600` permissions; SSH ignores user/system config and agents, using explicit connection data and a verified public host-key pin. See [SSH isolation](docs/ssh-isolation.md), including the required container recreation for upgrades. The boundary is the application container: the host OS, Docker daemon and Colima VM remain trusted. Extra/custom mounts can weaken it. Native execution retains the service account's filesystem permissions and has no equivalent container filesystem isolation.
- Binding to `0.0.0.0` listens on every interface. On untrusted networks, use a firewall or bind to a specific LAN or VPN interface (or `127.0.0.1` once devices are enrolled, since FCM pushes are outbound only).
- The SQLite file is created `0600`, but its `-wal` and `-shm` files follow the process umask. The sample systemd unit sets `UMask=0077`; do the same if you run it another way.
- With `LLM_ENABLED=true`, a local `agy` or `codex` CLI runs on the monitor host with a timeout and call limits. Read-only behaviour depends on that CLI's own sandbox, and the CLI can see files the service user can read. Because monitored server logs can contain attacker-controlled input (indirect prompt injection), keep `LLM_ENABLED=false` when watching internet-facing servers. Treat its notes as hints.

## Practices for operators and contributors

- Keep `.env`, `LOCAL_ACCESS.md`, `LOCAL_SETUP.md`, `certs/`, `credentials/`, and `state/` out of Git. `.gitignore` covers them. `.gitleaks.toml` allowlists these paths, so gitleaks will not flag secrets in them if they are force-added.
- Use a dedicated SSH key for monitoring and restrict it with `restrict`, `from="<MONITOR_IP>"`, and a `command="..."` wrapper.
- Run `make ci` and `make security` before pushing. Note that `make security` runs Bandit at medium severity while CI runs it at high severity.
- If credentials leak, rotate `SESSION_SECRET`, change `AUTH_CONFIG_VERSION`, generate a new `ADMIN_PASSWORD_HASH`, and restart.
- Never commit API keys, Firebase service account files, SMTP app passwords, TLS private keys, or LAN access notes.
- Do not run the login flow over plain HTTP or expose stackWatch directly to the internet.

## Optional host event recorder

Durable history requires a separately installed recorder on the monitored host.
It writes its own private journal, reads one project’s Docker events through an
approved local Unix socket, and exposes no network listener. The laptop can call
only its pinned `read` operation through the server’s forced-command wrapper.
Do not allow `capture` through the monitoring identity or grant it journal writes.
The journal omits arbitrary labels, image references and Docker exec arguments.
Review the helper, service account, socket permissions, retention and wrapper
before manual activation; see [the runbook](docs/event-history.md). Stage and
production installation, access and verification remain manual-only.
