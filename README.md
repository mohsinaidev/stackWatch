<p align="center">
  <img src="assets/logo.png" alt="stackWatch" width="200" height="200">
</p>

<h1 align="center">stackWatch</h1>

<p align="center">
  Read-only SSH server monitor that sends redacted crash and outage alerts straight to your phone. No SaaS. No remote agents.
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> · <a href="#what-stackwatch-does">How It Works</a> · <a href="#configuration">Configuration</a> · <a href="#architecture">Architecture</a> · <a href="#tls-setup">TLS Setup</a> · <a href="docs/README.md">Docs</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="SECURITY.md">Security</a>
</p>

---

## The Problem

A container crashes, disk fills up, 5xx errors spike, or bots probe `/.env`, and you hear about it 30 to 60 minutes late from a user. For a small server setup, existing options either cost too much or still leave phone alerts to another service:

- **Datadog:** paid per-host and log bills, with an agent installed on every server.
- **Sentry:** no official mobile app; sends app SDK exceptions to email or Slack and does not watch Docker or host health.
- **Grafana OSS + Prometheus:** multi-container stack with host exporters and no standalone phone push without PagerDuty, Slack, or a separate relay like ntfy.
- **Manual SSH:** you only check logs after someone complains.

stackWatch watches your servers over a read-only SSH key (or local Docker) and pushes a redacted alert straight to your phone in under 2 minutes.

## Impact

| Metric | Before | After |
| --- | --- | --- |
| Outage detection | 30 to 60 minutes | Under 2 minutes |
| Server visibility | Manual SSH and raw logs | Read-only SSH or local Docker every 30s |
| Alert delivery | User reports, email, or extra relays | Direct mobile push (FCM) + daily Gmail digest |
| Footprint | Multi-container stack or paid SaaS | One Python process and one SQLite file |

---

## What stackWatch Does

One `flock`-locked worker polls HTTP health, Docker lifecycle events, container logs, and host disk/memory every 30 seconds. When something fails, it strips ANSI codes, scrubs secrets, and sends a push alert straight to your phone through Firebase Cloud Messaging (FCM).

```text
[PRODUCTION · api] critical · availability
Container exited (code 137 / OOMKilled)
Excerpt: OOM killer terminated worker pid 412 (token=[REDACTED])
```

- **7 alert categories:** `availability`, `recovery`, `deployments`, `application_errors`, `suspicious_activity`, `resources`, and `monitor_health`.
- **No alert storms:** groups repeat errors with cooldowns and sends recovery alerts once issues clear.
- **Zero auth tables in SQLite:** login uses `.env` (`scrypt` + signed `HttpOnly` cookies); bump `AUTH_CONFIG_VERSION` to log out every session immediately.
- **Optional extras:** scheduled Gmail daily digest and read-only local AI triage (`agy` or `codex` CLI) that runs after urgent pushes go out.

---

## Read-Only SSH Safety

stackWatch is strictly **read-only outage detection**—it only reads server and container state and never modifies files, configuration, or running containers.

- **Self-hosted:** your SSH key stays on your own machine (`chmod 600`), never sent to a third-party SaaS, backed by under 300 lines of auditable collector code (`src/stackwatch/collectors/ssh.py`).
- **Strict allowlist:** executes only 7 hardcoded read-only templates (`date`, `docker compose ps/logs/images`, `docker events`, `df`/`free`/`docker stats`, and `tail`). No arbitrary shell commands, `docker exec`, restarts, or deletes.
- **Bounded execution:** regex-validated inputs, `shell=False`, `StrictHostKeyChecking=yes`, 15s process-group timeouts, and 256 KiB output caps.
- **Server-side enforcement:** you do not have to trust the tool alone—pin the key in `~/.ssh/authorized_keys` with `restrict`, `from="<MONITOR_IP>"`, and a `command="..."` wrapper so the target server blocks anything outside those read-only checks ([docs/operations.md](docs/operations.md#enforcing-read-only-access-on-the-target-server)).
- **Extensible, read-only only:** you can add as many diagnostic commands as you need in `src/stackwatch/collectors/ssh.py`, provided every new template stays strictly read-only ([docs/development.md](docs/development.md#adding-a-new-collector-template)).

---

## Quick Start

```bash
git clone https://github.com/<your-org>/stackWatch.git
cd stackWatch
make setup                        # installs uv/deps, creates .env and local TLS certs
uv run stackwatch hash-password   # paste ADMIN_PASSWORD_HASH into .env
make validate && make run
```

Open `APP_ORIGIN`, sign in, and tap the bell icon to enroll your phone or browser.

**Prerequisites:** Python 3.12 or 3.13, `uv`, OpenSSH client, and `mkcert` (or OpenSSL). Optional: Node.js 18+ for browser FCM tests and `gitleaks` for secret scans.

---

## Configuration

Copy `.env.example` to `.env` (`chmod 600`) and enable only what you need:

- **Auth:** `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, `SESSION_SECRET`, `AUTH_CONFIG_VERSION`
- **Targets:** `LOCAL_*`, `PRODUCTION_*`, `STAGING_*` (read-only SSH host aliases or local Docker Compose)
- **Notifications:** `FCM_ENABLED` + `FIREBASE_*` for phone push; `EMAIL_ENABLED` + `SMTP_*` for daily digests
- **Local AI triage (off by default):** `LLM_ENABLED=true`, `LLM_PROVIDER=auto` (`agy` or `codex`, no API key required)

Full variable reference and defaults: [docs/configuration.md](docs/configuration.md).

---

## Architecture

```text
flock supervisor (single Gunicorn worker)
  ├── HTTP probes ────────────────► uptime + outage confirmation ──┐
  ├── Read-only SSH / Docker ─────► events, logs, deploys ─────────┼──► RuleEngine ──► redactor ──► SQLite outbox ──► FCM push
  └── Host disk & memory ─────────► resource alerts ───────────────┘                                     └──► daily SMTP digest
```

See [docs/architecture.md](docs/architecture.md) and [docs/adr/README.md](docs/adr/README.md) for the package layout, SQLite schema, and design decisions.

---

## TLS Setup

Web Push and `Secure` cookies require trusted HTTPS.

- **Local desktop:** run `make cert` (`mkcert`).
- **iPhone over LAN:** run `bash scripts/gen_certs.sh ./certs stackwatch.local <LAN_IP>`, open `/setup/certificate` on your iPhone to install and trust `certs/ca.crt`, then add `APP_ORIGIN` to your Home Screen from Safari and tap the bell icon.

Systemd unit, SSH setup, and troubleshooting: [docs/operations.md](docs/operations.md).

---

## Development

```bash
make ci          # format, lint, mypy, pytest + coverage, Node FCM tests, gitleaks
make test        # offline pytest suite + Node FCM tests
make security    # bandit, pip-audit, gitleaks
make build       # build sdist and wheel into dist/
```

Full documentation: [docs/README.md](docs/README.md) · [Changelog](CHANGELOG.md) · [Releasing](docs/releasing.md) · [Verification](VERIFICATION.md) · [Security](SECURITY.md)
