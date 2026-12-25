<p align="center">
  <img src="assets/logo.png" alt="stackWatch" width="200" height="200">
</p>

<h1 align="center">stackWatch</h1>

<p align="center">
  A small self-hosted monitor that runs read-only commands over SSH (or against local Docker) and pushes redacted crash and outage alerts to your phone.
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> · <a href="#what-it-does">What it does</a> · <a href="#configuration">Configuration</a> · <a href="#architecture">Architecture</a> · <a href="#tls-setup">TLS Setup</a> · <a href="#known-limitations">Limitations</a> · <a href="docs/README.md">Docs</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="SECURITY.md">Security</a>
</p>

---

## Why this exists

On a couple of small servers running Docker Compose, a dead container or a full disk often goes unnoticed until a user reports it. Datadog, Sentry, and Grafana with Prometheus and Alertmanager all solve this well, but for a handful of hosts they bring a per-host bill, an agent on every server, or a monitoring stack that needs its own upkeep, and phone push usually goes through one more service.

stackWatch is a much smaller answer to that one problem. It runs on one machine you control, connects to each server with a dedicated SSH key, runs a fixed set of read-only commands, and sends a push notification through Firebase Cloud Messaging (FCM) when something breaks. There is nothing to install on the servers being watched.

## What it does

A single supervisor thread runs a collection cycle, then waits 30 seconds by default before the next one. Each cycle:

- probes each environment's HTTP health URL,
- reads Docker container events and recent Compose logs over SSH,
- reads host disk and memory usage,
- turns what it found into grouped incidents, and
- queues a push for new or escalated incidents in a SQLite outbox, then sends it.

Log excerpts have ANSI codes stripped and common secret patterns scrubbed before they are stored or pushed. A notification looks like this:

```text
[PRODUCTION · api] critical · availability
Container exited (code 137 / OOMKilled)
Excerpt: OOM killer terminated worker pid 412 (token=[REDACTED])
```

With the default settings (a 30 s wait between cycles and two failed probes to confirm an HTTP outage), an outage usually reaches the phone within one to two minutes. The exact time depends on how many services you collect from and how long each SSH call takes.

Other details:

- Devices subscribe to any of seven notification categories: `availability`, `recovery`, `deployments`, `application_errors`, `suspicious_activity`, `resources`, and `monitor_health`.
- Repeat errors are grouped into one incident with a cooldown, and a `recovery` push goes out when an auto-resolvable incident clears.
- Login uses one owner account defined in `.env` (`scrypt` hash plus an HMAC-signed `HttpOnly` cookie). SQLite has no user or session tables. Changing `AUTH_CONFIG_VERSION` and restarting invalidates every session.
- Two optional features are off by default: a daily email digest over SMTP, and local AI triage through the `agy` or `codex` CLI. Triage runs after the cycle's pushes have been sent.

## How the SSH access is limited

stackWatch only reads state. It does not change files, configuration, or containers on the servers it watches.

- Your SSH key stays on the monitor host (`chmod 600`). No third-party monitoring service is involved; the only outside services are FCM for push and your SMTP provider if you turn on email.
- The command builder in `src/collectors/ssh.py` (about 300 lines) knows seven read-only templates: `date`, `docker compose ps/logs/images`, `docker events`, `df`/`free`/`docker stats`, and `tail`. It has no template for `docker exec`, restarts, or deletes. The monitoring loop currently uses three of them (events, logs, host resources).
- Host aliases, paths, and service names are checked against allowlist regexes and passed through `shlex.quote`. SSH runs with `BatchMode=yes` and `StrictHostKeyChecking=yes`. Each command has a timeout (15 s by default) with process-group cleanup and a stdout cap (256 KiB by default).
- The client-side allowlist is not the only control you should rely on. Docker access is effectively root on the target host, so pin the key in `~/.ssh/authorized_keys` with `restrict`, `from="<MONITOR_IP>"`, and a `command="..."` wrapper that only allows these commands. See [docs/operations.md](docs/operations.md#enforcing-read-only-access-on-the-target-server).
- New templates can be added in `ssh.py` as long as they stay read-only. See [docs/development.md](docs/development.md#adding-a-new-collector-template).

## Quick start

```bash
git clone https://github.com/<your-org>/stackWatch.git
cd stackWatch
make setup                        # installs uv/deps, creates .env + TLS certs, provisions Colima (1 GiB VM / 256m container cap)
make create-superuser             # sets ADMIN_PASSWORD_HASH in .env
make colima-up                    # starts stackWatch inside Colima (or `make validate && make run` natively)
```

If `.env` already has a configured `ADMIN_PASSWORD_HASH`, running `make setup` starts the RAM-bounded Colima server directly. Set `COLIMA_ENABLED=false` to run natively without Colima (for example, on a Linux VPS under `systemd`).

Open `APP_ORIGIN`, sign in, and tap the bell icon to enroll your phone or browser.

### Monitoring any remote server over SSH independently

Nothing needs to be installed on the servers you watch:

1. Put a dedicated SSH key and host alias (for example `Host prod-app`) in `~/.ssh/config` and add the server's host key to `~/.ssh/known_hosts`.
2. In `.env`, set `PRODUCTION_ENABLED=true`, `PRODUCTION_SSH_HOST_ALIAS=prod-app`, `PRODUCTION_COMPOSE_DIRECTORY=/path/to/app`, `PRODUCTION_COMPOSE_PROJECT=<project>`, `PRODUCTION_SERVICES=api,worker`, and `PRODUCTION_HEALTH_URL=https://...`.
3. Restart with `make colima-up` (or `make run`). Inside Colima, `~/.ssh` is mounted read-only and staged for the non-root `stackwatch` user automatically.

### Verified 24/7 RAM footprint

Empirically measured in an isolated cgroup v2 environment with zero swap ([docs/ram-sizing.md](docs/ram-sizing.md)):

- **Steady state:** ~43–51 MiB (`51 MiB / 256 MiB` inside Colima)
- **Measured worst-case floor (4 concurrent `scrypt` logins + 30-day DB + daily report):** 112 MiB (`96 MiB` OOM-kills; `112 MiB` passes)
- **Recommended 24/7 allocation (`LLM_ENABLED=false`, remote SSH):** **192–256 MiB** container/service limit (`256m` enforced by default in `docker-compose.yml`), **512 MiB** minimum dedicated Linux VM RAM. Re-verify anytime with `make benchmark-ram`.

You need Python 3.12 or newer (CI runs 3.13), `uv`, the OpenSSH client, and `mkcert` or OpenSSL. Colima + Docker are optional for RAM-bounded containerized local runs; Node.js is only needed for the browser FCM tests (CI uses Node 22), and `gitleaks` for secret scans.

## Configuration

Copy `.env.example` to `.env`, `chmod 600` it, and turn on only what you need:

- Auth: `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, `SESSION_SECRET`, `AUTH_CONFIG_VERSION`
- Targets: `LOCAL_*`, `PRODUCTION_*`, `STAGING_*` (SSH host aliases, or local Docker Compose for the `LOCAL` slot)
- Push: `FCM_ENABLED` and `FIREBASE_*`
- Daily digest: `EMAIL_ENABLED` and `SMTP_*`
- Local AI triage (off by default): `LLM_ENABLED=true`, `LLM_PROVIDER=auto` (uses an `agy` or `codex` CLI you have already signed in to)

Every variable, with defaults and limits, is in [docs/configuration.md](docs/configuration.md).

## Architecture

```text
flock supervisor (single Gunicorn worker)
  ├── HTTP probes ────────────────► uptime + outage confirmation ──┐
  ├── Read-only SSH / Docker ─────► events, logs, deploys ─────────┼──► RuleEngine ──► redactor ──► SQLite outbox ──► FCM push
  └── Host disk & memory ─────────► resource alerts ───────────────┘                                     └──► daily SMTP digest
```

The package layout, SQLite schema, and rule table are in [docs/architecture.md](docs/architecture.md). The reasons behind the main design choices are in [docs/adr/README.md](docs/adr/README.md).

## TLS setup

Web Push and `Secure` cookies need HTTPS that the device trusts.

- Local desktop: run `make cert` (uses `mkcert`).
- iPhone over LAN: run `bash scripts/gen_certs.sh ./certs stackwatch.local <LAN_IP>`, open `/setup/certificate` on the iPhone to install and trust `certs/ca.crt`, add `APP_ORIGIN` to the Home Screen from Safari, and tap the bell icon.

The systemd unit, SSH setup, and troubleshooting steps are in [docs/operations.md](docs/operations.md).

## Known limitations

stackWatch is a single-owner tool for a few hosts. It does not scale out, has one login, and keeps all state on one machine. A few parts are not finished yet:

- Deployment detection (container replacement) is implemented in the rule engine but not wired into the monitoring loop, so `deployments` alerts do not fire yet.
- The local network check that separates "my monitor lost Wi-Fi" from "the server is down" is not wired by default. If the monitor host loses its network, probes count as downtime and can raise `availability` alerts.
- `MAX_STATE_BYTES` and `MAX_CONCURRENT_CHECKS` are parsed but not enforced; collection runs sequentially.

## Development

```bash
make ci          # format check, lint, mypy, pytest + coverage, Node FCM tests, gitleaks
make test        # pytest suite + Node FCM tests
make security    # bandit, pip-audit, gitleaks
make build       # build sdist and wheel into dist/
```

More: [docs/README.md](docs/README.md) · [Changelog](CHANGELOG.md) · [Releasing](docs/releasing.md) · [Verification](VERIFICATION.md) · [Security](SECURITY.md)
