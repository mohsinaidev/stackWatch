<p align="center">
  <img src="assets/logo.png" alt="stackWatch" width="200" height="200">
</p>

<h1 align="center">stackWatch</h1>

<p align="center">
  A small self-hosted monitor that runs read-only commands over SSH (or against local Docker) and pushes redacted crash and outage alerts to your phone.
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> · <a href="#what-it-does">What it does</a> · <a href="#local-first-security-and-read-only-notifications">Security Model</a> · <a href="#configuration">Configuration</a> · <a href="#architecture">Architecture</a> · <a href="#tls-setup">TLS Setup</a> · <a href="#known-limitations">Limitations</a> · <a href="docs/README.md">Docs</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="SECURITY.md">Security</a>
</p>

---

## Why this exists

On a couple of small servers running Docker Compose, a dead container or a full disk often goes unnoticed until a user reports it. Datadog, Sentry, and Grafana with Prometheus and Alertmanager all solve this well, but for a handful of hosts they bring a per-host bill, an agent on every server, or a monitoring stack that needs its own upkeep, and phone push usually goes through one more service.

stackWatch is a much smaller answer to that one problem. It runs on one machine you control, connects to each server with a dedicated SSH key, runs a fixed set of read-only commands, and sends a push notification through Firebase Cloud Messaging (FCM) when something breaks. Default snapshot monitoring needs no server-side installation. Optional durable
lifecycle history uses a small recorder on each monitored host; see
[durable event history](docs/event-history.md).

## What it does

A single supervisor thread runs a collection cycle, then waits 30 seconds by default before the next one. Each cycle:

- probes each environment's HTTP health URL,
- reads Docker container events and recent Compose logs over SSH,
- reads host disk and memory usage,
- turns what it found into grouped incidents, and
- queues a push for new or escalated incidents in a SQLite outbox, then sends it.

Log excerpts have ANSI codes stripped and common secret patterns scrubbed before they are stored or pushed. A notification looks like this:

```text
[stage] Container api killed for out-of-memory (OOM)
Docker killed the container because it ran out of memory. Container: a1b2c3d4e5f6
```

Notifications use lowercase environment labels (`stage` for `staging`) and omit
dates and times from their text. Container alerts append only the first 12 characters
of the container ID at the end of the description. Event times and full IDs remain
available in stored history.
Default service labels in alerts are backend (`django`), worker (`celery`),
email worker (`celery_email`), device worker (`celery_devices`), scheduler
(`celery_beat`), and redis. Internal service names and Docker containers stay unchanged.

With the default settings (a 30 s wait between cycles and two failed probes to confirm an HTTP outage), an outage usually reaches the phone within one to two minutes. The exact time depends on how many services you collect from and how long each SSH call takes.

Other details:

- Optional durable Docker history survives laptop sleep/disconnects by replaying a host-side journal. It preserves intermediate replacements and reports gaps when the recorder or retention cannot provide full coverage.
- Devices subscribe to any of seven notification categories: `availability`, `recovery`, `deployments`, `application_errors`, `suspicious_activity`, `resources`, and `monitor_health`.
- Repeat errors are grouped into one incident with a cooldown, and a `recovery` push goes out when an auto-resolvable incident clears.
- Login uses one owner account defined in `.env` (`scrypt` hash plus an HMAC-signed `HttpOnly` cookie). Domain user records do not grant login access. Changing `AUTH_CONFIG_VERSION` and restarting invalidates every session; automatic enrollment also stores a generation to invalidate sessions on closure/reopening.
- Two optional features are off by default: a daily email digest over SMTP, and local AI triage through the `agy` or `codex` CLI. Triage runs after the cycle's pushes have been sent.

## Local-first security and read-only notifications

Because stackWatch connects to servers over SSH and pushes alerts to mobile devices, security is a first-class concern. By design, stackWatch is built for a **local, private environment** with **zero public exposure** and **strictly read-only notifications**:

- **Runs locally with nothing exposed to the internet:** stackWatch runs on a machine you control (such as your local workstation, home server, or a private host on your LAN/VPN). It requires **no port forwarding, no public IP, no reverse tunnel, and no inbound webhooks**, and it opens **no metrics port** on the servers it monitors. Default snapshot mode needs no agent; optional durable lifecycle history uses an operator-installed host recorder.
- **Strictly one-way, read-only push notifications:** Push delivery flows in one direction only: `local stackWatch host -> outbound HTTPS POST -> Firebase Cloud Messaging (fcm.googleapis.com) -> your phone`. Firebase is used solely as a one-way push relay—there is no inbound channel, command queue, or remote callback from a phone or from Firebase back to your local machine or SSH targets.
- **Private LAN enrollment, alerts anywhere:** Enrolling a device happens on your private network (for example, your home/office Wi-Fi or VPN) behind the single-owner login. Once enrolled, your phone keeps receiving read-only alerts over cellular or any other network as long as the local stackWatch host is running—without ever opening inbound access to your network.
- **No remote command execution surface:** Neither the web UI, the HTTP API, nor FCM exposes any endpoint that executes SSH commands, accepts arbitrary hostnames/arguments, or mutates Docker containers. All server collection runs only inside the local background supervisor from static `.env` settings and fixed read-only templates.
- **Secret redaction before storage and push:** Alert titles and log excerpts pass through `src/core/redactor.py` to strip ANSI escapes and scrub common secret patterns (private keys, bearer tokens, JWTs, API keys, URL credentials) before they leave your host via FCM. Because redaction is pattern-based, treat it as a safety net rather than a guarantee for custom secrets.

### How to run it safely (do not misconfigure these)

stackWatch itself only performs read-only checks, but safe operation depends on a few host-level habits:

1. **Keep the web UI private:** Never expose port `8443` to the public internet. By default `BIND_HOST=0.0.0.0` listens on your local network so your phone can enroll over Wi-Fi; on untrusted Wi-Fi use a firewall, or switch `BIND_HOST=127.0.0.1` after enrolling your devices (outbound FCM push notifications still work).
2. **Restrict the SSH key on every target server:** Docker access is root-equivalent on the target host. Select one dedicated monitoring key file with `STACKWATCH_SSH_KEY_FILE`; the container does not mount your SSH directory, personal config, other keys, or agent. Restrict the monitoring account on the target using an audited forced-command wrapper and scoped Docker reads. See [SSH key isolation](docs/ssh-isolation.md) and [server-side restrictions](docs/ssh-read-only.md).
3. **Keep `LLM_ENABLED=false` for internet-facing servers:** AI triage is off by default. Leave it off when monitoring public-facing apps so attacker-controlled HTTP log lines cannot be fed into a local AI CLI on your host.
4. **Enroll only devices you control:** Login is single-owner (`.env` credentials), and LAN HTTPS on iPhone uses a local Root CA (`certs/ca.crt`). Keep `certs/ca.key`, `.env`, and `credentials/` private (`chmod 600`), store `certs/ca.key` outside the runtime directory once certificates are issued, and never ask untrusted users to install your local Root CA.

For the full threat model and hardening checklist, see [SECURITY.md](SECURITY.md) and [docs/operations.md](docs/operations.md#enforcing-read-only-access-on-the-target-server).

## How the SSH access is limited

The laptop collector only reads state. It does not change files, configuration, or containers on watched servers. The separately installed durable recorder writes only its own host-side event journal.

- Your SSH key stays on the monitor host (`chmod 600`). No third-party monitoring service is involved; the only outside services are FCM for push and your SMTP provider if you turn on email.
- The command builder in `src/collectors/ssh.py` knows eight read-only templates: `date`, `docker compose ps/logs/images`, `docker events`, `df`/`free`/`docker stats`, `tail`, and the pinned event-journal reader. It has no template for `docker exec`, restarts, or deletes. The monitoring loop uses container snapshots, events (or the optional journal reader), logs and host resources.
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

The default notification-device limit is one. For native Gunicorn, set
`ENROLLMENT_AUTO_CLOSE=true` to sign out after enrollment and close Wi-Fi dashboard
access while outbound alerts continue. See the [enrollment runbook](docs/operations.md#one-device-enrollment-then-laptop-only-access-native-gunicorn).
Before enabling a remote target, follow the [server-enforced read-only SSH requirement](docs/ssh-read-only.md).

### Monitoring any remote server over SSH independently

For default snapshot monitoring, nothing needs to be installed on the servers you watch.
For durable offline lifecycle history, manually install the [host recorder](docs/event-history.md) first:

1. Manually provision a dedicated, server-restricted monitoring identity and verify the server's public host key through a trusted channel. No personal SSH directory is needed by the container.
2. Select its one private key file with `STACKWATCH_SSH_KEY_FILE`. Supply `<ENV>_SSH_HOST_ALIAS` (a label), `<ENV>_SSH_HOSTNAME`, `<ENV>_SSH_USER`, `<ENV>_SSH_PORT`, and `<ENV>_SSH_HOST_PUBLIC_KEY` in `.env`, plus the existing Compose/service settings. Public host keys are server identity pins, not private credentials.
3. Follow the [SSH isolation setup and upgrade guide](docs/ssh-isolation.md). Container startup uses only the selected key and explicit connection data, with strict host verification. Staging and production activation and verification are manual-only.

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

- Default container replacement alerts compare persisted IDs with each Compose snapshot, including after reconnecting. Durable journal mode also tracks intermediate replacements from ordered start events. The first observation establishes a baseline; scaled services with multiple active containers are left untracked rather than guessed. This does not identify who deployed or prove deployment success.
- This setup assumes stable, always-on Wi-Fi on the monitoring laptop. Losing that connection stops remote observations; it does not establish that the monitored server went down. The local network check is not wired by default, so failed probes can still count as downtime and raise availability alerts. A phone using mobile data does not restore the laptop’s monitoring connection.
- `MAX_CONCURRENT_CHECKS` is parsed but not enforced; collection runs sequentially. `MAX_STATE_BYTES` pauses raw-log persistence when archive storage-pressure handling is enabled.

After a connection failure or monitor restart, log collection resumes from the last
completed time window. It reads all retained lines in bounded windows, retries
truncated windows in smaller pieces, and deduplicates overlaps. A cycle may need
several follow-up cycles to catch up. Rotated/deleted logs and logs from removed
containers cannot be restored, and historical logs cannot recreate missed HTTP
health measurements. See [network and recovery behavior](docs/operations.md#network-assumptions-and-log-catch-up).

## Development

```bash
make ci          # format check, lint, mypy, pytest + coverage, Node FCM tests, gitleaks
make test        # pytest suite + Node FCM tests
make security    # bandit, pip-audit, gitleaks
make build       # build sdist and wheel into dist/
```

More: [docs/README.md](docs/README.md) · [Changelog](CHANGELOG.md) · [Releasing](docs/releasing.md) · [Verification](VERIFICATION.md) · [Security](SECURITY.md)
