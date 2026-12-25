# Changelog

All notable changes to stackWatch are documented in this file.

This changelog follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html), and is automatically updated by [release-please](https://github.com/googleapis/release-please) from Conventional Commits merged into `main`. See [docs/releasing.md](docs/releasing.md) for the release workflow.

## Unreleased

Preparing the initial `v0.2.0` release. Merging into `main` triggers the `release-please` workflow to open the `v0.2.0` Release PR, tag `v0.2.0`, publish the GitHub Release, and attach built distribution artifacts (`tar.gz`, `whl`, and `SHA256SUMS.txt`).

### Features

- **Stateless single-owner authentication**: `.env`-backed credentials (`ADMIN_USERNAME` and salted `scrypt` `ADMIN_PASSWORD_HASH`), signed `HttpOnly` session cookies, login throttling, CSRF/Origin/Host validation, and instant session revocation via `AUTH_CONFIG_VERSION`.
- **Read-only SSH and local Docker monitoring**: Seven allowlisted read-only command templates over OpenSSH (`StrictHostKeyChecking=yes`, `BatchMode=yes`) or local Docker CLI, covering container lifecycle events, incremental Compose logs, host disk/memory usage, and container replacement deployments.
- **Availability probes and uncertainty-aware uptime**: Independent HTTP readiness probes that confirm repeated failures and distinguish local network drops from confirmed service outages.
- **Deterministic 7-category alert engine**: Fingerprinted incident grouping, cooldown deduplication, suppression rules, auto-recovery alerts, ANSI escape stripping, and secret redaction across `availability`, `recovery`, `deployments`, `application_errors`, `suspicious_activity`, `resources`, and `monitor_health`.
- **Singleton supervisor and durable SQLite outbox**: OS-level `flock` lockfile (`state/supervisor.lock`) coupled with Gunicorn (`gthread`) hooks and a WAL-mode SQLite outbox with exponential backoff retries.
- **Mobile and browser push delivery**: Data-only Firebase Cloud Messaging (FCM) HTTP v1 push notifications, device registration/revocation API, bell-only Flask web UI, PWA manifest/service worker, and iPhone private Root CA setup route (`/setup/certificate`).
- **Optional daily digest and local AI triage**: Scheduled HTML and plain-text Gmail/SMTP status summaries and bounded read-only incident triage via local Antigravity (`agy`) or Codex (`codex`) CLI.
- **CLI and operations tooling**: `stackwatch hash-password` and `stackwatch validate-config` commands, idempotent `setup.sh`, `Makefile` targets, private CA certificate script (`scripts/gen_certs.sh`), and reference systemd unit (`deploy/stackwatch.service`).

### CI, Security & Documentation

- GitHub Actions workflows for Ruff linting/formatting (`lint.yml`), mypy + pytest + Node FCM tests (`ci.yml`), Gitleaks + Bandit + pip-audit (`security.yml`), and automated releases (`release.yml`).
- Architecture, configuration, operations, HTTP API/CLI, development, releasing, security, verification, and ADR documentation under `docs/`, `README.md`, `SECURITY.md`, and `VERIFICATION.md`.
