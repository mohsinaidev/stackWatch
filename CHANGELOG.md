# Changelog

Release notes for stackWatch. Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html). From the first release on, [release-please](https://github.com/googleapis/release-please) writes this file from the Conventional Commits merged into `main`; see [docs/releasing.md](docs/releasing.md).

## Unreleased

This is the planned `v0.2.0` release. After this lands on `main`, release-please opens a Release PR for `0.2.0`. Merging that PR tags `v0.2.0`, publishes the GitHub Release, and attaches the `tar.gz`, `whl`, and `SHA256SUMS.txt` files. This hand-written section should be removed or folded into the generated entry at that point.

### Features

- SSH isolation enhancement: the existing Compose configuration mounts only the explicitly selected monitoring key file. Personal SSH directories, config, other keys and agent sockets are not imported. Explicit connection data and verified public host-key pins replace personal SSH config in containers; see [setup and migration](docs/ssh-isolation.md).
- Single-owner login from `.env`: `ADMIN_USERNAME`, a salted `scrypt` `ADMIN_PASSWORD_HASH`, HMAC-signed `HttpOnly` session cookies, in-memory login throttling, CSRF and Host/Origin checks, and session invalidation by changing `AUTH_CONFIG_VERSION` and restarting.
- Read-only collection over OpenSSH (`StrictHostKeyChecking=yes`, `BatchMode=yes`) or the local Docker CLI, using seven allowlisted command templates. The monitoring loop uses them for container events, incremental Compose logs, and host disk and memory.
- HTTP readiness probes with a configurable number of consecutive failures before an outage is confirmed, plus uptime summaries that report coverage and unmonitored gaps separately.
- A rule engine with fingerprinted incident grouping, cooldowns, suppressions, and recovery notifications across seven subscription categories. Log excerpts are stripped of ANSI codes and pattern-scrubbed for secrets.
- One supervisor per host, enforced with an `flock` lock on `state/supervisor.lock` and started from Gunicorn (`gthread`) hooks, with a WAL-mode SQLite outbox that retries pushes with exponential backoff.
- Data-only FCM HTTP v1 push, a device registration and revocation API, a minimal Flask UI with a bell opt-in, a PWA manifest and service worker, and a `/setup/certificate` route for installing a private Root CA on iPhone.
- Optional daily HTML and plain-text digest over SMTP, and optional incident triage through a local `agy` or `codex` CLI with a timeout and per-incident and per-day call limits.
- `stackwatch hash-password` and `stackwatch validate-config`, an idempotent `setup.sh`, `Makefile` targets, `scripts/gen_certs.sh` for a private CA, and a sample systemd unit (`deploy/stackwatch.service`).

### Known gaps

- Container replacement (deployment) detection exists in the rule engine but is not wired into the supervisor yet.
- The local network check used to separate monitor-side network loss from real outages is not wired by default.

### CI, security, and documentation

- GitHub Actions: Ruff lint and format (`lint.yml`), mypy, pytest, and Node FCM tests (`ci.yml`), Gitleaks, Bandit, and pip-audit (`security.yml`), and release-please (`release.yml`).
- Architecture, configuration, operations, API and CLI, development, releasing, and ADR documents under `docs/`, plus `README.md`, `SECURITY.md`, and `VERIFICATION.md`.
