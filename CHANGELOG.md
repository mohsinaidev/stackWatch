# Changelog

## 0.1.0 (2026-12-25)


### Features

* **accounts:** add accounts URLs, views, and serializers ([5992a91](https://github.com/mohsinaidev/stackWatch/commit/5992a91be5c757e42d24ad182a4ad541b8accc96))
* add retention archives, auto-closing enrollment, durable event journal, and SMTP receipt tracking ([fe3e5b0](https://github.com/mohsinaidev/stackWatch/commit/fe3e5b0de1bd9fc0edb79a4150fded13c050900d))
* add web static assets and Jinja templates ([8826498](https://github.com/mohsinaidev/stackWatch/commit/8826498a81ba74aadb134d3121466b15319e4f06))
* **ai:** add bounded local CLI agent investigator ([04c0597](https://github.com/mohsinaidev/stackWatch/commit/04c0597dfec2084f224add5ed0a8783d53eddc7e))
* **archives:** add three-day raw retention, permanent archives, AI review, and dashboard UI ([67e43c1](https://github.com/mohsinaidev/stackWatch/commit/67e43c139f33160b298d9841d14a84c9549abdcd))
* **cli:** add package entry point and stackwatch operator CLI ([cd5a834](https://github.com/mohsinaidev/stackWatch/commit/cd5a834e17944e746a3eb28d424ef53d557829ca))
* **collectors:** add SSH, Docker log, and availability collectors ([975305b](https://github.com/mohsinaidev/stackWatch/commit/975305b5c536c0a0a2d82ec81212d9b90b493ee6))
* **collectors:** harden SSH reads, add bounded log recovery, and durable Docker event journal ([b9f91da](https://github.com/mohsinaidev/stackWatch/commit/b9f91da3ded3e8b5fd2da8b44b1afa1ed560c62e))
* **config:** add app factory, URL registry, and WSGI entry point ([ab024be](https://github.com/mohsinaidev/stackWatch/commit/ab024beca6ad227356175cde0f632678c33f77cd))
* **config:** add retention archive, enrollment auto-close, and event journal settings ([e20274f](https://github.com/mohsinaidev/stackWatch/commit/e20274f4c92f4ba538c648087f6853851a31059e))
* **config:** add settings, extensions, security, and middleware modules ([882d3de](https://github.com/mohsinaidev/stackWatch/commit/882d3dedc82a9fff6551f3d5a4d4e4845bd57d6c))
* **core:** add core API, auth, role/admin seeding, and superuser CLI ([5d2f906](https://github.com/mohsinaidev/stackWatch/commit/5d2f9064fbbbff64bfeea664e4179f66ce03976e))
* **deploy:** add RAM-bounded Colima runtime and memory benchmark ([42ded01](https://github.com/mohsinaidev/stackWatch/commit/42ded011a9a5996e26c64313ffc491a499cd5c40))
* **deploy:** add RAM-bounded Colima runtime and memory benchmark ([b64f199](https://github.com/mohsinaidev/stackWatch/commit/b64f1997df321dcdb077fd1879bbc352def17c60))
* Enhance SSH key isolation for improved security ([d299e0a](https://github.com/mohsinaidev/stackWatch/commit/d299e0a15a7a49a801a17e654ef8ba94ac9b06d3))
* **enrollment:** add auto-closing single-device enrollment and loopback lock-down ([3d5f756](https://github.com/mohsinaidev/stackWatch/commit/3d5f756b427b032e16510b9c88b3a19051f7410f))
* **models:** add domain models and TextChoices enums ([644b8b2](https://github.com/mohsinaidev/stackWatch/commit/644b8b27721f385d7e9ab6704cbb04a07ad78fbc))
* **monitoring:** add monitoring URLs and API views/serializers ([c3a9ccc](https://github.com/mohsinaidev/stackWatch/commit/c3a9cccb8d9f87c79b1fa5c2a88e21ccd2166140))
* **monitoring:** add rule engine and monitoring supervisor ([c06df09](https://github.com/mohsinaidev/stackWatch/commit/c06df09c22844aa1269b30d30d1c1309d40ec5bf))
* **notifications:** add notification URLs, APIs, and domain-model services ([e59751a](https://github.com/mohsinaidev/stackWatch/commit/e59751a633cf99209e83bfa943e9d64fdee9efce))
* **notifications:** refine alert message formatting and sensitive-path rules ([3575b40](https://github.com/mohsinaidev/stackWatch/commit/3575b40279a37a09bda6b7538da341943d2f4933))
* **notifications:** track SMTP submission protocol receipts and delivery history ([0177f55](https://github.com/mohsinaidev/stackWatch/commit/0177f5530c73aa9b3b1f4eb8e9c795b90655e576))
* **permissions:** add URLs, role APIs, and independent permissions seed command ([44a114a](https://github.com/mohsinaidev/stackWatch/commit/44a114adc6219f6ac9acae5fa33b7f33035d978a))
* **storage:** add archive batch schema, space reclamation, and SMTP receipt columns ([1c04b6c](https://github.com/mohsinaidev/stackWatch/commit/1c04b6cecf4881bae28dbd7af7668fb110f58e7e))
* update RuleEngine version to 2.0.1 and enhance sensitive path detection logic ([797e582](https://github.com/mohsinaidev/stackWatch/commit/797e582a1d37e2d03d4372f8a57dfc34138c3879))


### Documentation

* add project documentation, ADRs, and CI workflows ([1d01f2c](https://github.com/mohsinaidev/stackWatch/commit/1d01f2c8cc33b714d5ab2b176f9241a15c006792))
* add project documentation, ADRs, and security policy ([ef922f1](https://github.com/mohsinaidev/stackWatch/commit/ef922f163441d30ec3a2cb7e857284d867e79ced))
* document read-only SSH, durable event history, enrollment, SMTP receipts, and retention archives ([369e8e5](https://github.com/mohsinaidev/stackWatch/commit/369e8e5a50290eb624d3bbb8d12e56fc3d08b5de))
* rewrite documentation in plain voice and align claims with code ([b78b406](https://github.com/mohsinaidev/stackWatch/commit/b78b406370895e3c148699aca91c508bdf00e9de))
* update architecture, configuration, development, and verification docs ([23ccbd6](https://github.com/mohsinaidev/stackWatch/commit/23ccbd658399396e03fefe201ec68cae8596517e))
* update documentation and ADRs for src package layout ([6f71f56](https://github.com/mohsinaidev/stackWatch/commit/6f71f564ea1a8419d5e6aacc49afc6a733ff0108))


### CI & Automation

* add simplified lint, CI, security, and uv setup workflows ([fb471c4](https://github.com/mohsinaidev/stackWatch/commit/fb471c46e08c9a89dfae74bfe5a0ed1ac2e78d18))
* update CI test paths and add release workflow ([96d8607](https://github.com/mohsinaidev/stackWatch/commit/96d8607b559057da7c624b9cb8289261d27eb544))
* update workflow paths for config and tests layout ([7a1b591](https://github.com/mohsinaidev/stackWatch/commit/7a1b591234bd686163ee9a8e1f509f2604f8504a))

## Changelog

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
