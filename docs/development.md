# Development and testing

stackWatch runs on Python 3.12 and 3.13, locks dependencies with `uv` in `uv.lock`, and keeps every automated test offline with zero live SSH, HTTP, FCM, SMTP, or LLM calls.

## Local environment setup

```bash
make setup
uv run stackwatch hash-password   # paste ADMIN_PASSWORD_HASH into .env
make validate
```

`setup.sh` installs `uv` if missing, runs `uv sync --all-groups`, creates `certs/`, `credentials/`, and `state/` with restrictive permissions, creates `.env` with a 64-hex-character `SESSION_SECRET` when absent, and generates local TLS certificates without overwriting existing ones.

## Daily development commands

| Command | Action |
| --- | --- |
| `make ci` | Runs `ruff format --check`, `ruff check`, `mypy src`, `pytest` with coverage, Node FCM tests, and `gitleaks` |
| `make check` | Runs lint, typecheck, and all tests without `gitleaks` |
| `make test` | Runs `uv run pytest --cov=stackwatch --cov-report=term-missing -v` and `node --test tests/fcm_notifications.test.cjs` |
| `make lint` | Runs `uv run ruff check .` |
| `make format` | Formats Python files with `uv run ruff format .` |
| `make fix` | Applies safe `ruff` autofixes |
| `make typecheck` | Runs `uv run mypy src` |
| `make security` | Runs `bandit`, `pip-audit`, and `gitleaks` |
| `make build` | Builds source distribution (`.tar.gz`) and wheel (`.whl`) into `dist/` via `uv build` |
| `make clean` | Removes build artifacts, caches, coverage files, and SARIF reports |

## Offline testing architecture

Every external integration on `create_app()` accepts an optional test double. Tests exercise real Flask routes, SQLite transactions, rules, and supervisor cycles completely offline:

| Dependency seam | Parameter on `create_app()` | Real default |
| --- | --- | --- |
| Wall clock | `clock` | `stackwatch.core.redactor.utc_now` |
| SSH / local Docker execution | `ssh_runner` | `subprocess.Popen` in `SSHCollector` |
| Availability HTTP probe | `http_probe` | `default_http_probe` (`urllib.request`) |
| FCM delivery transport | `fcm_transport` | `FCMHttpV1Transport` |
| SMTP sender | `smtp_sender` | `default_smtp_sender` (`smtplib`) |
| AI investigator provider / CLI | `llm_provider_call`, `llm_cli_runner` | `LocalAgentCLIProvider` (`agy` / `codex`) |

Test suites:

- `tests/test_stackwatch.py` and `tests/test_full_coverage.py`: Python unit and integration tests for auth, CSRF/Origin/Host checks, SSH command allowlisting, subprocess timeout cleanup, incremental cursors, rule grouping and cooldowns, uptime uncertainty, outbox retries, daily reports, and AI triage fallbacks.
- `tests/fcm_notifications.test.cjs`: Node.js (`node --test`) tests for browser push capability checks, service worker registration failures, and foreground/background notification display.

## CI, security, and release workflows

Four GitHub Actions workflows run on pull requests and pushes to `main`:

- `.github/workflows/lint.yml`: runs `ruff check .` and `ruff format --check .`.
- `.github/workflows/ci.yml`: installs locked dependencies via `.github/actions/setup` (Python `3.13`), runs `mypy src`, `pytest` with coverage, and Node.js `22` FCM tests.
- `.github/workflows/security.yml`: runs `gitleaks` across full Git history, `bandit` high-confidence/high-severity SAST, and `pip-audit` against OSV (also runs weekly on Tuesdays at `03:00 UTC`).
- `.github/workflows/release.yml`: runs `release-please` on pushes to `main` to open or update the Release PR (`CHANGELOG.md` and version sync across `pyproject.toml`, `src/stackwatch/__init__.py`, and `uv.lock`), and publishes the GitHub Release with `uv build` artifacts and `SHA256SUMS.txt` when merged. See [Releasing](releasing.md).

Code style rules live in `pyproject.toml`: `ruff` targets `py312` with `line-length = 110` and rule groups `E`, `F`, `I`, `UP`, `B`, and `SIM` (ignoring `E501`). `mypy` checks `src/` with `warn_unused_ignores = true` and `warn_redundant_casts = true`.

## Checklist for extending stackWatch

### Adding a new alert rule

1. Put the incident under one of the seven `NOTIFICATION_CATEGORIES` in `src/stackwatch/core/config.py`.
2. Pick a stable, low-cardinality `fingerprint` so repeat hits group into one incident instead of opening a new one every cycle.
3. Pass untrusted log excerpts through `redact_text()` before storing them in `evidence_json` or formatting push bodies.
4. Honor `RULE_SUPPRESSIONS` for log-based rules, and call `resolve_by_fingerprint` when the alert has a clear healthy state.
5. Add regression tests for threshold edges, cooldown deduplication, and recovery alerts where applicable.

### Adding a new collector template

You can add as many diagnostic collector templates as your infrastructure needs, as long as every command stays strictly **read-only**—it must only inspect state and never modify files, data, or running containers on target servers (no writes, restarts, deletions, or `docker exec`).

1. Add the template name explicitly in `build_remote_command()` inside `src/stackwatch/collectors/ssh.py`. Validate every argument against `SAFE_ALIAS_RE`, `SAFE_PATH_RE`, `SAFE_SERVICE_RE`, or `SAFE_TOKEN_RE` and quote with `shlex.quote()`.
2. Confirm the command is strictly read-only with bounded output and check how `build_local_commands()` runs it without a shell when `LOCAL_TRANSPORT=local`.
3. Add negative tests in `tests/` verifying that unsafe arguments and unknown templates raise `UnsafeCommandError`.
4. Add the new read-only command to [Operations runbook](operations.md) so operators with locked-down SSH accounts and `authorized_keys` wrappers can update their allowlists.
