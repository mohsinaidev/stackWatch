# Development and testing

stackWatch needs Python 3.12 or newer (CI runs 3.13) and locks dependencies with `uv` in `uv.lock`. The automated tests replace SSH, HTTP, FCM, SMTP, and the AI CLIs with test doubles, so they do not touch the network.

## Local setup

```bash
make setup
uv run stackwatch hash-password   # paste ADMIN_PASSWORD_HASH into .env
make validate
```

`setup.sh` installs `uv` if it is missing, runs `uv sync --all-groups`, creates `certs/` and `credentials/` with mode `0700` and `state/` with the default umask, writes a `.env` with a random 64-hex-character `SESSION_SECRET` if there is none, and generates local TLS certificates without overwriting existing ones.

## Make targets

| Command | What it runs |
| --- | --- |
| `make ci` | `ruff format --check`, `ruff check`, `mypy src`, `pytest` with coverage, the Node FCM tests, and `gitleaks` |
| `make check` | Lint, typecheck, and all tests, without `gitleaks` |
| `make test` | `uv run pytest --cov=config --cov=src --cov-report=term-missing -v` and `node --test tests/fcm_notifications.test.cjs` |
| `make lint` | `uv run ruff check .` |
| `make format` | `uv run ruff format .` |
| `make fix` | `ruff` autofixes |
| `make typecheck` | `uv run mypy src` |
| `make security` | `bandit` (high confidence, medium severity), `pip-audit`, and `gitleaks` |
| `make build` | `uv build`, writing the sdist (`.tar.gz`) and wheel (`.whl`) to `dist/` |
| `make clean` | Removes build output, caches, coverage files, and SARIF reports |

## How the tests stay offline

`create_app()` takes an optional replacement for each external dependency. The tests use real Flask routes, real SQLite transactions, the real rule engine, and real supervisor cycles, with these swapped out:

| Dependency | `create_app()` parameter | Production default |
| --- | --- | --- |
| Clock | `clock` | `src.core.redactor.utc_now` |
| SSH / local Docker | `ssh_runner` | `subprocess.Popen` in `SSHCollector` |
| HTTP probe | `http_probe` | `default_http_probe` (`urllib.request`) |
| FCM transport | `fcm_transport` | `FCMHttpV1Transport` |
| SMTP | `smtp_sender` | `default_smtp_sender` (`smtplib`) |
| AI provider / CLI | `llm_provider_call`, `llm_cli_runner` | `LocalAgentCLIProvider` (`agy` / `codex`) |

Nothing blocks sockets at the test level, so a new test that forgets to inject a double could reach the network. Some tests start local processes (`sys.executable`, and `bash scripts/gen_certs.sh`, which needs `openssl`).

Test files:

- `tests/test_stackwatch.py`, `tests/test_full_coverage.py`, `tests/test_web_rigorous.py`, and `tests/test_models.py`: Python tests for auth, CSRF and Host/Origin checks, views/serializers/middleware/services, domain models, the SSH command allowlist, timeout cleanup, log cursors, rule grouping and cooldowns, uptime gaps, outbox retries, daily reports, and AI triage fallbacks.
- `tests/fcm_notifications.test.cjs`: Node (`node --test`) tests for browser push support checks, service worker registration failures, and foreground and background notification display.

See [VERIFICATION.md](../VERIFICATION.md) for the latest results and for two features whose tests pass but which are not wired up in production.

## CI and release workflows

- `.github/workflows/lint.yml`: `ruff check .` and `ruff format --check .`.
- `.github/workflows/ci.yml`: installs locked dependencies through `.github/actions/setup` (Python 3.13), then runs `mypy src`, `pytest` with coverage, and the FCM tests on Node 22.
- `.github/workflows/security.yml`: `gitleaks`, `bandit` (high confidence, high severity), and `pip-audit`. It also runs weekly on Tuesdays at 03:00 UTC. With `gitleaks-action`, push and PR runs scan the new commits; the scheduled run covers the full history.
- `.github/workflows/release.yml`: runs release-please on pushes to `main`. See [Releasing](releasing.md).

Lint, CI, and Security run on pull requests and on pushes to `main`, and skip pushes that only change Markdown files. Release runs on pushes to `main` and on manual dispatch.

Bandit is stricter locally (medium severity) than in CI (high severity), so `make security` can fail on findings CI would let through.

Style settings are in `pyproject.toml`: `ruff` targets `py312` with `line-length = 110` and the `E`, `F`, `I`, `UP`, `B`, and `SIM` rule groups (ignoring `E501`). `mypy` checks `src/` with `warn_unused_ignores = true` and `warn_redundant_casts = true`.

## Extending stackWatch

### Adding a new alert rule

1. Use one of the existing `NOTIFICATION_CATEGORIES` in `src/core/config.py`.
2. Choose a stable, low-cardinality `fingerprint` so repeat hits group into one incident.
3. Run untrusted text through `redact_text()` before it goes into a title, a push body, or `evidence`. `upsert_incident` stores `evidence` as given.
4. Respect `RULE_SUPPRESSIONS` for log-based rules, and call `resolve_by_fingerprint` if the condition has a clear healthy state.
5. Add tests for threshold edges, cooldown grouping, and recovery.

### Adding a new collector template

New templates are welcome as long as they only read state. They must not write files, change data, or touch running containers (no writes, restarts, deletes, or `docker exec`).

1. Add the template to `build_remote_command()` in `src/collectors/ssh.py`. Check every argument against `SAFE_ALIAS_RE`, `SAFE_PATH_RE`, `SAFE_SERVICE_RE`, or `SAFE_TOKEN_RE`, and quote it with `shlex.quote()`. Remember that the remote side runs the string through a login shell.
2. Keep the output bounded, and check how `build_local_commands()` runs it without a shell when `LOCAL_TRANSPORT=local`.
3. Add tests that unsafe arguments and unknown templates raise `UnsafeCommandError`.
4. Add the command to the table in the [operations runbook](operations.md) so operators can update their `authorized_keys` wrappers.
