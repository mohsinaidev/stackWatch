.PHONY: help setup run validate seed seed-permissions create-superuser colima-up colima-status colima-logs colima-down colima-stop test lint format fix typecheck check ci security gitleaks build cert benchmark-ram clean

help:
	@printf "\n"
	@printf "\033[1;34m  stackWatch - Single-Owner Server Monitor\033[0m\n"
	@printf "\033[90m  ─────────────────────────────────────────────────────\033[0m\n"
	@printf "\n"
	@printf "\033[1;33m  RUNTIME\033[0m\n"
	@printf "  \033[32mmake setup\033[0m            Bootstrap uv/deps, .env, TLS certs, seed, and launch Colima runtime\n"
	@printf "  \033[32mmake run\033[0m              Start stackWatch natively with Gunicorn\n"
	@printf "  \033[32mmake colima-up\033[0m        Start RAM-bounded Colima VM and run stackWatch container\n"
	@printf "  \033[32mmake colima-status\033[0m    Show Colima VM status and live container RAM usage\n"
	@printf "  \033[32mmake colima-logs\033[0m      Tail stackWatch logs inside Colima\n"
	@printf "  \033[32mmake colima-down\033[0m      Stop stackWatch container inside Colima\n"
	@printf "  \033[32mmake colima-stop\033[0m      Stop stackWatch container and Colima VM\n"
	@printf "  \033[32mmake validate\033[0m         Validate .env configuration and TLS files\n"
	@printf "  \033[32mmake seed\033[0m             Seed default roles and .env admin superuser\n"
	@printf "  \033[32mmake seed-permissions\033[0m Seed all event definitions and role permissions\n"
	@printf "  \033[32mmake create-superuser\033[0m Configure an Admin superuser interactively from the CLI\n"
	@printf "  \033[32mmake cert\033[0m             Generate a locally-trusted cert with mkcert → certs/\n"
	@printf "\n"
	@printf "\033[1;33m  DEVELOPMENT\033[0m\n"
	@printf "  \033[32mmake ci\033[0m          Full CI pipeline (format + lint + typecheck + test + gitleaks)\n"
	@printf "  \033[32mmake check\033[0m       Lint + typecheck + tests\n"
	@printf "  \033[32mmake test\033[0m        Run pytest with coverage + Node FCM tests\n"
	@printf "  \033[32mmake lint\033[0m        Run ruff static analysis\n"
	@printf "  \033[32mmake format\033[0m      Auto-format code with ruff\n"
	@printf "  \033[32mmake fix\033[0m         Auto-fix linting issues with ruff\n"
	@printf "  \033[32mmake typecheck\033[0m   Run mypy type checker\n"
	@printf "  \033[32mmake security\033[0m    Run all security checks (bandit + pip-audit + gitleaks)\n"
	@printf "  \033[32mmake gitleaks\033[0m    Scan for secrets with Gitleaks\n"
	@printf "  \033[32mmake build\033[0m        Build source distribution and wheel into dist/\n"
	@printf "  \033[32mmake benchmark-ram\033[0m Run isolated cgroup v2 RAM benchmark and cap matrix\n"
	@printf "  \033[32mmake clean\033[0m        Remove build caches, coverage, and SARIF artifacts\n"
	@printf "\n"

setup:
	@chmod +x setup.sh
	@./setup.sh

run:
	uv run gunicorn -c gunicorn.conf.py "config.wsgi:get_app()"

colima-up:
	@chmod +x scripts/colima_env.sh
	@./scripts/colima_env.sh up

colima-status:
	@chmod +x scripts/colima_env.sh
	@./scripts/colima_env.sh status

colima-logs:
	@chmod +x scripts/colima_env.sh
	@./scripts/colima_env.sh logs

colima-down:
	@chmod +x scripts/colima_env.sh
	@./scripts/colima_env.sh down

colima-stop:
	@chmod +x scripts/colima_env.sh
	@./scripts/colima_env.sh stop

validate:
	uv run stackwatch validate-config --env-file .env --require-tls

seed:
	uv run python -m src.core.seed --env-file .env

seed-permissions:
	uv run python -m src.permissions.commands.seed_permissions --env-file .env

create-superuser:
	@chmod +x scripts/create_superuser.sh
	@./scripts/create_superuser.sh

test:
	uv run pytest --cov=config --cov=src --cov-report=term-missing -v
	node --test tests/fcm_notifications.test.cjs

lint:
	uv run ruff check .

format:
	uv run ruff format .

fix:
	uv run ruff check . --fix

typecheck:
	uv run mypy config src

gitleaks:
	@if git rev-parse --verify HEAD >/dev/null 2>&1; then \
		gitleaks detect --config .gitleaks.toml; \
	else \
		gitleaks detect --no-git --config .gitleaks.toml; \
	fi

security:
	uv run bandit -r config/ src/ --confidence-level high --severity-level medium --format screen
	uv run pip-audit
	$(MAKE) gitleaks

check: lint typecheck test

ci:
	uv run ruff format --check --diff .
	$(MAKE) lint
	$(MAKE) typecheck
	$(MAKE) test
	$(MAKE) gitleaks

build:
	uv build --out-dir dist

benchmark-ram:
	uv run python scripts/benchmark_memory.py

cert:
	@mkdir -p certs && chmod 700 certs
	@PRIMARY_IP=$$(python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(('8.8.8.8', 1)); print(s.getsockname()[0])" 2>/dev/null || echo ""); \
	if [ -n "$$PRIMARY_IP" ]; then \
		HOSTS="localhost 127.0.0.1 stackwatch.local $$PRIMARY_IP"; \
	else \
		HOSTS="localhost 127.0.0.1 stackwatch.local"; \
	fi; \
	mkcert -cert-file certs/server.crt -key-file certs/server.key $$HOSTS
	@chmod 600 certs/server.key

clean:
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache .coverage coverage.xml htmlcov bandit.sarif
	find . -type d -name __pycache__ -exec rm -rf {} +
