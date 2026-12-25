# ADR 0003: Allowlisted SSH and local Docker command templates

- Status: Accepted
- Scope: `src/stackwatch/collectors/ssh.py`, `src/stackwatch/core/config.py`

## Context

Watching remote Linux servers over SSH or talking to a local Docker daemon gets dangerous fast if config fields, container names, or log lines can reach a shell or run write commands. Installing custom monitoring agents on every production or staging server also adds extra setup when the goal is simply catching crashes and outage time from read-only SSH keys.

## Decision

Collect all server data through seven reviewed, read-only command templates (`clock_check`, `compose_ps`, `compose_logs`, `docker_events_snapshot`, `host_resources`, `compose_images`, `audit_tail`):

1. All parameters (`SSH_HOST_ALIAS`, `COMPOSE_DIRECTORY`, `COMPOSE_PROJECT`, `COMPOSE_FILES`, `SERVICES`, `AUDIT_SOURCE`, `LOCAL_DOCKER_CONTEXT`) must match strict allowlist regexes before command construction.
2. Subprocesses run with `shell=False`, `stdin=DEVNULL`, and `start_new_session=True`, enforcing stdout/stderr caps and process-group `SIGTERM`/`SIGKILL` cleanup on timeout.
3. Remote SSH calls always enforce `BatchMode=yes`, `StrictHostKeyChecking=yes`, `PasswordAuthentication=no`, and `KbdInteractiveAuthentication=no`.
4. Local Docker execution (`LOCAL_TRANSPORT=local`) works only for the `local` environment slot and requires an explicit Compose directory and project.

## Consequences

- Target servers need no custom agent, no open metrics port, and no write access on the monitoring account.
- Command injection through bad service names, container output, or AI triage calls gets blocked at the template boundary.
- Adding a new diagnostic requires a code review and unit tests in `src/stackwatch/collectors/ssh.py` instead of putting arbitrary shell commands in `.env`.
