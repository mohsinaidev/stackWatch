# ADR 0003: Allowlisted SSH and local Docker command templates

- Status: Accepted
- Scope: `src/collectors/ssh.py`, `src/core/config.py`

## Context

Watching servers over SSH, or talking to a local Docker daemon, becomes dangerous if a config value, container name, or log line can end up in a shell, or if the monitor can send commands that change state. Installing an agent on every server would avoid SSH, but adds another service to install, update, and secure on each host.

## Decision

All server data comes from seven read-only command templates defined in one place: `clock_check`, `compose_ps`, `compose_logs`, `docker_events_snapshot`, `host_resources`, `compose_images`, and `audit_tail`. The monitoring loop currently uses three of them (`docker_events_snapshot`, `compose_logs`, `host_resources`).

1. Host aliases, Compose directories and projects, service names, and the local Docker context are checked against allowlist regexes before a command is built. `COMPOSE_FILES` is checked at startup. Every argument is passed through `shlex.quote`.
2. On the monitor host, `ssh` or `docker` runs with `shell=False`, `stdin=DEVNULL`, and `start_new_session=True`, with output caps and `SIGTERM` then `SIGKILL` of the process group on timeout. On the remote host, sshd runs the template string through the account's login shell, which is why quoting matters.
3. SSH always uses `BatchMode=yes`, `StrictHostKeyChecking=yes`, `PasswordAuthentication=no`, and `KbdInteractiveAuthentication=no`.
4. Local Docker (`LOCAL_TRANSPORT=local`) is only allowed for the `local` slot and needs an explicit Compose directory and project.

## Consequences

- Target servers need no agent and no open metrics port.
- A bad service name, container output, or tool call from the AI triage path cannot add commands, because only the fixed templates exist and their arguments are validated and quoted.
- The commands are read-only, but the account running them needs Docker access, which is root-equivalent. That has to be limited on the server with `authorized_keys` options and a forced-command wrapper, or with a read-only Docker socket proxy. See the operations runbook.
- The local AI CLI, when enabled, runs on the monitor host with its own tools. What it can read is governed by its vendor sandbox, not by these templates.
- A new diagnostic means a code change with tests in `ssh.py`, not a shell command in `.env`.

## Extension: durable event journal

The optional `event_journal` read template is the eighth template. Its pinned
helper, journal/project and bounded UUID/sequence arguments follow the same
read-only SSH policy. The separate host recorder is installed manually and writes
only its own local journal; it is never installed or started through the laptop
collector. See [durable event history](../event-history.md).
