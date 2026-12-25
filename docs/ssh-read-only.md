# Require server-enforced read-only SSH

A private dashboard and stackWatch's Python allowlist do not restrict a stolen SSH
key. Before enabling a remote target, restrict a **dedicated monitoring key on that
target server**. Do not use an administrative or root key for monitoring.

Stage and production access, setup and verification are manual-only: the operator
runs every remote action. Coding agents must not connect, test keys, or start a
monitor that polls those environments. Keep connection details and private keys out
of repository documents; examples here use placeholders.

## Required account and key restrictions

Use an unprivileged account with only the required project's observations available.
Do not grant unrestricted `sudo`, a raw Docker socket or `docker` group membership;
Docker access is effectively root-equivalent. Use an audited intermediary or tightly
scoped helper for Docker reads. A proxy setting such as `POST=0` alone does not prove
read-only access: review allowed methods, endpoints and the helper's permissions.

In the monitored account's `~/.ssh/authorized_keys`, restrict its monitoring public
key, preserving a separate administrator recovery identity:

```text
command="/usr/local/bin/stackwatch-ro",restrict ssh-ed25519 <PUBLIC_KEY> stackwatch-monitor
```

For a stable monitor egress or VPN address, optionally add a source constraint:

```text
command="/usr/local/bin/stackwatch-ro",restrict,from="<FIXED_MONITOR_OR_VPN_IP>" ssh-ed25519 <PUBLIC_KEY> stackwatch-monitor
```

`restrict` disables PTY, forwarding and user SSH rc execution; it does not itself
restrict executable commands. `command=` forces the wrapper for that key; the
requested string is in `SSH_ORIGINAL_COMMAND`. See the
[OpenSSH reference](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT).

## Wrapper contract

**This repository does not ship or install `stackwatch-ro`.** An administrator must
install and verify a wrapper before treating the key as restricted:

- Root owns the wrapper and its parent directories. The monitoring account cannot
  modify it, trusted configuration, executable paths or helper environment.
- Deny empty/interactive commands, unknown operations, file transfers and unsupported
  arguments. Never send `SSH_ORIGINAL_COMMAND` to `eval`, `sh -c`, or another general
  shell executor. Prefix matching with arbitrary suffixes is unsafe.
- Parse accepted formats and rebuild fixed argument arrays. Pin the project, Compose
  files, services and audit log files; bound timestamps, log counts, runtime and output.
- Permit only needed [command templates](operations.md#commands-stackwatch-can-run).
  The collection loop needs container events, `compose_ps --all` snapshots, Compose
  logs and host resources. Log recovery requires bounded `--since` / `--until`
  timestamps with `--tail all`; byte and runtime limits still apply on the client.
  Administrators must manually update and verify an existing wrapper’s argument
  policy before activating this collector version on a remote target.
  Implement the compound host-resource template as separate fixed invocations rather
  than executing its shell text. Only enable other templates when their callers are needed.
- Durable history optionally allows the installed `event_journal` helper’s `read`
  operation, pinned to one journal/project and bounded UUID/sequence arguments.
  Never permit its `capture` operation through the monitoring SSH identity. The
  operator separately installs the host recorder using [event-history.md](event-history.md).
- No container exec/start/stop/restart, arbitrary file reads, configuration writes,
  privilege escalation or forwarding. `audit_tail`, if enabled, must name approved logs.

## Manual verification before activation

Prerequisites: keep a separate administrator recovery session, install the reviewed
wrapper and account restrictions, and verify the server host key by a trusted channel.
The operator performs these checks from their own terminal in order:

1. Run each required read-only template using the dedicated identity. Expect bounded
   observations from the approved project and a successful exit.
2. Attempt an interactive session and a harmless unsupported command, such as
   `printf probe`. Expect refusal without executing the requested command. Confirm
   file transfer and forwarding are refused. Do not test destructive commands.
3. Inspect effective account/helper permissions. Confirm there is no unrestricted
   Docker socket, writable wrapper/configuration or second unrestricted copy of the key.
4. Reconnect and repeat the checks; retain the operator's result before manually
   enabling the target. Application-side tests alone do not prove server enforcement.

Expected effect: the key retrieves only server-approved observations. Writing this
guide performs no remote installation, operation or verification.
