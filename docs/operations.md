# Operations runbook

How to run stackWatch in a RAM-bounded Colima environment or natively under systemd, limit the SSH key on the servers it watches, set up HTTPS for iPhone Web Push, and work through common problems.

## Running in Colima (RAM-bounded VM + Docker)

When `colima` and `docker` are installed, `make setup` automatically creates a dedicated `stackwatch` Colima profile (`1` CPU, `1 GiB` VM RAM, `10 GiB` disk, `autoActivate: false` so your existing `default` profile is untouched) and starts the stackWatch container with a hard zero-swap `256 MiB` RAM cap (`mem_limit = memswap_limit = 256m`), backed by the empirical measurements in [docs/ram-sizing.md](ram-sizing.md).

```bash
make setup          # bootstraps deps/.env/certs, provisions Colima VM, and launches stackWatch
make colima-status  # inspect Colima VM status and live container RAM usage
make colima-logs    # tail Gunicorn and supervisor logs
make colima-down    # stop the stackWatch container
make colima-stop    # stop both the container and the stackwatch Colima VM
```

- **Independent remote SSH monitoring from inside Colima:** `docker-compose.yml` mounts `${STACKWATCH_SSH_DIR:-~/.ssh}` read-only into `/run/stackwatch-ssh`, and `deploy/docker-entrypoint.sh` copies it into `/home/stackwatch/.ssh` with `0700`/`0600` permissions owned by the non-root `stackwatch` user before starting Gunicorn. Any host alias configured in `~/.ssh/config` (with keys referenced via `~/.ssh/<key>` and host keys in `~/.ssh/known_hosts`) works seamlessly from inside Colima against any remote server.
- **Disabling Colima (bare Linux VPS / systemd):** Set `COLIMA_ENABLED=false` in `.env` (or run `COLIMA_ENABLED=false make setup`) to skip Colima and run natively with `make run` or the systemd unit below.
- **Tuning allocated RAM:** Override `COLIMA_MEMORY_GIB` (default `1`) and `STACKWATCH_CONTAINER_MEMORY` (default `256m`) in `.env` or environment variables; see [deploy/colima.yaml](../deploy/colima.yaml) and [docs/configuration.md](configuration.md#colima-and-container-runtime).

## Running under systemd

A sample unit is in `deploy/stackwatch.service`. It runs Gunicorn with one `gthread` worker and sets `UMask=0077`, `NoNewPrivileges=true`, and `PrivateTmp=true`.

The sample has no `User=` or `Group=`, so as written it runs as root. For anything beyond a test machine, add a dedicated service user. That user needs to own the SSH config and keys, and needs Docker access if `LOCAL_ENABLED=true`.

1. Put the repository at `/opt/stackwatch`, or change `WorkingDirectory`, `EnvironmentFile`, and `ExecStart` in the unit.
2. Run `make setup`, then generate `ADMIN_PASSWORD_HASH` with `uv run stackwatch hash-password`.
3. Tighten permissions on secrets and keys:
   ```bash
   chmod 700 certs credentials state
   chmod 600 .env certs/server.key
   chmod 600 certs/ca.key 2>/dev/null || true
   chmod 600 credentials/*.json 2>/dev/null || true
   ```
4. Validate the configuration:
   ```bash
   uv run stackwatch validate-config --env-file /opt/stackwatch/.env --require-tls
   ```
5. Install and start the unit:
   ```bash
   sudo cp deploy/stackwatch.service /etc/systemd/system/stackwatch.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now stackwatch
   sudo systemctl status stackwatch
   ```

Then check that it answers:

```bash
curl -k https://localhost:8443/healthz
# {"status":"ok"}
```

## Remote SSH hosts

stackWatch uses the OpenSSH client in non-interactive mode with strict host key checking, so nothing has to be installed on the servers it watches:

```text
ssh -o BatchMode=yes \
    -o StrictHostKeyChecking=yes \
    -o ConnectTimeout=<2..30> \
    -o PasswordAuthentication=no \
    -o KbdInteractiveAuthentication=no \
    [-o UserKnownHostsFile=<path>] \
    [-i <identity_file> -o IdentitiesOnly=yes] \
    -- <SSH_HOST_ALIAS> <template command>
```

### Preparing a host

1. Generate a dedicated SSH key pair for monitoring on the stackWatch host and `chmod 600` the private key.
2. Add a host alias in `~/.ssh/config` that matches `PRODUCTION_SSH_HOST_ALIAS` or `STAGING_SSH_HOST_ALIAS`.
3. Add the server's host key to `known_hosts` (or to `*_SSH_KNOWN_HOSTS_FILE`) before enabling the environment. `StrictHostKeyChecking=yes` is always set, so an unknown or changed host key makes the connection fail.
4. Give the remote account only what the commands below need, then restrict the key as described in the next section.

### Commands stackWatch can run

These seven templates are the only commands stackWatch knows how to send. None of them write files, change configuration, or stop, restart, or exec into containers. The monitoring loop currently uses `docker_events_snapshot`, `compose_logs`, and `host_resources`; `compose_ps` and `clock_check` are reserved for AI triage tools, and `compose_images` and `audit_tail` have no callers yet.

| Template | Remote command |
| --- | --- |
| `clock_check` | `date -u +%s` |
| `compose_ps` | `docker compose [--project-directory <dir>] [-p <proj>] [-f <file>...] ps --format json` |
| `compose_logs` | `docker compose ... logs --no-color --no-log-prefix --timestamps --tail <1..1000> [--since <iso>] <service>` |
| `docker_events_snapshot` | `docker events --since <since> --until 0s --filter type=container [--filter label=com.docker.compose.project=<proj>] --format '{{json .}}'` |
| `host_resources` | `df -P /; echo '---MEM---'; free -m; echo '---STATS---'; docker stats --no-stream --format '{{json .}}'` |
| `compose_images` | `docker compose ... images --format json` |
| `audit_tail` | `tail -n <1..1000> <audit_source>` |

Unknown templates and host, path, or service values that fail the regex checks are rejected before `ssh` starts. Tail counts are clamped to 1 to 1000, and time arguments are shell-quoted. `audit_tail` can read any file the remote account can read, so keep that account's file access narrow.

On the monitor host, `ssh` (or `docker` for local transport) runs with `shell=False` and `stdin=DEVNULL` in its own process group. On the remote side, sshd hands the command string to the account's login shell; `host_resources` relies on that for its `;` separators, which is why every argument is `shlex.quote`d. When a command runs past `SSH_TIMEOUT_SECONDS`, stackWatch sends `SIGTERM` to the local process group, waits 1.5 seconds, and then sends `SIGKILL`. The remote command can keep running briefly after the local `ssh` exits.

In local mode, `host_resources` runs `docker --context <ctx> compose ... stats --no-stream --format json` instead of plain `docker stats`.

### Enforcing read-only access on the target server

Docker access is root-equivalent: anyone who can talk to the Docker daemon can start a privileged container. The templates above are read-only, but the key that runs them is not, so restrict it on the server as well.

In the remote user's `~/.ssh/authorized_keys`:

```text
command="/usr/local/bin/stackwatch-ro",restrict,from="<MONITOR_IP>" ssh-ed25519 AAAA... stackwatch-ro
```

- `restrict` turns off port, X11, and agent forwarding and PTY allocation.
- `from="<MONITOR_IP>"` only accepts the key from the stackWatch host.
- `command="/usr/local/bin/stackwatch-ro"` runs a wrapper instead of the requested command. The repository does not ship this script; you write it. It should match `$SSH_ORIGINAL_COMMAND` against patterns for the templates above (they contain variable parts such as `--since`, `--tail`, and quoted service names) and exit non-zero for anything else.

Another option is to point Docker reads at a read-only Docker socket proxy (for example one configured with `POST=0`) instead of the real socket. If you add templates in `src/collectors/ssh.py`, update the table above and your wrapper.

## TLS and iPhone Web Push

Browser push and `Secure` cookies need HTTPS that the device trusts.

### Desktop with mkcert

```bash
make cert
```

This writes `certs/server.crt` and `certs/server.key` (`0600`) for `localhost`, `127.0.0.1`, `stackwatch.local`, and your primary LAN IP.

### iPhone (iOS 16.4+) over LAN with a private Root CA

1. Create a local Root CA (`certs/ca.crt`, valid 825 days) and a server certificate (`certs/server.crt`, valid 397 days):
   ```bash
   bash scripts/gen_certs.sh ./certs stackwatch.local <LAN_IP>
   ```
   Keep `certs/ca.key` and `certs/server.key` (`0600`) on the host.
2. In `.env`, set `TLS_CERT_FILE=./certs/server.crt`, `TLS_KEY_FILE=./certs/server.key`, `PUBLIC_CA_CERT_FILE=./certs/ca.crt`, and `APP_ORIGIN=https://<LAN_IP_OR_HOST>:8443`. If the LAN IP changes, add the new addresses to `TRUSTED_HOSTS`. `TRUSTED_HOSTS=*` also works but turns off the Host check and weakens the Origin check.
3. On the iPhone, open `https://<LAN_IP_OR_HOST>:8443/setup/certificate` in Safari and download `stackwatch-root-ca.crt`.
4. Install the profile under Settings > General > VPN & Device Management.
5. Turn on full trust under Settings > General > About > Certificate Trust Settings.
6. Open `APP_ORIGIN` in Safari again and confirm there is no certificate warning. Then tap Share > Add to Home Screen, open stackWatch from the Home Screen, sign in, and tap the bell.

If notification permission is granted but service worker registration fails, the device does not trust the server certificate yet.

## Playbooks

### Rotate credentials or sign out every session

1. For a new password, generate a new hash:
   ```bash
   uv run stackwatch hash-password
   ```
2. Generate a new `SESSION_SECRET` (at least 32 characters):
   ```bash
   python3 -c "import secrets; print(secrets.token_hex(32))"
   ```
3. Change `AUTH_CONFIG_VERSION` in `.env`, for example from `1` to `2`.
4. Run `make validate` and restart stackWatch. Settings are read at startup, so old `sw_session` cookies stop working once the new process is up, because `validate_session()` checks both the signature and `AUTH_CONFIG_VERSION`.

### `LockAcquisitionError` at startup

`state/supervisor.lock` is held with `flock` by the running worker's open file descriptor.

1. Read the PID in the file and look up the process: `ps -fp $(cat state/supervisor.lock)`.
2. Check that only one Gunicorn worker is running and that `gunicorn.conf.py` still has `workers = 1`.
3. Stop the stray process with `kill -TERM <pid>`. Do not delete `state/supervisor.lock` while another worker is running: a new file gets a new lock, and two supervisors would then poll at the same time.

### Push delivery failures

Look at `outbox_notifications`, `delivery_attempts`, and `devices`:

```bash
sqlite3 state/stackwatch.sqlite3 "
  SELECT id, environment, category, status, attempts, next_attempt_at
  FROM outbox_notifications
  ORDER BY id DESC LIMIT 20;
"

sqlite3 state/stackwatch.sqlite3 "
  SELECT da.outbox_id, da.device_id, da.attempted_at, da.outcome, da.error_detail
  FROM delivery_attempts da
  ORDER BY da.id DESC LIMIT 20;
"
```

What the statuses mean:

- `skipped_disabled`: `FCM_ENABLED=false`.
- `no_authorized_devices`: no active, unexpired device subscribes to that environment and category. Check with `SELECT id, label, status, environments_json, categories_json, subscription_expires_at FROM devices;`.
- `retrying`: FCM returned 429, 500, 502, 503, or 504, or there was a network or OAuth refresh error. It is retried after 15, 30, 60, and 120 seconds, up to 5 attempts in total, then marked `failed`. Each retry goes to every subscribed device again, so devices that already got the push may get it twice.
- `provider_accepted` on the outbox row means at least one device accepted. Check `delivery_attempts` for the per-device results.
- `invalid_registration` in `delivery_attempts`: FCM returned HTTP 400 or 404 containing `UNREGISTERED` or `INVALID_ARGUMENT`, and the device was marked `invalid_token`. Re-enroll it from the installed app. `INVALID_ARGUMENT` can also mean a malformed payload, so if several devices flip at once, suspect the payload.

### Collection gaps

When a daily summary lists gaps or a `monitor_health` alert fires, check `collection_cursors`:

```bash
sqlite3 state/stackwatch.sqlite3 "
  SELECT source_key, cursor_value, gap_detected, gap_reason, updated_at
  FROM collection_cursors
  WHERE gap_detected = 1;
"
```

- `docker_256_event_buffer_limit_reached`: 256 or more container events between polls. Shorten the interval or narrow `*_COMPOSE_PROJECT`.
- `malformed_event_lines:N`: Docker returned lines that did not parse as JSON.
- `output_truncated` / `log_batch_truncated`: stdout went over `MAX_LOG_BYTES_PER_BATCH` (256 KiB by default) or stderr went over 32 KiB. Raise the limit or quiet the noisy container.
- `ssh_exit_<code>_timeout` (for example `ssh_exit_-1_timeout`): the Docker events command ran past `SSH_TIMEOUT_SECONDS`. Check reachability, host load, and `known_hosts`.
- `log_fetch_failed_exit_<code>`: the `compose_logs` command failed.
- `container_replaced`: the log cursor saw a different container ID.

The flag reflects the most recent cycle only, so a gap that has since cleared will not show here.

### Back up SQLite

The database runs in WAL mode, so use SQLite's online backup instead of copying the file while stackWatch is running:

```bash
sqlite3 state/stackwatch.sqlite3 ".backup state/stackwatch-backup.sqlite3"
chmod 600 state/stackwatch-backup.sqlite3
```

The backup includes raw FCM tokens in `devices`. Every cycle prunes `availability_observations`, `normalized_events`, `docker_events`, and resolved `incidents` older than `RETENTION_DAYS`.
