# Operations runbook

Steps for running stackWatch under systemd, configuring read-only remote SSH keys, setting up HTTPS for iPhone Web Push, and debugging common runtime issues.

## Deployment with systemd

A reference unit file lives at `deploy/stackwatch.service`. It runs Gunicorn with one `gthread` worker, sets `UMask=0077`, and turns on `NoNewPrivileges=true` and `PrivateTmp=true`. The sample unit does not set `User=` or `Group=`; if you run it under a dedicated service user, make sure that user owns the SSH config/keys and has Docker access if `LOCAL_TRANSPORT=local` is enabled.

1. Place the repository at `/opt/stackwatch` (or update `WorkingDirectory`, `EnvironmentFile`, and `ExecStart` in the unit file).
2. Run `make setup` and generate `ADMIN_PASSWORD_HASH` with `uv run stackwatch hash-password`.
3. Check file permissions on secrets and private keys:
   ```bash
   chmod 700 certs credentials
   chmod 600 .env certs/server.key
   chmod 600 certs/ca.key 2>/dev/null || true
   chmod 600 credentials/*.json 2>/dev/null || true
   ```
4. Validate configuration before starting the service:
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

Check liveness after startup:

```bash
curl -k https://localhost:8443/healthz
# {"status":"ok"}
```

## Remote SSH host setup

Remote collection uses OpenSSH in non-interactive mode with strict host-key checks so you do not need to install any agent on production or staging servers:

```text
ssh -o BatchMode=yes \
    -o StrictHostKeyChecking=yes \
    -o ConnectTimeout=<2..30> \
    -o PasswordAuthentication=no \
    -o KbdInteractiveAuthentication=no \
    [-o UserKnownHostsFile=<path>] \
    [-i <identity_file> -o IdentitiesOnly=yes] \
    -- <SSH_HOST_ALIAS> <reviewed_template>
```

### Preparing a remote host

1. Generate a dedicated monitoring SSH keypair on the stackWatch host and set the private key to `chmod 600`.
2. Add a host alias in `~/.ssh/config` matching `PRODUCTION_SSH_HOST_ALIAS` or `STAGING_SSH_HOST_ALIAS`.
3. Add the server's host key to `known_hosts` (or `*_SSH_KNOWN_HOSTS_FILE`) before enabling the environment. Because `StrictHostKeyChecking=yes` is always on, unknown or changed host keys fail closed.
4. Limit the remote account to the minimum permissions needed for the read-only commands below.

### Exact commands executed on remote hosts

stackWatch performs strictly **read-only outage detection**. The seven templates below are the only commands it can execute over SSH—none of them modify files, alter configuration, or stop, restart, or exec into containers. Any unknown template or unsafe parameter is rejected before SSH starts.

| Template | Remote command |
| --- | --- |
| `clock_check` | `date -u +%s` |
| `compose_ps` | `docker compose [--project-directory <dir>] [-p <proj>] [-f <file>...] ps --format json` |
| `compose_logs` | `docker compose ... logs --no-color --no-log-prefix --timestamps --tail <1..1000> [--since <iso>] <service>` |
| `docker_events_snapshot` | `docker events --since <since> --until 0s --filter type=container [--filter label=com.docker.compose.project=<proj>] --format '{{json .}}'` |
| `host_resources` | `df -P /; echo '---MEM---'; free -m; echo '---STATS---'; docker stats --no-stream --format '{{json .}}'` |
| `compose_images` | `docker compose ... images --format json` |
| `audit_tail` | `tail -n <1..1000> <audit_source>` |

Every command runs with `shell=False` and `stdin=DEVNULL` in its own process group. If a command hits `SSH_TIMEOUT_SECONDS`, stackWatch sends `SIGTERM` to the whole process group, waits 1.5 seconds, and sends `SIGKILL` if it is still running.

### Enforcing read-only access on the target server

You do not need to rely on stackWatch's client-side allowlist alone. Lock down the dedicated monitoring key in the remote user's `~/.ssh/authorized_keys` file so the server itself rejects any command outside the approved read-only list:

```text
command="/usr/local/bin/stackwatch-ro",restrict,from="<MONITOR_IP>" ssh-ed25519 AAAA... stackwatch-ro
```

- `restrict` disables port forwarding, X11 forwarding, agent forwarding, and interactive PTY shells.
- `from="<MONITOR_IP>"` restricts the key to your stackWatch host IP.
- `command="/usr/local/bin/stackwatch-ro"` runs a small wrapper script that checks `$SSH_ORIGINAL_COMMAND` against the read-only templates in the table above and exits non-zero on anything else.

Because raw Linux `docker` group membership grants root-equivalent access to the Docker daemon, always pair a Docker-capable monitoring key with a forced-command wrapper (`command="..."`) or route Docker reads through a read-only Docker socket proxy (`POST=0`). If you add more read-only templates in `src/stackwatch/collectors/ssh.py`, update this table and your server-side wrapper to match.

## TLS and iPhone Web Push setup

Browser PushManager and `Secure` cookies require trusted HTTPS.

### Desktop development with mkcert

```bash
make cert
```

`make cert` generates `certs/server.crt` and `certs/server.key` (`0600`) for `localhost`, `127.0.0.1`, `stackwatch.local`, and your primary LAN IP.

### iPhone (iOS 16.4+) over LAN with a private Root CA

1. Create the local Root CA (`certs/ca.crt`, valid 825 days) and SAN server certificate (`certs/server.crt`, valid 397 days):
   ```bash
   bash scripts/gen_certs.sh ./certs stackwatch.local <LAN_IP>
   ```
   Keep `certs/ca.key` and `certs/server.key` (`0600`) on the host machine.
2. Set `TLS_CERT_FILE=./certs/server.crt`, `TLS_KEY_FILE=./certs/server.key`, `PUBLIC_CA_CERT_FILE=./certs/ca.crt`, and `APP_ORIGIN=https://<LAN_IP_OR_HOST>:8443` in `.env`. If your LAN IP changes often, set `TRUSTED_HOSTS=*`.
3. Open `https://<LAN_IP_OR_HOST>:8443/setup/certificate` in Safari on your iPhone and download `stackwatch-root-ca.crt`.
4. Install the profile under Settings > General > VPN & Device Management.
5. Turn on full trust under Settings > General > About > Certificate Trust Settings.
6. Reopen `APP_ORIGIN` in Safari (confirm there is no certificate warning), tap Share > Add to Home Screen, open stackWatch from the Home Screen icon, sign in, and tap the bell icon.

If notification permission is granted but service worker registration fails, iOS or the browser does not trust the server certificate yet.

## Operational playbooks

### Rotate credentials or log out all sessions

1. Generate a new password hash if you are rotating the password:
   ```bash
   uv run stackwatch hash-password
   ```
2. Generate a new `SESSION_SECRET` (at least 32 characters):
   ```bash
   python3 -c "import secrets; print(secrets.token_hex(32))"
   ```
3. Bump `AUTH_CONFIG_VERSION` (for example, `1` to `2`) in `.env`.
4. Run `make validate` and restart stackWatch. All existing `sw_session` cookies stop working immediately because `validate_session()` checks both the HMAC signature and `AUTH_CONFIG_VERSION`.

### Diagnose `LockAcquisitionError` on startup

`state/supervisor.lock` uses an OS-level `flock` lock tied to the running worker's open file descriptor.

1. Check the PID inside `state/supervisor.lock` and look up the process (`ps -fp $(cat state/supervisor.lock)`).
2. Confirm only one Gunicorn worker is running and `workers = 1` is still set in `gunicorn.conf.py`.
3. Stop any stray process cleanly (`kill -TERM <pid>`). Do not delete `state/supervisor.lock` while another worker is still running, because creating a new file lets a second supervisor take a separate lock at the same time.

### Inspect FCM push delivery failures

Query `outbox_notifications`, `delivery_attempts`, and `devices` in SQLite:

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

Common outbox states and what to do:

- `skipped_disabled`: `FCM_ENABLED=false`, or `FIREBASE_PROJECT_ID` / `FIREBASE_CREDENTIALS_FILE` is missing.
- `no_authorized_devices`: no active, unexpired device subscribes to that environment and category. Check `SELECT id, label, status, environments_json, categories_json, subscription_expires_at FROM devices;`.
- `retrying`: temporary HTTP `429`/`5xx` or Google OAuth refresh error. stackWatch retries automatically with backoff up to 5 attempts.
- `invalid_registration` in `delivery_attempts`: Firebase returned `UNREGISTERED` or `INVALID_ARGUMENT`. The device is marked `invalid_token` automatically; re-enroll it from the installed PWA on your phone.

### Investigate collection gaps

Check `collection_cursors` when a daily summary lists gaps or a `monitor_health` alert fires:

```bash
sqlite3 state/stackwatch.sqlite3 "
  SELECT source_key, cursor_value, gap_detected, gap_reason, updated_at
  FROM collection_cursors
  WHERE gap_detected = 1;
"
```

- `docker_256_event_buffer_limit_reached`: 256 or more container events happened between polls. Lower `LOG_CHECK_INTERVAL_SECONDS` or narrow `*_COMPOSE_PROJECT`.
- `output_truncated` / `log_batch_truncated`: stdout hit `MAX_LOG_BYTES_PER_BATCH` (default 256 KiB). Raise `MAX_LOG_BYTES_PER_BATCH` or quiet noisy containers.
- `ssh_exit_*_timeout`: the remote command ran past `SSH_TIMEOUT_SECONDS`. Check network reachability, host load, and `known_hosts`.

### Back up SQLite safely

Because SQLite runs in WAL mode, use its online backup command while stackWatch is live instead of copying the file directly:

```bash
sqlite3 state/stackwatch.sqlite3 ".backup state/stackwatch-backup.sqlite3"
chmod 600 state/stackwatch-backup.sqlite3
```

Old rows in `availability_observations`, `normalized_events`, `docker_events`, and resolved `incidents` are pruned automatically on every cycle using `RETENTION_DAYS`.
