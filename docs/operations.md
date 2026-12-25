# Operations runbook

How to run stackWatch in a RAM-bounded Colima environment or natively under systemd, limit the SSH key on the servers it watches, set up HTTPS for iPhone Web Push, and work through common problems.

## Keeping the monitoring laptop available

Keep the monitoring laptop connected to its charger during monitoring to reduce
the risk of a battery shutdown. Configure its plugged-in power settings to stay
awake, and check the lid-close setting if monitoring with the lid closed. A dark
or locked screen is fine as long as the laptop stays awake and stackWatch runs.

Charging does not prevent Wi-Fi or internet loss, sleep, application crashes, or
power outages. While the laptop sleeps, collection stops; without internet,
remote checks and phone push delivery cannot succeed. The local network check
is still not connected, so failed remote probes can incorrectly count as server
downtime when the laptop loses connectivity. Keeping the charger connected is
an operating practice, not a fix for that pending detection issue.

## Verifying email submission and receipt

SMTP email does not use an HTTP 200 acknowledgment. A final SMTP **250** after
DATA means that the submission server accepted responsibility for delivering or
relaying the message. Inbox placement and reading remain separate checks.
See [RFC 5321, section 6.1](https://www.rfc-editor.org/rfc/rfc5321#section-6.1)
and [Python's SMTP client reference](https://docs.python.org/3.12/library/smtplib.html#smtplib.SMTP.sendmail).

On the monitoring laptop, sign in to stackWatch and inspect the report through
`GET /api/v1/notifications/reports/<id>` using the existing authenticated session.
No staging/production host access is needed. Inspect the latest delivery attempt:

1. `smtp_accepted` with `smtp_code: 250` confirms server acceptance for all listed
   recipients. `smtp_partially_accepted` confirms only the accepted count; check
   rejected addresses before retrying. The API returns HTTP 400 for partial sends.
2. Use its `message_id` to find the message in the email provider's delivery logs
   or dashboard, if offered. A provider delivery event establishes delivery to a
   receiving mail server; it may still be filtered into spam. Provider integration
   and authenticated delivery/bounce callbacks are not configured in stackWatch.
3. In the recipient mailbox, search the report's subject/date and check Spam/Junk.
   Open its original headers to match `Message-ID` to the attempt. The recipient's
   confirmation establishes actual receipt; stackWatch continues to label this
   `inbox_delivery: unconfirmed` because it cannot inspect that mailbox.
4. Check the sender's bounce messages if it does not arrive. A later bounce is
   possible even after SMTP acceptance. An email in Sent is not proof of receipt.

Do not treat `delivery_unknown` or an unfinished `submission_pending` after a
crash as a definite failure: check the provider or mailbox before resending to
avoid duplicates. A dropped connection during QUIT does not change a final 250
to failure. stackWatch does not automatically resend partial or unknown sends.
Reports from before response tracking have null Message-ID/code evidence;
their historical acceptance cannot be retrospectively upgraded to inbox delivery.

## Running in Colima (RAM-bounded VM + Docker)

When `colima` and `docker` are installed, `make setup` automatically creates a dedicated `stackwatch` Colima profile (`1` CPU, `1 GiB` VM RAM, `10 GiB` disk, `autoActivate: false` so your existing `default` profile is untouched) and starts the stackWatch container with a hard zero-swap `256 MiB` RAM cap (`mem_limit = memswap_limit = 256m`), backed by the empirical measurements in [docs/ram-sizing.md](ram-sizing.md).

```bash
make setup          # bootstraps deps/.env/certs, provisions Colima VM, and launches stackWatch
make colima-status  # inspect Colima VM status and live container RAM usage
make colima-logs    # tail Gunicorn and supervisor logs
make colima-down    # stop the stackWatch container
make colima-stop    # stop both the container and the stackwatch Colima VM
```

- **SSH key isolation:** the existing `docker-compose.yml` mounts only the file explicitly selected by `STACKWATCH_SSH_KEY_FILE`; it never mounts the personal SSH directory, config, other keys, or agent. Startup copies only that file for the non-root user. Connection details and a verified public host-key pin come from `.env`; personal aliases are not imported. Empty selection mounts `/dev/null` and exposes no key. See [SSH isolation and migration](ssh-isolation.md).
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

## One-device enrollment, then laptop-only access (native Gunicorn)

This limits notification registrations, not database user records. Login still uses
the one owner configured in `.env`. On the **monitoring laptop**, set:

```dotenv
MAX_DEVICES=1
ENROLLMENT_AUTO_CLOSE=true
```

Prerequisites: native `gunicorn.conf.py` with one worker, configured FCM, trusted HTTPS
and a trusted private enrollment network. `BIND_HOST` is the enrollment interface.
Never publish this port to the internet or expose a reverse proxy/tunnel into the
loopback listener: a local proxy appears local and bypasses the socket-peer check.
Automatic closure is opt-in for compatibility with container deployments.

1. Validate locally: `uv run stackwatch validate-config --env-file .env --require-tls`.
   Start/restart only the local monitor using its existing native launch method after
   checking enabled targets. An agent must not start a configuration polling stage or
   production. Configuration changes require a restart.
2. On the phone, open the configured HTTPS origin over Wi-Fi, sign in and allow
   notifications with the bell. Successful token registration takes the one slot,
   clears the browser cookie and invalidates all previously issued login cookies.
   Denied permission or failed registration leaves enrollment open.
3. Closure is persisted immediately; all further non-loopback HTTP requests receive
   `403`, including sign-in and public assets. Gunicorn's watcher then gracefully
   reloads onto `127.0.0.1:<PORT>`, closing the enrollment socket. The replacement
   waits for the old supervisor's lock; monitoring may pause briefly during handover.
   Restarting preserves closure.
4. The phone may disconnect from Wi-Fi. The laptop keeps its internet connection:
   no Wi-Fi adapter is disabled. Existing FCM subscriptions remain registered and
   outbound alerts can continue while both devices have internet. Dashboard links
   cannot open on the phone while LAN access is closed.

Verification: `uv run stackwatch enrollment status --env-file .env` reports closed;
`ss -ltn` shows only `127.0.0.1:<PORT>` for stackWatch. A **fresh** HTTPS request
from another LAN device fails to connect (or receives `403` during rebind).
Verify an actual phone alert separately: saving a token does not prove delivery.
Preserve `APP_ORIGIN` for the enrolled origin; manage the dashboard on the laptop
at `https://localhost:<PORT>` with a certificate valid for localhost.

Local owner commands, from the project folder using the service's configuration:

```bash
uv run stackwatch enrollment status --env-file .env
uv run stackwatch enrollment close --env-file .env
# After revoking the old device through the local authenticated API:
uv run stackwatch enrollment open --env-file .env
```

`close` invalidates sessions and closes LAN access; `open` invalidates sessions and
restores the configured enrollment listener. Opening fails while the active-device
limit is full. Revocation/invalidation never automatically reopens enrollment.
To replace a device, sign in locally, use `GET /api/devices` and the CSRF-protected
`DELETE /api/devices/<id>` to revoke it, then explicitly reopen enrollment.
Cleared browser data or stale/changed tokens can require this maintenance; permanent
delivery is not guaranteed. See [Firebase registration management](https://firebase.google.com/docs/cloud-messaging/manage-tokens)
and [background message handling](https://firebase.google.com/docs/cloud-messaging/web/receive-messages).

**Containers:** loopback inside a container is not laptop loopback. Do not enable
this automatic native mode unchanged in Docker/Colima or behind a proxy. Arrange
and verify host-side loopback publishing/firewall rules separately after enrollment.

## Remote SSH hosts

stackWatch uses the OpenSSH client in non-interactive mode with strict host key checking. Container SSH ignores personal/system config and agents and requires explicit connection data; follow [SSH isolation](ssh-isolation.md). The following older alias/config form remains available only for native execution without `SSH_HOSTNAME`:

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

Use a dedicated restricted identity. For containers, select its key file and set
the explicit hostname/user/port/public host-key pin as described in the isolation
guide. For legacy native execution only, an SSH config alias and a known-hosts
file are still supported. Never disable host-key checking. Setup and verification
on staging and production are manual-only. Give the remote account only what the
commands below need, then restrict the key as described in the next section.

### Commands stackWatch can run

These eight templates are the only commands stackWatch knows how to send. None of them write files, change configuration, or stop, restart, or exec into containers. The monitoring loop uses `docker_events_snapshot` (or the optional `event_journal` reader), `compose_ps`, `compose_logs`, and `host_resources`; `clock_check` is reserved for AI triage tools, and `compose_images` and `audit_tail` have no callers yet.

| Template | Remote command |
| --- | --- |
| `clock_check` | `date -u +%s` |
| `event_journal` | `python3 <pinned-reader> read --path <pinned-journal> --project <project> --after <source-id:sequence> --max-bytes <bounded-count>` (optional durable mode) |
| `compose_ps` | `docker compose [--project-directory <dir>] [-p <proj>] [-f <file>...] ps --all --format json` |
| `compose_logs` | `docker compose ... logs --no-color --no-log-prefix --timestamps --tail all --since <iso> --until <iso> <service>` |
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
- `command="/usr/local/bin/stackwatch-ro"` runs an administrator-reviewed wrapper instead of the requested command. The repository does not ship it. Parse supported formats and rebuild fixed invocations; never execute `$SSH_ORIGINAL_COMMAND` as shell text or accept arbitrary suffixes.

Follow [Require server-enforced read-only SSH](ssh-read-only.md) before enabling a target.
A proxy needs an audited read-endpoint allowlist; `POST=0` alone is insufficient.
Update the wrapper and table whenever the collector templates change.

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

### Network assumptions and log catch-up

This local setup uses stable, always-on Wi-Fi on the monitoring laptop. The phone
may use Wi-Fi or mobile data to receive pushes, provided the monitor has internet
access. Phone mobile data does not keep the laptop connected unless the laptop
actually switches to that connection.

If the laptop loses Wi-Fi, remote collection and push delivery can stop. That is a
monitoring blind spot, not proof that the monitored server went down. The default
local-network check remains unwired, so failed HTTP probes can still be classified
as server downtime. This limitation is accepted for this setup; stored logs cannot
reconstruct the HTTP health samples that were never taken.

After connectivity returns, or after stackWatch restarts, each service resumes
from its last completed log window. Collection reads every available line between
`--since` and `--until`, rather than taking only the last 200 lines. Windows cover
at most five minutes, with up to four requests per service per cycle. An oversized
response is retried over a smaller window; the unfinished bound is saved between
cycles and restarts. Already stored overlap is deduplicated. Container snapshots
also detect a replacement whose Docker events were missed during the gap.

A log monitor-health warning remains open until catch-up reaches the current
collection boundary. Recovered errors can generate notifications after the event;
their original event times remain in stored history. To verify catch-up locally,
check that the service’s `logs:` cursor advances, its gap clears, expected retained
log records appear once, and an observed container replacement queues one alert.
Tests simulate disconnects without stopping the monitored backend. Stage and
production verification remains manual-only.

Recovery depends on Docker’s retained, readable logs. Deleted/rotated logs and logs
from removed containers cannot be recovered. If one timestamp interval alone
exceeds the byte cap, collection stays flagged as
`log_timestamp_density_exceeds_batch_limit`; review log volume and the existing
`MAX_LOG_BYTES_PER_BATCH` setting before increasing it. Do not describe a cleared
checkpoint as proof that Docker retained every historical line.

### Durable lifecycle recording while the laptop is offline

Install and verify the independent host recorder before enabling
`<ENV>_EVENT_JOURNAL_PATH`. Follow the [manual durable-history runbook](event-history.md).
The monitor only exports the journal; it never installs or starts the remote
recorder. Stage and production installation, account/socket setup, forced-command
updates and activation are manual-only. An inactive recorder, source replacement
or retention overrun remains visible, rather than implying full history.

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
- `log_fetch_failed_exit_<code>`: the `compose_logs` command failed; its last completed checkpoint is preserved.
- `log_backlog_pending`: bounded catch-up is still in progress.
- `log_timestamp_density_exceeds_batch_limit`: even the smallest interval is over the output cap; unread logs are not skipped.
- `log_window:*` rows: saved upper bounds for replay windows awaiting completion.
- `container_replaced`: the log cursor saw a different container ID.

The flag reflects the most recent cycle only, so a gap that has since cleared will not show here.

### Back up SQLite

The database runs in WAL mode, so use SQLite's online backup instead of copying the file while stackWatch is running:

```bash
sqlite3 state/stackwatch.sqlite3 ".backup state/stackwatch-backup.sqlite3"
chmod 600 state/stackwatch-backup.sqlite3
```

The backup includes raw FCM tokens in `devices`. Every cycle prunes `availability_observations`, `normalized_events`, `docker_events`, and resolved `incidents` older than `RETENTION_DAYS`.
