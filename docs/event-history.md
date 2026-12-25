# Durable Docker lifecycle history

## What this adds

Docker returns only its last 256 events, including when a client supplies `--since`.
See the [Docker event reference](https://docs.docker.com/reference/cli/docker/system/events/).
Polling from a sleeping laptop cannot preserve events that Docker has already
discarded. Durable mode therefore uses a small recorder **on the monitored host**,
independent of the laptop. The default agentless snapshot mode remains available,
with its existing history limitation.

The standalone Python helper subscribes to container events for one pinned Compose
project, stores them in a local SQLite journal and resumes after a Docker stream
disconnect. stackWatch only calls its read operation. Each export is bounded by
records and bytes; the next collection resumes using the source UUID and sequence.
Events, intermediate container replacements and the import checkpoint commit in
one laptop database transaction. Overlap is deduplicated. In durable mode,
deployment history follows ordered start events, so a current snapshot of C cannot
hide an offline A → B → C replacement chain. Replica identities are tracked
separately, and one-off job starts do not count as replacements. An initial snapshot can establish the
first identity; it is not proof of earlier history.

Only the project, service, Compose instance/one-off identity, container ID, action,
timestamp, exit code and OOM flag
are retained. Arbitrary labels, command arguments and image references are omitted.
The recorder writes its own journal only; it never starts, stops or changes the
monitored containers. It requires Python 3.12+ and the Docker CLI, without the Flask
application or its dependencies.

## Limits and explicit gaps

- The recorder must be running on the host while the laptop sleeps or disconnects.
  Running both on the sleeping laptop cannot observe another host during sleep.
- Startup/restart and stream disconnections are recorded as uncertain history.
  Replay cannot prove that Docker retained every event during a recorder outage.
- The host journal retains at most `--max-records` records (default 100000),
  including gap records. Size depends on event volume; this is a row limit, not a
  disk-byte guarantee. Monitor disk space and choose the limit for the actual host.
- Falling behind retention, replacing the journal, malformed/oversized source
  records and interrupted streams produce explicit history gaps. Gaps are imported
  as `history_gap` records and warning incidents. Later successful collection does
  not automatically erase or resolve those historical warnings.
- A stopped recorder or incomplete replay keeps collector health in warning.
  Laptop storage pressure pauses journal imports without advancing the checkpoint.
- The laptop's existing raw retention/archive policy still applies. Permanent
  archive summaries do not preserve every individual raw lifecycle record.
- Already discarded events, a lost host disk and deleted journals cannot be
  reconstructed. This feature does not promise unlimited or gap-free history.

## Manual installation on a monitored host

**Stage and production are manual-only.** These instructions are for the operator;
coding agents must not connect, transfer files, enable units or verify remote hosts.
Documentation and local tests do not establish that a remote recorder is installed.

Prerequisites: the operator has a reviewed copy of this revision on the target,
an existing unprivileged `stackwatch-events` service account/group, systemd,
Python 3.12+, Docker CLI, and an audited **local read-only Docker Unix socket**
accessible to that account. It must support the Docker CLI's version negotiation
and project-filtered event reads. Do not grant the SSH monitoring account raw
Docker socket access or Docker group membership. Arrange read-only group access
to the journal for the SSH monitoring identity without journal write permissions.
Keep the pinned, server-enforced SSH wrapper described in [ssh-read-only.md](ssh-read-only.md).

The operator runs the following **on the monitored host**, from the reviewed source
checkout, in order:

1. Verify the reviewed source files and choose the project, socket and retention
   limit. Install the stdlib-only helper and prepare a unit for editing:

   ```bash
   sha256sum src/collectors/event_journal.py deploy/stackwatch-event-journal.service
   sudo install -d -o root -g root -m 0755 /usr/local/libexec
   sudo install -o root -g root -m 0755 src/collectors/event_journal.py /usr/local/libexec/stackwatch-event-journal.py
   cp deploy/stackwatch-event-journal.service /tmp/stackwatch-event-journal.service
   ```

   Compare the hashes with the reviewed artifacts. The helper and its directory
   must not be writable by the monitoring identities.

2. Edit `/tmp/stackwatch-event-journal.service`: replace `<COMPOSE_PROJECT>` and
   `<READ_ONLY_DOCKER_SOCKET>`, and review `--max-records`. The socket must be a
   local absolute Unix path, never a remote Docker endpoint. Then install and
   start the single recorder:

   ```bash
   sudo systemd-analyze verify /tmp/stackwatch-event-journal.service
   sudo install -o root -g root -m 0644 /tmp/stackwatch-event-journal.service /etc/systemd/system/stackwatch-event-journal.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now stackwatch-event-journal.service
   sudo systemctl status --no-pager stackwatch-event-journal.service
   ```

   Expected effect: one recorder reads the approved project's Docker event stream
   and writes `/var/lib/stackwatch-events/events.sqlite3`. No application container
   is changed. The recorder holds a file lock to reject a second writer.

3. Verify export as the service account, substituting the same project:

   ```bash
   sudo -u stackwatch-events python3 /usr/local/libexec/stackwatch-event-journal.py read --path /var/lib/stackwatch-events/events.sqlite3 --project <COMPOSE_PROJECT> --after '' --max-bytes 262144
   ```

   Expect `version: 1`, the correct project, `recorder_active: true`, a source UUID
   and ordered sequences. Initial history uncertainty is expected. Do not invent a
   deployment to test this: verify event arrival during an independently authorized
   operation, or use the local fake-stream regression tests.

4. Manually extend the server's forced-command wrapper to allow **only** the pinned
   helper's `read` operation, pinned journal/project, valid UUID/sequence cursors and
   byte bounds. Deny `capture`, other paths/projects, arbitrary scripts and shell
   suffixes. Verify journal reads work through the restricted monitoring identity
   and unsupported commands remain refused. Read permission must not confer journal
   write permission. Run these remote checks manually before activation.

## Local development

For the existing native local target, the recorder may reuse the same owner and
approved local Unix Docker endpoint as the local collector, without granting new
permissions. Keep one recorder per project/journal, preserve its PID and file lock,
and leave remote targets disabled. Both processes sleeping on the same laptop
remain an accepted blind spot; independent host recording is required for remote
coverage. A native development recorder is not automatically installed at boot.

## Enable replay on the monitoring laptop

After the operator verifies the server-side prerequisite, set the chosen target's
configuration **on the laptop**, using `LOCAL`, `STAGING` or `PRODUCTION` as appropriate:

```dotenv
<ENV>_EVENT_JOURNAL_PATH=/var/lib/stackwatch-events/events.sqlite3
<ENV>_EVENT_JOURNAL_READER=/usr/local/libexec/stackwatch-event-journal.py
```

The paths refer to the monitored host for SSH transport. `<ENV>_COMPOSE_PROJECT`
must match the recorder. The export reuses `MAX_LOG_BYTES_PER_BATCH` (1024 through
1048576 bytes for durable mode); very small limits may not fit a single record.
For native local transport the same paths refer to the local host. Mount paths
explicitly if running stackWatch inside a container.

Validate configuration before a controlled local monitor restart. Enabling stage
or production would start remote polling, so the operator performs that activation
and its verification manually. No target is enabled by this change.

Verification: inspect `docker_journal:<environment>` in `collection_cursors`,
`docker_events`, `deployments`, and normalized records with `source='event_journal'`.
Sequences should advance without duplicates, intermediate replacement IDs should
appear in order, and collector health should recover once replay is current and
the recorder is active. Retained history-gap warnings remain visible independently.
The focused local regressions use a fake Docker executable and injected transports;
they do not contact any real server.

To disable durable replay, the operator clears `<ENV>_EVENT_JOURNAL_PATH` and
restarts the monitor, accepting the agentless snapshot history limit. To stop the
host recorder, the operator runs `sudo systemctl disable --now stackwatch-event-journal.service`
on that host. Preserve the journal and laptop state; do not delete them as rollback.
