# Enhancement: one selected SSH key, no personal SSH directory

The supplied `docker-compose.yml` now exposes only the SSH private key explicitly
selected by `STACKWATCH_SSH_KEY_FILE`. It does not mount the key's parent directory,
your personal SSH directory/config, sibling keys, public-key files, personal
known-hosts database, or SSH-agent socket. No separate Compose file is required.
There is no automatic search for keys and no fallback to the user's SSH directory.
An empty selection mounts `/dev/null`, which supplies no SSH credentials.

This replaces the old directory mount and recursive copy. The entrypoint copies
only the selected file into the container user's private SSH directory with mode
`0600` (directory `0700`). It refuses directory mounts at the key location and
refuses the old `/run/stackwatch-ssh` mount before starting the application.
The Colima launcher also rejects missing, empty, directory and symlink key sources
before starting services. Compose disables automatic host-path creation, so a
missing source cannot silently become a directory. Direct Docker binds resolve
host-side symlinks; select a regular file explicitly rather than relying on links.

## Connection data without personal SSH config

Each enabled SSH slot still needs an `<ENV>_SSH_HOST_ALIAS` collection label.
Supply the following public connection data explicitly in `.env`:

- `<ENV>_SSH_HOSTNAME`: the real hostname or IP address.
- `<ENV>_SSH_USER`: the restricted monitoring account.
- `<ENV>_SSH_PORT`: the SSH port (default 22).
- `<ENV>_SSH_HOST_PUBLIC_KEY`: one independently verified public server host key
  in OpenSSH `algorithm base64-data` form. This is not a private key or merely a
  fingerprint. Obtain and verify it through an administrator/trusted channel;
  do not trust an unverified network scan.

The collector creates a temporary known-hosts file inside the runtime from that
public pin, retaining it only for the command. SSH uses `-F /dev/null` to ignore
personal and system client configuration, disables agent use and forwarding,
disables connection sharing, selects only the monitoring identity, and retains
`StrictHostKeyChecking=yes`. Missing connection data or an invalid public key
fails validation; a missing/mismatched server key fails the SSH connection.
Personal ProxyCommand, jump-host and Include settings are intentionally not
imported. Encrypted private keys that need a passphrase/agent are unsupported by
this noninteractive isolated mode.

All container SSH slots use the same selected monitoring key. Server-side
restrictions must be configured independently for each target. `<ENV>_SSH_IDENTITY_FILE`
and `<ENV>_SSH_KNOWN_HOSTS_FILE` do not override container identity or trust pins.

## Setup and upgrade (operator-run only)

Staging and production access, configuration, activation and verification are
manual-only. Nothing in this enhancement installs target-side restrictions or
authorizes an agent to connect or start a monitor polling those environments.

1. On each target, manually provision a dedicated identity and verify the
   [server-enforced read-only restrictions](ssh-read-only.md). Preserve a separate
   administrator recovery identity. The forced-command wrapper is not shipped
   by this project.
2. On the monitoring host, keep the selected private key outside the checkout/build
   context, restrict its file permissions to `0600`, and select its absolute path
   in `STACKWATCH_SSH_KEY_FILE`. Do not copy other keys into the project. Keep
   `.env` private. No key or connection detail belongs in committed documentation.
3. Remove `STACKWATCH_SSH_DIR` from the local environment and `.env`. Configure the
   explicit per-slot connection data above, plus the existing Compose/service
   settings. Container key paths are supplied automatically.
4. Rebuild and **recreate** the container from the updated configuration on the
   monitoring host. A restart alone retains old mounts and copied files:

   ```bash
   # Colima: reads STACKWATCH_SSH_KEY_FILE from .env or the process environment.
   make colima-up

   # Direct Docker alternative, with the intended local Docker context selected.
   # Export STACKWATCH_SSH_KEY_FILE with the chosen absolute path beforehand.
   docker --context <LOCAL_CONTEXT> compose --env-file /dev/null up -d --build --force-recreate
   ```

   Choose one runtime path; do not start a second monitor. These commands activate
   configured polling and must be run manually by the operator for stage/prod.
   Existing SSH identities are not revoked by this change. Old stopped containers
   may still contain earlier key copies; inventory and retire them manually.
5. Inspect the recreated container's mount metadata with
   `docker --context <LOCAL_CONTEXT> inspect <CONTAINER> --format '{{json .Mounts}}'`
   locally. Expect one read-only SSH bind at `/run/stackwatch-ssh-key`, sourced
   from the selected file (or `/dev/null`). Confirm there is no personal SSH
   directory or agent mount. Inspect metadata only; do not print key contents.
   Then manually verify successful collection and refusal of unsupported remote
   commands using the server-side guide. Do not infer server enforcement from
   an application test pass.

## Exact security boundary

The guarantee concerns SSH material supplied to the **application container** by
the shipped Compose configuration. Its application files, `.env`, TLS/FCM
credentials and state remain accessible as required by their existing mounts.
Custom mounts, a privileged container, a Docker-socket mount or other manual
configuration changes can invalidate the boundary. The host OS, Docker daemon
and Colima VM remain trusted; this does not isolate them from the host filesystem.

The selected private key is readable by stackWatch and can be stolen if that
process is compromised. Client read-only commands do not restrict a stolen key;
server-side least privilege remains essential. Log excerpts may still leave the
monitor through enabled FCM/email/AI features under the existing redaction policy.

Native execution has no container filesystem boundary: it retains its OS user's
file access. Setting `<ENV>_SSH_HOSTNAME` enables the same isolated SSH command
options; supply the selected key through `STACKWATCH_SSH_KEY_FILE` (or a native
per-slot `<ENV>_SSH_IDENTITY_FILE` override) and a public host-key pin. This also
lets host-side `make validate` check the selected file before container startup.
Native configurations without `SSH_HOSTNAME` retain legacy SSH config behaviour.
Use a dedicated OS account and OS sandboxing for native filesystem isolation.
