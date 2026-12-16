# protonpass-to-vaultwarden

An unattended daily job that mirrors Proton Pass into a dedicated Vaultwarden account, shipped as a Docker image (`linux/amd64`). It reads Proton Pass with `pass-cli`, converts everything to Bitwarden's import JSON, imports it with `bw`, verifies the import, then deletes the previous copy. If anything looks wrong, both copies are kept and a Gotify alert is sent.

The goal is an emergency fallback: if Proton is unreachable, log into the mirror account from any Bitwarden client.

## What it does and does not copy

Copied: logins (with TOTP and URLs), notes, aliases, cards, identities, SSH keys, Wi-Fi entries, custom items with their fields, and Proton vault and folder structure (each vault becomes a Bitwarden folder; a `/` in a vault name becomes `-`). Every item carries a hidden custom field `proton_item_id`. Unknown item types are stored as secure notes.

Vaultwarden rejects the whole import if one note is over 10,000 encrypted characters (about 7,400 bytes of text). A longer note keeps its first 7,000 bytes in the note, ending with `[continued in the field "Note (continued)"]`, and the rest goes in a text field of that name. Nothing is lost.

NOT copied:

- attachments
- passkeys (a login that had passkeys gets a `proton_passkeys_not_copied` count field)
- item history

## WARNING: use a dedicated Vaultwarden account

After each verified import the job deletes **everything** in that account that it did not just import. Never point it at an account that holds anything else.

## Setup

1. **Vaultwarden**: create a dedicated account, then create an API key (Account settings > Security > Keys > View API key) to get `BW_CLIENTID` and `BW_CLIENTSECRET`. `BW_PASSWORD` is the account master password.
2. **Proton**: create a personal access token with viewer access on **every** vault you want mirrored (vaults without access are silently absent). Optionally set `PROTON_PASS_EXTRA_PASSWORD`.
3. **Gotify**: create an application and note its token.
4. **Deploy**: create a Portainer stack from [`docker-compose.yml`](docker-compose.yml) and fill in the variables. Keep `RUN_ON_START=false` for now. The compose file sets `container_name: pp2vw`, which the commands below rely on.
5. **Check, then run once**: verify both logins, then trigger the first sync by hand (or set `RUN_ON_START=true` and redeploy instead of the second command):

```
docker exec pp2vw pp2vw check
docker exec pp2vw pp2vw run
```

`check`, `run` and scheduled runs share one lock: while a sync is running, `check` and `run` exit immediately (exit code 3) with "sync already running", and a scheduled run that finds the lock held sends a Gotify warning ("previous run still in progress"). A run that exceeds `RUN_TIMEOUT` is stopped and alerted as a failure. `check` stops after 10 minutes, and like `run` it refuses to start unless `/tmp` is a tmpfs (the `pass-cli` session key is written there). If pp2vw itself crashes (a Go panic), the run fails with a "sync crashed" alert; the panic value and stack trace in the logs go through the same secret scrubbing as every other error.

The container is reported "unhealthy" until the first successful sync (after a 10-minute start period), and again whenever the last successful sync is older than 26 hours.

### Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `PROTON_PASS_PERSONAL_ACCESS_TOKEN` | required | secret |
| `PROTON_PASS_EXTRA_PASSWORD` | | secret, optional |
| `BW_SERVER_URL` | required | must be `https://`: `bw` refuses plain HTTP, see [Reaching Vaultwarden](#reaching-vaultwarden) |
| `BW_CLIENTID`, `BW_CLIENTSECRET`, `BW_PASSWORD` | required | secrets |
| `GOTIFY_URL` | required | |
| `GOTIFY_TOKEN` | required | secret |
| `SNAPSHOT_PASSWORD` | required unless `SNAPSHOT_DIR` is empty | secret |
| `PAT_EXPIRES_AT` | | `YYYY-MM-DD` or RFC3339 |
| `PAT_EXPIRY_WARN_DAYS` | `14` | |
| `SCHEDULE` | `0 3 * * *` | cron, evaluated in `TZ` |
| `TZ` | `Europe/Paris` | |
| `RUN_ON_START` | `false` | |
| `NOTIFY_ON_SUCCESS` | `false` | |
| `MIN_ITEM_RATIO` | `0.8` | abort if Proton returns fewer than this ratio of the previous item count |
| `FORCE_SYNC` | `false` | skip the ratio check. Do not set it in the stack: use it for one run only, see below. Every run with it set sends a Gotify warning |
| `RUN_TIMEOUT` | `2h` | Go duration (`90m`, `3h`), must be > 0. A run still going after this is cancelled, cleaned up and alerted as a failure. 2 h covers about 1000 items |
| `ALLOW_NON_TMPFS` | `false` | UNSAFE, local development only: lets `run`/`serve` start when `/tmp` is not a tmpfs, so plaintext can reach disk |
| `SNAPSHOT_DIR` | `/snapshots` | empty disables snapshots |
| `SNAPSHOT_KEEP` | `14` | |
| `NODE_EXTRA_CA_CERTS` | | path to a CA bundle that `bw` should trust, for a Vaultwarden behind a private CA (passed through to every `bw` call; TLS verification is never disabled) |

### Expected large drop: one-off `FORCE_SYNC`

If you deleted many items on purpose, the ratio check aborts the next sync. Run one forced sync without touching the stack, so the override cannot be forgotten:

```
docker exec -e FORCE_SYNC=true pp2vw pp2vw run
```

`FORCE_SYNC` still refuses an empty Proton result, and it sends a Gotify warning ("FORCE_SYNC is set: safety brake disabled") even when the run succeeds.

### Secrets

Pass secrets as plain environment variables (for example through Portainer), or use the `*_FILE` variant to read them from a file such as a Docker secret (trailing newline trimmed). Setting both a variable and its `_FILE` is a config error. Supported: `PROTON_PASS_PERSONAL_ACCESS_TOKEN`, `PROTON_PASS_EXTRA_PASSWORD`, `BW_CLIENTID`, `BW_CLIENTSECRET`, `BW_PASSWORD`, `GOTIFY_TOKEN`, `SNAPSHOT_PASSWORD`.

### Reaching Vaultwarden

`BW_SERVER_URL` must be an `https://` URL. `bw` rejects plain HTTP with "Insecure URL not allowed", including for addresses on a Docker network such as `http://vaultwarden:80`. Use the hostname your reverse proxy serves, not an IP address, so that the certificate matches. For a certificate from a private CA, set `NODE_EXTRA_CA_CERTS`.

Vaultwarden must be **1.37.4 or later**. The bundled `bw` records a key ID at every unlock (`/accounts/key-management/user-key-id`); older servers answer 404 and the unlock fails with `KeyIdBackfillError`.

If the container cannot resolve or reach that hostname (split DNS, VPN-only records), pin it to the proxy's LAN address in the compose file:

```yaml
    extra_hosts:
      - "vault.example.com:192.0.2.10"
```

### Container notes

- `stop_grace_period: 6m` is required: on shutdown the job waits up to 5 minutes for a running sync plus 45 seconds of cleanup. Docker's default 10 seconds would SIGKILL it mid-sync.
- The `/snapshots` folder (for example on a NAS) must be writable by uid 10001: `chown 10001:10001 /mnt/nas/protonpass-snapshots`. The container runs as that non-root user. If the host does not mount the NAS, use an NFS volume instead of the bind mount (the export must be writable by uid 10001 too):

  ```yaml
  services:
    pp2vw:
      volumes:
        - pp2vw-data:/data
        - type: volume
          source: pp2vw-snapshots
          target: /snapshots
          volume:
            nocopy: true  # otherwise Docker may try to chown the export, which fails with root_squash
  volumes:
    pp2vw-data:
    pp2vw-snapshots:
      driver: local
      driver_opts:
        type: nfs
        o: "addr=192.0.2.20,rw,nfsvers=4"
        device: ":/pp2vw-snapshots"
  ```
- `/tmp` must be a tmpfs (the compose file mounts one): the plaintext import file and the `pass-cli` session (its key is a file with the `fs` key provider) live there and never touch disk. `run` and `serve` refuse to start (exit code 2) if `/tmp` is not a tmpfs, unless `ALLOW_NON_TMPFS=true` (unsafe, for local development only).
- `/data` holds the run state, lock and `bw` data (encrypted vault cache; `bw` logs out after every run). The compose file uses a named volume. If you bind-mount a host folder instead, it must be owned by uid 10001: `chown 10001:10001 /path/to/pp2vw-data`.
- The snapshot password is passed on the `bw export` command line inside the container (`bw` has no environment alternative), so it is visible in the container's process list during the export. This is acceptable because the container is single-purpose.
- Health: the container is unhealthy until the first successful sync (10-minute start period) and whenever the last successful sync is older than 26 hours.

## Renewing the Proton token

`pass-cli` does not report token expiry. Set `PAT_EXPIRES_AT` to the token's expiry date and you get a Gotify warning `PAT_EXPIRY_WARN_DAYS` days before. To renew, create a new token with viewer access on every vault, update `PROTON_PASS_PERSONAL_ACCESS_TOKEN` and `PAT_EXPIRES_AT`, redeploy, and run `docker exec pp2vw pp2vw check`.

## Snapshots and restore

After each sync an encrypted, password-protected Bitwarden export is written to `/snapshots/protonpass-YYYY-MM-DDTHHMM.json` (local time in `TZ`), keeping the newest `SNAPSHOT_KEEP`. To restore, import the file into any Bitwarden client (Tools > Import data > "Bitwarden (json)") and enter the snapshot password when asked.

## Emergency procedure

If Proton Pass is unavailable, log into the mirror account from any Bitwarden client (web vault, browser extension, mobile) with the Vaultwarden URL and the account's master password. If the mirror itself is damaged, restore the latest snapshot as above.

## Development

```
go test ./... && go vet ./...
```

Capture parser fixtures from a throwaway Proton vault of fake items with `scripts/capture-fixtures.sh` (runs `pass-cli` in a throwaway container; see the script header). Never commit real vault data. See [docs/pass-cli-notes.md](docs/pass-cli-notes.md) for real `pass-cli` behaviour.

### End-to-end test

Runs the real sync against a throwaway local Vaultwarden, using the same `bw` binary as the image.

1. `e2e/certs.sh` (self-signed CA and localhost cert into `e2e/.certs/`, gitignored), then `docker compose -f e2e/docker-compose.e2e.yml up -d` (HTTPS on `127.0.0.1:8099` only; Bitwarden clients reject plain HTTP).
2. Open <https://localhost:8099>, accept the self-signed certificate warning (or import `e2e/.certs/ca.pem`), register `e2e@example.test`, then Account settings > Security > Keys > View API key.
3. `cp e2e/.env.example e2e/.env` and fill in `E2E_BW_CLIENTID`, `E2E_BW_CLIENTSECRET`, `E2E_BW_PASSWORD` (the master password). `e2e/.env` is gitignored.
4. `e2e/bw.sh` builds `pp2vw:dev` and extracts its `bw` to `e2e/.bin/` (gitignored). Or set `E2E_BW_BIN`. The test points `NODE_EXTRA_CA_CERTS` at `e2e/.certs/ca.pem` unless already set.
5. `go test -tags e2e ./e2e/... -v`

The test skips when the credentials are unset. It deletes everything in the e2e account.
