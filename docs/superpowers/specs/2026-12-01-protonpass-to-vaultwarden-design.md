# Proton Pass → Vaultwarden fallback mirror: design

Date: 2026-12-01
Status: draft, awaiting approval

## Intent

Proton Pass is the primary password manager. If Proton becomes unreachable
(outage, account lockout, lost 2FA device), the owner needs a **usable
fallback**: log into a Bitwarden client (web vault, phone, browser extension)
pointed at the self-hosted Vaultwarden and keep working, including 2FA codes.

The app is a headless Docker container deployed on the Portainer host. Once a
day it copies all Proton Pass data into a dedicated Vaultwarden account,
replacing the previous copy, without human intervention. It also writes an
encrypted snapshot to a NAS folder that the existing NAS backup app ships to
Scaleway.

## Goals

- Daily, unattended, full mirror of Proton Pass into one dedicated Vaultwarden
  account.
- The mirror is usable on its own: logins with URLs and **TOTP secrets**,
  notes, cards, identities, SSH keys, custom fields, with Proton vaults turned
  into folders.
- The mirror holds exactly one copy (the latest). It is never empty or
  half-written in the middle of a run.
- An encrypted snapshot of each successful run in a mounted folder, with
  retention.
- Gotify alerts on failure and before the Proton access token expires.

## Non-goals (v1)

- Attachments (slow per-item uploads, rarely needed in an emergency).
- Passkeys (they can't be exported from Proton).
- Syncing in the other direction (Vaultwarden → Proton), or merging.
- A web UI.
- History inside Vaultwarden (the history lives in the NAS snapshots).

## Anti-goals (a failure even if it "works")

- **Wiping the mirror because of a bad read.** If Proton returns an error,
  zero items or far fewer items than last time, the run aborts **before**
  touching Vaultwarden, and an alert is sent.
- Silent failure. A fallback that stopped updating three months ago without
  anyone noticing is worse than none.
- Writing decrypted secrets to persistent disk. Plaintext only ever exists
  in memory and in a tmpfs file that is deleted right after use.
- Implementing Bitwarden crypto ourselves (risk of an undecryptable mirror,
  found out on the day it is needed).

## Constraints and known facts

- **Proton Pass CLI (`pass-cli`)**, https://protonpass.github.io/pass-cli/
  - Non-interactive login via a personal access token (PAT):
    `PROTON_PASS_PERSONAL_ACCESS_TOKEN=pst_…::KEY pass-cli login`.
    PAT sessions last 2 h, so the job logs in on every run.
  - A PAT has a **mandatory expiry date** and needs explicit grants per vault.
    The owner must renew it by hand and must grant every vault, including
    vaults created later. The CLI cannot tell us about vaults the token was
    never granted.
  - Extra password: `PROTON_PASS_EXTRA_PASSWORD` or
    `PROTON_PASS_EXTRA_PASSWORD_FILE`.
  - Containers have no kernel keyring: set `PROTON_PASS_KEY_PROVIDER=fs`
    (key file in the session dir, which is ephemeral here).
  - `pass-cli export` only produces an HTML archive, which is useless for
    import. Use `pass-cli vault list` + `pass-cli item list --vault-name X
    --filter-state active --output json`, plus `item view --output json` if
    the list output lacks secrets (see Open for the builder).
  - Binaries for Linux x86_64 and aarch64. Versions and SHA-256 hashes at
    `https://proton.me/download/pass-cli/versions.json`.
- **Bitwarden CLI (`bw`)** against Vaultwarden
  - `bw config server <url>`, login with an API key (`BW_CLIENTID`,
    `BW_CLIENTSECRET`), unlock with `BW_PASSWORD` (`bw unlock --passwordenv`).
  - `bw import bitwardenjson <file>` for the import.
  - `bw export --format encrypted_json --password <pw>` gives a
    password-protected export that any Bitwarden/Vaultwarden can import back.
  - Standalone native `bw` binary exists for linux x86_64 only (otherwise
    Node.js + `@bitwarden/cli`). Assumed host: x86_64. The builder verifies
    this on the Portainer host before choosing.
- Deployment: Portainer stack (docker compose) pulling a versioned image from
  GHCR; secrets as env vars or files.
- The source lives in a **public GitHub repo**: no real vault data, tokens or
  host details may ever be committed (fixtures must be sanitized).

## Approaches considered

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | Go app driving both official CLIs (`pass-cli`, `bw`) | Heavier image (two third-party binaries), but all Bitwarden encryption stays in official, maintained code. |
| B | Pure app calling the Vaultwarden HTTP API directly | Smaller image, but re-implements Bitwarden client-side crypto; a subtle bug yields an undecryptable mirror. Rejected for a fallback. |
| C | Bash + `jq` + both CLIs | Fewest parts, but the Proton→Bitwarden mapping (the core) becomes unreadable and untestable. |

The owner picked **A**, and chose **Go** over Rust and Python. Go gives a
single static binary, stdlib JSON/subprocess support, and is the quickest
route to a tested v1; Rust offers no real gain for a once-a-day glue job.

## Decided by the owner

- Purpose: usable fallback (not cold storage).
- Target: a **dedicated Vaultwarden account** used only by this job. The job
  may delete anything in it.
- Language: Go, approach A.
- v1 includes Gotify alerts and the encrypted NAS snapshot.
- Build: public GitHub repo, GitHub Actions builds the image and pushes it to
  GHCR; Portainer pulls a versioned tag.

## Design

### Run flow (one sync)

1. **Read Proton.** `pass-cli login` with the PAT → `vault list` → for each
   vault, list active (non-trashed) items as JSON. On any CLI error: abort,
   alert.
2. **Safety check.** Count items. Abort and alert if the count is 0, or below
   `MIN_ITEM_RATIO` (default 0.8) × the item count of the last successful
   run (stored in a small state file on the data volume). The owner can force
   a run past this check with `FORCE_SYNC=true` for one run.
3. **Convert** to Bitwarden's unencrypted JSON import format (mapping below),
   in memory. Write it to a 0600 file on tmpfs.
4. **Unlock Vaultwarden** (`bw config server`, `bw login --apikey`,
   `bw unlock`), `bw sync`, and record the IDs of all existing items and
   folders: the **previous copy**.
5. **Import** the new copy with `bw import bitwardenjson`. Delete the tmpfs
   file immediately, whatever the outcome.
6. **Verify.** `bw sync`; the number of items not in the previous-copy ID set
   must equal the number converted. On mismatch: alert, **keep both copies**
   (duplicates are safer than loss) and stop.
7. **Delete the previous copy**: items permanently, then the old folders.
   Use `bw serve` (one unlocked local process) or batched CLI calls; the
   builder picks whichever is fast enough for ~1000 items.
8. **Snapshot.** `bw export --format encrypted_json --password
   $SNAPSHOT_PASSWORD` to `SNAPSHOT_DIR/protonpass-YYYY-MM-DDTHHMM.json`.
   This exports the mirror itself, so it also proves the mirror decrypts.
   Prune to the newest `SNAPSHOT_KEEP` files (default 14).
9. **Record success**: item count and timestamp in the state file, touch the
   health file, `bw lock`/`logout`, `pass-cli logout`.
10. **Token check.** If the PAT expires within `PAT_EXPIRY_WARN_DAYS`
    (default 14), send a Gotify warning (once per day, with the run).

Failure anywhere → Gotify message with the step name and a scrubbed error
(never secrets), priority high. Success → optional Gotify message
(`NOTIFY_ON_SUCCESS`, default false).

### Mapping Proton → Bitwarden

| Proton type | Bitwarden type | Notes |
|---|---|---|
| login | Login (1) | username/email, password, URLs, `totp` secret or `otpauth://` URI as-is, note. |
| alias | Login (1) | Alias email as username, no password; note says "Proton alias". |
| note | Secure note (2) | |
| credit-card | Card (3) | Holder, number, expiry month/year, CVV, PIN as a hidden custom field. |
| identity | Identity (4) | Map the standard fields; Proton fields with no Bitwarden equivalent become custom fields. |
| ssh-key | SSH key (5) | If the Vaultwarden version rejects type 5, fall back to a secure note with hidden fields (builder verifies). |
| wifi | Secure note (2) | SSID text field, password hidden field, security type. |
| custom | Secure note (2) | All fields as custom fields. |

- Proton extra fields → custom fields: text → text (0), hidden → hidden (1),
  TOTP → hidden field holding the secret (Bitwarden has one TOTP slot per
  login, so additional TOTPs go here).
- Each Proton vault → one Bitwarden folder with the vault's name. Proton
  sub-folders → nested folder names `Vault/Sub` (Bitwarden nests by `/`).
- Every item gets a hidden custom field `proton_item_id` for traceability.
- Unknown item types: converted to a secure note holding the raw fields,
  counted and reported in the run log (never dropped silently).

### Configuration (env vars)

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PROTON_PASS_PERSONAL_ACCESS_TOKEN` (or `_FILE`) | yes | | Proton PAT |
| `PROTON_PASS_EXTRA_PASSWORD` (or `_FILE`) | if set on account | | Proton extra password |
| `PAT_EXPIRES_AT` | if CLI can't report it | | ISO date, used for the expiry warning |
| `PAT_EXPIRY_WARN_DAYS` | no | 14 | |
| `BW_SERVER_URL` | yes | | Vaultwarden URL |
| `BW_CLIENTID`, `BW_CLIENTSECRET` (or `_FILE`) | yes | | Mirror account API key |
| `BW_PASSWORD` (or `_FILE`) | yes | | Mirror account master password |
| `GOTIFY_URL`, `GOTIFY_TOKEN` (or `_FILE`) | yes | | Alerts |
| `NOTIFY_ON_SUCCESS` | no | false | |
| `SCHEDULE` | no | `0 3 * * *` | Cron expression, in `TZ` |
| `TZ` | no | `Europe/Paris` | |
| `RUN_ON_START` | no | false | Run once at container start |
| `MIN_ITEM_RATIO` | no | 0.8 | Safety check |
| `FORCE_SYNC` | no | false | Skip the safety check |
| `SNAPSHOT_DIR` | no | `/snapshots` | Mounted NAS folder; empty disables snapshots |
| `SNAPSHOT_PASSWORD` (or `_FILE`) | if snapshots on | | Encrypts the snapshot |
| `SNAPSHOT_KEEP` | no | 14 | Retention count |

Every secret accepts a `*_FILE` variant so Portainer/Docker secrets work.

### Runtime and packaging

- Long-running container; the Go binary has its own cron scheduler (e.g.
  `robfig/cron`) and never runs two syncs at once. Subcommands:
  `serve` (default, scheduled), `run` (one sync then exit, for manual runs
  via `docker exec` or a one-off container), `check` (validate config and
  both logins without writing anything).
- Multi-stage Dockerfile: Go build stage → slim runtime (Debian slim if
  `pass-cli` needs glibc) with `pass-cli` and `bw` at **pinned versions,
  checksum-verified at build time**. Runs as a non-root user.
- Volumes: `/data` (state file, CLI config dirs), `/snapshots` (NAS).
  `/tmp` as tmpfs (the plaintext import file lives there).
- `HEALTHCHECK`: unhealthy if the last successful sync is older than 26 h,
  so Portainer shows it in red even if Gotify is down.
- Logs to stdout, structured, never containing secret values.
- **CI (GitHub Actions)**: on every push and pull request, run `go vet`,
  `go test` and a Docker build. On push to `main`, push
  `ghcr.io/<owner>/protonpass-to-vaultwarden:edge` (+ `sha-<short>`). On a
  `vX.Y.Z` git tag, push `:X.Y.Z`, `:X.Y` and `:latest`. Auth with the
  workflow's `GITHUB_TOKEN` (`packages: write`), so no extra secret. The GHCR
  package is public, so Portainer pulls without registry credentials.
  Platform `linux/amd64` (matching the native `bw` binary); add `arm64` only
  if the host check says so.
- Portainer's compose example pins `:X.Y` (or an exact version); upgrading
  is a tag change plus redeploy, and rolling back is the previous tag.
- Ship a `docker-compose.yml` example for the Portainer stack and a README
  covering: creating the dedicated Vaultwarden account and its API key,
  creating the Proton PAT with viewer grants on **every** vault, renewing
  the PAT, restoring a snapshot, and logging into the mirror in an emergency.

### Testing

- Unit tests for the converter, driven by **real `pass-cli` JSON fixtures**
  (sanitized) for every item type, checked against expected Bitwarden JSON.
- The CLI calls sit behind small interfaces so the sync flow (safety check,
  verify, delete-old only after import, keep both on mismatch) is tested with
  fakes, including every failure point.
- One end-to-end test against a throwaway Vaultwarden container
  (`vaultwarden/server`) for the `bw` side.

## Open for the builder

- **First task: capture real `pass-cli` output.** Docs don't give the full
  JSON schema. Check whether `item list --output json` includes secrets
  (password, TOTP, card number) or only metadata; if only metadata, fetch
  each item with `item view --output json`. Check how the PAT's expiry can be
  read (`pass-cli info`, the `pat` commands); fall back to `PAT_EXPIRES_AT`.
- Verify the Portainer host architecture (`uname -m`) and pick the native
  `bw` binary or Node accordingly.
- Verify Vaultwarden's version supports SSH key items (type 5).
- `bw serve` vs batched CLI for deletions: pick by measured speed.
- Exact Go libraries, project layout, image base.
- How to keep the pinned `pass-cli` and `bw` versions current (Renovate
  custom regex, a scheduled workflow, or manual bumps).
