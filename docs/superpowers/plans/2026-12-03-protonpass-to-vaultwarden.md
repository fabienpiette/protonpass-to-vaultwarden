# Proton Pass → Vaultwarden Mirror Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Docker image (built by GitHub Actions, pushed to GHCR) whose Go binary mirrors Proton Pass into a dedicated Vaultwarden account every day, writes an encrypted snapshot, and alerts through Gotify.

**Architecture:** One Go binary, `pp2vw`, drives the official `pass-cli` and `bw` CLIs through a small command runner that scrubs secrets. Proton JSON is parsed into a normalized model, converted to Bitwarden's unencrypted import JSON, imported, verified, and only then is the previous copy deleted. An orchestrator owns every safety rule and is tested with fakes; `main` wires real components, a cron scheduler and a run lock.

**Tech Stack:** Go 1.25 (module `github.com/fabienpiette/protonpass-to-vaultwarden`), `github.com/robfig/cron/v3`, stdlib for everything else; `pass-cli` and `bw` (native linux x64 build) pinned in a Debian slim image; GitHub Actions + GHCR.

**Spec:** `docs/superpowers/specs/2026-12-01-protonpass-to-vaultwarden-design.md`

## Global Constraints

- Defaults: `MIN_ITEM_RATIO=0.8`, `SNAPSHOT_KEEP=14`, `PAT_EXPIRY_WARN_DAYS=14`, `SCHEDULE="0 3 * * *"`, `TZ=Europe/Paris`, `SNAPSHOT_DIR=/snapshots`, `NOTIFY_ON_SUCCESS=false`, `RUN_ON_START=false`, `FORCE_SYNC=false`.
- Every secret variable also accepts `<NAME>_FILE` (file contents, trailing newline trimmed); setting both is a config error.
- Plaintext vault data only in memory or in a 0600 file under `/tmp` (tmpfs), deleted right after `bw import` whatever the outcome.
- Never delete the previous copy unless the import was verified. On verify mismatch keep both copies.
- Logs (stdout, `log/slog` JSON) and Gotify messages never contain secret values.
- Snapshot filename: `protonpass-YYYY-MM-DDTHHMM.json` (local time in `TZ`).
- Health: unhealthy when last successful sync is older than 26 h.
- Every converted item carries a hidden custom field `proton_item_id`.
- Gotify priorities: failure 8, warning 5, success 2.
- Public repo: no real vault data, tokens or host names in commits; fixtures come from a throwaway Proton vault of fake items.
- Image platform `linux/amd64`, non-root user `pp2vw` (uid 10001).

## Review Focus

1. **Odd names**: vault/folder/item names with accents, emoji, empty titles, duplicates, or a `/` inside a vault name → names survive as-is, except `/` in a Proton vault name becomes `-` so Bitwarden doesn't invent nesting. Test in Task 2.
2. **Overlapping runs**: `RUN_ON_START` firing while a `docker exec pp2vw run` is in progress → second run exits immediately with "sync already running", no Vaultwarden writes. Test in Task 8.
3. **First run ever**: no state file, mirror account already holding items from manual testing → ratio check skipped (zero items still aborts), old items deleted after a verified import. Test in Task 7.
4. **Gotify unreachable**: the sync's outcome, state file and health file are unaffected; the send error is logged. Test in Task 7.
5. **Secrets in CLI stderr**: `bw`/`pass-cli` echoing a token or password in an error → the value is replaced with `***` in the returned error, the log and the alert. Tests in Task 1 and Task 7.

---

### Task 1: Module scaffold and command runner

**Files:**
- Create: `go.mod`, `internal/execx/runner.go`, `internal/execx/runner_test.go`, `.gitignore` (add `/pp2vw`, `/dist`)

**Interfaces:**
- Produces:
  - `type Runner interface { Run(ctx context.Context, cmd Cmd) ([]byte, error) }`
  - `type Cmd struct { Name string; Args []string; Env map[string]string; Stdin []byte }`. `Env` is added on top of a minimal base env (`PATH`, `HOME`, `TZ`), never the full process env.
  - `func NewOSRunner(secrets *Secrets) Runner`: stdout returned; on non-zero exit the error is `*ExitError{Name string; Code int; Stderr string}` with secrets scrubbed in `Stderr` and `Error()`.
  - `type Secrets struct{...}`; `func (s *Secrets) Add(values ...string)` (ignores values shorter than 4 chars); `func (s *Secrets) Scrub(text string) string`.

- [ ] **Step 1: Write failing tests** in `runner_test.go`:
  - `TestScrubReplacesAllSecrets`: Add `"hunter22"`, `"pst_abc::KEY"`; `Scrub("pw=hunter22 tok=pst_abc::KEY")` == `"pw=*** tok=***"`.
  - `TestScrubIgnoresShortValues`: Add `"ab"`; `Scrub("abc")` == `"abc"`.
  - `TestOSRunnerScrubsStderr`: run `sh -c 'echo "bad hunter22" >&2; exit 3'` → `*ExitError` with `Code==3`, `Stderr=="bad ***\n"`, and `err.Error()` doesn't contain `hunter22`.
  - `TestOSRunnerPassesEnvAndStdin`: `sh -c 'printf "%s-" "$FOO"; cat'` with `Env{"FOO":"x"}`, `Stdin "y"` → output `"x-y"`.
  - `TestOSRunnerDoesNotLeakProcessEnv`: `t.Setenv("LEAK","1")`; `sh -c 'printf "%s" "$LEAK"'` → `""`.
- [ ] **Step 2: Run** `go test ./internal/execx/...` → FAIL (package doesn't compile).
- [ ] **Step 3: Implement** `go mod init github.com/fabienpiette/protonpass-to-vaultwarden` and `runner.go` with `os/exec` (`exec.CommandContext`, `cmd.Env` built from the base env + `Cmd.Env`).
- [ ] **Step 4: Run** `go test ./internal/execx/... && go vet ./...` → PASS.
- [ ] **Step 5: Commit** `feat(execx): add secret-scrubbing command runner`.

### Task 2: Normalized model, Bitwarden format, converter

**Files:**
- Create: `internal/proton/model.go`, `internal/bitwarden/format.go`, `internal/convert/convert.go`, `internal/convert/convert_test.go`

**Interfaces:**
- Produces (`internal/proton/model.go`):
  ```go
  type Vault struct { Name string; Items []Item }
  type Item struct {
      ID, Title, Type string // login, alias, note, credit-card, identity, ssh-key, wifi, custom, or other
      Folder string          // sub-folder path inside the vault, "/"-separated, "" if none
      Note string
      Username, Email, Password, TOTP string
      URLs []string
      AliasEmail string
      Card *Card
      Identity map[string]string // Proton field name → value
      SSH *SSHKey
      WiFi *WiFi
      Extra []Field
  }
  type Card struct { Holder, Number, ExpMonth, ExpYear, CVV, PIN, Brand string }
  type SSHKey struct { PrivateKey, PublicKey, Fingerprint string }
  type WiFi struct { SSID, Password, Security string }
  type Field struct { Name, Value string; Kind FieldKind } // FieldText, FieldHidden, FieldTOTP
  ```
- Produces (`internal/bitwarden/format.go`): Go structs that marshal to Bitwarden's unencrypted import JSON: `Export{Encrypted bool; Folders []Folder; Items []Item}`, `Item` with `type` (1 login, 2 secure note, 3 card, 4 identity, 5 SSH key), `name`, `notes`, `folderId`, `fields` (`type` 0 text, 1 hidden), and the `login`/`secureNote`/`card`/`identity`/`sshKey` sub-objects (`omitempty`).
- Produces (`internal/convert`): `func Convert(vaults []proton.Vault) (bitwarden.Export, Report)`; `type Report struct { Total int; ByType map[string]int; Unknown int }`.

- [ ] **Step 1: Write failing tests** (table-driven; each asserts on the marshalled JSON of one item via a helper `convertOne(t, item) bitwarden.Item`):
  - `TestLoginMapping`: username, password, URLs → `login.uris[].uri`, `TOTP "JBSWY3DPEHPK3PXP"` → `login.totp` unchanged; an `otpauth://totp/...` URI also kept unchanged; email used as username when Username is empty.
  - `TestExtraTOTPFieldsBecomeHidden`: login with `TOTP` set and an extra `FieldTOTP` → extra becomes hidden field (type 1) with the secret.
  - `TestAliasMapping`: type 1, username = AliasEmail, no password, notes start with `"Proton alias"`.
  - `TestNoteMapping`: type 2, `secureNote.type == 0`.
  - `TestCardMapping`: holder/number/expMonth/expYear/code/brand mapped, PIN → hidden field `"PIN"`.
  - `TestIdentityMapping`: Proton keys `fullName`→split into first/last when first/last absent, `email`, `phoneNumber`→`phone`, `company`, `address1`… map to Bitwarden identity fields; unmapped keys become text custom fields with their Proton name.
  - `TestSSHKeyMapping`: type 5 with privateKey/publicKey/keyFingerprint.
  - `TestWiFiMapping`: type 2, fields `SSID` (text), `Password` (hidden), `Security` (text).
  - `TestCustomAndUnknownTypes`: `custom` → secure note with all Extra as fields; type `"passport"` → secure note, `Report.Unknown == 1`.
  - `TestEveryItemHasProtonID`: every item has a hidden field `proton_item_id` == Item.ID.
  - `TestFoldersFromVaults`: vault `"Perso"` with item Folder `"Banks/FR"` → folder names `"Perso"` and `"Perso/Banks/FR"`, items' `folderId` point at the right one, folder IDs are unique and stable within one export.
  - `TestOddNames` (Review Focus 1): vault `"Travail/Perso"` → folder `"Travail-Perso"`; titles `"Café ☕"`, `""` and two identical `"Gmail"` all survive as separate items with exact names.
- [ ] **Step 2: Run** `go test ./internal/convert/...` → FAIL.
- [ ] **Step 3: Implement** model, format and `Convert`. Folder IDs: generated UUID-shaped strings (`crypto/rand`), only used to link items to folders inside the import file.
- [ ] **Step 4: Run** `go test ./internal/... && go vet ./...` → PASS.
- [ ] **Step 5: Commit** `feat(convert): map Proton items to Bitwarden import JSON`.

### Task 3: Capture real `pass-cli` output and parse it

This task needs the owner once: they create a throwaway Proton vault `pp2vw-fixtures` holding one fake item of every type (login with TOTP and extra fields, alias, note, card, identity, SSH key, Wi-Fi, custom, a trashed item, an item in a sub-folder), and a PAT with viewer grant on that vault only.

**Files:**
- Create: `scripts/capture-fixtures.sh`, `internal/proton/testdata/*.json`, `internal/proton/client.go`, `internal/proton/parse.go`, `internal/proton/client_test.go`, `docs/pass-cli-notes.md`

**Interfaces:**
- Consumes: `execx.Runner`, `execx.Cmd`, `proton.Vault`/`Item` (Task 2).
- Produces:
  - `type Client struct{...}`; `func NewClient(r execx.Runner, token, extraPassword, sessionDir string) *Client`
  - `func (c *Client) Login(ctx) error`. Env: `PROTON_PASS_PERSONAL_ACCESS_TOKEN`, `PROTON_PASS_EXTRA_PASSWORD` (if set), `PROTON_PASS_KEY_PROVIDER=fs`, `PROTON_PASS_SESSION_DIR`.
  - `func (c *Client) Read(ctx) ([]proton.Vault, error)`: all vaults the token sees, active items only.
  - `func (c *Client) TokenExpiry(ctx) (time.Time, bool, error)`: `false` when the CLI can't report it.
  - `func (c *Client) Logout(ctx) error`

- [ ] **Step 1: Write `scripts/capture-fixtures.sh`**: runs `pass-cli login`, `vault list --output json`, `item list --vault-name pp2vw-fixtures --filter-state active --output json`, `item view --output json` for each item, `info`, and the `pat`/`personal-access-token` list command, saving each to `internal/proton/testdata/`. It refuses to run unless the only vault visible is `pp2vw-fixtures`.
- [ ] **Step 2: Owner runs it** with the throwaway PAT. Inspect every file: no real data, and replace the PAT/user IDs with `REDACTED`.
- [ ] **Step 3: Write `docs/pass-cli-notes.md`**: does `item list` carry secrets or only metadata (decides whether `Read` calls `item view` per item), the JSON field names per type, how folders appear, how expiry is exposed, the exact `pass-cli` version.
- [ ] **Step 4: Write failing tests**: `TestReadParsesEveryFixtureType` (fake Runner replays fixtures by args; asserts one `proton.Item` per type with exact values from the fixtures, trashed item absent, sub-folder item has `Folder` set), `TestLoginPassesTokenViaEnvNotArgs` (token appears in `Cmd.Env`, never in `Cmd.Args`), `TestTokenExpiryParsed` (or `TestTokenExpiryUnknown` returns `false` when the CLI has no such data), `TestReadErrorPropagates` (runner error → error from `Read`).
- [ ] **Step 5: Run** `go test ./internal/proton/...` → FAIL.
- [ ] **Step 6: Implement** `client.go` and `parse.go` from the notes.
- [ ] **Step 7: Run** `go test ./internal/... && go vet ./...` → PASS.
- [ ] **Step 8: Commit** `feat(proton): read vaults through pass-cli` (fixtures included).

### Task 4: Bitwarden CLI client

**Files:**
- Create: `internal/bitwarden/client.go`, `internal/bitwarden/client_test.go`

**Interfaces:**
- Consumes: `execx.Runner`, `execx.Secrets` (Task 1).
- Produces:
  - `func NewClient(r execx.Runner, s *execx.Secrets, serverURL, clientID, clientSecret, password, appDataDir string) *Client`
  - `func (c *Client) Open(ctx) error`: `bw config server <url>` (skip if already set), `bw login --apikey` (skip if `bw status` says logged in), `bw unlock --passwordenv BW_PASSWORD --raw` → session key, added to Secrets, passed as `BW_SESSION` afterwards; then `bw sync`. All calls set `BITWARDENCLI_APPDATA_DIR`.
  - `type Inventory struct { ItemIDs, FolderIDs []string }`; `func (c *Client) Inventory(ctx) (Inventory, error)`: `bw sync`, `bw list items`, `bw list folders` (ignore the virtual "No Folder" entry with null id).
  - `func (c *Client) Import(ctx, path string) error`: `bw import bitwardenjson <path>`.
  - `func (c *Client) DeleteItems(ctx, ids []string) error`: `bw delete item <id> --permanent`, sequential; logs progress every 100.
  - `func (c *Client) DeleteFolders(ctx, ids []string) error`
  - `func (c *Client) Export(ctx, path, password string) error`: `bw export --format encrypted_json --password <pw> --output <path>`; password added to Secrets.
  - `func (c *Client) Close(ctx) error`: `bw lock`, `bw logout`.

- [ ] **Step 1: Write failing tests** with a recording fake Runner: `TestOpenSequence` (exact command sequence, session from `unlock --raw` stdout used as `BW_SESSION` in later calls, password only in env), `TestOpenSkipsLoginWhenLoggedIn` (`bw status` JSON `"status":"locked"` → no `login`), `TestInventoryIgnoresNoFolder`, `TestDeleteItemsUsesPermanent`, `TestDeleteStopsOnFirstError` (returns error naming how many were deleted), `TestExportPassesPassword`.
- [ ] **Step 2: Run** `go test ./internal/bitwarden/...` → FAIL.
- [ ] **Step 3: Implement** `client.go`.
- [ ] **Step 4: Run** `go test ./internal/... && go vet ./...` → PASS.
- [ ] **Step 5: Commit** `feat(bitwarden): drive bw CLI for import, inventory and delete`.

### Task 5: Config loading

**Files:**
- Create: `internal/config/config.go`, `internal/config/config_test.go`

**Interfaces:**
- Produces: `func Load(getenv func(string) string, readFile func(string) ([]byte, error)) (Config, error)` and
  ```go
  type Config struct {
      ProtonToken, ProtonExtraPassword string
      PATExpiresAt *time.Time; PATExpiryWarnDays int
      BWServerURL, BWClientID, BWClientSecret, BWPassword string
      GotifyURL, GotifyToken string; NotifyOnSuccess bool
      Schedule string; Location *time.Location; RunOnStart bool
      MinItemRatio float64; ForceSync bool
      SnapshotDir, SnapshotPassword string; SnapshotKeep int
      DataDir string // fixed "/data", overridable by DATA_DIR for tests
  }
  ```
  `func (c Config) SecretValues() []string`.

- [ ] **Step 1: Write failing tests**: `TestDefaults` (all Global Constraints defaults with only required vars set), `TestFileVariant` (`BW_PASSWORD_FILE` read, trailing `\n` trimmed), `TestBothValueAndFileIsError`, `TestMissingRequiredListsAllNames` (one error naming every missing variable), `TestSnapshotPasswordRequiredUnlessDirEmpty`, `TestInvalidValues` (`MIN_ITEM_RATIO=1.5`, `SNAPSHOT_KEEP=0`, bad cron, bad `TZ`, bad `PAT_EXPIRES_AT` each rejected with the variable's name), `TestErrorNeverContainsSecret`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** (validate cron with `cron.ParseStandard`). **Step 4: Run** `go test ./internal/... && go vet ./...` → PASS.
- [ ] **Step 5: Commit** `feat(config): load and validate env configuration`.

### Task 6: State, Gotify notifier, snapshot retention

**Files:**
- Create: `internal/state/state.go`, `internal/notify/gotify.go`, `internal/snapshot/snapshot.go`, a `_test.go` for each

**Interfaces:**
- Produces:
  - `type State struct { LastSuccess time.Time; ItemCount int; LastExpiryWarn string /* YYYY-MM-DD */ }`; `func Load(path string) (State, bool, error)` (`false` when the file doesn't exist); `func Save(path string, s State) error` (atomic: temp file + rename, 0600).
  - `func Healthy(s State, now time.Time) bool`: `LastSuccess` within 26 h.
  - `type Message struct { Title, Body string; Priority int }`; `type Notifier interface { Send(ctx, Message) error }`; `func NewGotify(baseURL, token string, client *http.Client) Notifier`: `POST {baseURL}/message` with header `X-Gotify-Key`, JSON `{title,message,priority}`, 10 s timeout, non-2xx → error.
  - `func FileName(t time.Time) string` → `protonpass-2026-12-03T0300.json`; `func Prune(dir string, keep int) ([]string, error)`: deletes the oldest `protonpass-*.json` beyond `keep` (by name order), ignores other files, returns deleted names.

- [ ] **Step 1: Write failing tests**: state round-trip and missing-file case; `Healthy` at 25h59m true, 26h01m false; Gotify against `httptest.Server` (path, header, body, priority) and 500 → error; `FileName`; `Prune` with 16 snapshots + `notes.txt` → 2 oldest deleted, `notes.txt` kept.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** `go test ./internal/... && go vet ./...` → PASS.
- [ ] **Step 5: Commit** `feat: add state store, Gotify notifier and snapshot retention`.

### Task 7: Sync orchestrator

**Files:**
- Create: `internal/sync/sync.go`, `internal/sync/sync_test.go`

**Interfaces:**
- Consumes: `proton.Vault`, `convert.Convert`, `bitwarden.Inventory`, `bitwarden.Export`, `state.*`, `notify.Notifier`, `snapshot.FileName/Prune`, `execx.Secrets`.
- Produces:
  ```go
  type Source interface { Login(ctx) error; Read(ctx) ([]proton.Vault, error); TokenExpiry(ctx) (time.Time, bool, error); Logout(ctx) error }
  type Target interface { Open(ctx) error; Inventory(ctx) (bitwarden.Inventory, error); Import(ctx, path string) error; DeleteItems(ctx, ids []string) error; DeleteFolders(ctx, ids []string) error; Export(ctx, path, password string) error; Close(ctx) error }
  type Options struct { MinItemRatio float64; ForceSync bool; SnapshotDir, SnapshotPassword string; SnapshotKeep int; PATExpiresAt *time.Time; PATExpiryWarnDays int; NotifyOnSuccess bool; StatePath, HealthPath, TmpDir string; Location *time.Location }
  type Syncer struct { Source Source; Target Target; Notifier notify.Notifier; Secrets *execx.Secrets; Now func() time.Time; Log *slog.Logger; Opts Options }
  func (s *Syncer) Run(ctx context.Context) error // returns *StepError{Step string; Err error}
  ```
  Steps, named in errors and alerts: `proton-read`, `safety-check`, `convert`, `vaultwarden-open`, `import`, `verify`, `delete-old`, `snapshot`, `save-state`. Flow and rules exactly as spec "Run flow" 1–10.

- [ ] **Step 1: Write failing tests** with fake Source/Target/Notifier that record calls (each test asserts the call log, alerts sent, and state file):
  - `TestHappyPath`: import before any delete; deletes exactly the pre-import inventory IDs (items, then folders); snapshot written then pruned; state saved with new count; health file touched; tmp import file gone; no success alert by default.
  - `TestProtonReadErrorAbortsBeforeVaultwarden`: Target never opened; alert priority 8 with step `proton-read`.
  - `TestZeroItemsAborts` even with no state file.
  - `TestRatioBelowThresholdAborts`: previous 100, now 79 → abort `safety-check`; now 80 → proceeds.
  - `TestForceSyncSkipsRatioButNotZero`.
  - `TestFirstRunSkipsRatio` (Review Focus 3): no state, 5 items, target already holds 3 → import, verify, delete those 3.
  - `TestVerifyMismatchKeepsBoth`: post-import inventory has one fewer new item → no deletes, alert step `verify`, state not updated.
  - `TestImportErrorDeletesTmpFile` and leaves old copy.
  - `TestSnapshotDisabledWhenDirEmpty`.
  - `TestGotifyDownDoesNotChangeOutcome` (Review Focus 4): notifier returns error on a failing run and on a successful one → `Run` result unchanged, state/health same as with a working notifier.
  - `TestAlertScrubsSecrets` (Review Focus 5): Source error text contains a registered secret → alert body has `***`.
  - `TestTokenExpiryWarnsOncePerDay`: expiry in 10 days, warn days 14 → one priority-5 alert; second run same day → none (uses `State.LastExpiryWarn`); CLI-reported expiry wins over `PATExpiresAt`; neither known → no alert, one log line.
  - `TestCloseAndLogoutAlwaysCalled` on success and on failure after open.
- [ ] **Step 2: Run** `go test ./internal/sync/...` → FAIL.
- [ ] **Step 3: Implement** `sync.go`. Tmp file via `os.CreateTemp(TmpDir, "import-*.json")` + `Chmod(0600)`, `defer os.Remove`.
- [ ] **Step 4: Run** `go test ./... && go vet ./...` → PASS.
- [ ] **Step 5: Commit** `feat(sync): orchestrate safe mirror runs`.

### Task 8: `pp2vw` binary: subcommands, scheduler, run lock

**Files:**
- Create: `cmd/pp2vw/main.go`, `internal/lock/lock.go`, `internal/lock/lock_test.go`, `cmd/pp2vw/main_test.go`

**Interfaces:**
- Consumes: everything above.
- Produces: CLI `pp2vw serve|run|check|health` (default `serve`). Exit codes: 0 ok, 1 sync/check failure, 2 config error, 3 already running.
  - `func lock.TryAcquire(path string) (release func(), ok bool, err error)` using `syscall.Flock(LOCK_EX|LOCK_NB)` on `/data/sync.lock`.
  - `serve`: cron (`cron.WithLocation(cfg.Location)`) calls the same `runOnce` as `run`; `RUN_ON_START` triggers one run at boot; SIGTERM waits for an in-progress run up to 5 min.
  - `check`: config + `Source.Login/Logout` + `Target.Open/Close`, no writes; prints which checks passed.
  - `health`: exits 0 if `state.Healthy`, else 1; no config needed beyond `DATA_DIR`.

- [ ] **Step 1: Write failing tests**: `TestTryAcquireExclusive` (second acquire on same path → `ok=false`; after release → `ok=true`), `TestRunOnceExitsWhenLocked` (Review Focus 2: with the lock held, `runOnce` returns exit 3 and the fake Target is never opened), `TestHealthCommand` (fresh state → 0, 27 h old → 1, missing → 1).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** `go test ./... && go vet ./... && go build ./cmd/pp2vw` → PASS.
- [ ] **Step 5: Commit** `feat(cmd): add pp2vw with serve, run, check and health`.

### Task 9: Docker image, compose example, CI

**Files:**
- Create: `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `.github/workflows/ci.yml`

**Interfaces:**
- Produces: image `ghcr.io/fabienpiette/protonpass-to-vaultwarden` with entrypoint `pp2vw`, default cmd `serve`.

- [ ] **Step 1: Write `Dockerfile`**:
  - build stage `golang:1.25-bookworm`, `CGO_ENABLED=0`, `-trimpath -ldflags "-s -w -X main.version=$VERSION"`.
  - runtime `debian:bookworm-slim` + `ca-certificates`, `tzdata`. `ARG PASS_CLI_VERSION`, `PASS_CLI_SHA256` (values from `versions.json`), `BW_VERSION`, `BW_SHA256` (zip from `github.com/bitwarden/clients/releases/download/cli-v${BW_VERSION}/bw-linux-${BW_VERSION}.zip`). Download, `sha256sum -c`, install to `/usr/local/bin`. Create dirs with `install -d -o 10001 -m 0700 /data /snapshots` first (don't rely on `COPY --chmod` to create parents).
  - `USER 10001`, `ENV DATA_DIR=/data HOME=/data`, `HEALTHCHECK --interval=10m CMD ["pp2vw","health"]`.
- [ ] **Step 2: Verify the image**: `docker build -t pp2vw:dev .` then, as the runtime user, `docker run --rm pp2vw:dev sh -c 'pass-cli --version && bw --version && pp2vw health; echo exit=$?'` → both versions print, `exit=1` (no state yet). Also `docker run --rm --entrypoint id pp2vw:dev` → `uid=10001`.
- [ ] **Step 3: Write `docker-compose.yml`**: image `ghcr.io/fabienpiette/protonpass-to-vaultwarden:0.1`, `restart: unless-stopped`, volumes `pp2vw-data:/data` and a NAS bind mount on `/snapshots`, `tmpfs: /tmp:mode=1777,size=64m`, every env var from the spec table with secrets as `${VAR}` placeholders for Portainer.
- [ ] **Step 4: Write `.github/workflows/ci.yml`**: on push/PR: `actions/setup-go` → `go vet ./...`, `go test ./...`; `docker/setup-buildx-action`, `docker/metadata-action` (tags: `edge` + `sha-<short>` on `main`, `{{version}}`, `{{major}}.{{minor}}`, `latest` on `v*.*.*` tags), `docker/login-action` to `ghcr.io` with `GITHUB_TOKEN`, `docker/build-push-action` (`platforms: linux/amd64`, `push` only when not a PR). `permissions: contents: read, packages: write`. Pin actions to major versions.
- [ ] **Step 5: Verify** locally with `docker build` (done) and `actionlint` if available; CI itself is proven in Task 10.
- [ ] **Step 6: Commit** `build: add Dockerfile, compose example and CI`.

### Task 10: End-to-end check, README, first release

**Files:**
- Create: `e2e/docker-compose.e2e.yml`, `e2e/e2e_test.go` (build tag `e2e`), `README.md`

- [ ] **Step 1: Write `e2e/docker-compose.e2e.yml`**: `vaultwarden/server` on `localhost:8099`, `SIGNUPS_ALLOWED=true`, throwaway volume. Its README section: open `http://localhost:8099`, register `e2e@example.test`, create an API key.
- [ ] **Step 2: Write `e2e/e2e_test.go`** (runs only with `-tags e2e` and `E2E_BW_*` env set): real `bitwarden.Client` + fake Source returning one fake item of every type → `Syncer.Run` twice. Asserts after each run that `Inventory` holds exactly as many items as converted (no duplicates after run 2), the snapshot parses as JSON with `"encrypted": true` and `"passwordProtected": true`, and that an SSH key item round-trips as type 5 (if Vaultwarden rejects it, switch the converter to the secure-note fallback and record that in `docs/pass-cli-notes.md`). Logs the time spent in `delete-old`; if over 10 min for 1000 items, switch `DeleteItems` to `bw serve` in a follow-up task.
- [ ] **Step 3: Run** `docker compose -f e2e/docker-compose.e2e.yml up -d && go test -tags e2e ./e2e/... -v` → PASS.
- [ ] **Step 4: Write `README.md`**: what it does and doesn't do (no attachments/passkeys), setup (dedicated Vaultwarden account + API key, Proton PAT with viewer on **every** vault, Gotify app token, Portainer stack from `docker-compose.yml`), `docker exec pp2vw pp2vw check` / `run`, renewing the PAT, `FORCE_SYNC`, restoring a snapshot, and the emergency procedure (log into the mirror account from any Bitwarden client).
- [ ] **Step 5: Commit** `test: add e2e against Vaultwarden; docs: README`.
- [ ] **Step 6: Release** (owner confirms first): create public GitHub repo `fabienpiette/protonpass-to-vaultwarden`, push `main`, watch CI green, tag `v0.1.0`, confirm `ghcr.io/fabienpiette/protonpass-to-vaultwarden:0.1` exists and the package visibility is public.
- [ ] **Step 7: Acceptance on the real host** (with owner): check `uname -m` is `x86_64`; deploy the stack in Portainer with `RUN_ON_START=true`; `docker exec pp2vw pp2vw check`; after the first run, log into the mirror account in the Bitwarden web vault and spot-check a login's TOTP code against Proton; confirm a snapshot appeared in the NAS folder and the container shows healthy.
