// Package mirror orchestrates one Proton Pass -> Vaultwarden sync run.
//
// The flow follows the design spec "Run flow" steps 1-10. The previous copy in
// Vaultwarden is only deleted after the new copy has been imported and
// verified; on any doubt both copies are kept.
package mirror

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/bitwarden"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/convert"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/execx"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/notify"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/proton"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/snapshot"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/state"
)

// Step names used in errors, logs and alerts.
const (
	StepProtonRead      = "proton-read"
	StepSafetyCheck     = "safety-check"
	StepConvert         = "convert"
	StepVaultwardenOpen = "vaultwarden-open"
	StepImport          = "import"
	StepVerify          = "verify"
	StepDeleteOld       = "delete-old"
	StepSnapshot        = "snapshot"
	StepSaveState       = "save-state"
	// StepCleanup is returned only when the run itself succeeded but closing
	// Vaultwarden or logging out of Proton failed.
	StepCleanup = "cleanup"
)

// Gotify priorities.
const (
	prioFailure = 8
	prioWarning = 5
	prioSuccess = 2
)

// cleanupTimeout bounds cleanup calls and alerts, which run detached from the
// run context so a cancelled run still logs out and reports its failure.
const cleanupTimeout = 30 * time.Second

// detached returns a context that keeps ctx values but ignores its
// cancellation, bounded by cleanupTimeout.
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// Source reads Proton Pass.
type Source interface {
	Login(ctx context.Context) error
	Read(ctx context.Context) ([]proton.Vault, error)
	TokenExpiry(ctx context.Context) (time.Time, bool, error)
	Logout(ctx context.Context) error
}

// Target is the Vaultwarden mirror account. *bitwarden.Client satisfies it.
type Target interface {
	Open(ctx context.Context) error
	Inventory(ctx context.Context) (bitwarden.Inventory, error)
	Import(ctx context.Context, path string) error
	DeleteItems(ctx context.Context, ids []string) error
	DeleteFolders(ctx context.Context, ids []string) error
	Export(ctx context.Context, path, password string) error
	Close(ctx context.Context) error
}

var _ Target = (*bitwarden.Client)(nil)

// Options configures a run.
type Options struct {
	MinItemRatio      float64
	ForceSync         bool
	SnapshotDir       string // "" disables snapshots
	SnapshotPassword  string
	SnapshotKeep      int
	PATExpiresAt      *time.Time
	PATExpiryWarnDays int
	NotifyOnSuccess   bool
	StatePath         string
	HealthPath        string
	TmpDir            string
	Location          *time.Location
}

// Syncer runs one sync.
type Syncer struct {
	Source   Source
	Target   Target
	Notifier notify.Notifier
	Secrets  *execx.Secrets
	Now      func() time.Time
	Log      *slog.Logger
	Opts     Options
}

// StepError reports the step a run failed at. Err's text is already scrubbed.
type StepError struct {
	Step string
	Err  error
}

func (e *StepError) Error() string { return e.Step + ": " + e.Err.Error() }
func (e *StepError) Unwrap() error { return e.Err }

// scrubbedError carries a scrubbed message while keeping the original chain
// for errors.Is/As.
type scrubbedError struct {
	msg string
	err error
}

func (e *scrubbedError) Error() string { return e.msg }
func (e *scrubbedError) Unwrap() error { return e.err }

func (s *Syncer) scrub(err error) error {
	if err == nil {
		return nil
	}
	return &scrubbedError{msg: s.Secrets.Scrub(err.Error()), err: err}
}

func (s *Syncer) loc() *time.Location {
	if s.Opts.Location != nil {
		return s.Opts.Location
	}
	return time.Local
}

func (s *Syncer) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Syncer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// send delivers an alert; failures are logged and never affect the run.
func (s *Syncer) send(ctx context.Context, m notify.Message) {
	if s.Notifier == nil {
		return
	}
	dctx, cancel := detached(ctx)
	defer cancel()
	if err := s.Notifier.Send(dctx, m); err != nil {
		s.log().Error("notification failed", "title", m.Title, "error", s.Secrets.Scrub(err.Error()))
	}
}

// fail logs, alerts and builds the StepError for a failed step. A step that
// failed because the run deadline passed says so.
func (s *Syncer) fail(ctx context.Context, step string, err error) *StepError {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		err = fmt.Errorf("run timed out (RUN_TIMEOUT): %w", err)
	}
	se := &StepError{Step: step, Err: s.scrub(err)}
	s.log().Error("sync failed", "step", step, "error", se.Err.Error())
	s.send(ctx, notify.Message{
		Title:    "pp2vw sync failed at " + step,
		Body:     fmt.Sprintf("Step %s failed: %s", step, se.Err.Error()),
		Priority: prioFailure,
	})
	return se
}

// Run performs one sync. It returns nil or a *StepError.
func (s *Syncer) Run(ctx context.Context) error {
	var cleanup []error
	stepErr := s.run(ctx, &cleanup)
	for _, err := range cleanup {
		s.log().Error("cleanup failed", "error", s.Secrets.Scrub(err.Error()))
	}
	if stepErr != nil {
		return stepErr
	}
	if len(cleanup) > 0 {
		return &StepError{Step: StepCleanup, Err: s.scrub(errors.Join(cleanup...))}
	}
	return nil
}

func (s *Syncer) run(ctx context.Context, cleanup *[]error) *StepError {
	now := s.now()
	log := s.log()

	// FORCE_SYNC is meant for one run; warn on every run so a forgotten
	// setting cannot silently disable the brake.
	if s.Opts.ForceSync {
		log.Warn("FORCE_SYNC is set: safety brake disabled")
		s.send(ctx, notify.Message{
			Title:    "pp2vw: FORCE_SYNC is set: safety brake disabled",
			Body:     "FORCE_SYNC is set: safety brake disabled. Unset it once this run is done; use `docker exec -e FORCE_SYNC=true pp2vw pp2vw run` for a one-off run.",
			Priority: prioWarning,
		})
	}

	// 1. Read Proton.
	if err := s.Source.Login(ctx); err != nil {
		return s.fail(ctx, StepProtonRead, fmt.Errorf("login: %w", err))
	}
	defer func() {
		dctx, cancel := detached(ctx)
		defer cancel()
		if err := s.Source.Logout(dctx); err != nil {
			*cleanup = append(*cleanup, fmt.Errorf("proton logout: %w", err))
		}
	}()
	vaults, err := s.Source.Read(ctx)
	if err != nil {
		return s.fail(ctx, StepProtonRead, err)
	}

	// 2. Safety check.
	count := 0
	for _, v := range vaults {
		count += len(v.Items)
	}
	prev, havePrev, err := state.Load(s.Opts.StatePath)
	if err != nil {
		if !s.Opts.ForceSync {
			return s.fail(ctx, StepSafetyCheck, fmt.Errorf("cannot read previous item count (override once with: docker exec -e FORCE_SYNC=true pp2vw pp2vw run): %w", err))
		}
		log.Warn("ignoring unreadable state file (forced run)", "error", s.Secrets.Scrub(err.Error()))
		prev, havePrev = state.State{}, false
	}
	if count == 0 {
		return s.fail(ctx, StepSafetyCheck, errors.New("Proton returned 0 items; refusing to mirror an empty vault"))
	}
	switch {
	case s.Opts.ForceSync:
		log.Warn("FORCE_SYNC set: skipping item ratio check", "items", count, "previous", prev.ItemCount)
	case !havePrev:
		log.Info("no previous successful run: skipping item ratio check", "items", count)
	case float64(count) < s.Opts.MinItemRatio*float64(prev.ItemCount):
		return s.fail(ctx, StepSafetyCheck, fmt.Errorf(
			"item count %d is below %.2f x previous %d; if expected, run once with: docker exec -e FORCE_SYNC=true pp2vw pp2vw run",
			count, s.Opts.MinItemRatio, prev.ItemCount))
	}

	// 3. Convert, write the 0600 import file.
	export, report := convert.Convert(vaults)
	converted := len(export.Items)
	log.Info("converted", "items", report.Total, "by_type", report.ByType, "unknown_types", report.Unknown)
	if report.Unknown > 0 {
		log.Warn("items with unknown Proton type stored as secure notes", "count", report.Unknown)
	}
	if report.SplitNotes > 0 {
		log.Info("notes too long for Vaultwarden continue in a field", "count", report.SplitNotes, "field", "Note (continued)")
	}
	tmpPath, err := s.writeImportFile(export)
	if err != nil {
		return s.fail(ctx, StepConvert, err)
	}
	removeTmp := func() {
		if tmpPath == "" {
			return
		}
		if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Error("could not remove import file", "error", s.Secrets.Scrub(err.Error()))
		}
		tmpPath = ""
	}
	defer removeTmp()

	// 4. Open Vaultwarden and record the previous copy.
	if err := s.Target.Open(ctx); err != nil {
		*cleanup = append(*cleanup, s.closeTarget(ctx)...)
		return s.fail(ctx, StepVaultwardenOpen, err)
	}
	defer func() { *cleanup = append(*cleanup, s.closeTarget(ctx)...) }()
	before, err := s.Target.Inventory(ctx)
	if err != nil {
		return s.fail(ctx, StepVaultwardenOpen, fmt.Errorf("inventory: %w", err))
	}
	log.Info("previous copy recorded", "items", len(before.ItemIDs), "folders", len(before.FolderIDs))

	// 5. Import, then delete the plaintext file whatever the outcome.
	err = s.Target.Import(ctx, tmpPath)
	removeTmp()
	if err != nil {
		return s.fail(ctx, StepImport, err)
	}

	// 6. Verify: new items must equal the converted count.
	after, err := s.Target.Inventory(ctx)
	if err != nil {
		return s.fail(ctx, StepVerify, fmt.Errorf("inventory: %w", err))
	}
	old := make(map[string]struct{}, len(before.ItemIDs))
	for _, id := range before.ItemIDs {
		old[id] = struct{}{}
	}
	added := 0
	for _, id := range after.ItemIDs {
		if _, ok := old[id]; !ok {
			added++
		}
	}
	if added != converted {
		return s.fail(ctx, StepVerify, fmt.Errorf(
			"imported %d new items, expected %d; previous copy kept (duplicates present)", added, converted))
	}

	// 7. Delete the previous copy: items, then folders.
	if len(before.ItemIDs) > 0 {
		if err := s.Target.DeleteItems(ctx, before.ItemIDs); err != nil {
			return s.fail(ctx, StepDeleteOld, fmt.Errorf("items: %w", err))
		}
	}
	if len(before.FolderIDs) > 0 {
		if err := s.Target.DeleteFolders(ctx, before.FolderIDs); err != nil {
			return s.fail(ctx, StepDeleteOld, fmt.Errorf("folders: %w", err))
		}
	}
	log.Info("previous copy deleted", "items", len(before.ItemIDs), "folders", len(before.FolderIDs))

	// 8. Snapshot. A failure here does not invalidate the verified mirror:
	// success is still recorded, then the snapshot failure is reported.
	snapErr := s.snapshot(ctx, now)

	// 10. Token check (before saving so LastExpiryWarn lands in the same save).
	next := state.State{LastSuccess: now, ItemCount: converted, LastExpiryWarn: prev.LastExpiryWarn}
	s.checkTokenExpiry(ctx, now, &next)

	// 9. Record success.
	if err := state.Save(s.Opts.StatePath, next); err != nil {
		return s.fail(ctx, StepSaveState, err)
	}
	if err := s.touchHealth(now); err != nil {
		return s.fail(ctx, StepSaveState, fmt.Errorf("health file: %w", err))
	}

	if snapErr != nil {
		return s.fail(ctx, StepSnapshot, snapErr)
	}
	log.Info("sync succeeded", "items", converted)
	if s.Opts.NotifyOnSuccess {
		s.send(ctx, notify.Message{
			Title:    "pp2vw sync succeeded",
			Body:     fmt.Sprintf("Mirrored %d items to Vaultwarden.", converted),
			Priority: prioSuccess,
		})
	}
	return nil
}

func (s *Syncer) closeTarget(ctx context.Context) []error {
	dctx, cancel := detached(ctx)
	defer cancel()
	if err := s.Target.Close(dctx); err != nil {
		return []error{fmt.Errorf("vaultwarden close: %w", err)}
	}
	return nil
}

func (s *Syncer) writeImportFile(export bitwarden.Export) (string, error) {
	b, err := json.Marshal(export)
	if err != nil {
		return "", fmt.Errorf("marshal import: %w", err)
	}
	f, err := os.CreateTemp(s.Opts.TmpDir, "import-*.json")
	if err != nil {
		return "", fmt.Errorf("create import file: %w", err)
	}
	path := f.Name()
	fail := func(err error) (string, error) {
		f.Close()
		os.Remove(path)
		return "", fmt.Errorf("write import file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := f.Write(b); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", fmt.Errorf("write import file: %w", err)
	}
	return path, nil
}

func (s *Syncer) snapshot(ctx context.Context, now time.Time) error {
	if s.Opts.SnapshotDir == "" {
		s.log().Info("snapshots disabled")
		return nil
	}
	path := filepath.Join(s.Opts.SnapshotDir, snapshot.FileName(now.In(s.loc())))
	if err := s.Target.Export(ctx, path, s.Opts.SnapshotPassword); err != nil {
		// A partial file would count as a snapshot in Prune and push out a good one.
		if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			s.log().Error("could not remove partial snapshot", "error", s.Secrets.Scrub(rmErr.Error()))
		}
		return fmt.Errorf("export: %w", err)
	}
	deleted, err := snapshot.Prune(s.Opts.SnapshotDir, s.Opts.SnapshotKeep)
	if err != nil {
		return fmt.Errorf("prune: %w", err)
	}
	s.log().Info("snapshot written", "file", filepath.Base(path), "pruned", len(deleted))
	return nil
}

// checkTokenExpiry warns at most once per local day when the Proton PAT
// expires within PATExpiryWarnDays. The CLI-reported expiry wins over the
// configured one. The warn date is recorded even if the send fails, so a
// Gotify outage never changes the saved state.
func (s *Syncer) checkTokenExpiry(ctx context.Context, now time.Time, st *state.State) {
	log := s.log()
	expiry, ok, err := s.Source.TokenExpiry(ctx)
	if err != nil {
		log.Warn("could not read token expiry from pass-cli", "error", s.Secrets.Scrub(err.Error()))
		ok = false
	}
	if !ok && s.Opts.PATExpiresAt != nil {
		expiry, ok = *s.Opts.PATExpiresAt, true
	}
	if !ok {
		log.Info("token expiry unknown; set PAT_EXPIRES_AT to get expiry warnings")
		return
	}
	left := expiry.Sub(now)
	if left > time.Duration(s.Opts.PATExpiryWarnDays)*24*time.Hour {
		return
	}
	today := now.In(s.loc()).Format("2006-01-02")
	if st.LastExpiryWarn == today {
		return
	}
	days := int(left.Hours() / 24)
	body := fmt.Sprintf("The Proton Pass access token expires on %s (in %d days). Create a new one and update the config.",
		expiry.In(s.loc()).Format("2006-01-02"), days)
	if left <= 0 {
		body = fmt.Sprintf("The Proton Pass access token expired on %s. Create a new one and update the config.",
			expiry.In(s.loc()).Format("2006-01-02"))
	}
	log.Warn("proton token expiring soon", "expires", expiry.Format(time.RFC3339))
	s.send(ctx, notify.Message{Title: "pp2vw: Proton token expiring", Body: body, Priority: prioWarning})
	st.LastExpiryWarn = today
}

func (s *Syncer) touchHealth(now time.Time) error {
	if s.Opts.HealthPath == "" {
		return nil
	}
	return os.WriteFile(s.Opts.HealthPath, []byte(now.Format(time.RFC3339)+"\n"), 0o644)
}
