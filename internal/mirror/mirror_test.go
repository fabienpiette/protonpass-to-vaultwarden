package mirror

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/bitwarden"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/execx"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/notify"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/proton"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/state"
)

// ---- fakes ----

type recorder struct{ calls []string }

func (r *recorder) add(s string) { r.calls = append(r.calls, s) }

type fakeSource struct {
	rec          *recorder
	vaults       []proton.Vault
	loginErr     error
	readErr      error
	expiry       time.Time
	expiryOK     bool
	expiryErr    error
	logoutErr    error
	logoutCtxErr error
}

func (f *fakeSource) Login(context.Context) error { f.rec.add("proton.login"); return f.loginErr }
func (f *fakeSource) Read(context.Context) ([]proton.Vault, error) {
	f.rec.add("proton.read")
	if f.readErr != nil {
		return nil, f.readErr
	}
	return f.vaults, nil
}
func (f *fakeSource) TokenExpiry(context.Context) (time.Time, bool, error) {
	f.rec.add("proton.expiry")
	return f.expiry, f.expiryOK, f.expiryErr
}
func (f *fakeSource) Logout(ctx context.Context) error {
	f.rec.add("proton.logout")
	f.logoutCtxErr = ctx.Err()
	return f.logoutErr
}

type fakeTarget struct {
	rec *recorder
	// pre is the inventory before import. post, if non-nil, overrides the
	// computed post-import inventory (pre + one new id per imported item).
	pre  bitwarden.Inventory
	post *bitwarden.Inventory

	openErr, importErr, deleteItemsErr, exportErr, closeErr error
	exportPartial                                           bool // write a partial file before failing

	imported         int
	importPath       string
	importMode       os.FileMode
	deletedItems     []string
	deletedFolders   []string
	exportPath       string
	exportPassword   string
	inventoryCalls   int
	tmpAliveAtVerify bool
	afterImport      func()
	closeCtxErr      error
}

func (f *fakeTarget) Open(context.Context) error {
	f.rec.add("bw.open")
	f.inventoryCalls = 0 // each run starts a new session
	return f.openErr
}
func (f *fakeTarget) Inventory(ctx context.Context) (bitwarden.Inventory, error) {
	if err := ctx.Err(); err != nil {
		return bitwarden.Inventory{}, err
	}
	f.inventoryCalls++
	f.rec.add(fmt.Sprintf("bw.inventory#%d", f.inventoryCalls))
	if f.inventoryCalls == 1 {
		return f.pre, nil
	}
	if f.importPath != "" {
		if _, err := os.Stat(f.importPath); err == nil {
			f.tmpAliveAtVerify = true
		}
	}
	if f.post != nil {
		return *f.post, nil
	}
	inv := bitwarden.Inventory{
		ItemIDs:   slices.Clone(f.pre.ItemIDs),
		FolderIDs: append(slices.Clone(f.pre.FolderIDs), "new-folder"),
	}
	for i := 0; i < f.imported; i++ {
		inv.ItemIDs = append(inv.ItemIDs, fmt.Sprintf("new-%d", i))
	}
	return inv, nil
}
func (f *fakeTarget) Import(_ context.Context, path string) error {
	f.rec.add("bw.import")
	f.importPath = path
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("fake: import file missing: %w", err)
	}
	f.importMode = fi.Mode().Perm()
	b, _ := os.ReadFile(path)
	var exp bitwarden.Export
	if err := json.Unmarshal(b, &exp); err != nil {
		return fmt.Errorf("fake: bad import json: %w", err)
	}
	if f.importErr != nil {
		return f.importErr
	}
	f.imported = len(exp.Items)
	if f.afterImport != nil {
		f.afterImport()
	}
	return nil
}
func (f *fakeTarget) DeleteItems(_ context.Context, ids []string) error {
	f.rec.add("bw.deleteItems")
	f.deletedItems = append(f.deletedItems, ids...)
	return f.deleteItemsErr
}
func (f *fakeTarget) DeleteFolders(_ context.Context, ids []string) error {
	f.rec.add("bw.deleteFolders")
	f.deletedFolders = append(f.deletedFolders, ids...)
	return nil
}
func (f *fakeTarget) Export(_ context.Context, path, password string) error {
	f.rec.add("bw.export")
	f.exportPath, f.exportPassword = path, password
	if f.exportErr != nil {
		if f.exportPartial {
			os.WriteFile(path, []byte(`{"encr`), 0o600)
		}
		return f.exportErr
	}
	return os.WriteFile(path, []byte(`{"encrypted":true}`), 0o600)
}
func (f *fakeTarget) Close(ctx context.Context) error {
	f.rec.add("bw.close")
	f.closeCtxErr = ctx.Err()
	return f.closeErr
}

type fakeNotifier struct {
	sent    []notify.Message
	ctxErrs []error
	err     error
}

func (n *fakeNotifier) Send(ctx context.Context, m notify.Message) error {
	n.sent = append(n.sent, m)
	n.ctxErrs = append(n.ctxErrs, ctx.Err())
	return n.err
}

// ---- helpers ----

var paris, _ = time.LoadLocation("Europe/Paris")

type env struct {
	s      *Syncer
	src    *fakeSource
	tgt    *fakeTarget
	not    *fakeNotifier
	rec    *recorder
	dir    string
	logBuf *bytes.Buffer
	now    time.Time
}

func vaultsN(n int) []proton.Vault {
	v := proton.Vault{Name: "Personal"}
	for i := 0; i < n; i++ {
		v.Items = append(v.Items, proton.Item{ID: fmt.Sprintf("p%d", i), Title: fmt.Sprintf("item %d", i), Type: "login", Password: "x"})
	}
	return []proton.Vault{v}
}

func newEnv(t *testing.T, items int) *env {
	t.Helper()
	dir := t.TempDir()
	rec := &recorder{}
	for _, d := range []string{"tmp", "snap", "data"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	src := &fakeSource{rec: rec, vaults: vaultsN(items)}
	tgt := &fakeTarget{rec: rec, pre: bitwarden.Inventory{ItemIDs: []string{"old-1", "old-2"}, FolderIDs: []string{"oldf-1"}}}
	not := &fakeNotifier{}
	buf := &bytes.Buffer{}
	now := time.Date(2026, 12, 3, 2, 5, 0, 0, time.UTC) // 03:05 in Paris
	e := &env{src: src, tgt: tgt, not: not, rec: rec, dir: dir, logBuf: buf, now: now}
	e.s = &Syncer{
		Source:   src,
		Target:   tgt,
		Notifier: not,
		Secrets:  &execx.Secrets{},
		Now:      func() time.Time { return e.now },
		Log:      slog.New(slog.NewJSONHandler(buf, nil)),
		Opts: Options{
			MinItemRatio:      0.8,
			SnapshotDir:       filepath.Join(dir, "snap"),
			SnapshotPassword:  "snap-pass-123",
			SnapshotKeep:      2,
			PATExpiryWarnDays: 14,
			StatePath:         filepath.Join(dir, "data", "state.json"),
			HealthPath:        filepath.Join(dir, "data", "healthy"),
			TmpDir:            filepath.Join(dir, "tmp"),
			Location:          paris,
		},
	}
	return e
}

func (e *env) saveState(t *testing.T, st state.State) {
	t.Helper()
	if err := state.Save(e.s.Opts.StatePath, st); err != nil {
		t.Fatal(err)
	}
}

func (e *env) loadState(t *testing.T) (state.State, bool) {
	t.Helper()
	st, ok, err := state.Load(e.s.Opts.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	return st, ok
}

func (e *env) tmpEmpty(t *testing.T) {
	t.Helper()
	ents, err := os.ReadDir(e.s.Opts.TmpDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("tmp dir not empty: %v", ents)
	}
}

func (e *env) healthExists() bool {
	_, err := os.Stat(e.s.Opts.HealthPath)
	return err == nil
}

func idx(calls []string, name string) int { return slices.Index(calls, name) }

func requireStep(t *testing.T, err error, step string) {
	t.Helper()
	var se *StepError
	if !errors.As(err, &se) {
		t.Fatalf("want *StepError{%s}, got %v", step, err)
	}
	if se.Step != step {
		t.Fatalf("step = %q, want %q (err %v)", se.Step, step, se.Err)
	}
}

func requireFailureAlert(t *testing.T, n *fakeNotifier, step string) notify.Message {
	t.Helper()
	var fails []notify.Message
	for _, m := range n.sent {
		if m.Priority == 8 {
			fails = append(fails, m)
		}
	}
	if len(fails) != 1 {
		t.Fatalf("want 1 failure alert, got %d: %+v", len(fails), n.sent)
	}
	m := fails[0]
	if !strings.Contains(m.Title+m.Body, step) {
		t.Fatalf("alert does not name step %q: %+v", step, m)
	}
	return m
}

// ---- tests ----

func TestHappyPath(t *testing.T) {
	e := newEnv(t, 5)
	e.saveState(t, state.State{ItemCount: 5, LastSuccess: e.now.Add(-24 * time.Hour)})
	// An older snapshot plus two more: keep=2 must prune the oldest.
	for _, n := range []string{"protonpass-2026-11-30T0300.json", "protonpass-2026-12-01T0300.json", "protonpass-2026-12-02T0300.json"} {
		os.WriteFile(filepath.Join(e.s.Opts.SnapshotDir, n), []byte("x"), 0o600)
	}

	if err := e.s.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	c := e.rec.calls
	want := []string{"proton.login", "proton.read", "bw.open", "bw.inventory#1", "bw.import", "bw.inventory#2",
		"bw.deleteItems", "bw.deleteFolders", "bw.export", "proton.expiry", "bw.close", "proton.logout"}
	if !slices.Equal(c, want) {
		t.Fatalf("calls:\n got %v\nwant %v", c, want)
	}
	if !slices.Equal(e.tgt.deletedItems, []string{"old-1", "old-2"}) {
		t.Fatalf("deleted items %v", e.tgt.deletedItems)
	}
	if !slices.Equal(e.tgt.deletedFolders, []string{"oldf-1"}) {
		t.Fatalf("deleted folders %v", e.tgt.deletedFolders)
	}
	if e.tgt.importMode != 0o600 {
		t.Fatalf("import file mode %o", e.tgt.importMode)
	}
	if _, err := os.Stat(e.tgt.importPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("import file still present: %v", err)
	}
	if e.tgt.tmpAliveAtVerify {
		t.Fatal("import file not deleted immediately after import")
	}
	e.tmpEmpty(t)

	wantSnap := filepath.Join(e.s.Opts.SnapshotDir, "protonpass-2026-12-03T0305.json")
	if e.tgt.exportPath != wantSnap || e.tgt.exportPassword != "snap-pass-123" {
		t.Fatalf("export %q pw %q", e.tgt.exportPath, e.tgt.exportPassword)
	}
	ents, _ := os.ReadDir(e.s.Opts.SnapshotDir)
	var names []string
	for _, en := range ents {
		names = append(names, en.Name())
	}
	if !slices.Equal(names, []string{"protonpass-2026-12-02T0300.json", "protonpass-2026-12-03T0305.json"}) {
		t.Fatalf("snapshots after prune: %v", names)
	}

	st, ok := e.loadState(t)
	if !ok || st.ItemCount != 5 || !st.LastSuccess.Equal(e.now) {
		t.Fatalf("state %+v ok=%v", st, ok)
	}
	if !e.healthExists() {
		t.Fatal("health file not touched")
	}
	if len(e.not.sent) != 0 {
		t.Fatalf("unexpected alerts %+v", e.not.sent)
	}
}

func TestSuccessAlertWhenEnabled(t *testing.T) {
	e := newEnv(t, 3)
	e.s.Opts.NotifyOnSuccess = true
	if err := e.s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(e.not.sent) != 1 || e.not.sent[0].Priority != 2 {
		t.Fatalf("alerts %+v", e.not.sent)
	}
}

func TestProtonReadErrorAbortsBeforeVaultwarden(t *testing.T) {
	e := newEnv(t, 5)
	e.src.readErr = errors.New("pass-cli: boom")
	err := e.s.Run(context.Background())
	requireStep(t, err, "proton-read")
	if idx(e.rec.calls, "bw.open") >= 0 {
		t.Fatalf("target opened: %v", e.rec.calls)
	}
	if idx(e.rec.calls, "proton.logout") < 0 {
		t.Fatalf("logout not called: %v", e.rec.calls)
	}
	requireFailureAlert(t, e.not, "proton-read")
	if _, ok := e.loadState(t); ok {
		t.Fatal("state written on failure")
	}
	if e.healthExists() {
		t.Fatal("health touched on failure")
	}
}

func TestProtonLoginErrorAbortsWithoutLogout(t *testing.T) {
	e := newEnv(t, 5)
	e.src.loginErr = errors.New("bad token")
	requireStep(t, e.s.Run(context.Background()), "proton-read")
	if !slices.Equal(e.rec.calls, []string{"proton.login"}) {
		t.Fatalf("calls %v", e.rec.calls)
	}
	requireFailureAlert(t, e.not, "proton-read")
}

func TestZeroItemsAborts(t *testing.T) {
	for _, force := range []bool{false, true} {
		t.Run(fmt.Sprintf("force=%v", force), func(t *testing.T) {
			e := newEnv(t, 0) // no state file
			e.s.Opts.ForceSync = force
			requireStep(t, e.s.Run(context.Background()), "safety-check")
			if idx(e.rec.calls, "bw.open") >= 0 {
				t.Fatalf("target opened: %v", e.rec.calls)
			}
			requireFailureAlert(t, e.not, "safety-check")
			e.tmpEmpty(t)
		})
	}
}

func TestRatioBelowThresholdAborts(t *testing.T) {
	e := newEnv(t, 79)
	e.saveState(t, state.State{ItemCount: 100})
	requireStep(t, e.s.Run(context.Background()), "safety-check")
	if idx(e.rec.calls, "bw.open") >= 0 {
		t.Fatalf("target opened: %v", e.rec.calls)
	}
	requireFailureAlert(t, e.not, "safety-check")
	if st, _ := e.loadState(t); st.ItemCount != 100 {
		t.Fatalf("state changed: %+v", st)
	}

	e2 := newEnv(t, 80)
	e2.saveState(t, state.State{ItemCount: 100})
	if err := e2.s.Run(context.Background()); err != nil {
		t.Fatalf("80/100 should proceed: %v", err)
	}
	if st, _ := e2.loadState(t); st.ItemCount != 80 {
		t.Fatalf("state %+v", st)
	}
}

func TestForceSyncSkipsRatioButNotZero(t *testing.T) {
	e := newEnv(t, 10)
	e.saveState(t, state.State{ItemCount: 100})
	e.s.Opts.ForceSync = true
	if err := e.s.Run(context.Background()); err != nil {
		t.Fatalf("forced run: %v", err)
	}
	if st, _ := e.loadState(t); st.ItemCount != 10 {
		t.Fatalf("state %+v", st)
	}

	e2 := newEnv(t, 0)
	e2.saveState(t, state.State{ItemCount: 100})
	e2.s.Opts.ForceSync = true
	requireStep(t, e2.s.Run(context.Background()), "safety-check")
}

func TestFirstRunSkipsRatio(t *testing.T) {
	e := newEnv(t, 5)
	e.tgt.pre = bitwarden.Inventory{ItemIDs: []string{"manual-1", "manual-2", "manual-3"}}
	if err := e.s.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if idx(e.rec.calls, "bw.import") > idx(e.rec.calls, "bw.deleteItems") {
		t.Fatalf("delete before import: %v", e.rec.calls)
	}
	if !slices.Equal(e.tgt.deletedItems, []string{"manual-1", "manual-2", "manual-3"}) {
		t.Fatalf("deleted %v", e.tgt.deletedItems)
	}
	if st, ok := e.loadState(t); !ok || st.ItemCount != 5 {
		t.Fatalf("state %+v ok=%v", st, ok)
	}
}

func TestVerifyMismatchKeepsBoth(t *testing.T) {
	e := newEnv(t, 5)
	e.saveState(t, state.State{ItemCount: 5})
	// Post-import inventory holds only 4 new items.
	e.tgt.post = &bitwarden.Inventory{ItemIDs: []string{"old-1", "old-2", "n1", "n2", "n3", "n4"}, FolderIDs: []string{"oldf-1", "nf"}}
	requireStep(t, e.s.Run(context.Background()), "verify")
	if idx(e.rec.calls, "bw.deleteItems") >= 0 || idx(e.rec.calls, "bw.deleteFolders") >= 0 {
		t.Fatalf("deleted despite mismatch: %v", e.rec.calls)
	}
	if idx(e.rec.calls, "bw.export") >= 0 {
		t.Fatalf("snapshot despite mismatch: %v", e.rec.calls)
	}
	requireFailureAlert(t, e.not, "verify")
	if st, _ := e.loadState(t); st.ItemCount != 5 || !st.LastSuccess.IsZero() {
		t.Fatalf("state updated: %+v", st)
	}
	if e.healthExists() {
		t.Fatal("health touched")
	}
	e.tmpEmpty(t)
}

func TestImportErrorDeletesTmpFile(t *testing.T) {
	e := newEnv(t, 5)
	e.tgt.importErr = errors.New("bw import failed")
	requireStep(t, e.s.Run(context.Background()), "import")
	if e.tgt.importPath == "" {
		t.Fatal("import not attempted")
	}
	if _, err := os.Stat(e.tgt.importPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tmp file left: %v", err)
	}
	e.tmpEmpty(t)
	if len(e.tgt.deletedItems) != 0 || idx(e.rec.calls, "bw.deleteItems") >= 0 {
		t.Fatalf("old copy deleted: %v", e.rec.calls)
	}
	requireFailureAlert(t, e.not, "import")
	if idx(e.rec.calls, "bw.close") < 0 || idx(e.rec.calls, "proton.logout") < 0 {
		t.Fatalf("cleanup missing: %v", e.rec.calls)
	}
}

func TestSnapshotDisabledWhenDirEmpty(t *testing.T) {
	e := newEnv(t, 3)
	e.s.Opts.SnapshotDir = ""
	if err := e.s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if idx(e.rec.calls, "bw.export") >= 0 {
		t.Fatalf("export called: %v", e.rec.calls)
	}
	if st, ok := e.loadState(t); !ok || st.ItemCount != 3 {
		t.Fatalf("state %+v", st)
	}
}

func TestSnapshotFailureStillRecordsMirror(t *testing.T) {
	e := newEnv(t, 3)
	e.tgt.exportErr = errors.New("export broke")
	requireStep(t, e.s.Run(context.Background()), "snapshot")
	if st, ok := e.loadState(t); !ok || st.ItemCount != 3 {
		t.Fatalf("state not saved: %+v", st)
	}
	if !e.healthExists() {
		t.Fatal("health not touched")
	}
	requireFailureAlert(t, e.not, "snapshot")
}

func TestDeleteOldFailure(t *testing.T) {
	e := newEnv(t, 3)
	e.tgt.deleteItemsErr = errors.New("delete broke")
	requireStep(t, e.s.Run(context.Background()), "delete-old")
	if idx(e.rec.calls, "bw.deleteFolders") >= 0 || idx(e.rec.calls, "bw.export") >= 0 {
		t.Fatalf("continued after delete failure: %v", e.rec.calls)
	}
	if _, ok := e.loadState(t); ok {
		t.Fatal("state saved")
	}
	requireFailureAlert(t, e.not, "delete-old")
}

func TestVaultwardenOpenFailure(t *testing.T) {
	e := newEnv(t, 3)
	e.tgt.openErr = errors.New("cannot unlock")
	requireStep(t, e.s.Run(context.Background()), "vaultwarden-open")
	if idx(e.rec.calls, "bw.import") >= 0 {
		t.Fatalf("imported: %v", e.rec.calls)
	}
	if idx(e.rec.calls, "proton.logout") < 0 {
		t.Fatalf("logout missing: %v", e.rec.calls)
	}
	e.tmpEmpty(t)
	requireFailureAlert(t, e.not, "vaultwarden-open")
}

func TestGotifyDownDoesNotChangeOutcome(t *testing.T) {
	type outcome struct {
		step   string
		state  state.State
		ok     bool
		health bool
	}
	run := func(t *testing.T, notifyErr error, readErr error) outcome {
		e := newEnv(t, 5)
		e.s.Opts.NotifyOnSuccess = true
		e.src.expiry, e.src.expiryOK = e.now.Add(3*24*time.Hour), true
		e.not.err = notifyErr
		e.src.readErr = readErr
		err := e.s.Run(context.Background())
		var o outcome
		var se *StepError
		if errors.As(err, &se) {
			o.step = se.Step
		} else if err != nil {
			t.Fatalf("non-step error %v", err)
		}
		o.state, o.ok = e.loadState(t)
		o.health = e.healthExists()
		if notifyErr != nil && len(e.not.sent) > 0 && !strings.Contains(e.logBuf.String(), "gotify down") {
			t.Fatalf("send error not logged: %s", e.logBuf.String())
		}
		return o
	}
	down := errors.New("gotify down")
	for _, readErr := range []error{nil, errors.New("read failed")} {
		good := run(t, nil, readErr)
		bad := run(t, down, readErr)
		if good != bad {
			t.Fatalf("readErr=%v: outcome differs\n good %+v\n bad  %+v", readErr, good, bad)
		}
	}
}

func TestAlertScrubsSecrets(t *testing.T) {
	e := newEnv(t, 5)
	e.s.Secrets.Add("s3cr3t-token")
	e.src.readErr = errors.New("pass-cli: invalid token s3cr3t-token")
	err := e.s.Run(context.Background())
	requireStep(t, err, "proton-read")
	m := requireFailureAlert(t, e.not, "proton-read")
	if strings.Contains(m.Body, "s3cr3t-token") || !strings.Contains(m.Body, "***") {
		t.Fatalf("alert body not scrubbed: %q", m.Body)
	}
	if strings.Contains(e.logBuf.String(), "s3cr3t-token") {
		t.Fatalf("log not scrubbed: %s", e.logBuf.String())
	}
	if strings.Contains(err.Error(), "s3cr3t-token") {
		t.Fatalf("returned error not scrubbed: %v", err)
	}
}

func TestTokenExpiryWarnsOncePerDay(t *testing.T) {
	t.Run("cli expiry warns once per day", func(t *testing.T) {
		e := newEnv(t, 5)
		e.src.expiry, e.src.expiryOK = e.now.Add(10*24*time.Hour), true
		if err := e.s.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(e.not.sent) != 1 || e.not.sent[0].Priority != 5 {
			t.Fatalf("alerts %+v", e.not.sent)
		}
		if st, _ := e.loadState(t); st.LastExpiryWarn != "2026-12-03" {
			t.Fatalf("LastExpiryWarn %q", st.LastExpiryWarn)
		}
		// Second run same day: no new warning.
		e.now = e.now.Add(6 * time.Hour)
		if err := e.s.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(e.not.sent) != 1 {
			t.Fatalf("warned twice: %+v", e.not.sent)
		}
		// Next day: warns again.
		e.now = e.now.Add(24 * time.Hour)
		if err := e.s.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(e.not.sent) != 2 {
			t.Fatalf("no warning next day: %+v", e.not.sent)
		}
	})
	t.Run("cli expiry wins over PATExpiresAt", func(t *testing.T) {
		e := newEnv(t, 5)
		far := e.now.Add(100 * 24 * time.Hour)
		near := e.now.Add(5 * 24 * time.Hour)
		e.src.expiry, e.src.expiryOK = far, true
		e.s.Opts.PATExpiresAt = &near
		if err := e.s.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(e.not.sent) != 0 {
			t.Fatalf("configured expiry used over CLI: %+v", e.not.sent)
		}
	})
	t.Run("PATExpiresAt used when CLI unknown", func(t *testing.T) {
		e := newEnv(t, 5)
		near := e.now.Add(5 * 24 * time.Hour)
		e.s.Opts.PATExpiresAt = &near
		if err := e.s.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(e.not.sent) != 1 || e.not.sent[0].Priority != 5 {
			t.Fatalf("alerts %+v", e.not.sent)
		}
	})
	t.Run("neither known logs once", func(t *testing.T) {
		e := newEnv(t, 5)
		if err := e.s.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(e.not.sent) != 0 {
			t.Fatalf("alerts %+v", e.not.sent)
		}
		if n := strings.Count(e.logBuf.String(), "token expiry unknown"); n != 1 {
			t.Fatalf("want 1 log line, got %d: %s", n, e.logBuf.String())
		}
	})
	t.Run("no expiry check on failed run", func(t *testing.T) {
		e := newEnv(t, 5)
		e.src.expiry, e.src.expiryOK = e.now.Add(24*time.Hour), true
		e.tgt.importErr = errors.New("x")
		e.s.Run(context.Background())
		if idx(e.rec.calls, "proton.expiry") >= 0 {
			t.Fatalf("expiry checked on failure: %v", e.rec.calls)
		}
	})
}

func TestCloseAndLogoutAlwaysCalled(t *testing.T) {
	count := func(calls []string, name string) int {
		n := 0
		for _, c := range calls {
			if c == name {
				n++
			}
		}
		return n
	}
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, 3)
		if err := e.s.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if count(e.rec.calls, "bw.close") != 1 || count(e.rec.calls, "proton.logout") != 1 {
			t.Fatalf("calls %v", e.rec.calls)
		}
		if idx(e.rec.calls, "bw.close") > idx(e.rec.calls, "proton.logout") {
			t.Fatalf("logout before close: %v", e.rec.calls)
		}
	})
	t.Run("failure after open", func(t *testing.T) {
		e := newEnv(t, 3)
		e.tgt.post = &bitwarden.Inventory{}
		e.tgt.closeErr = errors.New("lock failed")
		requireStep(t, e.s.Run(context.Background()), "verify") // close error not returned
		if count(e.rec.calls, "bw.close") != 1 || count(e.rec.calls, "proton.logout") != 1 {
			t.Fatalf("calls %v", e.rec.calls)
		}
		if !strings.Contains(e.logBuf.String(), "lock failed") {
			t.Fatalf("close error not logged: %s", e.logBuf.String())
		}
	})
	t.Run("close error returned on otherwise successful run", func(t *testing.T) {
		e := newEnv(t, 3)
		e.tgt.closeErr = errors.New("lock failed")
		e.src.logoutErr = errors.New("logout failed")
		err := e.s.Run(context.Background())
		if err == nil || !strings.Contains(err.Error(), "lock failed") || !strings.Contains(err.Error(), "logout failed") {
			t.Fatalf("want cleanup error, got %v", err)
		}
		if st, ok := e.loadState(t); !ok || st.ItemCount != 3 {
			t.Fatalf("state %+v", st)
		}
	})
}

func TestCancelledRunStillCleansUpAndAlerts(t *testing.T) {
	e := newEnv(t, 3)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.tgt.afterImport = cancel // e.g. SIGTERM arrives right after import
	err := e.s.Run(ctx)
	requireStep(t, err, "verify")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled in chain, got %v", err)
	}
	if idx(e.rec.calls, "bw.deleteItems") >= 0 {
		t.Fatalf("deleted after cancellation: %v", e.rec.calls)
	}
	if idx(e.rec.calls, "bw.close") < 0 || e.tgt.closeCtxErr != nil {
		t.Fatalf("Close got cancelled ctx (%v): %v", e.tgt.closeCtxErr, e.rec.calls)
	}
	if idx(e.rec.calls, "proton.logout") < 0 || e.src.logoutCtxErr != nil {
		t.Fatalf("Logout got cancelled ctx (%v): %v", e.src.logoutCtxErr, e.rec.calls)
	}
	requireFailureAlert(t, e.not, "verify")
	if e.not.ctxErrs[0] != nil {
		t.Fatalf("alert sent with cancelled ctx: %v", e.not.ctxErrs[0])
	}
}

func forceWarnings(n *fakeNotifier) int {
	c := 0
	for _, m := range n.sent {
		if m.Priority == 5 && strings.Contains(m.Title+m.Body, "FORCE_SYNC is set: safety brake disabled") {
			c++
		}
	}
	return c
}

func TestForceSyncWarnsEvenOnSuccess(t *testing.T) {
	e := newEnv(t, 5)
	e.s.Opts.ForceSync = true
	if err := e.s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if forceWarnings(e.not) != 1 {
		t.Fatalf("want one FORCE_SYNC warning, got %+v", e.not.sent)
	}

	e2 := newEnv(t, 5)
	if err := e2.s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(e2.not.sent) != 0 {
		t.Fatalf("unforced run alerted: %+v", e2.not.sent)
	}
}

func TestSnapshotExportFailureRemovesPartialFile(t *testing.T) {
	e := newEnv(t, 3)
	e.tgt.exportErr = errors.New("export broke")
	e.tgt.exportPartial = true
	requireStep(t, e.s.Run(context.Background()), "snapshot")
	if e.tgt.exportPath == "" {
		t.Fatal("export not attempted")
	}
	if _, err := os.Stat(e.tgt.exportPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial snapshot left behind: %v", err)
	}
}

func TestRunDeadlineIsReportedAsTimeout(t *testing.T) {
	e := newEnv(t, 3)
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	err := e.s.Run(ctx)
	requireStep(t, err, "vaultwarden-open")
	m := requireFailureAlert(t, e.not, "vaultwarden-open")
	if !strings.Contains(m.Body, "RUN_TIMEOUT") {
		t.Fatalf("alert does not say the run timed out: %+v", m)
	}
	if idx(e.rec.calls, "bw.close") < 0 || idx(e.rec.calls, "proton.logout") < 0 {
		t.Fatalf("cleanup missing: %v", e.rec.calls)
	}
}
