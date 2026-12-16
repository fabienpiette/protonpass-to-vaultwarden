package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/bitwarden"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/execx"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/lock"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/mirror"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/notify"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/proton"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/state"
)

type fakeSource struct {
	logins    int
	blockRead bool   // Read waits for ctx to end, like a hung pass-cli
	panicRead string // Read panics with this value
}

func (f *fakeSource) Login(context.Context) error { f.logins++; return nil }
func (f *fakeSource) Read(ctx context.Context) ([]proton.Vault, error) {
	if f.panicRead != "" {
		panic(f.panicRead)
	}
	if f.blockRead {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return nil, nil
}
func (f *fakeSource) TokenExpiry(context.Context) (time.Time, bool, error) {
	return time.Time{}, false, nil
}
func (f *fakeSource) Logout(context.Context) error { return nil }

type fakeTarget struct {
	opens     int
	blockOpen bool   // Open waits for ctx to end, like a hung bw unlock
	panicOpen string // Open panics with this value
}

func (f *fakeTarget) Open(ctx context.Context) error {
	f.opens++
	if f.panicOpen != "" {
		panic(f.panicOpen)
	}
	if f.blockOpen {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}
func (f *fakeTarget) Inventory(context.Context) (bitwarden.Inventory, error) {
	return bitwarden.Inventory{}, nil
}
func (f *fakeTarget) Import(context.Context, string) error          { return nil }
func (f *fakeTarget) DeleteItems(context.Context, []string) error   { return nil }
func (f *fakeTarget) DeleteFolders(context.Context, []string) error { return nil }
func (f *fakeTarget) Export(context.Context, string, string) error  { return nil }
func (f *fakeTarget) Close(context.Context) error                   { return nil }

type fakeNotifier struct{ sent []notify.Message }

func (n *fakeNotifier) Send(_ context.Context, m notify.Message) error {
	n.sent = append(n.sent, m)
	return nil
}

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// lockedDeps returns deps whose lock is already held for the test's duration.
func lockedDeps(t *testing.T, src *fakeSource, tgt *fakeTarget, n *fakeNotifier) deps {
	t.Helper()
	lp := filepath.Join(t.TempDir(), "sync.lock")
	rel, ok, err := lock.TryAcquire(lp)
	if err != nil || !ok {
		t.Fatal("setup lock", err)
	}
	t.Cleanup(rel)
	return deps{
		LockPath: lp, Log: discardLog(),
		Syncer: &mirror.Syncer{Source: src, Target: tgt, Notifier: n, Secrets: &execx.Secrets{}, Now: time.Now},
	}
}

func TestCheckExitsWhenLocked(t *testing.T) {
	src, tgt, n := &fakeSource{}, &fakeTarget{}, &fakeNotifier{}
	d := lockedDeps(t, src, tgt, n)
	if code := runCheck(context.Background(), d, io.Discard); code != exitLocked {
		t.Fatalf("exit=%d want %d", code, exitLocked)
	}
	if src.logins != 0 || tgt.opens != 0 {
		t.Fatalf("check touched the CLIs while a sync held the lock: logins=%d opens=%d", src.logins, tgt.opens)
	}
}

func TestCheckRunsWhenUnlocked(t *testing.T) {
	src, tgt := &fakeSource{}, &fakeTarget{}
	d := deps{LockPath: filepath.Join(t.TempDir(), "sync.lock"), Log: discardLog(),
		Syncer: &mirror.Syncer{Source: src, Target: tgt, Notifier: &fakeNotifier{}, Secrets: &execx.Secrets{}}}
	if code := runCheck(context.Background(), d, io.Discard); code != exitOK || src.logins != 1 || tgt.opens != 1 {
		t.Fatalf("exit=%d logins=%d opens=%d", code, src.logins, tgt.opens)
	}
}

func TestScheduledRunAlertsWhenLocked(t *testing.T) {
	n := &fakeNotifier{}
	d := lockedDeps(t, &fakeSource{}, &fakeTarget{}, n)
	if code := runOnce(context.Background(), d); code != exitLocked || len(n.sent) != 0 {
		t.Fatalf("manual run: exit=%d alerts=%+v", code, n.sent)
	}
	d.AlertOnLocked = true
	if code := runOnce(context.Background(), d); code != exitLocked {
		t.Fatalf("exit=%d", code)
	}
	if len(n.sent) != 1 || !strings.Contains(n.sent[0].Title+n.sent[0].Body, "previous run still in progress") {
		t.Fatalf("alerts: %+v", n.sent)
	}
}

func TestRunOnceTimeoutFailsAndAlerts(t *testing.T) {
	n := &fakeNotifier{}
	d := deps{LockPath: filepath.Join(t.TempDir(), "sync.lock"), Log: discardLog(), Timeout: 50 * time.Millisecond,
		Syncer: &mirror.Syncer{Source: &fakeSource{blockRead: true}, Target: &fakeTarget{}, Notifier: n,
			Secrets: &execx.Secrets{}, Now: time.Now, Log: discardLog(),
			Opts: mirror.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), TmpDir: t.TempDir()}}}
	done := make(chan int)
	go func() { done <- runOnce(context.Background(), d) }()
	select {
	case code := <-done:
		if code != exitFailure {
			t.Fatalf("exit=%d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not honour its deadline")
	}
	if len(n.sent) != 1 || !strings.Contains(n.sent[0].Body, "RUN_TIMEOUT") {
		t.Fatalf("alerts: %+v", n.sent)
	}
	// The lock is released after a timed-out run.
	rel, ok, err := lock.TryAcquire(d.LockPath)
	if err != nil || !ok {
		t.Fatal("lock still held")
	}
	rel()
}

func TestRequireTmpfs(t *testing.T) {
	fake := func(typ int64, err error) func(string, *syscall.Statfs_t) error {
		return func(_ string, st *syscall.Statfs_t) error {
			st.Type = typeOf(st.Type, typ)
			return err
		}
	}
	if code := requireTmpfs("/tmp", false, fake(0x01021994, nil), discardLog()); code != exitOK {
		t.Fatalf("tmpfs refused: %d", code)
	}
	if code := requireTmpfs("/tmp", false, fake(0xEF53, nil), discardLog()); code != exitConfig {
		t.Fatalf("ext4 accepted: %d", code)
	}
	if code := requireTmpfs("/tmp", false, fake(0, errors.New("statfs failed")), discardLog()); code != exitConfig {
		t.Fatalf("statfs error accepted: %d", code)
	}
	if code := requireTmpfs("/tmp", true, fake(0xEF53, nil), discardLog()); code != exitOK {
		t.Fatalf("override ignored: %d", code)
	}
}

func TestServeSurvivesJobPanics(t *testing.T) {
	var calls atomic.Int32
	job := func(context.Context) {
		calls.Add(1)
		panic("boom")
	}
	sc := testScheduler(job, time.Second, time.Second)
	sc.Schedule = "@every 1s"
	stop, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	go func() { done <- sc.serveLoop(stop) }()
	deadline := time.After(10 * time.Second)
	for calls.Load() < 3 { // boot run + two cron runs, all panicking
		select {
		case <-deadline:
			t.Fatalf("only %d runs", calls.Load())
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	if code := <-done; code != exitOK {
		t.Fatalf("exit=%d", code)
	}
}

func TestRunOnceExitsWhenLocked(t *testing.T) {
	lp := filepath.Join(t.TempDir(), "sync.lock")
	rel, ok, err := lock.TryAcquire(lp)
	if err != nil || !ok {
		t.Fatal("setup lock", err)
	}
	defer rel()
	src, tgt := &fakeSource{}, &fakeTarget{}
	d := deps{
		LockPath: lp,
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Syncer: &mirror.Syncer{Source: src, Target: tgt, Notifier: &fakeNotifier{},
			Secrets: &execx.Secrets{}, Now: time.Now},
	}
	if code := runOnce(context.Background(), d); code != exitLocked {
		t.Fatalf("exit=%d want %d", code, exitLocked)
	}
	if tgt.opens != 0 || src.logins != 0 {
		t.Fatalf("target opens=%d source logins=%d, want 0", tgt.opens, src.logins)
	}
}

func TestHealthCommand(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	if code := runHealth(dir, now); code != 1 {
		t.Fatalf("missing: %d", code)
	}
	sp := filepath.Join(dir, "state.json")
	if err := state.Save(sp, state.State{LastSuccess: now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if code := runHealth(dir, now); code != 0 {
		t.Fatalf("fresh: %d", code)
	}
	if err := state.Save(sp, state.State{LastSuccess: now.Add(-27 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if code := runHealth(dir, now); code != 1 {
		t.Fatalf("stale: %d", code)
	}
	os.Remove(sp)
}

func testScheduler(job func(context.Context), grace, post time.Duration) scheduler {
	return scheduler{
		Schedule: "0 0 1 1 *", Location: time.UTC, RunOnStart: true, Job: job,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Grace: grace, PostCancel: post,
	}
}

func TestServeStopDuringBootRunWaits(t *testing.T) {
	started := make(chan struct{})
	var finished atomic.Bool
	job := func(ctx context.Context) {
		close(started)
		time.Sleep(150 * time.Millisecond)
		finished.Store(true)
	}
	stop, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	go func() { done <- testScheduler(job, 2*time.Second, time.Second).serveLoop(stop) }()
	<-started
	cancel()
	<-done
	if !finished.Load() {
		t.Fatal("serveLoop returned before the boot run finished")
	}
}

func TestServeCancelsAfterGraceThenWaitsForCleanup(t *testing.T) {
	started := make(chan struct{})
	var cleaned atomic.Bool
	job := func(ctx context.Context) {
		close(started)
		<-ctx.Done() // ignores nothing until cancelled; then slow cleanup
		time.Sleep(150 * time.Millisecond)
		cleaned.Store(true)
	}
	stop, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	t0 := time.Now()
	go func() { done <- testScheduler(job, 100*time.Millisecond, 2*time.Second).serveLoop(stop) }()
	<-started
	cancel()
	<-done
	if !cleaned.Load() {
		t.Fatal("serveLoop returned before post-cancel cleanup finished")
	}
	if time.Since(t0) < 100*time.Millisecond {
		t.Fatal("cancelled before grace period elapsed")
	}
}

// typeOf converts v to the platform's Statfs_t.Type field type.
func typeOf[T ~int32 | ~int64 | ~uint32 | ~uint64](_ T, v int64) T { return T(v) }

// secretPanic is what a panic could carry: a value that is also a secret.
const secretPanic = "panic carrying hunter2-super-secret"

func scrubbingDeps(t *testing.T, src *fakeSource, tgt *fakeTarget, n *fakeNotifier, logs io.Writer) deps {
	t.Helper()
	sec := &execx.Secrets{}
	sec.Add("hunter2-super-secret")
	log := slog.New(slog.NewJSONHandler(logs, nil))
	return deps{LockPath: filepath.Join(t.TempDir(), "sync.lock"), Log: log,
		Syncer: &mirror.Syncer{Source: src, Target: tgt, Notifier: n, Secrets: sec, Now: time.Now, Log: log,
			Opts: mirror.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), TmpDir: t.TempDir()}}}
}

func assertLockFree(t *testing.T, lp string) {
	t.Helper()
	rel, ok, err := lock.TryAcquire(lp)
	if err != nil || !ok {
		t.Fatal("lock still held after a panic")
	}
	rel()
}

func TestRunOncePanicIsScrubbedAlertedAndFails(t *testing.T) {
	var logs strings.Builder
	n := &fakeNotifier{}
	d := scrubbingDeps(t, &fakeSource{panicRead: secretPanic}, &fakeTarget{}, n, &logs)
	if code := runOnce(context.Background(), d); code != exitFailure {
		t.Fatalf("exit=%d", code)
	}
	if strings.Contains(logs.String(), "hunter2") || !strings.Contains(logs.String(), "panic carrying ***") {
		t.Errorf("panic not scrubbed in logs:\n%s", logs.String())
	}
	if len(n.sent) != 1 || !strings.Contains(n.sent[0].Title, "crashed") || strings.Contains(n.sent[0].Body, "hunter2") {
		t.Errorf("alerts: %+v", n.sent)
	}
	assertLockFree(t, d.LockPath)
}

func TestCheckPanicIsScrubbedAndFails(t *testing.T) {
	var logs strings.Builder
	d := scrubbingDeps(t, &fakeSource{}, &fakeTarget{panicOpen: secretPanic}, &fakeNotifier{}, &logs)
	if code := runCheck(context.Background(), d, io.Discard); code != exitFailure {
		t.Fatalf("exit=%d", code)
	}
	if strings.Contains(logs.String(), "hunter2") || !strings.Contains(logs.String(), "panic carrying ***") {
		t.Errorf("panic not scrubbed in logs:\n%s", logs.String())
	}
	assertLockFree(t, d.LockPath)
}

func TestCheckHasADeadline(t *testing.T) {
	var logs strings.Builder
	d := scrubbingDeps(t, &fakeSource{}, &fakeTarget{blockOpen: true}, &fakeNotifier{}, &logs)
	d.CheckTimeout = 50 * time.Millisecond
	done := make(chan int)
	go func() { done <- runCheck(context.Background(), d, io.Discard) }()
	select {
	case code := <-done:
		if code != exitFailure {
			t.Fatalf("exit=%d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("check did not honour its deadline")
	}
	if !strings.Contains(logs.String(), "timed out") {
		t.Errorf("no timeout in logs:\n%s", logs.String())
	}
	assertLockFree(t, d.LockPath)
}

func TestServeScrubsPanicsOutsideRuns(t *testing.T) {
	var logs strings.Builder
	sec := &execx.Secrets{}
	sec.Add("hunter2-super-secret")
	sc := testScheduler(func(context.Context) { panic(secretPanic) }, time.Second, time.Second)
	sc.Log = slog.New(slog.NewJSONHandler(&logs, nil))
	sc.Scrub = sec.Scrub
	sc.Schedule = "@every 1s"
	stop, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	go func() { done <- sc.serveLoop(stop) }()
	time.Sleep(1500 * time.Millisecond) // boot run + one cron run
	cancel()
	<-done
	if strings.Contains(logs.String(), "hunter2") || strings.Count(logs.String(), "panic carrying ***") < 2 {
		t.Errorf("panics not scrubbed:\n%s", logs.String())
	}
}
