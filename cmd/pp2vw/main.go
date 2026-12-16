// Command pp2vw mirrors Proton Pass into a dedicated Vaultwarden account.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/bitwarden"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/config"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/execx"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/lock"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/mirror"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/notify"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/proton"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/state"
)

// tmpDir must be a tmpfs: the plaintext import file and the pass-cli session live there.
const tmpDir = "/tmp"

// Exit codes.
const (
	exitOK       = 0
	exitFailure  = 1
	exitConfig   = 2
	exitLocked   = 3
	shutdownWait = 5 * time.Minute
)

// deps is what runOnce and runCheck need; tests inject fakes and a lock path.
type deps struct {
	LockPath string
	Syncer   *mirror.Syncer
	Log      *slog.Logger
	// Timeout bounds one sync run (RUN_TIMEOUT); 0 means no deadline.
	Timeout time.Duration
	// CheckTimeout bounds one check (both logins); 0 means no deadline.
	CheckTimeout time.Duration
	// AlertOnLocked sends a Gotify warning when the lock is held: set for
	// scheduled and boot runs, where nobody watches the exit code.
	AlertOnLocked bool
}

// lockedAlertTimeout bounds the "previous run still in progress" and
// "crashed" alerts.
const lockedAlertTimeout = 30 * time.Second

// checkTimeout bounds `pp2vw check`: two logins take well under a minute, so a
// check still running after this is hung on pass-cli or bw.
const checkTimeout = 10 * time.Minute

// alertPriorityFailure matches mirror's priority for a failed sync.
const alertPriorityFailure = 8

// withLock runs fn while holding the run lock. check shares the pass-cli
// session dir and bw appdata with a sync, so it must not run beside one.
func withLock(ctx context.Context, d deps, fn func() int) int {
	release, ok, err := lock.TryAcquire(d.LockPath)
	if err != nil {
		d.Log.Error("cannot acquire run lock", "err", d.Syncer.Secrets.Scrub(err.Error()))
		return exitFailure
	}
	if !ok {
		d.Log.Warn("sync already running")
		if d.AlertOnLocked && d.Syncer.Notifier != nil {
			actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lockedAlertTimeout)
			defer cancel()
			err := d.Syncer.Notifier.Send(actx, notify.Message{
				Title:    "pp2vw: previous run still in progress",
				Body:     "A scheduled sync was skipped: the previous run still holds the lock (hung pass-cli or bw?). It is stopped at RUN_TIMEOUT.",
				Priority: 5,
			})
			if err != nil {
				d.Log.Error("notification failed", "error", d.Syncer.Secrets.Scrub(err.Error()))
			}
		}
		return exitLocked
	}
	defer release()
	return guard(ctx, d, fn)
}

// guard runs fn and turns a panic into a scrubbed log line, a Gotify alert and
// exitFailure, so a crash is reported like any other failure and its value or
// stack never reaches the logs unscrubbed. The sync's own deferred cleanup
// (logouts, removing the plaintext import file) has run by the time it recovers.
func guard(ctx context.Context, d deps, fn func() int) (code int) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		scrub := d.Syncer.Secrets.Scrub
		value := scrub(fmt.Sprint(r))
		d.Log.Error("run panicked", "panic", value, "stack", scrub(string(debug.Stack())))
		if d.Syncer.Notifier != nil {
			actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lockedAlertTimeout)
			defer cancel()
			err := d.Syncer.Notifier.Send(actx, notify.Message{
				Title:    "pp2vw: sync crashed",
				Body:     "pp2vw crashed (Go panic: " + value + "). The stack trace is in the container logs.",
				Priority: alertPriorityFailure,
			})
			if err != nil {
				d.Log.Error("notification failed", "error", scrub(err.Error()))
			}
		}
		code = exitFailure
	}()
	return fn()
}

// runOnce takes the run lock and performs one sync under the run deadline.
// It returns an exit code. A timeout is an ordinary step failure (alerted).
func runOnce(ctx context.Context, d deps) int {
	return withLock(ctx, d, func() int {
		runCtx := ctx
		if d.Timeout > 0 {
			var cancel context.CancelFunc
			runCtx, cancel = context.WithTimeout(ctx, d.Timeout)
			defer cancel()
		}
		err := d.Syncer.Run(runCtx)
		if err == nil {
			d.Log.Info("sync finished")
			return exitOK
		}
		var se *mirror.StepError
		step := ""
		if errors.As(err, &se) {
			step = se.Step
		}
		// A cleanup error sends no alert, so it is surfaced here only.
		d.Log.Error("sync failed", "step", step, "err", d.Syncer.Secrets.Scrub(err.Error()))
		return exitFailure
	})
}

// runCheck verifies both logins under the run lock.
func runCheck(ctx context.Context, d deps, out io.Writer) int {
	scrub := d.Syncer.Secrets.Scrub
	if d.CheckTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.CheckTimeout)
		defer cancel()
	}
	fail := func(what string, err error) int {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("check timed out after %s: %w", d.CheckTimeout, err)
		}
		d.Log.Error("check failed", "check", what, "err", scrub(err.Error()))
		return exitFailure
	}
	fmt.Fprintln(out, "config: ok")
	return withLock(ctx, d, func() int {
		src, tgt := d.Syncer.Source, d.Syncer.Target
		if err := src.Login(ctx); err != nil {
			return fail("proton login", err)
		}
		if err := src.Logout(ctx); err != nil {
			return fail("proton logout", err)
		}
		fmt.Fprintln(out, "proton pass login: ok")
		if err := tgt.Open(ctx); err != nil {
			return fail("vaultwarden open", err)
		}
		if err := tgt.Close(ctx); err != nil {
			return fail("vaultwarden close", err)
		}
		fmt.Fprintln(out, "vaultwarden login: ok")
		return exitOK
	})
}

// tmpfsMagic is TMPFS_MAGIC from linux/magic.h.
const tmpfsMagic = 0x01021994

// requireTmpfs refuses to start a sync unless dir is a tmpfs, because the
// plaintext import file and the pass-cli session live there. allow is the
// unsafe ALLOW_NON_TMPFS override for local development.
func requireTmpfs(dir string, allow bool, statfs func(string, *syscall.Statfs_t) error, log *slog.Logger) int {
	var st syscall.Statfs_t
	err := statfs(dir, &st)
	switch {
	case err == nil && int64(st.Type) == tmpfsMagic:
		return exitOK
	case allow:
		log.Warn("ALLOW_NON_TMPFS is set: plaintext may be written to persistent disk", "dir", dir)
		return exitOK
	case err != nil:
		log.Error("cannot check that the temp dir is a tmpfs; refusing to sync", "dir", dir, "err", err.Error())
	default:
		log.Error("temp dir is not a tmpfs; refusing to sync (plaintext would touch disk). Mount a tmpfs on it, or set ALLOW_NON_TMPFS=true for local dev only (unsafe)", "dir", dir)
	}
	return exitConfig
}

// runHealth reports whether the last successful sync is recent enough.
func runHealth(dataDir string, now time.Time) int {
	s, ok, err := state.Load(filepath.Join(dataDir, "state.json"))
	if err != nil || !ok || !state.Healthy(s, now) {
		return exitFailure
	}
	return exitOK
}

type app struct {
	cfg    config.Config
	log    *slog.Logger
	syncer *mirror.Syncer
	lockP  string
}

func newApp() (*app, int) {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := config.Load(os.LookupEnv, os.ReadFile)
	if err != nil {
		log.Error("invalid configuration", "err", err.Error())
		return nil, exitConfig
	}
	secrets := &execx.Secrets{}
	secrets.Add(cfg.SecretValues()...)
	runner := execx.NewOSRunner(secrets)

	// The pass-cli session (fs key provider: the session key is a file) lives
	// on the /tmp tmpfs, never on the persistent volume. Earlier versions kept
	// it in DATA_DIR: remove that copy. Login (re)creates the dir 0700.
	session := filepath.Join(tmpDir, "pass-cli")
	if err := os.RemoveAll(filepath.Join(cfg.DataDir, "pass-cli")); err != nil {
		log.Error("cannot remove old pass-cli session dir", "err", secrets.Scrub(err.Error()))
		return nil, exitFailure
	}
	appData := filepath.Join(cfg.DataDir, "bw")
	for _, d := range []string{cfg.DataDir, appData} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			log.Error("cannot create directory", "err", secrets.Scrub(err.Error()))
			return nil, exitFailure
		}
	}
	src := proton.NewClient(runner, cfg.ProtonToken, cfg.ProtonExtraPassword, session)
	tgt := bitwarden.NewClient(runner, secrets, cfg.BWServerURL, cfg.BWClientID,
		cfg.BWClientSecret, cfg.BWPassword, appData)
	tgt.Logger = log
	syncer := &mirror.Syncer{
		Source: src, Target: tgt, Secrets: secrets, Now: time.Now, Log: log,
		Notifier: notify.NewGotify(cfg.GotifyURL, cfg.GotifyToken, &http.Client{Timeout: 15 * time.Second}),
		Opts: mirror.Options{
			MinItemRatio:      cfg.MinItemRatio,
			ForceSync:         cfg.ForceSync,
			SnapshotDir:       cfg.SnapshotDir,
			SnapshotPassword:  cfg.SnapshotPassword,
			SnapshotKeep:      cfg.SnapshotKeep,
			PATExpiresAt:      cfg.PATExpiresAt,
			PATExpiryWarnDays: cfg.PATExpiryWarnDays,
			NotifyOnSuccess:   cfg.NotifyOnSuccess,
			StatePath:         filepath.Join(cfg.DataDir, "state.json"),
			HealthPath:        filepath.Join(cfg.DataDir, "health"),
			TmpDir:            tmpDir,
			Location:          cfg.Location,
		},
	}
	return &app{cfg: cfg, log: log, syncer: syncer, lockP: filepath.Join(cfg.DataDir, "sync.lock")}, exitOK
}

func (a *app) deps() deps {
	return deps{LockPath: a.lockP, Syncer: a.syncer, Log: a.log, Timeout: a.cfg.RunTimeout, CheckTimeout: checkTimeout}
}

// Shutdown timings for serve.
const (
	postCancelWait = 45 * time.Second // longer than mirror's 30 s detached cleanup
)

// scheduler holds what serveLoop needs; tests use short durations.
type scheduler struct {
	Schedule   string
	Location   *time.Location
	RunOnStart bool
	Job        func(ctx context.Context)
	Log        *slog.Logger
	Grace      time.Duration // wait for running jobs after stop before cancelling
	PostCancel time.Duration // extra wait after cancelling, for detached cleanup
	// Scrub hides secrets in the value and stack of a panic that escapes a
	// job; nil leaves them as they are.
	Scrub func(string) string
}

// serveLoop runs the cron scheduler until stop is done, then waits for running
// jobs (cron-started and the boot run) up to Grace, cancels them, and waits up
// to PostCancel more so their cleanup can finish.
func (sc scheduler) serveLoop(stop context.Context) int {
	// Runs use their own context so a stop lets an in-progress run finish.
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()

	var wg sync.WaitGroup
	tracked := func() {
		wg.Add(1)
		defer wg.Done()
		sc.Job(runCtx)
	}
	// A panicking job must not take serve down. runOnce already recovers
	// inside the lock; recoverJob is the scrubbing backstop for the rest,
	// for cron jobs and the boot run alike (cron.Recover would log unscrubbed).
	c := cron.New(cron.WithLocation(sc.Location))
	if _, err := c.AddFunc(sc.Schedule, func() {
		defer sc.recoverJob()
		tracked()
	}); err != nil {
		sc.Log.Error("invalid schedule", "err", err.Error())
		return exitConfig
	}
	c.Start()
	sc.Log.Info("scheduler started", "schedule", sc.Schedule, "tz", sc.Location.String())
	if sc.RunOnStart {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer sc.recoverJob()
			sc.Job(runCtx)
		}()
	}
	<-stop.Done()
	sc.Log.Info("shutting down, waiting for running sync")
	idle := make(chan struct{})
	go func() {
		<-c.Stop().Done()
		wg.Wait()
		close(idle)
	}()
	select {
	case <-idle:
		return exitOK
	case <-time.After(sc.Grace):
	}
	sc.Log.Warn("shutdown wait expired, cancelling run")
	cancelRun()
	select {
	case <-idle:
	case <-time.After(sc.PostCancel):
		sc.Log.Error("run did not finish after cancellation")
	}
	return exitOK
}

func (sc scheduler) recoverJob() {
	if r := recover(); r != nil {
		scrub := sc.Scrub
		if scrub == nil {
			scrub = func(s string) string { return s }
		}
		sc.Log.Error("run panicked", "panic", scrub(fmt.Sprint(r)), "stack", scrub(string(debug.Stack())))
	}
}

func (a *app) serve(ctx context.Context) int {
	return scheduler{
		Schedule: a.cfg.Schedule, Location: a.cfg.Location, RunOnStart: a.cfg.RunOnStart,
		Log: a.log, Grace: shutdownWait, PostCancel: postCancelWait, Scrub: a.syncer.Secrets.Scrub,
		Job: func(runCtx context.Context) {
			d := a.deps()
			d.AlertOnLocked = true
			if code := runOnce(runCtx, d); code != exitOK {
				a.log.Warn("scheduled run did not succeed", "exit", code)
			}
		},
	}.serveLoop(ctx)
}

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() { os.Exit(realMain(os.Args[1:])) }

func realMain(args []string) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	if cmd == "health" {
		dir := os.Getenv("DATA_DIR")
		if dir == "" {
			dir = "/data"
		}
		return runHealth(dir, time.Now())
	}
	switch cmd {
	case "serve", "run", "check":
	default:
		fmt.Fprintf(os.Stderr, "usage: pp2vw [serve|run|check|health]\n")
		return exitConfig
	}
	a, code := newApp()
	if a == nil {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// check needs the tmpfs too: the pass-cli session key is written to /tmp.
	if cmd == "serve" || cmd == "run" || cmd == "check" {
		a.log.Info("starting", "version", version, "command", cmd)
		if code := requireTmpfs(tmpDir, a.cfg.AllowNonTmpfs, syscall.Statfs, a.log); code != exitOK {
			return code
		}
	}
	switch cmd {
	case "run":
		return runOnce(ctx, a.deps())
	case "check":
		return runCheck(ctx, a.deps(), os.Stdout)
	}
	return a.serve(ctx)
}
