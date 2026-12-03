// Command pp2vw mirrors Proton Pass into a dedicated Vaultwarden account.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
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

// Exit codes.
const (
	exitOK       = 0
	exitFailure  = 1
	exitConfig   = 2
	exitLocked   = 3
	shutdownWait = 5 * time.Minute
)

// deps is what runOnce needs; tests inject fakes and a lock path.
type deps struct {
	LockPath string
	Syncer   *mirror.Syncer
	Log      *slog.Logger
}

// runOnce takes the run lock and performs one sync. It returns an exit code.
func runOnce(ctx context.Context, d deps) int {
	release, ok, err := lock.TryAcquire(d.LockPath)
	if err != nil {
		d.Log.Error("cannot acquire run lock", "err", d.Syncer.Secrets.Scrub(err.Error()))
		return exitFailure
	}
	if !ok {
		d.Log.Warn("sync already running")
		return exitLocked
	}
	defer release()

	err = d.Syncer.Run(ctx)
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
	cfg     config.Config
	log     *slog.Logger
	secrets *execx.Secrets
	source  *proton.Client
	target  *bitwarden.Client
	syncer  *mirror.Syncer
	lockP   string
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

	session := filepath.Join(cfg.DataDir, "pass-cli")
	appData := filepath.Join(cfg.DataDir, "bw")
	for _, d := range []string{cfg.DataDir, session, appData} {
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
			TmpDir:            "/tmp",
			Location:          cfg.Location,
		},
	}
	return &app{cfg: cfg, log: log, secrets: secrets, source: src, target: tgt,
		syncer: syncer, lockP: filepath.Join(cfg.DataDir, "sync.lock")}, exitOK
}

func (a *app) deps() deps { return deps{LockPath: a.lockP, Syncer: a.syncer, Log: a.log} }

func (a *app) check(ctx context.Context) int {
	fail := func(what string, err error) int {
		a.log.Error("check failed", "check", what, "err", a.secrets.Scrub(err.Error()))
		return exitFailure
	}
	fmt.Println("config: ok")
	if err := a.source.Login(ctx); err != nil {
		return fail("proton login", err)
	}
	if err := a.source.Logout(ctx); err != nil {
		return fail("proton logout", err)
	}
	fmt.Println("proton pass login: ok")
	if err := a.target.Open(ctx); err != nil {
		return fail("vaultwarden open", err)
	}
	if err := a.target.Close(ctx); err != nil {
		return fail("vaultwarden close", err)
	}
	fmt.Println("vaultwarden login: ok")
	return exitOK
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
	c := cron.New(cron.WithLocation(sc.Location))
	if _, err := c.AddFunc(sc.Schedule, tracked); err != nil {
		sc.Log.Error("invalid schedule", "err", err.Error())
		return exitConfig
	}
	c.Start()
	sc.Log.Info("scheduler started", "schedule", sc.Schedule, "tz", sc.Location.String())
	if sc.RunOnStart {
		wg.Add(1)
		go func() {
			defer wg.Done()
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

func (a *app) serve(ctx context.Context) int {
	return scheduler{
		Schedule: a.cfg.Schedule, Location: a.cfg.Location, RunOnStart: a.cfg.RunOnStart,
		Log: a.log, Grace: shutdownWait, PostCancel: postCancelWait,
		Job: func(runCtx context.Context) {
			if code := runOnce(runCtx, a.deps()); code != exitOK {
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
	if cmd == "serve" || cmd == "run" {
		a.log.Info("starting", "version", version, "command", cmd)
	}
	switch cmd {
	case "run":
		return runOnce(ctx, a.deps())
	case "check":
		return a.check(ctx)
	}
	return a.serve(ctx)
}
