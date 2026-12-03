package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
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

type fakeSource struct{ logins int }

func (f *fakeSource) Login(context.Context) error { f.logins++; return nil }
func (f *fakeSource) Read(context.Context) ([]proton.Vault, error) {
	return nil, nil
}
func (f *fakeSource) TokenExpiry(context.Context) (time.Time, bool, error) {
	return time.Time{}, false, nil
}
func (f *fakeSource) Logout(context.Context) error { return nil }

type fakeTarget struct{ opens int }

func (f *fakeTarget) Open(context.Context) error { f.opens++; return nil }
func (f *fakeTarget) Inventory(context.Context) (bitwarden.Inventory, error) {
	return bitwarden.Inventory{}, nil
}
func (f *fakeTarget) Import(context.Context, string) error          { return nil }
func (f *fakeTarget) DeleteItems(context.Context, []string) error   { return nil }
func (f *fakeTarget) DeleteFolders(context.Context, []string) error { return nil }
func (f *fakeTarget) Export(context.Context, string, string) error  { return nil }
func (f *fakeTarget) Close(context.Context) error                   { return nil }

type fakeNotifier struct{}

func (fakeNotifier) Send(context.Context, notify.Message) error { return nil }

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
		Syncer: &mirror.Syncer{Source: src, Target: tgt, Notifier: fakeNotifier{},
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
