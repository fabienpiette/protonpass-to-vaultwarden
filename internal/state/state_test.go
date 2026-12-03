package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	if _, ok, err := Load(p); ok || err != nil {
		t.Fatalf("missing: ok=%v err=%v", ok, err)
	}
	want := State{LastSuccess: time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC), ItemCount: 42, LastExpiryWarn: "2026-12-01"}
	if err := Save(p, want); err != nil {
		t.Fatal(err)
	}
	got, ok, err := Load(p)
	if err != nil || !ok || !got.LastSuccess.Equal(want.LastSuccess) || got.ItemCount != 42 || got.LastExpiryWarn != want.LastExpiryWarn {
		t.Fatalf("got %+v ok=%v err=%v", got, ok, err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestLoadCorrupt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	os.WriteFile(p, []byte("{nope"), 0o600)
	if _, _, err := Load(p); err == nil {
		t.Fatal("expected error")
	}
}

func TestHealthy(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	if !Healthy(State{LastSuccess: now.Add(-25*time.Hour - 59*time.Minute)}, now) {
		t.Fatal("25h59m should be healthy")
	}
	if Healthy(State{LastSuccess: now.Add(-26*time.Hour - time.Minute)}, now) {
		t.Fatal("26h01m should be unhealthy")
	}
	if Healthy(State{}, now) {
		t.Fatal("zero should be unhealthy")
	}
}
