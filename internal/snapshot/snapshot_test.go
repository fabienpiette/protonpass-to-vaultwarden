package snapshot

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestFileName(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	got := FileName(time.Date(2026, 12, 3, 3, 0, 0, 0, loc))
	if got != "protonpass-2026-12-03T0300.json" {
		t.Fatal(got)
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	for i := 1; i <= 16; i++ {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("protonpass-2026-12-%02dT0300.json", i)), []byte("x"), 0o600)
	}
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600)
	os.Mkdir(filepath.Join(dir, "protonpass-2020-01-01T0000.json"), 0o700)
	del, err := Prune(dir, 14)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"protonpass-2026-12-01T0300.json", "protonpass-2026-12-02T0300.json"}
	if !reflect.DeepEqual(del, want) {
		t.Fatalf("deleted %v", del)
	}
	for _, n := range append(want[:0:0], "notes.txt", "protonpass-2026-12-03T0300.json", "protonpass-2020-01-01T0000.json") {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Fatalf("%s missing", n)
		}
	}
	for _, n := range want {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			t.Fatalf("%s still there", n)
		}
	}
}
