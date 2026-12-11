// Package state persists the outcome of the last successful sync.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// State is the on-disk sync state.
type State struct {
	LastSuccess    time.Time `json:"last_success"`
	ItemCount      int       `json:"item_count"`
	LastExpiryWarn string    `json:"last_expiry_warn"` // YYYY-MM-DD
}

const maxAge = 26 * time.Hour

// Load reads the state file. The bool is false when the file does not exist.
func Load(path string) (State, bool, error) {
	var s State
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, false, nil
	}
	if err != nil {
		return s, false, fmt.Errorf("read state: %w", err)
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, false, fmt.Errorf("parse state: %w", err)
	}
	return s, true, nil
}

// Save writes the state atomically (temp file + rename) with mode 0600.
func Save(path string, s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state: %w", err)
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("write state: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := f.Write(b); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("write state: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("rename state: %w", err)
	}
	return nil
}

// Healthy reports whether the last success is within 26 hours of now.
func Healthy(s State, now time.Time) bool {
	if s.LastSuccess.IsZero() {
		return false
	}
	return now.Sub(s.LastSuccess) <= maxAge
}
