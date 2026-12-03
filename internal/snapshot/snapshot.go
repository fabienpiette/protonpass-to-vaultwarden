// Package snapshot names and prunes local Proton Pass export snapshots.
package snapshot

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// FileName formats t (in its own location) as protonpass-YYYY-MM-DDTHHMM.json.
func FileName(t time.Time) string {
	return "protonpass-" + t.Format("2006-01-02T1504") + ".json"
}

// Prune deletes the oldest protonpass-*.json regular files beyond keep and
// returns the deleted names.
func Prune(dir string, keep int) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "protonpass-*.json"))
	if err != nil {
		return nil, err
	}
	var names []string
	for _, m := range matches {
		fi, err := os.Lstat(m)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		names = append(names, filepath.Base(m))
	}
	sort.Strings(names)
	if keep < 0 {
		keep = 0
	}
	if len(names) <= keep {
		return nil, nil
	}
	var deleted []string
	for _, n := range names[:len(names)-keep] {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			return deleted, fmt.Errorf("remove snapshot %s: %w", n, err)
		}
		deleted = append(deleted, n)
	}
	return deleted, nil
}
