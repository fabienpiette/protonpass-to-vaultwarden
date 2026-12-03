// Package lock provides a non-blocking, process-wide run lock based on flock.
package lock

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// TryAcquire takes an exclusive flock on path (created 0600 if missing).
// ok is false when another holder has the lock. The lock is released by
// calling release, or by the kernel when the process exits.
func TryAcquire(path string) (release func(), ok bool, err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("open lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("flock: %w", err)
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, true, nil
}
