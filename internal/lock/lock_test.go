package lock

import (
	"path/filepath"
	"testing"
)

func TestTryAcquireExclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sync.lock")
	rel, ok, err := TryAcquire(p)
	if err != nil || !ok {
		t.Fatalf("first: ok=%v err=%v", ok, err)
	}
	if _, ok2, err := TryAcquire(p); err != nil || ok2 {
		t.Fatalf("second: ok=%v err=%v", ok2, err)
	}
	rel()
	rel2, ok3, err := TryAcquire(p)
	if err != nil || !ok3 {
		t.Fatalf("after release: ok=%v err=%v", ok3, err)
	}
	rel2()
}
