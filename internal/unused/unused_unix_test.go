//go:build unix

package unused

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// U1: a FIFO must be skipped, never opened (open would block forever).
func TestU1FifoSkipped(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"dependencies":{"a":"1"}}`)
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe.js"), 0o644); err != nil {
		t.Skip("mkfifo:", err)
	}
	done := make(chan *Report, 1)
	go func() { r, _ := Analyze(dir); done <- r }()
	select {
	case r := <-done:
		if r.Skipped.NotRegular != 1 {
			t.Errorf("not_regular = %d", r.Skipped.NotRegular)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Analyze blocked on a FIFO")
	}
}

