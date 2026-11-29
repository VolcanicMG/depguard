//go:build unix

package unused

import (
	"os"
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

// Review #6: the no-follow open refuses a symlink and a FIFO without blocking.
func TestReadRegularRefusesSymlinkAndFifo(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.js")
	os.WriteFile(target, []byte("x"), 0o644)
	link := filepath.Join(dir, "link.js")
	os.Symlink(target, link)
	fifo := filepath.Join(dir, "p")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skip(err)
	}
	done := make(chan [2]error, 1)
	go func() {
		_, e1 := readRegular(link, nil, 1<<20)
		_, e2 := readRegular(fifo, nil, 1<<20)
		done <- [2]error{e1, e2}
	}()
	select {
	case errs := <-done:
		if errs[0] == nil || errs[1] == nil {
			t.Errorf("symlink err=%v fifo err=%v", errs[0], errs[1])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readRegular blocked")
	}
	if b, err := readRegular(target, nil, 1<<20); err != nil || string(b) != "x" {
		t.Errorf("regular file: %q %v", b, err)
	}
}
