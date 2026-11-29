package main

import (
	"strings"
	"testing"
	"time"
)

// The trust-root row names the embedded root, its age off the pinned clock, and
// that it isn't TUF-refreshed.
func TestProvenanceStatusLine(t *testing.T) {
	prev := statusNow
	statusNow = func() time.Time { return time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { statusNow = prev })
	got := provenanceStatusLine()
	for _, want := range []string{"trusted_root.json", "embedded 2026-11-28", "(10d old", "no TUF"} {
		if !strings.Contains(got, want) {
			t.Errorf("status line %q missing %q", got, want)
		}
	}
	if len(provenanceCleanPaths()) != 0 {
		t.Error("provenance keeps no cache, so there is nothing to clean")
	}
}
