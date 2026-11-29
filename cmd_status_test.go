package main

import (
	"strings"
	"testing"

	"depguard/internal/hooks"
)

// protectionVerdict is the F4 decision core: 'guard status' may only claim
// "protected" when policy loads, a hook carries the CURRENT managed shim, AND
// guard is on PATH — a stale/foreign hook or a missing binary is degraded, with
// a specific reason.
func TestProtectionVerdict(t *testing.T) {
	current := hooks.InstalledState{PreCommit: true, PreCommitCurrent: true}
	stale := hooks.InstalledState{PreCommit: true} // present, no current marker
	cases := []struct {
		name        string
		st          hooks.InstalledState
		guardOnPath bool
		policyOK    bool
		wantOK      bool
		wantSubstr  string
	}{
		{"current marker + guard present", current, true, true, true, "protected"},
		{"no hook at all", hooks.InstalledState{}, true, true, false, "run 'guard init'"},
		{"stale/foreign hook", stale, true, true, false, "not depguard's current shim"},
		{"guard missing", current, false, true, false, "not on PATH"},
		{"invalid policy", current, true, false, false, "policy invalid"},
		// Present, current, but chained after a foreign `exit`: git runs the
		// file and never reaches depguard's block — must NOT read as protected.
		{"unreachable block", hooks.InstalledState{PreCommit: true, PreCommitCurrent: true, PreCommitUnreachable: true}, true, true, false, "UNREACHABLE"},
	}
	for _, c := range cases {
		ok, msg := protectionVerdict(c.st, c.guardOnPath, c.policyOK)
		if ok != c.wantOK {
			t.Errorf("%s: protected = %v, want %v (%q)", c.name, ok, c.wantOK, msg)
		}
		if !strings.Contains(msg, c.wantSubstr) {
			t.Errorf("%s: message %q lacks %q", c.name, msg, c.wantSubstr)
		}
	}
}
