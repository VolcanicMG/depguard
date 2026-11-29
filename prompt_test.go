package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"depguard/internal/advisory"
	"depguard/internal/waivers"
)

func TestConfirmThroughWarningsAskpassAccept(t *testing.T) {
	t.Setenv("GIT_ASKPASS", writeAskpass(t, "echo y\n"))
	dir := t.TempDir()
	wf := &waivers.File{Schema: 1, Ignores: map[string]waivers.Entry{}}
	warns := []advisory.Vuln{{Package: "foo", Version: "1.0.0", ID: "GHSA-aaaa"}}

	accepted, interactive, err := confirmThroughWarnings(dir, warns, wf)
	if err != nil {
		t.Fatal(err)
	}
	if !interactive || !accepted {
		t.Fatalf("accepted=%v interactive=%v, want true/true", accepted, interactive)
	}
	if _, err := os.Stat(filepath.Join(dir, waivers.FileName)); err != nil {
		t.Errorf(".guard-ignores not written: %v", err)
	}
}

func TestConfirmThroughWarningsAskpassReject(t *testing.T) {
	t.Setenv("GIT_ASKPASS", writeAskpass(t, "exit 1\n"))
	dir := t.TempDir()
	wf := &waivers.File{Schema: 1, Ignores: map[string]waivers.Entry{}}
	warns := []advisory.Vuln{{Package: "foo", Version: "1.0.0", ID: "GHSA-aaaa"}}

	accepted, interactive, err := confirmThroughWarnings(dir, warns, wf)
	if err != nil {
		t.Fatal(err)
	}
	if !interactive || accepted {
		t.Fatalf("accepted=%v interactive=%v, want false/true (non-zero exit = not accepted)", accepted, interactive)
	}
	if _, err := os.Stat(filepath.Join(dir, waivers.FileName)); err == nil {
		t.Error(".guard-ignores written on a rejected askpass answer")
	}
}

func TestConfirmThroughWarningsAskpassTimeout(t *testing.T) {
	old := askpassTimeout
	askpassTimeout = 200 * time.Millisecond
	defer func() { askpassTimeout = old }()
	t.Setenv("GIT_ASKPASS", writeAskpass(t, "sleep 2\necho y\n"))
	dir := t.TempDir()
	wf := &waivers.File{Schema: 1, Ignores: map[string]waivers.Entry{}}
	warns := []advisory.Vuln{{Package: "foo", Version: "1.0.0", ID: "GHSA-aaaa"}}

	accepted, interactive, err := confirmThroughWarnings(dir, warns, wf)
	if err != nil {
		t.Fatal(err)
	}
	if !interactive || accepted {
		t.Fatalf("accepted=%v interactive=%v, want false/true (a dead askpass must never hang or count as accepted)", accepted, interactive)
	}
}

// TestPromptViaAskpassVSCodeArgShape pins vscodeAskpassArgs' argv shaping: a
// fake askpass script (mirroring how askpass.sh itself would see argv, not
// how it re-splits it — that word-splitting quirk lives in VS Code's own
// script, not ours) records $# and each arg it received. Without
// VSCODE_GIT_ASKPASS_MAIN, the question travels as ONE argv element, git's
// own askpass convention; with it set, promptViaAskpass must hand over
// exactly the three words VS Code's handleAskpass(argv) expects (see
// vscodeAskpassArgs), with regular spaces in the question replaced by NBSP.
func TestPromptViaAskpassVSCodeArgShape(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "args.txt")
	t.Setenv("ASKPASS_OUT", outFile)
	script := writeAskpass(t, `echo "$#" > "$ASKPASS_OUT"
for a in "$@"; do printf '%s\n' "$a" >> "$ASKPASS_OUT"; done
echo y
`)
	question := "Cooldown: [a] accept all  [p] pin & reinstall  [N] abort"

	t.Run("no VSCODE_GIT_ASKPASS_MAIN", func(t *testing.T) {
		if _, timedOut := promptViaAskpass(script, question); timedOut {
			t.Fatal("unexpected timeout")
		}
		lines := readLines(t, outFile)
		if lines[0] != "1" {
			t.Fatalf("$# = %s, want 1 (prompt passed as a single argv element)", lines[0])
		}
		if lines[1] != question {
			t.Errorf("argv[1] = %q, want the question unchanged", lines[1])
		}
	})

	t.Run("VSCODE_GIT_ASKPASS_MAIN set", func(t *testing.T) {
		t.Setenv("VSCODE_GIT_ASKPASS_MAIN", "/fake/path/to/askpass-main.js")
		if _, timedOut := promptViaAskpass(script, question); timedOut {
			t.Fatal("unexpected timeout")
		}
		lines := readLines(t, outFile)
		if lines[0] != "3" {
			t.Fatalf("$# = %s, want 3 (question, \"for\", \"depguard\")", lines[0])
		}
		if want := strings.ReplaceAll(question, " ", vscodeAskpassNBSP); lines[1] != want {
			t.Errorf("argv[1] = %q, want NBSP-joined question %q", lines[1], want)
		}
		if lines[2] != "for" || lines[3] != "depguard" {
			t.Errorf(`argv[2..3] = %q, %q, want "for", "depguard"`, lines[2], lines[3])
		}
	})
}
