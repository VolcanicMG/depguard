package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"depguard/internal/lockfile"
)

// whyLock: root → express → body-parser → qs, express → qs; lodash direct.
const whyLock = `{
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "express": "^4.0.0", "lodash": "^4.0.0" } },
    "node_modules/express": { "version": "4.18.2", "dependencies": { "qs": "6.11.0", "body-parser": "1.20.1" } },
    "node_modules/body-parser": { "version": "1.20.1", "dependencies": { "qs": "6.11.0" } },
    "node_modules/qs": { "version": "6.11.0" },
    "node_modules/lodash": { "version": "4.17.21" },
    "node_modules/orphan": { "version": "1.0.0" }
  }
}`

// runWhy runs cmdWhy in dir and returns its stdout.
func runWhy(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	t.Chdir(dir)
	var err error
	out, _ := captureStd(t, func() { err = cmdWhy(args) })
	return out, err
}

// Characterization: today's npm `guard why` output, byte for byte.
func TestCmdWhyNpmOutput(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(whyLock), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"qs":       "✓ qs @ 6.11.0\n  pulled in by:\n    express › qs\n    express › body-parser › qs\n",
		"lodash@4": "✓ lodash @ 4.17.21\n  • direct dependency of this project\n",
		"orphan":   "✓ orphan @ 1.0.0\n  • present but not reachable from any direct dependency (orphaned lockfile entry)\n",
		"nope":     "⚠ nope is not in the lockfile (not installed)\n",
	}
	for target, want := range cases {
		got, err := runWhy(t, dir, target)
		if err != nil {
			t.Fatalf("why %s: %v", target, err)
		}
		if got != want {
			t.Errorf("why %s:\n got %q\nwant %q", target, got, want)
		}
	}
	if _, err := runWhy(t, dir); err == nil {
		t.Error("why with no target must be a usage error")
	}
}

// No lockfile at all → the error names the missing npm lockfile.
func TestCmdWhyNoLockfile(t *testing.T) {
	if _, err := runWhy(t, t.TempDir(), "qs"); err == nil {
		t.Error("why without a lockfile must error")
	}
}

// pnpm and yarn repos route through their own lockfile (detectManager), and
// pnpm v5 surfaces its explicit unsupported error.
func TestCmdWhyPnpmAndYarn(t *testing.T) {
	pnpm := t.TempDir()
	os.WriteFile(filepath.Join(pnpm, "pnpm-lock.yaml"), []byte(`lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      express:
        specifier: ^4
        version: 4.18.2

packages:
  express@4.18.2:
    resolution: {integrity: sha512-E}
  qs@6.11.0:
    resolution: {integrity: sha512-Q}

snapshots:
  express@4.18.2:
    dependencies:
      qs: 6.11.0
  qs@6.11.0: {}
`), 0o644)
	if got, err := runWhy(t, pnpm, "qs"); err != nil || got != "✓ qs @ 6.11.0\n  pulled in by:\n    express › qs\n" {
		t.Errorf("pnpm why qs = %q, %v", got, err)
	}

	yarn := t.TempDir()
	os.WriteFile(filepath.Join(yarn, "package.json"), []byte(`{"dependencies":{"express":"^4"}}`), 0o644)
	os.WriteFile(filepath.Join(yarn, "yarn.lock"), []byte("express@^4:\n  version \"4.18.2\"\n  dependencies:\n    qs \"6.11.0\"\n\nqs@6.11.0:\n  version \"6.11.0\"\n"), 0o644)
	if got, err := runWhy(t, yarn, "qs"); err != nil || got != "✓ qs @ 6.11.0\n  pulled in by:\n    express › qs\n" {
		t.Errorf("yarn why qs = %q, %v", got, err)
	}

	v5 := t.TempDir()
	os.WriteFile(filepath.Join(v5, "pnpm-lock.yaml"), []byte("lockfileVersion: 5.4\n\npackages:\n  /qs/6.11.0:\n    dev: false\n"), 0o644)
	if _, err := runWhy(t, v5, "qs"); err == nil || !strings.Contains(err.Error(), "unsupported pnpm-lock.yaml lockfileVersion 5") {
		t.Errorf("pnpm v5 why: err = %v", err)
	}
}

// M-3: when the search budget runs out, why says "partial" and never calls a
// present package orphaned.
func TestCmdWhyTruncatedNeverOrphaned(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(whyLock), 0o644)
	orig := lockfile.SetPathBudgetForTest(1)
	defer lockfile.SetPathBudgetForTest(orig)
	got, err := runWhy(t, dir, "qs", "--all")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "orphaned") || !strings.Contains(got, "search limit hit") {
		t.Errorf("truncated why output:\n%s", got)
	}
}

// M-4: lockfile names/versions reach the terminal — ESC in a yarn name or
// version (or an npm one) must not, and junk names never enter the graph.
func TestCmdWhyNoControlBytes(t *testing.T) {
	yarn := t.TempDir()
	os.WriteFile(filepath.Join(yarn, "package.json"), []byte(`{"dependencies":{"express":"^4"}}`), 0o644)
	os.WriteFile(filepath.Join(yarn, "yarn.lock"), []byte("express@^4:\n  version \"4.18.2\x1b[2J\"\n  dependencies:\n    \"qs\x1b]0;pwn\x07\" \"6\"\n    qs \"6.11.0\"\n\n\"qs\x1b]0;pwn\x07@6\":\n  version \"6\"\n\nqs@6.11.0:\n  version \"6.11.0\x1b[31m\"\n"), 0o644)
	npm := t.TempDir()
	os.WriteFile(filepath.Join(npm, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"express":"4"}},"node_modules/express":{"version":"4.18.2\u001b[2J","dependencies":{"qs":"6","qs\u001b[1m":"6"}},"node_modules/qs":{"version":"6.11.0\u001b[31m"}}}`), 0o644)
	for name, dir := range map[string]string{"yarn": yarn, "npm": npm} {
		for _, target := range []string{"qs", "express", "qs\x1b[1m"} {
			got, err := runWhy(t, dir, target, "--all")
			if err != nil {
				t.Fatalf("%s why %q: %v", name, target, err)
			}
			for _, r := range got {
				if r < 0x20 && r != '\n' {
					t.Errorf("%s why %q: control byte %#x in output %q", name, target, r, got)
					break
				}
			}
		}
	}
}
