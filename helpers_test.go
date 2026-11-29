package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func npmAvailable() bool { _, err := exec.LookPath("npm"); return err == nil }

// makeScriptPkg lays down node_modules/<name> with a marker-writing postinstall.
func makeScriptPkg(t *testing.T, projectDir, name string) string {
	t.Helper()
	rel := filepath.Join("node_modules", name)
	pdir := filepath.Join(projectDir, rel)
	if err := os.MkdirAll(pdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pdir, "package.json"),
		[]byte(`{"name":"`+name+`","version":"1.0.0","scripts":{"postinstall":"node mark.js"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pdir, "mark.js"),
		[]byte(`require('fs').writeFileSync('marker.txt','ran');`), 0o644); err != nil {
		t.Fatal(err)
	}
	return rel
}

// ─── round-7 pins ────────────────────────────────────────────────────────────

// pushRepo builds a repo with two branches off a shared base, each committing
// its own package-lock.json body. Returns (dir, base, shaA, shaB).
func pushRepo(t *testing.T, lockA, lockB string) (string, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Skipf("git %v unavailable: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "package-lock.json")
	}
	clean := `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/base":{"version":"1.0.0","resolved":"https://registry.npmjs.org/base.tgz","integrity":"sha512-base"}}}`
	git("init", "-q")
	write(clean)
	git("commit", "-qm", "base")
	base := git("rev-parse", "HEAD")

	git("checkout", "-qb", "a")
	write(lockA)
	git("commit", "-qm", "a")
	shaA := git("rev-parse", "HEAD")

	git("checkout", "-q", base)
	git("checkout", "-qb", "b")
	write(lockB)
	git("commit", "-qm", "b")
	shaB := git("rev-parse", "HEAD")
	return dir, base, shaA, shaB
}

// writeAskpass writes an executable fake askpass script to a temp dir and
// returns its path, for TestConfirm*Askpass* below. It is invoked exactly the
// way promptViaAskpass invokes a real one: one argv arg (the prompt), answer
// on stdout.
func writeAskpass(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "askpass.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// noSafeVersionServer answers every freshness.LatestSafe lookup with 404, so
// confirmCooldown's tests don't depend on the real npm registry and always
// land in the "no version past the cooldown yet" branch.
func noSafeVersionServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// readLines reads path and splits it on '\n', dropping the trailing empty
// element a final newline produces.
func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

// pypiRecorder is a PyPI JSON-API stub: every release is 400 days old, and it
// records which name/version pairs were asked about.
func pypiRecorder(t *testing.T) (url string, asked func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	old := time.Now().AddDate(0, 0, -400).UTC().Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/pypi/"), "/json"))
		mu.Unlock()
		w.Write([]byte(`{"urls":[{"upload_time_iso_8601":"` + old + `"}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := append([]string(nil), seen...)
		sort.Strings(out)
		return out
	}
}

// pipRepo makes a git repo whose HEAD commits requirements.txt = committed.
func pipRepo(t *testing.T, committed string) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	writeReq(t, dir, committed)
	run("add", "requirements.txt")
	run("commit", "-qm", "base")
	return dir
}

func writeReq(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
