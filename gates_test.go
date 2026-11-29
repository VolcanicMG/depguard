package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"depguard/internal/attestation"
	"depguard/internal/config"
	"depguard/internal/waivers"
)

// End-to-end over the real check loop: a pnpm lockfile with a missing hash and
// a foreign tarball must both gate; the same run must not invent findings for
// a well-formed entry.
func TestCheckLockfileIntegrityCoversPnpm(t *testing.T) {
	dir := t.TempDir()
	lock := `lockfileVersion: '6.0'

packages:

  /good@1.0.0:
    resolution: {integrity: sha512-good}

  /nohash@1.0.0:
    resolution: {}

  /foreign@1.0.0:
    resolution: {integrity: sha512-x, tarball: https://evil.example/foreign.tgz}
`
	if err := os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	wf, err := waivers.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Registry: "https://registry.npmjs.org"}
	err = checkLockfileIntegrity(worktreeSnapshot(dir), cfg, wf, true)
	if err == nil {
		t.Fatal("expected an integrity failure for the unhashed + off-registry pnpm entries")
	}
	if !strings.Contains(err.Error(), "1 off-registry") || !strings.Contains(err.Error(), "1 unhashed") {
		t.Errorf("error = %q, want exactly 1 off-registry and 1 unhashed", err)
	}
}

// An npm lockfile of link:/file: deps carries no hashes by design — the loop
// must not flag them.
func TestCheckLockfileIntegrityIgnoresLinkDeps(t *testing.T) {
	dir := t.TempDir()
	lock := `{"lockfileVersion":3,"packages":{
	  "":{"name":"root"},
	  "node_modules/local":{"version":"1.0.0","resolved":"../local","link":true},
	  "node_modules/tar":{"version":"2.0.0","resolved":"file:../tar.tgz"}
	}}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	wf, err := waivers.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkLockfileIntegrity(worktreeSnapshot(dir), config.Config{Registry: "https://registry.npmjs.org"}, wf, true); err != nil {
		t.Errorf("link/file deps must not gate: %v", err)
	}
}

// ─── what `allow:` may and may not bypass ────────────────────────────────────

// `allow:` is a COOLDOWN escape hatch. It used to also silence the integrity
// gates, which is authority the generated .guardrc never claimed: an allowed
// package with no hash went unreported. Only internal-scopes — names DECLARED to
// live on a private registry — are exempt, and only from the host check.
func TestIntegrityGateAllowVsInternalScopes(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{
	  "":{"name":"root"},
	  "node_modules/@yourco/allowed":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a.tgz"},
	  "node_modules/@yourco/private":{"version":"2.0.0","resolved":"https://npm.yourco.internal/p.tgz","integrity":"sha512-p"},
	  "node_modules/@other/allowed-offreg":{"version":"3.0.0","resolved":"https://evil.example/o.tgz","integrity":"sha512-o"}
	}}`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	wf, err := waivers.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		Registry:       "https://registry.npmjs.org",
		Allow:          []string{"@yourco/*", "@other/*"},
		InternalScopes: []string{"@yourco/private"},
	}
	err = checkLockfileIntegrity(worktreeSnapshot(dir), cfg, wf, true)
	if err == nil {
		t.Fatal("expected a gate: an allowed package with no hash and an allowed off-registry tarball")
	}
	// @other/allowed-offreg: allowed but NOT internal → its foreign host gates.
	if !strings.Contains(err.Error(), "1 off-registry") {
		t.Errorf("error = %q, want exactly 1 off-registry (@yourco/private is internal-scoped and exempt)", err)
	}
	// @yourco/allowed has no integrity → gates despite being allowed.
	if !strings.Contains(err.Error(), "1 unhashed") {
		t.Errorf("error = %q, want exactly 1 unhashed (allow must not silence the hash check)", err)
	}
}

// A lockfile that records one name@version at two paths with different tarballs
// contradicts itself — not waivable, because there is no single truth to waive.
func TestIntegrityGateFlagsConflictingEntries(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{
	  "":{"name":"root"},
	  "node_modules/tar":{"version":"6.0.0","resolved":"https://registry.npmjs.org/tar.tgz","integrity":"sha512-a"},
	  "node_modules/x/node_modules/tar":{"version":"6.0.0","resolved":"https://registry.npmjs.org/tar.tgz","integrity":"sha512-DIFFERENT"}
	}}`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	wf, err := waivers.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	err = checkLockfileIntegrity(worktreeSnapshot(dir), config.Config{Registry: "https://registry.npmjs.org"}, wf, true)
	if err == nil || !strings.Contains(err.Error(), "1 conflicting") {
		t.Fatalf("error = %v, want 1 conflicting entry reported", err)
	}
}

// The end-to-end half of the dedupe-bypass fix: a crafted lockfile that pairs
// the real (evil) record with an information-EMPTY duplicate at a path that
// sorts FIRST must still gate. Before the merge, the empty record won the
// collapse, the survivor had no URL and no hash, checkableDep went false, and
// guard printed "lockfile integrity ok".
func TestIntegrityGateNotDisarmedByEmptyDuplicate(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{
	  "":{"name":"root"},
	  "node_modules/a/node_modules/tar":{"version":"6.0.0"},
	  "node_modules/tar":{"version":"6.0.0","resolved":"https://evil.example/tar.tgz","integrity":"sha512-evil"}
	}}`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	wf, err := waivers.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Registry: "https://registry.npmjs.org"}
	err = checkLockfileIntegrity(worktreeSnapshot(dir), cfg, wf, true)
	if err == nil {
		t.Fatal("integrity gate passed a tarball pointing off-registry — an empty duplicate disarmed it")
	}
	if !strings.Contains(err.Error(), "1 off-registry") {
		t.Errorf("error = %q, want the off-registry host reported", err)
	}
}

// ─── round-5 pins ────────────────────────────────────────────────────────────

// The gates must judge what git is about to RECORD. Before this, a lockfile
// staged with an off-registry tarball passed every gate as long as the working
// tree copy was clean — `git add` then edit back, and the commit sails through.
func TestIntegrityGateUsesStagedSnapshot(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("git %v unavailable: %v\n%s", args, err, out)
		}
	}
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	clean := `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/ms":{"version":"2.0.0","resolved":"https://registry.npmjs.org/ms.tgz","integrity":"sha512-a"}}}`
	evil := `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/ms":{"version":"2.0.0","resolved":"https://evil.example/ms.tgz","integrity":"sha512-a"}}}`
	git("init", "-q")
	write(evil)
	git("add", "package-lock.json")
	write(clean) // working tree now looks innocent; the INDEX does not

	wf, err := waivers.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Registry: "https://registry.npmjs.org"}
	if err := checkLockfileIntegrity(worktreeSnapshot(dir), cfg, wf, true); err != nil {
		t.Fatalf("working tree is clean, should not gate: %v", err)
	}
	staged := hookSnapshot(dir, "pre-commit", nil)
	if err := checkLockfileIntegrity(staged, cfg, wf, true); err == nil {
		t.Fatal("the STAGED lockfile resolves off-registry and was not gated")
	}
}

// The integrity gate judges OCCURRENCES, so it must run per ref. Over the union,
// a clean branch A lends its hash to branch B's unhashed occurrence of the same
// name@version and the finding disappears from the push entirely.
func TestIntegrityGateRunsPerRef(t *testing.T) {
	hashed := `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/ms":{"version":"2.0.0","resolved":"https://registry.npmjs.org/ms.tgz","integrity":"sha512-ms"}}}`
	unhashed := `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/ms":{"version":"2.0.0","resolved":"https://registry.npmjs.org/ms.tgz"}}}`
	dir, _, shaA, shaB := pushRepo(t, hashed, unhashed)

	wf, err := waivers.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Registry: "https://registry.npmjs.org"}
	snap := hookSnapshot(dir, "pre-push", []pushRef{{localSHA: shaA}, {localSHA: shaB}})

	// The union hides it: branch A's hash covers branch B's occurrence.
	union, _, err := snap.pkgs()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range union {
		if p.Key() == "ms@2.0.0" && p.Integrity == "" {
			t.Fatal("fixture wrong: the union should have borrowed the hash")
		}
	}
	err = checkLockfileIntegrity(snap, cfg, wf, true)
	if err == nil {
		t.Fatal("the unhashed occurrence in the second pushed branch was not reported")
	}
	if !strings.Contains(err.Error(), "1 unhashed") {
		t.Errorf("error = %q, want the unhashed finding", err)
	}
}

// Same for an off-registry tarball in one branch of a multi-ref push.
func TestIntegrityGatePerRefOffRegistry(t *testing.T) {
	clean := `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/ms":{"version":"2.0.0","resolved":"https://registry.npmjs.org/ms.tgz","integrity":"sha512-ms"}}}`
	evil := `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/ms":{"version":"2.0.0","resolved":"https://evil.example/ms.tgz","integrity":"sha512-ms"}}}`
	dir, _, shaA, shaB := pushRepo(t, clean, evil)

	wf, err := waivers.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	snap := hookSnapshot(dir, "pre-push", []pushRef{{localSHA: shaA}, {localSHA: shaB}})
	err = checkLockfileIntegrity(snap, config.Config{Registry: "https://registry.npmjs.org"}, wf, true)
	if err == nil {
		t.Fatal("an off-registry tarball in the second pushed branch was not reported")
	}
	if !strings.Contains(err.Error(), "1 off-registry") {
		t.Errorf("error = %q, want the off-registry finding", err)
	}
}

func TestReportProvenanceUnloggedWarnsButNeverCounts(t *testing.T) {
	var out, errw strings.Builder
	res := []attestation.Result{
		{Name: "a", Version: "1.0.0", Status: attestation.StatusVerified, Source: "github.com/o/a"},
		{Name: "b", Version: "2.0.0", Status: attestation.StatusUnlogged, Note: "no tlog entry\x1b[31m"},
	}
	v, inv, deg := reportProvenance(res, false, &out, &errw)
	if v != 1 || inv != 0 || deg != 0 {
		t.Fatalf("counts = %d/%d/%d, want 1/0/0 (unlogged must not gate or degrade)", v, inv, deg)
	}
	if !strings.Contains(errw.String(), "provenance unlogged for b@2.0.0") || !strings.Contains(errw.String(), "no tlog entry") {
		t.Fatalf("unlogged line missing: %q", errw.String())
	}
	if strings.Contains(errw.String(), "\x1b[31m") {
		t.Fatalf("note not sanitized: %q", errw.String())
	}
	if strings.Contains(out.String(), "b@2.0.0") {
		t.Fatalf("unlogged must never print as verified: %q", out.String())
	}
	errw.Reset()
	reportProvenance(res, true, &out, &errw)
	if errw.Len() != 0 {
		t.Fatalf("quiet must suppress the unlogged line: %q", errw.String())
	}
}
