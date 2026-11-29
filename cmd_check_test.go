package main

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"depguard/internal/advisory"
	"depguard/internal/config"
	"depguard/internal/lockfile"
	"depguard/internal/waivers"
)

// TestGatherCheckSurfacesDegraded is the regression for the silent-swallow bug:
// when a registry fetch fails, gatherCheck must REPORT it in Degraded (a green
// result that hides an outage was the bug) while staying fail-open (OK true).
func TestGatherCheckSurfacesDegraded(t *testing.T) {
	dir := t.TempDir()
	// One package; empty resolved + present integrity so off-registry/unhashed
	// don't fire — only the freshness fetch failure remains to surface.
	lock := `{"lockfileVersion":3,"packages":{"node_modules/leftpad":{"version":"1.0.0","integrity":"sha512-x"}}}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}

	// A loopback address with nothing listening: advisory is skipped (loopback),
	// and the freshness fetch is refused instantly (bind then close to guarantee
	// the port is dead).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()

	cfg := config.Config{Registry: "http://" + dead, Cooldown: 14 * 24 * time.Hour}
	res, err := gatherCheck(dir, cfg, true) // all=true: skip the git-diff scope
	if err != nil {
		t.Fatalf("gatherCheck: %v", err)
	}
	if len(res.Degraded) == 0 {
		t.Error("gatherCheck swallowed the registry fetch failure (Degraded empty) — a green result would hide the outage")
	}
	if !res.OK {
		t.Errorf("expected fail-open OK=true (no findings), got OK=false: %+v", res)
	}
}

// TestPartitionBySeverity locks the gating split that drives both the --json
// result and the human path: MAL-* and unknown always block, scored hits split
// at the threshold. (Severity classification itself is unit-tested in advisory.)
func TestPartitionBySeverity(t *testing.T) {
	hits := []advisory.Vuln{
		{ID: "MAL-2024-1", Severity: advisory.SevLow},     // malicious -> block
		{ID: "GHSA-crit", Severity: advisory.SevCritical}, // block
		{ID: "GHSA-high", Severity: advisory.SevHigh},     // block (at threshold)
		{ID: "GHSA-mod", Severity: advisory.SevModerate},  // warn
		{ID: "GHSA-low", Severity: advisory.SevLow},       // warn
		{ID: "GHSA-unk", Severity: advisory.SevUnknown},   // unknown -> block
	}
	blockers, warns := partitionBySeverity(hits, advisory.SevHigh)
	if len(blockers) != 4 {
		t.Errorf("blockers = %d, want 4 (MAL, crit, high, unknown)", len(blockers))
	}
	if len(warns) != 2 {
		t.Errorf("warnings = %d, want 2 (moderate, low)", len(warns))
	}
}

// TestCheckableDep pins which lockfile shapes the integrity gates apply to.
// The bug: pnpm records no tarball URL, so gating on Resolved alone skipped
// every pnpm entry — while npm file:/link: deps must STILL be exempt.
func TestCheckableDep(t *testing.T) {
	cases := []struct {
		name string
		p    lockfile.Pkg
		want bool
	}{
		{"npm registry tarball", lockfile.Pkg{Resolved: "https://registry.npmjs.org/a/-/a-1.tgz"}, true},
		{"npm link dep", lockfile.Pkg{Resolved: "../local"}, false},
		{"npm file dep", lockfile.Pkg{Resolved: "file:../local"}, false},
		{"git dep", lockfile.Pkg{Resolved: "git+ssh://git@github.com/a/b.git#deadbeef"}, false},
		{"npm entry with no resolved", lockfile.Pkg{}, false},
		{"pnpm registry entry (no URL)", lockfile.Pkg{FromRegistry: true}, true},
		{"pnpm entry with foreign tarball", lockfile.Pkg{FromRegistry: true, Resolved: "https://evil.example/x.tgz"}, true},
	}
	for _, c := range cases {
		if got := checkableDep(c.p); got != c.want {
			t.Errorf("%s: checkableDep = %v, want %v", c.name, got, c.want)
		}
	}
}

// The --hook= phase must actually reach cmdCheck's logic, and an unknown phase
// must degrade to the plain check rather than breaking the hook.
func TestParseCheckArgsHookPhase(t *testing.T) {
	if _, _, _, _, hook, _ := parseCheckArgs([]string{"--quiet", "--confirm", "--hook=pre-push"}); hook != "pre-push" {
		t.Errorf("hook = %q, want pre-push", hook)
	}
	if _, _, _, _, hook, _ := parseCheckArgs([]string{"--hook=pre-commit"}); hook != "pre-commit" {
		t.Errorf("hook = %q, want pre-commit", hook)
	}
	if _, _, _, _, hook, _ := parseCheckArgs([]string{"--hook=post-merge"}); hook != "" {
		t.Errorf("unknown phase = %q, want it ignored", hook)
	}
	quiet, all, jsonOut, confirm, _, _ := parseCheckArgs([]string{"--quiet", "--all", "--json", "--confirm"})
	if !quiet || !all || !jsonOut || !confirm {
		t.Error("the existing flags regressed")
	}
}

// gatherCheck (the --json / MCP path) must apply the SAME allow/internal-scopes
// narrowing as the prose path — it had its own copy of the loop, and only the
// prose one was under test.
func TestGatherCheckAllowVsInternalScopes(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{
	  "":{"name":"root"},
	  "node_modules/@yourco/allowed":{"version":"1.0.0","resolved":"http://127.0.0.1:1/a.tgz"},
	  "node_modules/@yourco/private":{"version":"2.0.0","resolved":"https://npm.yourco.internal/p.tgz","integrity":"sha512-p"},
	  "node_modules/@other/allowed-offreg":{"version":"3.0.0","resolved":"https://evil.example/o.tgz","integrity":"sha512-o"}
	}}`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	// Loopback registry so the advisory lookup is skipped (those versions aren't
	// in OSV's public namespace anyway).
	cfg := config.Config{
		Registry:       "http://127.0.0.1:1",
		Allow:          []string{"@yourco/*", "@other/*"},
		InternalScopes: []string{"@yourco/private"},
	}
	res, err := gatherCheck(dir, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.OffRegistry, []string{"@other/allowed-offreg@3.0.0"}) {
		t.Errorf("OffRegistry = %v, want only the allowed-but-not-internal package", res.OffRegistry)
	}
	if !reflect.DeepEqual(res.Unhashed, []string{"@yourco/allowed@1.0.0"}) {
		t.Errorf("Unhashed = %v, want the allowed package with no hash (allow must not silence it)", res.Unhashed)
	}
	if res.OK {
		t.Error("OK = true despite off-registry + unhashed findings")
	}
}

// The remote name reaches git's argv, so it is validated, not trusted.
func TestParseCheckArgsRemote(t *testing.T) {
	if _, _, _, _, _, r := parseCheckArgs([]string{"--remote=origin"}); r != "origin" {
		t.Errorf("remote = %q, want origin", r)
	}
	if _, _, _, _, _, r := parseCheckArgs([]string{"--remote=my/fork"}); r != "my/fork" {
		t.Errorf("slash-named remote (legal, glob-inert) = %q, want my/fork", r)
	}
	if _, _, _, _, _, r := parseCheckArgs([]string{"--remote=my-fork.2_x"}); r != "my-fork.2_x" {
		t.Errorf("remote = %q, want the punctuated name accepted", r)
	}
	for _, bad := range []string{"--remote=", "--remote=--upload-pack=evil", "--remote=a b", "--remote=$(x)"} {
		if _, _, _, _, _, r := parseCheckArgs([]string{bad}); r != "" {
			t.Errorf("%s: remote = %q, want it ignored", bad, r)
		}
	}
}

// Every return path out of gatherCheck must apply on-check-error. The "no
// lockfile" early return decided on secrets alone, so a repo with no deps could
// report ok:true after a check that never ran.
func TestFinalOKHonoursOnCheckError(t *testing.T) {
	degraded := CheckResult{Degraded: []string{"advisory check skipped"}}
	if !finalOK(degraded, config.Config{}) {
		t.Error("warn mode: a degraded-but-finding-free result should stay ok")
	}
	if finalOK(degraded, config.Config{OnCheckErrorFail: true}) {
		t.Error("fail mode: a check that could not complete must not report ok")
	}
	// Findings gate under either policy.
	if finalOK(CheckResult{Unhashed: []string{"a@1"}}, config.Config{}) {
		t.Error("an unhashed finding did not gate")
	}
	if finalOK(CheckResult{provenanceInvalid: 1}, config.Config{}) {
		t.Error("an invalid provenance attestation did not gate")
	}
	if !finalOK(CheckResult{}, config.Config{OnCheckErrorFail: true}) {
		t.Error("a clean, complete result should be ok in fail mode too")
	}
}

// gatherCheck (--json / MCP) used lockfile.Installed, which DISCARDS the skipped
// count, so a partially-understood lockfile reported a clean result.
func TestGatherCheckRecordsPartialParse(t *testing.T) {
	dir := t.TempDir()
	lock := "lockfileVersion: '6.0'\n\npackages:\n\n" +
		"  /lodash@4.17.21:\n    resolution: {integrity: sha512-abc}\n" +
		"  some-future-shape:\n    resolution: {}\n"
	if err := os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Registry: "http://127.0.0.1:1"}
	res, err := gatherCheck(dir, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, d := range res.Degraded {
		if strings.Contains(d, "lockfile parse") {
			found = true
		}
	}
	if !found {
		t.Fatalf("Degraded = %v, want the unrecognized-entry count recorded", res.Degraded)
	}
	// And under on-check-error: fail that must flip ok.
	cfg.OnCheckErrorFail = true
	res, err = gatherCheck(dir, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Error("ok = true over a partial parse under on-check-error: fail")
	}
}

// pip: an unhashed pin is a warning (ok stays true); a conflicting pin gates.
func TestGatherCheckPyPIUnhashedWarnsConflictGates(t *testing.T) {
	cfg := config.Defaults()
	cfg.PyPI = noSafeVersionServer(t) // loopback: OSV skipped, freshness degrades
	cfg.Flag = append(cfg.Flag, "new-maintainer", "provenance")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("foo==1.0\nbar==2.0 --hash=sha256:aa\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := gatherCheck(dir, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || len(res.Unhashed) != 0 || len(res.UnhashedWarnings) != 1 || res.UnhashedWarnings[0] != "foo@1.0" {
		t.Fatalf("unhashed pip: %+v", res)
	}
	if len(res.Maintainers) != 0 || len(res.Provenance) != 0 {
		t.Errorf("npm-only layers ran for pip: %+v", res)
	}
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("foo==1.0 --hash=sha256:aa\nfoo==1.0 --hash=sha256:bb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res, _ = gatherCheck(dir, cfg, true); res.OK || len(res.Conflicting) != 1 {
		t.Fatalf("conflicting pip pin did not gate: %+v", res)
	}
}

// gatherCheck on pip: waivers suppress the unhashed warning, the skipped count
// reaches Degraded, scoping follows HEAD, and npm-only layers never run.
func TestGatherCheckPyPIDetails(t *testing.T) {
	url, asked := pypiRecorder(t)
	cfg := config.Defaults()
	cfg.PyPI = url
	cfg.Flag = []string{"new-deps", "new-maintainer", "provenance"}
	cfg.LicenseDeny = []string{"GPL-3.0"}
	dir := pipRepo(t, "a==1.0\n")
	writeReq(t, dir, "a==1.0\nb==2.0\nc>=1\n")
	wf := &waivers.File{Schema: 1, Ignores: map[string]waivers.Entry{}}
	if err := wf.Set("unhashed:b@2.0", "reviewed", ""); err != nil {
		t.Fatal(err)
	}
	if err := wf.Save(dir); err != nil {
		t.Fatal(err)
	}

	res, err := gatherCheck(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.UnhashedWarnings, []string{"a@1.0"}) || !reflect.DeepEqual(res.Waived, []string{"unhashed:b@2.0"}) {
		t.Errorf("unhashed=%v waived=%v", res.UnhashedWarnings, res.Waived)
	}
	if len(res.Degraded) != 1 || !strings.Contains(res.Degraded[0], "1 unrecognized") {
		t.Errorf("degraded = %v, want only the skipped-entry line", res.Degraded)
	}
	if !res.OK || len(res.Maintainers) != 0 || len(res.Provenance) != 0 || len(res.License) != 0 {
		t.Errorf("npm-only layers ran or gated: %+v", res)
	}
	if got := asked(); !reflect.DeepEqual(got, []string{"b/2.0"}) || !reflect.DeepEqual(res.NewDeps, []string{"b@2.0"}) {
		t.Errorf("scoped run asked %v (newDeps %v), want only b/2.0", got, res.NewDeps)
	}
	if _, err := gatherCheck(dir, cfg, true); err != nil {
		t.Fatal(err)
	}
	if got := asked(); !reflect.DeepEqual(got, []string{"a/1.0", "b/2.0", "b/2.0"}) {
		t.Errorf("--all asked %v, want a and b", got)
	}
}
