package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"depguard/internal/config"
	"depguard/internal/registry"
	"depguard/internal/waivers"
)

// TestDominantBlockedReportsTrueCause pins the install-summary fix: when a
// package's versions are hidden for mixed reasons, the summary must surface the
// DOMINANT one, not an arbitrary first entry. (The nodemailer report blamed a
// 3-version cooldown when an OSV advisory had hidden 300 — misdiagnosing the
// cause.)
func TestDominantBlockedReportsTrueCause(t *testing.T) {
	bs := []registry.Blocked{
		{Package: "nodemailer", Version: "9.0.1", Reason: "published 13d ago, cooldown is 14d"},
		{Package: "nodemailer", Version: "6.10.1", Reason: "OSV advisory GHSA-p6gq-j5cr-w38f"},
		{Package: "nodemailer", Version: "5.0.0", Reason: "OSV advisory GHSA-rcmh-qjqh-p98v"},
		{Package: "nodemailer", Version: "4.0.0", Reason: "OSV advisory GHSA-48ww-j4fc-435p"},
	}
	got := dominantBlocked(bs)
	if cat := reasonCategory(got.Reason); cat != "advisory" {
		t.Fatalf("dominant reason = %q (category %q), want an advisory entry", got.Reason, cat)
	}
}

// TestReasonCategoryBuckets covers the category map the summary groups by.
func TestReasonCategoryBuckets(t *testing.T) {
	cases := map[string]string{
		"OSV advisory GHSA-xxxx":                                      "advisory",
		"published 2d ago, cooldown is 14d":                           "cooldown",
		"registry signature present but INVALID (possible tampering)": "signature",
		"no publish timestamp in registry time map":                   "no-timestamp",
	}
	for reason, want := range cases {
		if got := reasonCategory(reason); got != want {
			t.Errorf("reasonCategory(%q) = %q, want %q", reason, got, want)
		}
	}
}

// ─── install gate precedence (gates run before scripts) ──────────────────────

// installGates runs all three gates so each prints, then hands the exit code to
// the first one that tripped — the same precedence cmdCheck uses.
func TestFirstErrPrecedence(t *testing.T) {
	adv, integ, fresh := errors.New("advisory"), errors.New("integrity"), errors.New("freshness")
	cases := []struct {
		in   []error
		want error
	}{
		{[]error{adv, integ, fresh}, adv},
		{[]error{nil, integ, fresh}, integ},
		{[]error{nil, nil, fresh}, fresh},
		{[]error{nil, nil, nil}, nil},
	}
	for _, c := range cases {
		if got := firstErr(c.in...); got != c.want {
			t.Errorf("firstErr(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

// The install summary must SHOW waiver-kept versions, and for a package OSV
// left with no version print a `guard ignore` command that cmdIgnore actually
// accepts — and that yields an ACTIVE waiver under the proxy's ID scheme.
func TestReportWaiversHintRoundTrips(t *testing.T) {
	var buf strings.Builder
	reportWaivers(&buf,
		[]registry.Blocked{{Package: "minimist", Version: "1.2.8", Reason: "GHSA-k expires 2099-01-01"}},
		[]registry.Waivable{{Package: "braces", Version: "3.0.3", IDs: []string{"GHSA-vfj7-8cjw-p6xm"}}})
	out := buf.String()
	if !strings.Contains(out, "kept by waiver: minimist@1.2.8 (GHSA-k expires 2099-01-01)") {
		t.Errorf("kept line missing:\n%s", out)
	}
	for _, line := range []string{
		"       Prefer upgrading the dependency that pulls it in. If you've reviewed the risk,\n",
		"       waive braces@3.0.3 for install + check:\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("missing %q (docs/SETUP.md quotes it):\n%s", line, out)
		}
	}
	const cmd = `guard ignore 'advisory:braces@3.0.3:GHSA-vfj7-8cjw-p6xm' --reason "<why>" --expires 90d`
	if !strings.Contains(out, cmd) {
		t.Fatalf("hint missing %q:\n%s", cmd, out)
	}

	t.Chdir(t.TempDir())
	id := strings.Trim(strings.Fields(cmd)[2], "'") // what the shell passes after unquoting
	if err := cmdIgnore([]string{id, "--reason", "DoS only", "--expires", "90d"}); err != nil {
		t.Fatalf("cmdIgnore rejected the hinted command: %v", err)
	}
	wf, err := waivers.Load(".")
	if err != nil {
		t.Fatal(err)
	}
	if _, st := wf.Check(waivers.AdvisoryID("braces", "3.0.3", "GHSA-vfj7-8cjw-p6xm"), time.Now()); st != waivers.Active {
		t.Errorf("waiver status = %v, want Active", st)
	}
}

// Upstream-derived text is hostile input: control chars (terminal escapes,
// injected newlines) are stripped, and the id is single-quoted so a PEP 440
// epoch's '!' (bash history expansion) or an embedded quote can't misfire.
func TestReportWaiversShellSafe(t *testing.T) {
	var buf strings.Builder
	reportWaivers(&buf,
		[]registry.Blocked{{Package: "evil\x1b[2J‮gpj", Version: "1.0", Reason: "X expires never — ok\r\nguard: fake​"}},
		[]registry.Waivable{{Package: "py'pkg", Version: "1!2.0\x07", IDs: []string{"PYSEC-1\n"}}})
	out := buf.String()
	if strings.ContainsAny(out, "\x1b\r\x07‮​") || strings.Contains(out, "PYSEC-1\n") || strings.Contains(out, "\nguard: fake") {
		t.Errorf("control chars leaked:\n%q", out)
	}
	if want := `guard ignore 'advisory:py'\''pkg@1!2.0:PYSEC-1' --reason`; !strings.Contains(out, want) {
		t.Errorf("want %q in:\n%s", want, out)
	}
	if got := shellQuote("a'b"); got != `'a'\''b'` {
		t.Errorf("shellQuote = %s", got)
	}
}

// A newer version held by the cooldown adds a "prefer waiting" line, but the
// waive commands stay (that version was never OSV-checked) and no repo-wide
// `guard allow` is suggested.
func TestReportWaiversCooldownHint(t *testing.T) {
	var buf strings.Builder
	reportWaivers(&buf, nil, []registry.Waivable{{Package: "braces", Version: "3.0.3", IDs: []string{"GHSA-x"}, Cooldown: "3.0.4"}})
	out := buf.String()
	if !strings.Contains(out, "A newer version (3.0.4) is in cooldown — prefer waiting for it.") ||
		!strings.Contains(out, "guard ignore 'advisory:braces@3.0.3:GHSA-x'") || strings.Contains(out, "guard allow") {
		t.Errorf("want wait line + waive command, no allow:\n%s", out)
	}
}

// S4: a benign package-lock.json beside a poisoned pnpm-lock.yaml must not let
// check vet one file while install reads the other — both fail closed.
func TestAmbiguousLockfilesFailClosed(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/ok":{"version":"1.0.0","integrity":"sha512-A"}}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n\npackages:\n  evil@6.6.6:\n    resolution: {tarball: https://evil.example/e.tgz}\n"), 0o644)
	if _, err := gatherCheck(dir, config.Config{}, true); err == nil || !strings.Contains(err.Error(), "ambiguous lockfiles") {
		t.Errorf("check: err = %v, want ambiguous lockfiles", err)
	}
	t.Chdir(dir)
	if err := cmdInstall("install", nil); err == nil || !strings.Contains(err.Error(), "ambiguous lockfiles") {
		t.Errorf("install: err = %v, want ambiguous lockfiles before anything resolves", err)
	}
	if err := cmdInstall("ci", nil); err == nil || !strings.Contains(err.Error(), "ambiguous lockfiles") {
		t.Errorf("ci: err = %v", err)
	}
}

// H-1: a poisoned npm-shrinkwrap.json (what npm installs) beside a benign
// package-lock.json (what the gates used to read) → check and install refuse.
func TestShrinkwrapBesidePackageLockRefused(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/ok":{"version":"1.0.0","integrity":"sha512-A"}}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "npm-shrinkwrap.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"6.6.6","resolved":"https://evil.example/e.tgz"}}}`), 0o644)
	if _, err := gatherCheck(dir, config.Config{}, true); err == nil || !strings.Contains(err.Error(), "npm-shrinkwrap.json, package-lock.json") {
		t.Errorf("check: err = %v", err)
	}
	t.Chdir(dir)
	if err := cmdInstall("install", nil); err == nil || !strings.Contains(err.Error(), "ambiguous lockfiles") {
		t.Errorf("install: err = %v", err)
	}
}

// H-1: shrinkwrap alone is gated like package-lock (an off-registry entry fails).
func TestShrinkwrapAloneIsChecked(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "npm-shrinkwrap.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"6.6.6","resolved":"https://evil.example/e.tgz","integrity":"sha512-E"}}}`), 0o644)
	res, err := gatherCheck(dir, config.Config{Registry: "http://127.0.0.1:9"}, true) // loopback: no OSV call
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Errorf("an off-registry shrinkwrap entry passed the check: %+v", res)
	}
}

// Item 6 (contract: Berry install keeps working): Berry rejects
// --ignore-scripts, so its scripts go off via YARN_ENABLE_SCRIPTS=false;
// classic keeps the flag.
func TestBuildInstallYarnClassicVsBerry(t *testing.T) {
	classic := t.TempDir()
	os.WriteFile(filepath.Join(classic, "yarn.lock"), []byte("# yarn lockfile v1\n\na@^1:\n  version \"1.0.0\"\n"), 0o644)
	berry := t.TempDir()
	os.WriteFile(filepath.Join(berry, "yarn.lock"), []byte("__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n"), 0o644)

	has := func(xs []string, x string) bool { return slices.Contains(xs, x) }
	c := buildInstall(installManager(classic, "yarn"), "ci", nil, "http://p", true)
	if !has(c.args, "--ignore-scripts") || has(c.env, "YARN_ENABLE_SCRIPTS=false") {
		t.Errorf("classic: args %v env %v", c.args, c.env)
	}
	b := buildInstall(installManager(berry, "yarn"), "ci", nil, "http://p", true)
	if b.name != "yarn" || has(b.args, "--ignore-scripts") || !has(b.env, "YARN_ENABLE_SCRIPTS=false") || !has(b.env, "YARN_NPM_REGISTRY_SERVER=http://p") {
		t.Errorf("berry: args %v env %v", b.args, b.env)
	}
	if b.args[0] != "install" || !has(b.args, "--immutable") || has(b.args, "--frozen-lockfile") {
		t.Errorf("berry ci must be install --immutable: %v", b.args)
	}
	if b := buildInstall("yarn-berry", "install", nil, "http://p", false); has(b.env, "YARN_ENABLE_SCRIPTS=false") {
		t.Errorf("ignore-scripts off still disabled berry scripts: %v", b.env)
	}
	if got := installManager(berry, "pnpm"); got != "pnpm" {
		t.Errorf("installManager touched a non-yarn manager: %q", got)
	}
}

// L-5: `guard check --json` on ambiguous lockfiles still emits a verdict on
// stdout ({"ok":false,"error":…}) and fails.
func TestCheckJSONAmbiguous(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte("a@^1:\n  version \"1.0.0\"\n"), 0o644)
	t.Chdir(dir)
	var err error
	out, _ := captureStd(t, func() { err = cmdCheck([]string{"--json"}) })
	if err == nil {
		t.Error("check --json passed on ambiguous lockfiles")
	}
	var got struct {
		OK    *bool  `json:"ok"`
		Error string `json:"error"`
	}
	if jerr := json.Unmarshal([]byte(out), &got); jerr != nil || got.OK == nil || *got.OK || !strings.Contains(got.Error, "ambiguous lockfiles: package-lock.json, yarn.lock") {
		t.Errorf("stdout = %q (%v)", out, jerr)
	}
}
