package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"depguard/internal/config"
	"depguard/internal/lockfile"
)

// ─── pre-push ref plumbing ───────────────────────────────────────────────────

// git feeds the pre-push hook "<local ref> <local sha> <remote ref> <remote sha>".
// A deleted ref (all-zero LOCAL sha) transmits nothing and must be dropped;
// an all-zero REMOTE sha means a new branch and must be kept.
func TestParsePushRefs(t *testing.T) {
	const zero = "0000000000000000000000000000000000000000"
	a := strings.Repeat("a", 40)
	b := strings.Repeat("b", 40)
	c := strings.Repeat("c", 40)
	d := strings.Repeat("d", 40)
	in := "refs/heads/main " + a + " refs/heads/main " + b + "\n" +
		"refs/heads/new " + c + " refs/heads/new " + zero + "\n" +
		"(delete) " + zero + " refs/heads/gone " + d + "\n" +
		"garbage\n"
	got := parsePushRefs(strings.NewReader(in))
	if len(got) != 2 {
		t.Fatalf("parsed %d refs, want 2 (the deletion and the garbage line drop): %+v", len(got), got)
	}
	if got[0].localSHA != a || got[0].remoteSHA != b {
		t.Errorf("ref[0] = %+v", got[0])
	}
	if got[1].localSHA != c || !isZeroSHA(got[1].remoteSHA) {
		t.Errorf("ref[1] = %+v, want the new-branch shape", got[1])
	}
}

// The rev selectors must cover exactly the commits being transmitted.
func TestOutgoingRevArgs(t *testing.T) {
	const zero = "0000000000000000000000000000000000000000"
	got := outgoingRevArgs([]pushRef{
		{localSHA: "local1", remoteSHA: "remote1"},
		{localSHA: "local2", remoteSHA: zero},
	}, "")
	// No remote name → exclude NOTHING and scan the whole branch. Excluding every
	// remote's commits would be the unsafe guess; a full scan is only slower.
	want := [][]string{{"remote1..local1"}, {"local2", "--not", "--remotes"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("outgoingRevArgs = %v, want %v", got, want)
	}
}

// pushBaseRef picks what the freshness check compares AGAINST: the remote's
// state. Stub git so every branch is exercised without building repositories.
func TestPushBaseRef(t *testing.T) {
	const zero = "0000000000000000000000000000000000000000"
	orig := gitOutput
	defer func() { gitOutput = orig }()

	// Existing remote branch → the remote sha itself.
	if base, full := pushBaseRef("d", pushRef{localSHA: "L", remoteSHA: "R"}, ""); base != "R" || full {
		t.Errorf("existing branch: base=%q full=%v, want (R,false)", base, full)
	}

	// New branch → the parent of the OLDEST outgoing commit (rev-list is
	// newest-first, so that's the last line).
	gitOutput = func(dir string, args ...string) (string, error) {
		switch args[0] {
		case "rev-list":
			return "c3\nc2\nc1\n", nil
		case "rev-parse":
			return "parent\n", nil
		}
		return "", nil
	}
	if base, full := pushBaseRef("d", pushRef{localSHA: "L", remoteSHA: zero}, ""); base != "c1^" || full {
		t.Errorf("new branch: base=%q full=%v, want (c1^,false)", base, full)
	}

	// New branch with nothing outgoing → nothing to check.
	gitOutput = func(dir string, args ...string) (string, error) { return "", nil }
	if base, full := pushBaseRef("d", pushRef{localSHA: "L", remoteSHA: zero}, ""); base != "" || full {
		t.Errorf("nothing outgoing: base=%q full=%v, want (\"\",false)", base, full)
	}

	// Root commit (no parent) → no base at all, so the whole tree is new.
	gitOutput = func(dir string, args ...string) (string, error) {
		if args[0] == "rev-list" {
			return "root\n", nil
		}
		return "", errors.New("unknown revision")
	}
	if base, full := pushBaseRef("d", pushRef{localSHA: "L", remoteSHA: zero}, ""); base != "" || !full {
		t.Errorf("root commit: base=%q full=%v, want (\"\",true)", base, full)
	}
}

// refLockfile reads package-lock.json at an arbitrary ref without checking it
// out — the pre-push check needs the pushed snapshot, not the working tree.
func TestRefLockfile(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("git %v unavailable: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	lock := `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/ms":{"version":"2.0.0","resolved":"https://registry.npmjs.org/ms.tgz","integrity":"sha512-a"}}}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", "package-lock.json")
	git("commit", "-qm", "lock")

	// The working tree moves on; the committed ref must not.
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{"name":"r"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, ok := refLockfile(dir, "HEAD")
	if !ok || len(pkgs) != 1 || pkgs[0].Key() != "ms@2.0.0" {
		t.Fatalf("refLockfile(HEAD) = (%+v, %v), want the committed ms@2.0.0", pkgs, ok)
	}
	if _, ok := refLockfile(dir, "does-not-exist"); ok {
		t.Error("refLockfile reported success for a missing ref")
	}
}

// newVersions is the "what does this change ADD" primitive both the HEAD diff
// and the pre-push diff use.
func TestNewVersions(t *testing.T) {
	base := []lockfile.Pkg{{Name: "ms", Version: "2.0.0"}, {Name: "tar", Version: "6.0.0"}}
	curr := []lockfile.Pkg{{Name: "ms", Version: "2.0.0"}, {Name: "tar", Version: "6.0.1"}, {Name: "new", Version: "1.0.0"}}
	got := newVersions(curr, base)
	if len(got) != 2 || got[0].Key() != "tar@6.0.1" || got[1].Key() != "new@1.0.0" {
		t.Fatalf("newVersions = %+v, want tar@6.0.1 and new@1.0.0 (a bumped version counts as new)", got)
	}
	if n := len(newVersions(base, base)); n != 0 {
		t.Errorf("newVersions(same) returned %d, want 0", n)
	}
}

// A sha off the hook's stdin is concatenated into git ARGUMENTS, so it has to
// look like an object id. "--output=/tmp/x" is a perfectly good string until git
// reads it as a flag.
func TestParsePushRefsRejectsNonSHA(t *testing.T) {
	const good = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const zero = "0000000000000000000000000000000000000000"
	in := "refs/heads/a --output=/tmp/pwned refs/heads/a " + good + "\n" +
		"refs/heads/b " + good + " refs/heads/b --upload-pack=evil\n" +
		"refs/heads/c " + good + " refs/heads/c " + zero + "\n" +
		"refs/heads/d " + good + " refs/heads/d " + good + "\n"
	got := parsePushRefs(strings.NewReader(in))
	if len(got) != 2 {
		t.Fatalf("parsed %d refs, want 2 (both --flag shas rejected): %+v", len(got), got)
	}
	for _, r := range got {
		if strings.HasPrefix(r.localSHA, "-") || strings.HasPrefix(r.remoteSHA, "-") {
			t.Errorf("a flag-shaped sha survived: %+v", r)
		}
	}
	// sha256 object ids (64 hex) must still be accepted.
	long := strings.Repeat("a", 64)
	if n := len(parsePushRefs(strings.NewReader("refs/heads/x " + long + " refs/heads/x " + long + "\n"))); n != 1 {
		t.Errorf("sha256 ref lines parsed = %d, want 1", n)
	}
}

// A push can carry several refs. Checking only the first let a second branch
// smuggle a too-young version through the gate. Uses a real repo: the snapshots
// come from lockfile.InstalledAt, which shells out to git itself.
func TestPushNewVersionsUnionsAllRefs(t *testing.T) {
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
	lock := func(names ...string) {
		t.Helper()
		body := `{"lockfileVersion":3,"packages":{"":{"name":"r"}`
		for _, n := range names {
			body += `,"node_modules/` + n + `":{"version":"1.0.0","resolved":"https://r/x.tgz","integrity":"sha512-a"}`
		}
		body += "}}"
		if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "package-lock.json")
	}
	git("init", "-q")
	lock("old")
	git("commit", "-qm", "base")
	base := git("rev-parse", "HEAD")

	// Two branches off the same base, each adding a different package.
	git("checkout", "-qb", "a")
	lock("old", "fromA")
	git("commit", "-qm", "a")
	shaA := git("rev-parse", "HEAD")

	git("checkout", "-q", base)
	git("checkout", "-qb", "b")
	lock("old", "fromB")
	git("commit", "-qm", "b")
	shaB := git("rev-parse", "HEAD")

	pkgs, scope, ok := pushNewVersions(dir, []pushRef{
		{localSHA: shaA, remoteSHA: base},
		{localSHA: shaB, remoteSHA: base},
	}, "")
	if !ok {
		t.Fatal("pushNewVersions reported no npm snapshot, want ok")
	}
	var keys []string
	for _, p := range pkgs {
		keys = append(keys, p.Name)
	}
	sort.Strings(keys)
	if !reflect.DeepEqual(keys, []string{"fromA", "fromB"}) {
		t.Fatalf("pushNewVersions = %v, want both refs' additions (fromA, fromB)", keys)
	}
	if !strings.Contains(scope, "this push adds") {
		t.Errorf("scope = %q", scope)
	}
}

// A pnpm/yarn repo has no package-lock.json at any pushed commit. The pre-push
// scope must then fall BACK to the working-tree view, not check an empty set —
// otherwise switching package manager silently disables the cooldown gate on push.
func TestPushNewVersionsNoNpmSnapshot(t *testing.T) {
	orig := gitOutput
	defer func() { gitOutput = orig }()
	gitOutput = func(dir string, args ...string) (string, error) {
		return "", errors.New("path does not exist in HEAD")
	}
	pkgs, _, ok := pushNewVersions("d", []pushRef{{localSHA: "L1", remoteSHA: "R1"}}, "")
	if ok || len(pkgs) != 0 {
		t.Fatalf("pushNewVersions = (%v, ok=%v), want no snapshot so the caller falls back", pkgs, ok)
	}
}

// A tree-wide registry outage produces one warning PER PACKAGE. The hooks run
// with --quiet and the warning is printed regardless (green-but-incomplete must
// never look green), so the volume has to be handled here instead: one line per
// check, naming the count and an example.
func TestCollapse(t *testing.T) {
	if err := collapse(nil); err != nil {
		t.Errorf("collapse(nil) = %v, want nil", err)
	}
	if err := collapse([]string{"tar@6.0.0: timeout"}); err == nil || err.Error() != "tar@6.0.0: timeout" {
		t.Errorf("collapse(one) = %v, want the message verbatim", err)
	}
	err := collapse([]string{"a@1: timeout", "b@2: timeout", "c@3: timeout"})
	if err == nil {
		t.Fatal("collapse(many) = nil")
	}
	if !strings.Contains(err.Error(), "3 package(s)") {
		t.Errorf("collapse(many) = %q, want the COUNT so the scale is visible", err)
	}
	if !strings.Contains(err.Error(), "a@1: timeout") {
		t.Errorf("collapse(many) = %q, want an example cause", err)
	}
}

// A bare "0" is not a git object id. isZeroSHA is what decides "this side has
// nothing", so accepting junk there would drop or mis-scope a real ref.
func TestIsZeroSHALength(t *testing.T) {
	if isZeroSHA("0") || isZeroSHA("") || isZeroSHA(strings.Repeat("0", 39)) {
		t.Error("a short all-zero string was accepted as git's zero sha")
	}
	if !isZeroSHA(strings.Repeat("0", 40)) || !isZeroSHA(strings.Repeat("0", 64)) {
		t.Error("a real all-zero object id was rejected")
	}
}

// hookSnapshot picks the state each phase actually acts on.
func TestHookSnapshot(t *testing.T) {
	if got := hookSnapshot("d", "pre-commit", nil); !reflect.DeepEqual(got.refs, []string{":"}) {
		t.Errorf("pre-commit refs = %v, want the index", got.refs)
	}
	refs := []pushRef{{localSHA: "aaa"}, {localSHA: "bbb"}}
	if got := hookSnapshot("d", "pre-push", refs); !reflect.DeepEqual(got.refs, []string{"aaa", "bbb"}) {
		t.Errorf("pre-push refs = %v, want every pushed sha", got.refs)
	}
	// No phase, or pre-push run by hand with no refs, falls back to the tree.
	for _, c := range []struct {
		hook string
		refs []pushRef
	}{{"", nil}, {"pre-push", nil}} {
		if got := hookSnapshot("d", c.hook, c.refs); len(got.refs) != 0 {
			t.Errorf("hook %q refs = %v, want the working tree", c.hook, got.refs)
		}
	}
}

// A lockfile that EXISTS at the ref but cannot be parsed is not "no lockfile":
// the working-tree path fails closed on a parse error and the snapshot path must
// too, or an unparseable staged lockfile passes every gate.
func TestSnapshotPkgsFailsClosedOnParseError(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\npackages:\n  registry.example/some-future-shape:\n    resolution: {integrity: sha512-x}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "pnpm-lock.yaml")
	_, _, err := snapshot{dir: dir, refs: []string{":"}}.pkgs()
	if err == nil || os.IsNotExist(err) {
		t.Fatalf("staged unparseable lockfile: err = %v, want a parse error (not nil, not ErrNotExist)", err)
	}
}

// An unknown destination is an accepted, EXPLICIT tradeoff: warn-and-continue by
// default, but under on-check-error: fail an imprecise outgoing scope gates like
// any other check that could not complete.
func TestUnknownRemotePolicy(t *testing.T) {
	refs := []pushRef{{localSHA: "0000000000000000000000000000000000000001"}}
	warn := config.Config{}
	if err := unknownRemote(warn, refs, ""); err != nil {
		t.Errorf("warn policy: err = %v, want nil (warning only)", err)
	}
	fail := config.Config{OnCheckErrorFail: true}
	if err := unknownRemote(fail, refs, ""); err == nil || !strings.Contains(err.Error(), "guard init") {
		t.Errorf("fail policy: err = %v, want a gating error naming the fix", err)
	}
	if err := unknownRemote(fail, refs, "origin"); err != nil {
		t.Errorf("known remote: err = %v, want nil", err)
	}
	if err := unknownRemote(fail, nil, ""); err != nil {
		t.Errorf("no refs (not a pre-push): err = %v, want nil", err)
	}
}

// "Outgoing" is relative to the DESTINATION. --remotes excludes commits present
// on ANY remote, so a branch already pushed to a fork looked like nothing-new
// when first pushed to the real upstream — the exact case the gate exists for.
func TestOutgoingRevArgsScopedToRemote(t *testing.T) {
	const zero = "0000000000000000000000000000000000000000"
	refs := []pushRef{{localSHA: "local1", remoteSHA: zero}}
	if got := outgoingRevArgs(refs, "origin"); !reflect.DeepEqual(got, [][]string{{"local1", "--not", "--remotes=origin"}}) {
		t.Errorf("with a remote: %v, want it scoped to origin", got)
	}
	// No remote name (a pre-1.2.1 v3 shim, a URL push): keep the all-remotes
	// exclusion rather than a full-history scan, which would turn every not-yet
	// re-initialised repo's next push into a wall of historic findings.
	if got := outgoingRevArgs(refs, ""); !reflect.DeepEqual(got, [][]string{{"local1", "--not", "--remotes"}}) {
		t.Errorf("without a remote: %v, want the all-remotes fallback", got)
	}
	// An existing remote branch is already an exact range; the remote name adds
	// nothing there.
	known := []pushRef{{localSHA: "l", remoteSHA: "r"}}
	if got := outgoingRevArgs(known, "origin"); !reflect.DeepEqual(got, [][]string{{"r..l"}}) {
		t.Errorf("known branch: %v, want r..l", got)
	}
}

// A lockfile entry the parser could not read is a package that escapes every
// check. Under on-check-error: fail that has to gate, not pass quietly.
func TestGatePkgsReportsUnrecognizedEntries(t *testing.T) {
	dir := t.TempDir()
	lock := "lockfileVersion: '6.0'\n\npackages:\n\n" +
		"  /lodash@4.17.21:\n    resolution: {integrity: sha512-abc}\n" +
		"  some-future-shape:\n    resolution: {}\n"
	if err := os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	snap := worktreeSnapshot(dir)
	pkgs, degraded, err := gatePkgs(snap, config.Config{})
	if err != nil {
		t.Fatalf("gatePkgs: %v", err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("pkgs = %+v, want the one entry we could read", pkgs)
	}
	if degraded != nil {
		t.Errorf("warn mode gated: %v", degraded)
	}
	_, degraded, err = gatePkgs(snap, config.Config{OnCheckErrorFail: true})
	if err != nil {
		t.Fatal(err)
	}
	if degraded == nil {
		t.Fatal("on-check-error: fail did not gate on an unreadable lockfile entry")
	}
	if !strings.Contains(degraded.Error(), "lockfile parse") {
		t.Errorf("error = %q, want it to name the lockfile parse", degraded)
	}
	// A lockfile we fully understood reports nothing.
	clean := t.TempDir()
	if err := os.WriteFile(filepath.Join(clean, "package-lock.json"),
		[]byte(`{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/ms":{"version":"2.0.0","integrity":"sha512-a"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, d, err := gatePkgs(worktreeSnapshot(clean), config.Config{OnCheckErrorFail: true}); err != nil || d != nil {
		t.Errorf("a fully-parsed lockfile reported degraded: %v (err %v)", d, err)
	}
}

// perRef keeps each ref's set separate and labels it; the union stays available
// for the name@version-only checks.
func TestSnapshotPerRef(t *testing.T) {
	a := `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/fromA":{"version":"1.0.0","integrity":"sha512-a"}}}`
	b := `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/fromB":{"version":"1.0.0","integrity":"sha512-b"}}}`
	dir, _, shaA, shaB := pushRepo(t, a, b)
	views, err := hookSnapshot(dir, "pre-push", []pushRef{{localSHA: shaA}, {localSHA: shaB}}).perRef()
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 2 {
		t.Fatalf("perRef returned %d views, want one per ref", len(views))
	}
	if views[0].label != shaA[:8] || views[1].label != shaB[:8] {
		t.Errorf("labels = %q/%q, want the short shas", views[0].label, views[1].label)
	}
	// The working tree collapses to a single labelled view.
	single, err := worktreeSnapshot(dir).perRef()
	if err != nil {
		t.Fatal(err)
	}
	if len(single) != 1 || single[0].label != "working tree" {
		t.Errorf("worktree perRef = %+v, want one 'working tree' view", single)
	}
}
