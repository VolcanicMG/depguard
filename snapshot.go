package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"depguard/internal/config"
	"depguard/internal/lockfile"
)

// headLockfile reads package-lock.json as committed at git HEAD.
// ok=false when there's no git repo, no HEAD, or no committed lockfile.
func headLockfile(dir string) ([]lockfile.Pkg, bool) { return refLockfile(dir, "HEAD") }

// refLockfile parses package-lock.json as it exists at a git ref — "HEAD", a
// sha, or "<sha>^" — without checking anything out. npm-only: InstalledBytes
// reads npm's lockfile shape, so pnpm/yarn repos fall back to the full tree.
// snapshot names the lockfile state a set of gates must judge. The working tree
// is NOT that state during a hook: at pre-commit git records the INDEX, and at
// pre-push it transmits the pushed COMMITS. Checking the tree instead let a
// staged-but-different lockfile through every gate.
type snapshot struct {
	dir string
	// refs are git refs to read the lockfile from — ":" is the index, a sha is
	// that commit. Empty means the working tree.
	refs []string
	// label says which snapshot this is, for the checkers' own output.
	label string
}

// worktreeSnapshot is the plain "what is on disk" view — `guard check` run by
// hand, `guard install`, and the --json/MCP path.
func worktreeSnapshot(dir string) snapshot { return snapshot{dir: dir, label: "working tree"} }

// hookSnapshot picks the state the named git phase is actually about to act on.
func hookSnapshot(dir, hook string, refs []pushRef) snapshot {
	switch {
	case hook == "pre-commit":
		return snapshot{dir: dir, refs: []string{":"}, label: "staged lockfile"}
	case hook == "pre-push" && len(refs) > 0:
		var shas []string
		for _, r := range refs {
			shas = append(shas, r.localSHA)
		}
		return snapshot{dir: dir, refs: shas, label: "pushed commits"}
	default:
		return worktreeSnapshot(dir)
	}
}

// pkgs returns the distinct name@version set for this snapshot — the union
// across refs when a push carries several — plus how many lockfile entries the
// parsers could not recognize.
//
// A ref with no lockfile at all is skipped rather than fatal (a branch that
// predates the lockfile); os.ErrNotExist comes back only when NO ref had one.
// refPkgs is one ref's own package set — the view the OCCURRENCE-level gates
// need. Integrity and provenance judge a specific tarball at a specific path, so
// they must not see the union: a clean branch A lends its hash to branch B's
// unhashed occurrence and the finding disappears from the push.
type refPkgs struct {
	ref     string
	label   string
	pkgs    []lockfile.Pkg
	skipped int
}

// perRef returns each ref's package set separately, in ref order. For the
// working tree (or a single ref) that is one entry, so the loop collapses.
func (s snapshot) perRef() ([]refPkgs, error) {
	if len(s.refs) == 0 {
		p, n, err := lockfile.InstalledAt(s.dir, "")
		if err != nil {
			return nil, err
		}
		return []refPkgs{{label: s.label, pkgs: p, skipped: n}}, nil
	}
	var out []refPkgs
	for _, ref := range s.refs {
		p, n, err := lockfile.InstalledAt(s.dir, ref)
		if os.IsNotExist(err) {
			continue // this ref carries no lockfile; others may
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ref, err)
		}
		out = append(out, refPkgs{ref: ref, label: refLabel(ref, s.label), pkgs: p, skipped: n})
	}
	if len(out) == 0 {
		return nil, os.ErrNotExist
	}
	return out, nil
}

// refLabel names a ref in a finding. Only worth a short sha; the full one is
// noise on every line.
func refLabel(ref, fallback string) string {
	if ref == "" || ref == ":" {
		return fallback
	}
	if len(ref) > 8 {
		return ref[:8]
	}
	return ref
}

func (s snapshot) pkgs() ([]lockfile.Pkg, int, error) {
	if len(s.refs) == 0 {
		return lockfile.InstalledAt(s.dir, "")
	}
	var sets [][]lockfile.Pkg
	skipped := 0
	for _, ref := range s.refs {
		p, n, err := lockfile.InstalledAt(s.dir, ref)
		if os.IsNotExist(err) {
			continue // this ref carries no lockfile; others may
		}
		if err != nil {
			// A lockfile that EXISTS but can't be parsed is not "nothing to
			// check" — fail closed like the working-tree path does.
			return nil, 0, fmt.Errorf("%s: %w", ref, err)
		}
		sets = append(sets, p)
		skipped += n
	}
	if len(sets) == 0 {
		return nil, 0, os.ErrNotExist
	}
	return lockfile.Union(sets...), skipped, nil
}

// ecosystem is the snapshot's lockfile ecosystem; "npm" when unreadable, so the
// npm-only checks make their own call about a missing lockfile.
func (s snapshot) ecosystem() string {
	pkgs, _, _ := s.pkgs()
	return lockfile.Ecosystem(pkgs)
}

// gatePkgs is the shared front door for every lockfile gate: the snapshot's
// package set, with an unreadable-entry count reported through the
// on-check-error policy so a partially-understood lockfile can gate.
func gatePkgs(s snapshot, cfg config.Config) ([]lockfile.Pkg, error, error) {
	pkgs, skipped, err := s.pkgs()
	if err != nil {
		return nil, nil, err
	}
	var degraded error
	if skipped > 0 {
		degraded = cfg.Degrade("lockfile parse",
			fmt.Errorf("%d unrecognized entr(ies) skipped in the %s", skipped, s.label))
	}
	return pkgs, degraded, nil
}

func refLockfile(dir, ref string) ([]lockfile.Pkg, bool) {
	prev, _, err := lockfile.InstalledAt(dir, ref)
	if err != nil {
		return nil, false
	}
	return prev, true
}

// collapse turns a list of per-package failure messages into ONE error naming
// the count and the first cause, or nil when there were none. Fail-open layers
// report per package; printing all of them buries the signal.
func collapse(warnings []string) error {
	switch len(warnings) {
	case 0:
		return nil
	case 1:
		return errors.New(warnings[0])
	default:
		return fmt.Errorf("%d package(s), e.g. %s", len(warnings), warnings[0])
	}
}

// newVersions returns the entries of curr whose name@version is absent from
// base — each distinct version is checked once, at the change that adds it.
func newVersions(curr, base []lockfile.Pkg) []lockfile.Pkg {
	vetted := map[string]bool{}
	for _, p := range base {
		vetted[p.Key()] = true
	}
	var out []lockfile.Pkg
	for _, p := range curr {
		if !vetted[p.Key()] {
			out = append(out, p)
		}
	}
	return out
}

// gitOutput runs a git command in dir and returns its stdout. A func var so the
// ref-selection logic below is testable without building repositories.
var gitOutput = func(dir string, args ...string) (string, error) {
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
	return string(out), err
}

// pushRef is one "<local ref> <local sha> <remote ref> <remote sha>" line git
// writes to a pre-push hook's stdin.
type pushRef struct{ localRef, localSHA, remoteRef, remoteSHA string }

// isZeroSHA reports git's all-zero sha, which means "this side has nothing":
// on the local side a ref being DELETED, on the remote side a branch that does
// not exist there yet.
// A bare "0" is not a git object id — the length has to be right too, or a
// junk field would be read as "this side has nothing".
func isZeroSHA(s string) bool {
	return len(s) >= 40 && len(s) <= 64 && strings.Trim(s, "0") == ""
}

// remoteNameRe is what we accept as a git remote name. The value arrives from
// the hook's argv and is passed back to git, so it is validated, not trusted.
var remoteNameRe = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`) // `/` is legal in a remote name and inert in a --remotes= glob

// isSHA validates an object id from the hook's stdin: 40 hex (sha1) to 64 hex
// (sha256), nothing else. These values are concatenated into git ARGUMENTS, so
// an unvalidated one is an argument-injection surface — "--output=…" is a
// perfectly good string until git reads it as a flag.
func isSHA(s string) bool {
	if len(s) < 40 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// parsePushRefs reads the ref lines git feeds the pre-push hook (guard inherits
// that stdin through the shim). Deletions carry nothing to check and are dropped;
// malformed lines are skipped rather than fatal.
func parsePushRefs(r io.Reader) []pushRef {
	var out []pushRef
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// Drop deletions (nothing to check) and anything whose object ids don't
		// look like object ids — they end up as git arguments.
		if len(f) < 4 || isZeroSHA(f[1]) || !isSHA(f[1]) || !(isSHA(f[3]) || isZeroSHA(f[3])) {
			continue
		}
		out = append(out, pushRef{localRef: f[0], localSHA: f[1], remoteRef: f[2], remoteSHA: f[3]})
	}
	return out
}

// outgoingRevArgs turns pushed refs into git-log revision selectors covering
// exactly the commits the push transmits: a "<remote>..<local>" range for a
// branch the remote already has, and "<local> --not --remotes" for a new one
// (everything reachable from it that no remote branch already holds).
func outgoingRevArgs(refs []pushRef, remote string) [][]string {
	var out [][]string
	for _, r := range refs {
		if isZeroSHA(r.remoteSHA) {
			out = append(out, append([]string{r.localSHA}, notArgs(remote)...))
		} else {
			out = append(out, []string{r.remoteSHA + ".." + r.localSHA})
		}
	}
	return out
}

// notRemotes excludes what the DESTINATION already has. Scoping to the named
// remote matters: "--remotes" excludes commits present on ANY remote, so a
// branch already pushed to a fork would be treated as nothing-new when pushed to
// the real upstream for the first time — the exact case a review gate must catch.
//
// With no remote name — a pre-1.2.1 (v3) shim that passes no --remote, a URL
// push, or a hook chain that consumed $1 — we fall back to excluding what is on
// ANY remote. Excluding nothing would be safer in theory but turns the next push
// of every not-yet-re-initialised repo into a full-history secret scan and a
// full-tree cooldown sweep, which reads as guard breaking; warnUnknownRemote
// tells the user how to get the precise scope instead.
//
// When the named remote simply has no tracking refs yet, --remotes=<name>
// matches nothing and the whole branch history is scanned — the conservative
// outcome for a genuinely new destination.
func notRemotes(remote string) []string {
	if remote == "" {
		return []string{"--remotes"}
	}
	return []string{"--remotes=" + remote}
}

// unknownRemote is the accepted tradeoff made explicit: with no destination
// name the outgoing scope is "not on any remote", which can miss history that
// is new to THIS destination. Under the default policy that is a warning with
// the fix in it; under on-check-error: fail an incomplete scope is a gate, like
// every other check that could not complete precisely.
func unknownRemote(cfg config.Config, refs []pushRef, remote string) error {
	if remote != "" || len(refs) == 0 {
		return nil
	}
	return cfg.Degrade("push-destination scoping",
		errors.New("destination unknown (pre-1.2.1 hook shim, or a push by URL) — outgoing scope fell back to 'not on any remote'; re-run 'guard init' so the hook passes --remote"))
}

// notArgs builds the "--not <exclusions>" tail.
func notArgs(remote string) []string {
	return append([]string{"--not"}, notRemotes(remote)...)
}

// pushBaseRef picks the freshness comparison base for one pushed ref: the state
// the REMOTE already has, so "new" means "new to the remote", not "new to my
// working tree". For a branch the remote knows, that's its sha. For a new branch
// it's the parent of the oldest outgoing commit.
//
// Returns ("", false) when nothing is outgoing, and ("", true) when there is no
// base at all (a root commit) — then the whole tree counts as new.
func pushBaseRef(dir string, r pushRef, remote string) (base string, full bool) {
	if !isZeroSHA(r.remoteSHA) {
		return r.remoteSHA, false
	}
	out, err := gitOutput(dir, append([]string{"rev-list", r.localSHA}, notArgs(remote)...)...)
	if err != nil {
		return "", true
	}
	commits := strings.Fields(out)
	if len(commits) == 0 {
		return "", false // already on a remote — nothing to check
	}
	oldest := commits[len(commits)-1]
	if _, err := gitOutput(dir, "rev-parse", "--verify", "--quiet", oldest+"^"); err != nil {
		return "", true // root commit, no parent
	}
	return oldest + "^", false
}

// pushNewVersions returns the lockfile versions a push ADDS, unioned across
// every pushed ref, plus a human scope label. For each ref the "current"
// snapshot is the commit being pushed (not the working tree) and the base is
// whatever the remote already has (pushBaseRef). A ref with no base at all — a
// root commit — makes the whole of that snapshot new.
//
// ok is false when NO pushed commit carried a package-lock.json — a pnpm/yarn
// repo, where these snapshots don't exist. The caller then falls back to the
// working-tree scope instead of silently checking an empty set.
func pushNewVersions(dir string, refs []pushRef, remote string) (pkgs []lockfile.Pkg, scope string, ok bool) {
	seen := map[string]bool{}
	var out []lockfile.Pkg
	scope = "nothing outgoing"
	sawSnapshot := false
	for _, r := range refs {
		cur, ok := refLockfile(dir, r.localSHA)
		if !ok {
			continue // no npm lockfile at that commit — nothing to compare
		}
		sawSnapshot = true
		base, full := pushBaseRef(dir, r, remote)
		add := cur
		switch {
		case full:
			scope = "full tree (no reachable base for the pushed commits, npm lockfile only)"
		case base == "":
			continue // this ref is already on a remote
		default:
			if prev, ok := refLockfile(dir, base); ok {
				add = newVersions(cur, prev)
				if scope == "nothing outgoing" {
					scope = "versions this push adds (npm lockfile only)"
				}
			} else {
				scope = "full tree (no lockfile on the remote side)"
			}
		}
		for _, p := range add {
			if !seen[p.Key()] {
				seen[p.Key()] = true
				out = append(out, p)
			}
		}
	}
	return out, scope, sawSnapshot
}
