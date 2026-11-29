package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"depguard/internal/approvals"
	"depguard/internal/config"
	"depguard/internal/lockfile"
	"depguard/internal/registry"
	"depguard/internal/ui"
	"depguard/internal/waivers"
)

// installInvocation is how to run a protected install for one package manager:
// the binary, its args, and the registry-override env vars to append. Returned
// (not executed) by buildInstall so command construction is unit-testable
// without npm/pnpm/yarn installed.
type installInvocation struct {
	name string
	args []string
	env  []string
}

// buildInstall constructs the install invocation for mgr, pointing it at the
// ephemeral proxy. sub is "install" or "ci". "ci" maps to each manager's
// frozen-lockfile install (npm has a real `ci` subcommand; pnpm/yarn take
// `install --frozen-lockfile`). ignoreScripts adds --ignore-scripts, honored by
// all three. For "pip", proxyURL is the Simple index, ignoreScripts becomes
// --only-binary=:all: and "ci" installs -r requirements.txt.
func buildInstall(mgr, sub string, userArgs []string, proxyURL string, ignoreScripts bool) installInvocation {
	// Registry env covers managers that read it over their rc file: npm + pnpm
	// honor npm_config_registry; yarn berry honors YARN_NPM_REGISTRY_SERVER and
	// yarn classic YARN_REGISTRY. Set all so the override is generation-proof.
	regEnv := []string{
		"npm_config_registry=" + proxyURL,
		"YARN_NPM_REGISTRY_SERVER=" + proxyURL,
		"YARN_REGISTRY=" + proxyURL,
	}
	withScripts := func(args []string) []string {
		if ignoreScripts {
			return append(args, "--ignore-scripts")
		}
		return args
	}
	switch mgr {
	case "pip":
		// --only-binary=:all: is pip's --ignore-scripts: no sdist build runs.
		// No env: pipEnv strips the index vars instead of overriding them.
		args := []string{"install", "--index-url", proxyURL}
		if ignoreScripts {
			args = append(args, "--only-binary=:all:")
		}
		if sub == "ci" {
			args = append(args, "-r", "requirements.txt")
		}
		return installInvocation{"pip", append(args, userArgs...), nil}
	case "pnpm":
		args := frozenArgs(sub, userArgs)
		args = append(args, "--registry="+proxyURL) // pnpm accepts the flag too
		return installInvocation{"pnpm", withScripts(args), regEnv}
	case "yarn":
		// No --registry flag: yarn berry errors on unknown flags, so route via
		// env only (both generations honor the registry env vars above).
		// YARN_IGNORE_PATH=1: a repo's `yarn-path` must not swap in its own
		// (unboxed) yarn binary for the one guard vetted.
		env := append(append([]string{}, regEnv...), "YARN_IGNORE_PATH=1")
		return installInvocation{"yarn", withScripts(frozenArgs(sub, userArgs)), env}
	case "yarn-berry":
		// Berry has no --ignore-scripts (it rejects the flag): scripts go off
		// through its own setting, in the env so a .yarnrc.yml can't turn
		// them back on.
		// YARN_IGNORE_PATH=1 here too: the yarn that runs must be the one
		// installManager probed, not a repo-committed yarnPath binary.
		env := append(append([]string{}, regEnv...), "YARN_IGNORE_PATH=1")
		if ignoreScripts {
			env = append(env, "YARN_ENABLE_SCRIPTS=false")
		}
		args := append([]string{sub}, userArgs...)
		if sub == "ci" { // berry's frozen install is --immutable
			args = append(append([]string{"install"}, userArgs...), "--immutable")
		}
		return installInvocation{"yarn", args, env}
	default: // npm
		args := append([]string{sub}, userArgs...)
		args = append(args, "--registry="+proxyURL) // CLI flag beats any .npmrc
		return installInvocation{"npm", withScripts(args), regEnv}
	}
}

// yarnVersion asks the yarn BINARY that the install will run what it is —
// never the repo's yarn.lock, which an attacker writes (a fake __metadata line
// on a classic yarn would drop --ignore-scripts and run scripts unboxed). It
// runs in the SAME context as the install (cwd = the repo, so corepack's
// packageManager pin picks the same yarn; YARN_IGNORE_PATH=1 like the install,
// so no repo-committed yarnPath binary runs). A var so tests can stub it.
var yarnVersion = func(dir string) (string, error) {
	cmd := exec.Command("yarn", "--version")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "YARN_IGNORE_PATH=1")
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// yarnRepoCode lists the yarn code a Berry repo commits and yarn will EXECUTE
// for the install: each .yarnrc.yml plugin path. (yarnPath, the yarn binary
// itself, is NOT run: installs carry YARN_IGNORE_PATH=1.) Berry repos
// routinely commit plugins, so guard says so rather than refusing.
func yarnRepoCode(dir string) []string {
	raw, err := os.ReadFile(filepath.Join(dir, ".yarnrc.yml"))
	if err != nil {
		return nil
	}
	var out []string
	inPlugins := false
	for _, ln := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(ln)
		if ln != "" && ln[0] != ' ' && ln[0] != '-' {
			inPlugins = strings.HasPrefix(ln, "plugins:")
		}
		unq := func(v string) string { return strings.Trim(strings.TrimSpace(v), `'"`) }
		switch {
		case inPlugins && strings.HasPrefix(t, "- path:"):
			out = append(out, unq(strings.TrimPrefix(t, "- path:")))
		case inPlugins && strings.HasPrefix(t, "path:"):
			out = append(out, unq(strings.TrimPrefix(t, "path:")))
		case inPlugins && strings.HasPrefix(t, "- "):
			out = append(out, unq(strings.TrimPrefix(t, "- ")))
		}
	}
	return out
}

// installManager refines detectManager's answer for buildInstall: "yarn"
// becomes "yarn-berry" when the yarn binary is ≥2, whose script switch is an
// env setting, not a flag. It refuses (fails closed) when it can't be sure
// which switch turns scripts off: an unknown version; a package.json
// packageManager pin whose dialect (1 = classic, ≥2 = Berry) disagrees with
// the probed binary; or a Berry yarn.lock about to be run by a classic yarn
// (the lockfile can only ever make guard refuse, never relax).
func installManager(dir, mgr string) (string, error) {
	if mgr != "yarn" {
		return mgr, nil
	}
	v, err := yarnVersion(dir)
	n := yarnMajor(v)
	if err != nil || n < 1 {
		return "", fmt.Errorf("can't tell which yarn this is (yarn --version: %q, %v) — refusing to install: guard must know how to turn its lifecycle scripts off", printable(v), err)
	}
	if pin := yarnPinMajor(dir); pin > 0 && (pin == 1) != (n == 1) {
		return "", fmt.Errorf("package.json pins yarn %d but yarn %s would run — refusing to install: the two turn lifecycle scripts off differently", pin, printable(v))
	}
	if n == 1 {
		raw, _ := os.ReadFile(filepath.Join(dir, "yarn.lock"))
		if bytes.HasPrefix(raw, []byte("__metadata:")) || bytes.Contains(raw, []byte("\n__metadata:")) {
			return "", fmt.Errorf("yarn.lock is the Berry format but yarn %s (classic) would run — refusing to install", printable(v))
		}
		return "yarn", nil
	}
	return "yarn-berry", nil
}

// yarnMajor parses "4.5.1" → 4, or -1.
func yarnMajor(v string) int {
	major, _, _ := strings.Cut(strings.TrimSpace(v), ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return -1
	}
	return n
}

// yarnPinMajor is the major of a package.json "packageManager": "yarn@N…" pin,
// or 0 when there is none (or it isn't yarn).
func yarnPinMajor(dir string) int {
	b, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return 0
	}
	var pkg struct {
		PackageManager string `json:"packageManager"`
	}
	if json.Unmarshal(b, &pkg) != nil {
		return 0
	}
	v, ok := strings.CutPrefix(pkg.PackageManager, "yarn@")
	if !ok {
		return 0
	}
	return max(yarnMajor(v), 0)
}

// frozenArgs builds [subcmd, userArgs...] for pnpm/yarn, mapping the npm-style
// "ci" to "install --frozen-lockfile" (the equivalent both managers use instead
// of a separate ci command).
func frozenArgs(sub string, userArgs []string) []string {
	if sub == "ci" {
		return append(append([]string{"install"}, userArgs...), "--frozen-lockfile")
	}
	return append([]string{sub}, userArgs...)
}

// cmdInstall is the protected install path — the whole §5–§9 flow:
// ephemeral proxy → npm with scripts neutralized → approval/box for the few
// script-bearing packages → advisory check on the result.
// npmCmd is "install" or "ci".
func cmdInstall(npmCmd string, npmArgs []string) error {
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	cfg, err := config.Load(dir)
	if err != nil {
		return err
	}
	appr, err := approvals.Load(dir)
	if err != nil {
		return err
	}

	// Detect the package manager from the lockfile so pnpm/yarn installs route
	// through the SAME ephemeral proxy as npm (§5): all three are
	// cooldown-filtered; npm and pnpm also get boxed script approval (§7–§8).
	// Two node lockfiles: the manager would install one while the gates vet
	// another. Fail before anything resolves.
	if err := lockfile.Ambiguous(dir); err != nil {
		return err
	}
	mgr := detectManager(dir)
	if mgr == "pip" {
		return installPip(dir, cfg, npmCmd, npmArgs)
	}
	// Which yarn (classic vs Berry) is decided by the binary, before anything
	// resolves: the two turn scripts off differently.
	imgr, err := installManager(dir, mgr)
	if err != nil {
		return err
	}
	if imgr == "yarn-berry" {
		for _, p := range yarnRepoCode(dir) {
			fmt.Fprintf(os.Stderr, "guard: %s this repo runs its own yarn code %s: repo code, UNBOXED (guard can't contain the package manager itself)\n", ui.Warn(), printable(p))
		}
	}
	// Waivers feed both the proxy's OSV filter and the post-install gates.
	wf, err := waivers.Load(dir)
	if err != nil {
		return err
	}

	// 1. Ephemeral proxy: exists only for this command (§5).
	proxy, err := registry.Start(cfg, wf)
	if err != nil {
		return fmt.Errorf("start proxy: %w", err)
	}
	defer proxy.Stop()

	// 2. The real install, pointed at the proxy, lifecycle scripts OFF. The
	// registry override goes in as a flag (npm/pnpm — CLI beats the rc file) AND
	// as env vars (yarn, which rejects an unknown --registry flag on berry but
	// honors YARN_NPM_REGISTRY_SERVER / YARN_REGISTRY over its rc), so a
	// repo-level registry setting can't route around the filter on any manager.
	inv := buildInstall(imgr, npmCmd, npmArgs, proxy.URL(), cfg.IgnoreScripts)
	pm := exec.Command(inv.name, inv.args...)
	pm.Stdout, pm.Stderr, pm.Stdin = os.Stdout, os.Stderr, os.Stdin
	pm.Env = append(os.Environ(), inv.env...)
	installStart := time.Now()
	npmErr := pm.Run()

	// 3. Tell the human what the filter hid and why — even when npm failed,
	// because "all versions in cooldown" IS the explanation for the failure.
	reportProxy(proxy)
	// Deprecated default-resolutions (informational, not a failure).
	if dep := proxy.DeprecatedVersions(); len(dep) > 0 {
		fmt.Fprintf(os.Stderr, "\nguard: %d package(s) resolve to a DEPRECATED version:\n", len(dep))
		for _, d := range dep {
			fmt.Fprintf(os.Stderr, "  %s@%s — %s\n", d.Package, d.Version, truncate(d.Reason, 80))
		}
	}
	if npmErr != nil {
		return fmt.Errorf("%s %s failed: %w", inv.name, npmCmd, npmErr)
	}

	// 4. Lockfile gates BEFORE any script replay (§3 layer 5). node_modules is
	// already on disk, but nothing has EXECUTED yet — so a tree that fails the
	// advisory, integrity or cooldown gate never gets to run a postinstall.
	// Running these after the scripts (the old order) meant the gate reported on
	// code that had already had its say. Scope is git-diff like the hook, so only
	// versions THIS install introduced are cooldown-vetted.
	if err := installGates(dir, cfg, wf); err != nil {
		return err
	}

	// 5. Script-bearing packages: detect → approve → box (§7, §8). npm and pnpm
	// enumerate their real package dirs (lockfile.ScriptEntries); yarn is
	// deferred and says so. The lockfile re-check above already
	// ran over all three managers.
	if cfg.IgnoreScripts {
		if err := handleScripts(dir, mgr, cfg, appr, installStart); err != nil {
			return err
		}
		// The ROOT project's own lifecycle scripts were also skipped by
		// --ignore-scripts, but they're the user's own committed code — the
		// thing depguard exists to protect, not protect against. Run them so
		// husky/patch-package-style setups keep working.
		if err := runRootScripts(dir, mgr); err != nil {
			return err
		}
	}

	return nil
}

// reportBlocked prints what the proxy hid, one line per package.
func reportBlocked(blocked []registry.Blocked) {
	if len(blocked) == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "\nguard: filtered %d version(s):\n", len(blocked))
	byPkg := map[string][]registry.Blocked{}
	for _, b := range blocked {
		byPkg[b.Package] = append(byPkg[b.Package], b)
	}
	names := make([]string, 0, len(byPkg))
	for n := range byPkg {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		bs := byPkg[n]
		// One line per package, not per version — the manager fetches metadata
		// for the whole tree and this list gets long. Report the DOMINANT
		// reason, not an arbitrary first entry: a package's versions are
		// usually hidden for one reason (a wide advisory range, or "all in
		// cooldown"), and blaming the wrong one misleads diagnosis.
		ex := dominantBlocked(bs)
		fmt.Fprintf(os.Stderr, "  %-30s %d version(s), e.g. %s (%s)\n",
			printable(n), len(bs), printable(ex.Version), printable(ex.Reason))
	}
}

// proxyLedger is the install-summary view both registry proxies expose.
type proxyLedger interface {
	BlockedVersions() []registry.Blocked
	WaivedVersions() []registry.Blocked
	AllFlagged() []registry.Waivable
}

// reportProxy prints the whole proxy summary to stderr: what was hidden, what
// a waiver kept, and how to unblock a package OSV left with no version at all.
func reportProxy(p proxyLedger) {
	reportBlocked(p.BlockedVersions())
	reportWaivers(os.Stderr, p.WaivedVersions(), p.AllFlagged())
}

// reportWaivers prints the waiver-kept versions (a waiver silences the gate,
// never hides the fact) and, for each package with every version advisory-
// blocked, the exact `guard ignore` command(s) that would admit its newest
// waivable version. MAL-* versions never get a hint — they can't be waived.
// Names, versions and ids come from upstream registries/OSV: control chars are
// stripped, and the printed id is single-quoted so it pastes safely (PEP 440
// epochs like 1!2.0 would trigger bash history expansion unquoted).
func reportWaivers(w io.Writer, kept []registry.Blocked, flagged []registry.Waivable) {
	for _, k := range kept {
		fmt.Fprintf(w, "guard: %s kept by waiver: %s@%s (%s)\n", ui.Waived(), printable(k.Package), printable(k.Version), printable(k.Reason))
	}
	for _, f := range flagged {
		pkg, ver := printable(f.Package), printable(f.Version)
		fmt.Fprintf(w, "\nguard: every version of %s is blocked by an advisory (nothing to resolve).\n", pkg)
		if f.Cooldown != "" {
			// Not OSV-checked (the cooldown dropped it first), so the waive path stays.
			fmt.Fprintf(w, "       A newer version (%s) is in cooldown — prefer waiting for it.\n", printable(f.Cooldown))
		}
		fmt.Fprintf(w, "       Prefer upgrading the dependency that pulls it in. If you've reviewed the risk,\n"+
			"       waive %s@%s for install + check:\n", pkg, ver)
		for _, id := range f.IDs {
			fmt.Fprintf(w, "         guard ignore %s --reason \"<why>\" --expires 90d\n", shellQuote(waivers.AdvisoryID(pkg, ver, printable(id))))
		}
	}
}

// printable drops control (Cc: ESC, CR, newlines…) and format (Cf: bidi
// overrides like U+202E, zero-width) characters from upstream-derived text
// before it reaches the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// shellQuote single-quotes s for POSIX shells (no expansion of any kind inside).
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// installPip is cmdInstall for a pip project: pip resolves through the PyPI
// index proxy (§5) with --only-binary=:all: — wheels run no code at install.
// With --allow-sdist (or ignore-scripts: false) source distributions are
// allowed, each one reviewed and trial-built in the box first (pip_sdist.go).
// The lockfile gates then run over requirements.txt like any check.
func installPip(dir string, cfg config.Config, sub string, userArgs []string) error {
	args, allowSdist := splitAllowSdist(userArgs)
	onlyBinary := cfg.IgnoreScripts && !allowSdist
	if err := pipArgBlocker(args, !onlyBinary); err != nil {
		fmt.Fprintln(os.Stderr, "guard install:", err)
		os.Exit(2)
	}
	wf, err := waivers.Load(dir)
	if err != nil {
		return err
	}
	proxy, err := registry.StartPyPI(cfg, wf)
	if err != nil {
		return fmt.Errorf("start proxy: %w", err)
	}
	defer proxy.Stop()

	if onlyBinary {
		out, code := runPip(buildInstall("pip", sub, args, proxy.URL(), true).args)
		reportProxy(proxy)
		if code != 0 {
			if hint := pipFailHint(out, true, len(proxy.BlockedVersions())); hint != "" {
				fmt.Fprintln(os.Stderr, "guard:", hint)
			}
			err = &exitError{max(code, 1), ""}
		}
	} else {
		err = installPipSdists(dir, cfg, sub, args, proxy)
	}
	var ee *exitError
	if errors.As(err, &ee) {
		if ee.msg != "" {
			fmt.Fprintln(os.Stderr, "guard:", ee.msg)
		}
		proxy.Stop() // os.Exit skips the defer
		os.Exit(ee.code)
	}
	if err != nil {
		return err
	}

	if err := installGates(dir, cfg, wf); err != nil {
		return err
	}
	if sub == "install" {
		if pkgs := pipPackageArgs(args); len(pkgs) > 0 {
			fmt.Fprintf(os.Stderr, "guard: pin it in requirements.txt (pip freeze | grep -i %s) so guard check covers it\n", pkgs[0])
		}
	}
	return nil
}

// splitAllowSdist removes guard's own --allow-sdist flag so it never reaches pip.
func splitAllowSdist(userArgs []string) (args []string, allow bool) {
	for _, a := range userArgs {
		if a == "--allow-sdist" {
			allow = true
			continue
		}
		args = append(args, a)
	}
	return args, allow
}

// pipArgBlocker refuses user pip flags that would route around the proxy (pip
// honors the LAST --index-url and adds every extra index unfiltered) or, without
// sdistOK, re-enable source builds. Checked before the proxy starts.
func pipArgBlocker(args []string, sdistOK bool) error {
	bypass := map[string]bool{"--index-url": true, "--extra-index-url": true, "--find-links": true, "--no-index": true}
	for i, a := range args {
		opt, val, hasVal := strings.Cut(a, "=")
		if !hasVal && i+1 < len(args) {
			val = args[i+1]
		}
		if !strings.HasPrefix(opt, "--") && (strings.HasPrefix(opt, "-i") || strings.HasPrefix(opt, "-f")) {
			opt = opt[:2] // -iURL / -fURL
		}
		switch {
		case bypass[opt] || opt == "-i" || opt == "-f":
			return fmt.Errorf("%s bypasses the guard proxy; set `pypi:` in .guardrc instead", opt)
		case opt == "--no-binary" && !sdistOK:
			return errors.New("--no-binary re-enables source builds; pass --allow-sdist to have guard review and trial-build each sdist in the box")
		case opt == "--only-binary" && strings.Contains(val, ":none:") && !sdistOK:
			// :none: clears guard's own --only-binary=:all:.
			return errors.New("--only-binary=:none: re-enables source builds; pass --allow-sdist to have guard review and trial-build each sdist in the box")
		}
	}
	return nil
}

// pipFailHint explains a failed wheels-only pip run. When the proxy hid
// versions, those are the likelier cause than a missing wheel, so it points
// there instead of suggesting --allow-sdist. "" = nothing to add.
func pipFailHint(out string, onlyBinary bool, blocked int) string {
	if !onlyBinary || !(strings.Contains(out, "only-binary") || strings.Contains(out, "No matching distribution")) {
		return ""
	}
	if blocked > 0 {
		return "pip found no installable version — see the hidden versions above"
	}
	return "pip needs to build a source distribution for this; rerun with --allow-sdist to review it and trial-build it in the box first, or pin a version that ships a wheel"
}

// pipEnv drops env that would add or swap pip's index behind the proxy's back.
// A pip.conf extra-index-url is NOT covered (documented, like .npmrc flags).
func pipEnv(env []string) []string {
	var out []string
	for _, e := range env {
		if strings.HasPrefix(e, "PIP_INDEX_URL=") || strings.HasPrefix(e, "PIP_EXTRA_INDEX_URL=") {
			continue
		}
		out = append(out, e)
	}
	return out
}

// pipPackageArgs returns the requirement arguments of a `pip install` argv,
// skipping flags and the values of the common value-taking options.
func pipPackageArgs(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		switch {
		case pipValueOpts[args[i]]:
			i++
		case !strings.HasPrefix(args[i], "-"):
			out = append(out, args[i])
		}
	}
	return out
}

// tailBuffer keeps the last max bytes written — enough of pip's output to spot
// why it failed without holding a whole verbose log.
type tailBuffer struct {
	b   []byte
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = t.b[len(t.b)-t.max:]
	}
	return len(p), nil
}

// installGates runs the lockfile gates `guard install` applies to the freshly
// resolved tree, in cmdCheck's order so both commands agree on which finding
// owns the exit code. All three run (each prints its own findings); the first
// one to have tripped decides the error.
//
// Freshness is re-applied here so install-time enforcement matches
// `guard check`: a too-fresh version that entered via a pinned lockfile
// (guard ci, or npm honoring an existing pin) skips the proxy's packument
// filter and would otherwise only be caught later at commit/push. There is no
// interactive confirm — install isn't the commit/push gate.
func installGates(dir string, cfg config.Config, wf *waivers.File) error {
	// The freshly resolved tree IS the working tree here — nothing is staged or
	// pushed yet, so there is no other snapshot to judge.
	snap := worktreeSnapshot(dir)
	npm := snap.ecosystem() != "pypi"
	advErr := checkAdvisories(snap, cfg, false, false, wf)
	intErr := checkLockfileIntegrity(snap, cfg, wf, false)
	var licErr, provErr error
	if npm {
		licErr = checkLicenses(snap, cfg, wf, false)
	}
	if npm && cfg.Flagged("provenance") {
		provErr = checkProvenance(snap, cfg, false)
	}
	freshErr := checkFreshness(snap, cfg, false, false, false, wf, nil, "")
	// Same precedence as cmdCheck, so both commands agree on which finding owns
	// the exit code.
	return firstErr(advErr, intErr, licErr, provErr, freshErr)
}

// firstErr returns the first non-nil error, preserving gate precedence when
// every gate has already run and printed.
func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// reasonCategory collapses a proxy block reason to a stable category so the
// install summary can report WHY most of a package's versions were hidden.
// The raw reasons vary per version (cooldown days, OSV ids), so we bucket them.
func reasonCategory(r string) string {
	switch {
	case strings.HasPrefix(r, "OSV advisory"):
		return "advisory"
	case strings.Contains(r, "cooldown is"):
		return "cooldown"
	case strings.Contains(r, "signature"):
		return "signature"
	case strings.Contains(r, "no publish timestamp"):
		return "no-timestamp"
	default:
		return r
	}
}

// dominantBlocked picks a representative Blocked from a package's filtered
// versions: the first entry of the largest reason-category. Versions are usually
// hidden for one dominant reason (a wide advisory range, or "all in cooldown"),
// so surfacing an arbitrary first entry misreports the cause — e.g. blaming
// cooldown when an OSV advisory hid most versions. Ties break by category name
// for deterministic output.
func dominantBlocked(bs []registry.Blocked) registry.Blocked {
	counts := map[string]int{}
	rep := map[string]registry.Blocked{}
	for _, b := range bs {
		k := reasonCategory(b.Reason)
		counts[k]++
		if _, ok := rep[k]; !ok {
			rep[k] = b
		}
	}
	top := ""
	for k := range counts {
		if top == "" || counts[k] > counts[top] || (counts[k] == counts[top] && k < top) {
			top = k
		}
	}
	return rep[top]
}
