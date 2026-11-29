package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"depguard/internal/approvals"
	"depguard/internal/box"
	"depguard/internal/config"
	"depguard/internal/lockfile"
	"depguard/internal/scanner"
	"depguard/internal/ui"
)

// handleScripts finds every installed package that wanted to run a lifecycle
// script, and walks each through the ask-once approval flow. manager is the one
// detectManager chose; it decides where package dirs and integrity come from.
// installStart is when the package manager started: install-written state
// (pnpm's .modules.yaml) older than that is not trusted. Zero = no bound.
func handleScripts(dir, manager string, cfg config.Config, appr *approvals.File, installStart time.Time) error {
	entries, err := lockfile.ScriptEntries(dir, manager)
	if errors.Is(err, lockfile.ErrYarnScripts) || errors.Is(err, lockfile.ErrPnpmLayout) {
		fmt.Fprintf(os.Stderr, "guard: %s install ran with lifecycle scripts disabled. %v —\n"+
			"       if a dependency's postinstall is genuinely needed, review and run it manually.\n", manager, err)
		return nil
	}
	if err != nil {
		if os.IsNotExist(err) {
			return nil // no lockfile (npm install with no package.json?) — nothing to do
		}
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	// Which entry dirs the INSTALL put down, recorded before any script runs:
	// an earlier script can create node_modules/a/node_modules/<optional dep>
	// that was never unpacked, and must not then inherit that dep's approval.
	unpacked := map[string]bool{}
	for _, e := range entries {
		if _, err := os.Lstat(filepath.Join(dir, e.Path)); err == nil {
			unpacked[e.Path] = true
		}
	}
	var allowBuild func(string) bool
	if manager == "pnpm" {
		var problem string
		if allowBuild, problem = pnpmBuildPolicy(dir, installStart); problem != "" {
			fmt.Fprintf(os.Stderr, "guard: %s — no dependency build scripts will run (guard only narrows what pnpm would build).\n", problem)
		}
	}

	interactive := stdinIsTTY()
	runtime := box.Runtime()
	var skipped, notAllowed []string

	// The observation image is ensured lazily: most installs have no
	// script-bearing packages and should never pay for (or build) it.
	boxImage, boxTraced, boxReady := "", false, false
	ensureBox := func() {
		if !boxReady && runtime != "" {
			boxImage, boxTraced = box.EnsureObsImage(runtime)
			boxReady = true
		}
	}

	for _, e := range entries {
		// The path is a lockfile key (attacker-writable): it must name a real
		// dir inside node_modules before anything reads, prompts about or runs it.
		if !unpacked[e.Path] {
			if _, err := os.Lstat(filepath.Join(dir, e.Path)); err == nil {
				fmt.Fprintf(os.Stderr, "guard: %s — its dir appeared while other scripts ran (the install never unpacked it) — its scripts will not run\n", printable(e.Name+"@"+e.Version))
			}
			continue // not unpacked (optional dep for another platform, etc.)
		}
		pkgDir, err := box.PkgDir(dir, e.Path)
		if err != nil {
			if !os.IsNotExist(err) {
				fmt.Fprintf(os.Stderr, "guard: %s — %v — its scripts will not run\n", printable(e.Name+"@"+e.Version), err)
			}
			continue // not unpacked (optional dep for another platform, etc.)
		}
		// Cheap gate first: one package.json read. The full capability sweep
		// only runs for the few packages that actually declare scripts —
		// otherwise installs with 1000+ deps would crawl.
		scripts, err := scanner.ReadScripts(pkgDir)
		if err != nil {
			continue // not unpacked (optional dep for another platform, etc.)
		}
		if len(scripts) == 0 {
			continue // ~90% of packages exit here: no scripts, nothing to decide
		}
		rep, err := scanner.ScanDir(pkgDir)
		if err != nil {
			continue
		}

		key := e.Name + "@" + e.Version
		if printable(key) != key {
			// ESC/CR/bidi in a lockfile name or version would reach the terminal
			// in every message below: refuse rather than sanitize each one.
			fmt.Fprintf(os.Stderr, "guard: %s — lockfile name/version carries control characters — its scripts will not run\n", printable(key))
			continue
		}
		if allowBuild != nil && !allowBuild(e.Name) {
			// pnpm itself would not have built this one: depguard only narrows.
			notAllowed = append(notAllowed, key)
			continue
		}
		entry, known := appr.Get(key)
		if known && !entry.AppliesTo(e.Integrity) {
			// The decision was about bytes that are no longer what will run.
			fmt.Fprintf(os.Stderr, "guard: approval for %s was for a different tarball (integrity changed) — re-review\n", key)
			known = false
		}
		if known && e.Integrity == "" && entry.Decision != approvals.Denied {
			// Nothing to bind the yes to: it could be about any bytes (fail closed).
			fmt.Fprintf(os.Stderr, "guard: %s has no integrity hash in the lockfile — its approval can't be trusted, re-review\n", key)
			known = false
		}
		if known && entry.Decision == approvals.Denied {
			fmt.Fprintf(os.Stderr, "guard: %s — scripts denied previously, skipping\n", key)
			continue
		}

		if !known {
			if !interactive {
				// Never decide for the human in a non-interactive context;
				// surface it and move on (install still succeeds — §7).
				skipped = append(skipped, key)
				continue
			}
			// Capability diff vs the previous version (DESIGN §6), opt-in via
			// flag: new-network / new-fs. Best-effort — shown in the prompt so
			// the human sees what THIS update added before approving.
			var newCaps []scanner.Finding
			if cfg.Flagged("new-network") || cfg.Flagged("new-fs") {
				newCaps = priorCapabilityDiff(cfg, e.Name, e.Version, rep)
			}
			decision := promptApproval(key, rep, runtime, cfg, newCaps, false)
			if e.Integrity == "" && decision != approvals.Denied {
				// An unbound yes would be a wildcard for any bytes: this run only.
				fmt.Fprintf(os.Stderr, "guard: %s has no integrity hash — approved for THIS run only (not saved)\n", key)
			} else if appr.Set(key, decision, "", e.Integrity) {
				if err := appr.Save(dir); err != nil {
					return err
				}
			}
			entry = approvals.Entry{Decision: decision}
			if decision == approvals.Denied {
				continue
			}
		}

		// Bind a legacy (unbound) approval to the tarball it is about to run, so
		// from here on a changed tarball re-prompts instead of inheriting the yes.
		if appr.Bind(key, e.Integrity) {
			if err := appr.Save(dir); err != nil {
				return err
			}
		}

		// Approved → run it, boxed when possible.
		ensureBox()
		if err := runApproved(key, dir, e.Path, entry.Decision, runtime, boxImage, boxTraced, cfg, appr); err != nil {
			return err
		}
	}

	if manager == "pnpm" {
		var unmatched []string
		for _, rel := range lockfile.PnpmUnmatched(dir) {
			if sc, err := scanner.ReadScripts(filepath.Join(dir, rel)); err == nil && len(sc) > 0 {
				unmatched = append(unmatched, rel)
			}
		}
		if len(unmatched) > 0 {
			fmt.Fprintf(os.Stderr, "\nguard: %d pnpm store package(s) with install scripts match no lockfile entry (e.g. a name pnpm shortened with a hash) — not run:\n", len(unmatched))
			for _, rel := range unmatched {
				fmt.Fprintln(os.Stderr, "   ", printable(rel))
			}
		}
	}
	if len(notAllowed) > 0 {
		fmt.Fprintf(os.Stderr, "\nguard: %d package(s) have build scripts pnpm's policy does not allow (onlyBuiltDependencies) — not run:\n", len(notAllowed))
		for _, k := range notAllowed {
			fmt.Fprintln(os.Stderr, "   ", k)
		}
		fmt.Fprintln(os.Stderr, "  Allow one with: pnpm approve-builds, then re-run guard install")
	}
	if len(skipped) > 0 {
		fmt.Fprintf(os.Stderr, "\nguard: %d package(s) want install scripts but no one was here to approve:\n", len(skipped))
		for _, k := range skipped {
			fmt.Fprintln(os.Stderr, "   ", k)
		}
		fmt.Fprintln(os.Stderr, "  Approve interactively with: guard approve <name@version>")
	}
	return nil
}

// promptApproval shows the static scan verdict and asks the §7 question.
// The human sees what the script DOES before deciding — that's the whole point.
// newCaps holds capabilities this version added over the previous one (§6
// diff), shown prominently because "newly opened a socket" is higher signal
// than the absolute capability list.
func promptApproval(key string, rep scanner.Report, runtime string, cfg config.Config, newCaps []scanner.Finding, sdist bool) approvals.Decision {
	hidden := printScanReport(key, rep, sdist)
	if len(newCaps) > 0 {
		fmt.Println("   " + ui.Warn() + " NEW since the previous version:")
		for _, f := range newCaps {
			fmt.Printf("     + [%s] %s\n", f.Severity, f.What)
		}
	}

	if runtime != "" {
		if sdist {
			fmt.Printf("   It is trial-built BOXED first (no network, nothing on the host writable, %s); pip builds it on the host only if that run is clean.\n", runtime)
		} else {
			fmt.Printf("   Script would run BOXED: no network, package dir only (%s).\n", runtime)
		}
		if askApprove("   Allow?", hidden, rep) {
			return approvals.ApprovedBoxed
		}
		return approvals.Denied
	}

	// §9 warn-approve: no container runtime on this machine.
	if cfg.NoContainerFallback == config.FallbackFail {
		fmt.Println("   No container runtime and policy is 'fail' — denying.")
		return approvals.Denied
	}
	fmt.Println("   " + ui.Warn() + " No container runtime found (docker/podman).")
	fmt.Println("   Running this " + map[bool]string{false: "script", true: "build"}[sdist] + " means executing its code on your machine, UNCONTAINED.")
	if askApprove("   Run uncontained anyway?", hidden, rep) {
		return approvals.ApprovedUncontained
	}
	return approvals.Denied
}

// printScanReport shows what a package would run and what the static scan saw —
// the facts behind the approval question, also printed when no one can answer.
// hidden reports that a command was too long to show whole (headTail cut it).
func printScanReport(key string, rep scanner.Report, sdist bool) (hidden bool) {
	what := "install scripts"
	if sdist {
		what = "a source build (setup.py / build backend)"
	}
	// Everything shown here is package-controlled: control/bidi bytes are
	// stripped (they could repaint a hostile command as a benign one) and the
	// WHOLE command is shown, wrapped — a payload behind a long harmless prefix
	// must be visible at the yes/no.
	fmt.Printf("\n── %s wants to run %s ──\n", printable(key), what)
	phases := make([]string, 0, len(rep.Scripts))
	for phase := range rep.Scripts {
		phases = append(phases, phase)
	}
	sort.Strings(phases) // stable order; map iteration is random
	for _, phase := range phases {
		cmd := printable(rep.Scripts[phase])
		hidden = hidden || len(cmd) > promptCmdMax
		fmt.Printf("   %s: %s\n", printable(phase), wrapIndent(headTail(cmd, promptCmdMax), 76, "      "))
	}
	if len(rep.Findings) > 0 {
		fmt.Println("   static scan:")
		for _, f := range rep.Findings {
			fmt.Printf("     [%s] %s (%s)\n", f.Severity, printable(f.What), printable(f.Where))
		}
	} else {
		fmt.Println("   static scan: no capability flags")
	}
	return hidden
}

// runApproved executes an approved script with the strongest containment the
// decision and machine allow, and reports what the box observed (§8).
// An UNSAFE trace verdict converts the approval into an automatic denial:
// the evidence outranks the human's earlier yes.
func runApproved(key, projectDir, relPath string, d approvals.Decision, runtime, boxImage string, boxTraced bool, cfg config.Config, appr *approvals.File) error {
	switch {
	case runtime != "":
		// Fail-closed policy: if we can't observe the run (no strace image) and
		// the repo said it won't accept unobserved output, skip rather than run
		// caged-but-blind. Install still succeeds; the script just doesn't run.
		if !boxTraced && cfg.UntracedFail {
			fmt.Fprintf(os.Stderr, "guard: %s — boxed run would be UNTRACED and policy is 'fail' — skipping.\n", key)
			return nil
		}
		mode := "boxed+traced"
		if !boxTraced {
			mode = "boxed, UNTRACED"
		}
		fmt.Fprintf(os.Stderr, "guard: %s — running %s (%s)...\n", key, mode, runtime)
		res, err := box.Run(runtime, boxImage, boxTraced, cfg.UntracedFail, projectDir, relPath)
		if err != nil {
			return fmt.Errorf("%s box run: %w", key, err)
		}
		if res.Unsafe {
			fmt.Fprintf(os.Stderr, "\nguard: %s %s behaved MALICIOUSLY in the box:\n", ui.Bad(), key)
			for _, f := range res.Findings {
				if f.Kind != "exec" { // execs are context; print the convictions
					fmt.Fprintf(os.Stderr, "    [%s] %s\n", f.Kind, f.Detail)
				}
			}
			fmt.Fprintln(os.Stderr, "guard: its output was DISCARDED (package dir restored) and the approval revoked.")
			// The denial is recorded in the committed approvals file, so the
			// evidence travels to every teammate and CI run.
			// Keep the tarball binding: the denial is about THESE bytes.
			prev, _ := appr.Get(key)
			appr.Set(key, approvals.Denied, "auto-denied: unsafe behavior observed in box", prev.Integrity)
			if err := appr.Save(projectDir); err != nil {
				return err
			}
			return fmt.Errorf("%s attempted malicious actions during install", key)
		}
		if res.Discarded {
			// Not a conviction — a blind spot. The script may well have been
			// fine; we just can't say so, so we don't keep what we couldn't watch.
			if res.ObserverLost {
				// This one has no build-time excuse, so it is discarded under
				// EVERY policy, not just untraced-boxed: fail.
				fmt.Fprintf(os.Stderr, "guard: %s — observer was terminated by the script — output DISCARDED (%s).\n",
					key, res.Summary())
			} else if slices.Contains(res.Truncated, "trace") {
				fmt.Fprintf(os.Stderr, "guard: %s — the script flooded the trace past its cap — output DISCARDED (%s).\n",
					key, res.Summary())
			} else {
				fmt.Fprintf(os.Stderr, "guard: %s — output DISCARDED: observation incomplete (%s) and untraced-boxed is 'fail'.\n",
					key, res.Summary())
			}
			return nil
		}
		fmt.Fprintf(os.Stderr, "guard: %s — %s\n", key, res.Summary())
		if res.ExitCode != 0 {
			// Network-needing builds fail in the box by design (no phone
			// line). Show the tail so the human can tell build-bug from
			// exfil attempt.
			fmt.Fprintf(os.Stderr, "guard: %s script failed in the box. Output tail:\n%s\n",
				key, tail(res.Output, 15))
		}
		return nil

	case d == approvals.ApprovedUncontained:
		// Policy is checked at RUN time, not just when the approval was recorded:
		// an entry approved on a machine that had no Docker must not keep running
		// bare after the repo tightened no-container-fallback to 'fail'.
		if !uncontainedAllowed(cfg) {
			fmt.Fprintf(os.Stderr, "guard: %s is approved-uncontained but no-container-fallback policy is 'fail' — skipping the uncontained run.\n", key)
			return nil
		}
		// Explicit human approval recorded — the only path that runs bare.
		fmt.Fprintf(os.Stderr, "guard: %s — running UNCONTAINED (explicitly approved)...\n", key)
		res, err := box.RunUncontained(projectDir, relPath)
		if err != nil {
			return fmt.Errorf("%s uncontained run: %w", key, err)
		}
		if res.ExitCode != 0 {
			fmt.Fprintf(os.Stderr, "guard: %s script failed. Output tail:\n%s\n", key, tail(res.Output, 15))
		}
		return nil

	default:
		// Approved-boxed but no runtime here (e.g. teammate had Docker,
		// this machine doesn't): fail closed, explain how to proceed.
		fmt.Fprintf(os.Stderr, "guard: %s approved for BOXED runs only and no container runtime is available — skipped.\n", key)
		fmt.Fprintf(os.Stderr, "guard: install docker/podman, or re-approve with: guard approve %s --uncontained\n", key)
		return nil
	}
}

// uncontainedAllowed reports whether policy permits running a script with NO
// sandbox at all. Consulted at every uncontained run and before recording an
// uncontained approval, so the two can't disagree.
func uncontainedAllowed(cfg config.Config) bool {
	return cfg.NoContainerFallback != config.FallbackFail
}

// runRootScripts replays the root project's own lifecycle scripts — trusted
// code from the repo itself, run normally (not boxed). `prepare` is included
// here, unlike for registry deps: npm runs prepare for the ROOT project on
// install (husky and friends depend on that). Under pnpm/yarn it only says
// which ones were skipped: their run semantics aren't npm's.
func runRootScripts(dir, manager string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return nil // no root manifest — nothing to run
	}
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal(raw, &pkg) != nil {
		return nil
	}
	any := false
	for _, p := range []string{"preinstall", "install", "postinstall", "prepare"} {
		if _, ok := pkg.Scripts[p]; ok {
			any = true
			break
		}
	}
	if !any {
		return nil
	}
	if manager != "npm" {
		fmt.Fprintf(os.Stderr, "guard: the project's own lifecycle scripts were skipped too — run them with `%s run <script>` if needed.\n", manager)
		return nil
	}
	fmt.Fprintln(os.Stderr, "guard: running the project's own lifecycle scripts (trusted)...")
	cmd := exec.Command("sh", "-c",
		`for s in preinstall install postinstall prepare; do npm run "$s" --if-present || exit $?; done`)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

// pnpmBuildKeys are the pnpm settings that decide which dependencies build.
var pnpmBuildKeys = []string{"onlyBuiltDependencies", "neverBuiltDependencies", "ignoredBuiltDependencies",
	"onlyBuiltDependenciesFile", "allowBuilds", "dangerouslyAllowAllBuilds"}

// pnpmBuildPolicy returns which dependencies pnpm ITSELF would have built, so
// depguard never runs a script pnpm would have skipped (it only narrows):
//   - an onlyBuiltDependencies list (package.json "pnpm" or pnpm-workspace.yaml)
//     → only those names;
//   - no list: pnpm ≥10 builds nothing by default, pnpm <10 builds everything.
//     The version is the pnpm that actually ran (node_modules/.modules.yaml);
//     unknown, or disagreeing with package.json's packageManager, reads as ≥10;
//   - neverBuiltDependencies / ignoredBuiltDependencies always win.
//
// Keys are matched EXACTLY, as pnpm does (Go's case-insensitive struct decode
// would read an "OnlyBuiltDependencies" pnpm ignores). Build config it can't
// read or doesn't understand — a case/quote/spacing variant of a build key, a
// non-list value, onlyBuiltDependenciesFile, allowBuilds, a duplicated YAML
// key — yields problem != "" and an allow that runs NOTHING.
// dangerouslyAllowAllBuilds is not honored: that can only run fewer scripts.
func pnpmBuildPolicy(dir string, installStart time.Time) (allow func(name string) bool, problem string) {
	none := func(string) bool { return false }
	var only *[]string
	var never []string
	pkgManager := ""
	if b, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil {
		var top map[string]json.RawMessage
		if err := json.Unmarshal(b, &top); err != nil {
			return none, "package.json unreadable (" + err.Error() + ")"
		}
		if raw, ok := top["packageManager"]; ok && json.Unmarshal(raw, &pkgManager) != nil {
			return none, "package.json packageManager is not a string"
		}
		for k := range top {
			if k != "pnpm" && strings.EqualFold(k, "pnpm") {
				return none, "package.json has a case-variant pnpm key " + strconv.Quote(k)
			}
		}
		if raw, ok := top["pnpm"]; ok {
			var cfg map[string]json.RawMessage
			if err := json.Unmarshal(raw, &cfg); err != nil {
				return none, "package.json pnpm config is not an object"
			}
			for k := range cfg {
				for _, known := range pnpmBuildKeys {
					if k != known && strings.EqualFold(k, known) {
						return none, "package.json pnpm has a case-variant key " + strconv.Quote(k)
					}
				}
			}
			if _, ok := cfg["onlyBuiltDependenciesFile"]; ok {
				return none, "package.json uses onlyBuiltDependenciesFile, which guard doesn't read"
			}
			if _, ok := cfg["allowBuilds"]; ok {
				return none, "package.json uses allowBuilds, which guard doesn't read"
			}
			for _, k := range []string{"onlyBuiltDependencies", "neverBuiltDependencies", "ignoredBuiltDependencies"} {
				raw, ok := cfg[k]
				if !ok {
					continue
				}
				var l []string
				if json.Unmarshal(raw, &l) != nil {
					return none, "package.json pnpm." + k + " is not a list of names"
				}
				if k == "onlyBuiltDependencies" {
					only = &l
				} else {
					never = append(never, l...)
				}
			}
		}
	}
	if ws, err := os.ReadFile(filepath.Join(dir, "pnpm-workspace.yaml")); err == nil {
		ws = bytes.TrimPrefix(ws, []byte("\xef\xbb\xbf")) // pnpm's YAML reader skips a BOM too
		if why := yamlOutsideGrammar(ws); why != "" {
			return none, "pnpm-workspace.yaml " + why
		}
		for _, key := range pnpmBuildKeys {
			l, present, understood := yamlTopList(ws, key)
			switch {
			case !present:
				continue
			case key == "dangerouslyAllowAllBuilds":
				continue // not honored: narrower
			case key == "onlyBuiltDependenciesFile" || key == "allowBuilds":
				return none, "pnpm-workspace.yaml uses " + key + ", which guard doesn't read"
			case !understood:
				return none, "pnpm-workspace.yaml " + key + " is not a plain string list guard can read"
			case key == "onlyBuiltDependencies":
				only = &l
			default:
				never = append(never, l...)
			}
		}
	}
	all := false
	if only == nil {
		ran := pnpmMajor(modulesYAMLPackageManager(dir, installStart))
		declared := pnpmMajor(pkgManager)
		all = ran >= 0 && ran < 10 && (declared < 0 || declared == ran)
	}
	return func(name string) bool {
		if slices.Contains(never, name) {
			return false
		}
		return all || (only != nil && slices.Contains(*only, name))
	}, ""
}

// modulesYAMLPackageManager is the "packageManager: pnpm@x" line pnpm records
// in node_modules/.modules.yaml — the pnpm that actually installed the tree.
// Only a regular file (Lstat: never a symlink) written by THIS install is
// trusted — installStart <= mtime <= now+2s, untruncated; a stale, planted or
// future-dated one reads as "" (pnpm ≥10). A coarse-mtime filesystem can make
// a genuine file look early: that only ever narrows.
func modulesYAMLPackageManager(dir string, installStart time.Time) string {
	path := filepath.Join(dir, "node_modules", ".modules.yaml")
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.ModTime().Before(installStart) || fi.ModTime().After(time.Now().Add(2*time.Second)) {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, ln := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(ln, "packageManager:"); ok {
			return strings.Trim(strings.TrimSpace(v), `'"`)
		}
	}
	return ""
}

// pnpmMajor parses "pnpm@10.4.0[+sha…]" → 10, or -1 when it isn't one.
func pnpmMajor(pm string) int {
	ver, ok := strings.CutPrefix(pm, "pnpm@")
	if !ok {
		return -1
	}
	major, _, _ := strings.Cut(ver, ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return -1
	}
	return n
}

// yamlTopList reads a top-level YAML string list, block (`key:\n  - a`) or
// single-line flow (`key: [a, 'b']`). present: the key exists (in ANY spelling
// YAML treats as that key); understood: guard read it exactly — false for a
// quoted key or `key :`, a duplicated key, a map/scalar/anchor value, a nested
// item, or a flow item it can't split cleanly. Callers must run nothing then.
func yamlTopList(raw []byte, key string) (list []string, present, understood bool) {
	in := false
	understood = true
	for _, ln := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if ln != "" && ln[0] != ' ' && ln[0] != '\t' && ln[0] != '#' && ln[0] != '-' {
			in = false // a top-level line ends the previous block
			k, rest, hasColon := strings.Cut(ln, ":")
			if !hasColon || strings.Trim(strings.TrimSpace(k), `'"`) != key {
				continue
			}
			if present || k != key { // duplicate key, or quoted / "key :" spelling
				understood = false
			}
			present = true
			rest = stripYAMLComment(strings.TrimSpace(rest))
			switch {
			case rest == "":
				in = true
			case strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]"):
				for _, v := range strings.Split(rest[1:len(rest)-1], ",") {
					item, ok := yamlScalar(strings.TrimSpace(v))
					if !ok {
						understood = false
					} else if item != "" {
						list = append(list, item)
					}
				}
			default:
				understood = false
			}
			continue
		}
		if !in {
			continue
		}
		t := stripYAMLComment(strings.TrimSpace(ln))
		if t == "" {
			continue
		}
		v, isItem := strings.CutPrefix(t, "- ")
		item, ok := yamlScalar(strings.TrimSpace(v))
		if !isItem || !ok || item == "" {
			understood = false
			continue
		}
		list = append(list, item)
	}
	return list, present, understood
}

// yamlOutsideGrammar checks pnpm-workspace.yaml against an ALLOWLIST: the
// only YAML guard's line reader is trusted to read exactly as pnpm does. Each
// non-blank, non-comment line must be one of
//
//	name:                 a column-0 plain key ([A-Za-z0-9_-]+), colon at EOL
//	name: [a, 'b']        …or colon + space + an inline flow list of plain items
//	  - item              an indented block item (plain, or quoted w/o escapes)
//	---                   a lone document start, only before any content
//
// with an optional trailing " # comment". Anything else (scalars, maps,
// anchors, tags, flow mappings, indented keys, multi-docs…) returns a reason:
// guard then runs NO dependency scripts rather than read it differently.
func yamlOutsideGrammar(raw []byte) string {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	// YAML (and js-yaml) also break lines on a bare CR, NEL, U+2028 and U+2029:
	// split only on \n, a key hidden behind one (say, in a comment) would be
	// invisible here but read by pnpm.
	if strings.ContainsAny(text, "\r\u0085\u2028\u2029") {
		return "has a line break other than \\n (bare CR, NEL, U+2028/2029)"
	}
	content := false
	for n, ln := range strings.Split(text, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		ok := false
		switch {
		case ln == "---" || strings.TrimRight(ln, " ") == "---":
			ok = !content
		case ln[0] == ' ':
			item, isItem := strings.CutPrefix(t, "- ")
			_, valid := plainItem(stripYAMLComment(strings.TrimSpace(item)))
			ok = isItem && valid
		default:
			// "name:[x]" (no space) is ONE plain scalar in YAML, not a key:
			// the colon must end the line or be followed by a space.
			key, rest, hasColon := strings.Cut(ln, ":")
			ok = hasColon && plainKey(key) && (rest == "" || rest[0] == ' ')
			if rest = stripYAMLComment(strings.TrimSpace(rest)); ok && rest != "" {
				ok = strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]")
				for _, v := range strings.Split(rest[min(1, len(rest)):max(len(rest)-1, 1)], ",") {
					if v = strings.TrimSpace(v); v != "" {
						_, valid := plainItem(v)
						ok = ok && valid
					}
				}
			}
		}
		if !ok {
			return fmt.Sprintf("line %d (%q) is outside the YAML subset guard reads", n+1, truncate(printable(ln), 40))
		}
		content = true
	}
	return ""
}

func plainKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		if c := k[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// plainItem accepts a list item: unquoted [A-Za-z0-9/._~+-] (YAML indicators
// like @ * & ! can't start it, so none are allowed), or fully single/double
// quoted with no quote, backslash or control byte inside.
func plainItem(v string) (string, bool) {
	if len(v) >= 2 && (v[0] == '\'' || v[0] == '"') && v[len(v)-1] == v[0] {
		in := v[1 : len(v)-1]
		if in == "" || strings.ContainsAny(in, `'"\`) || strings.IndexFunc(in, unicode.IsControl) >= 0 {
			return "", false
		}
		return in, true
	}
	if v == "" {
		return "", false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/._~+-", c) >= 0) {
			return "", false
		}
	}
	return v, true
}

// stripYAMLComment drops a trailing " #…" (or a whole "#…") comment.
func stripYAMLComment(t string) string {
	if strings.HasPrefix(t, "#") {
		return ""
	}
	if i := strings.Index(t, " #"); i >= 0 {
		return strings.TrimSpace(t[:i])
	}
	return t
}

// yamlScalar accepts a plain or fully-quoted package name; anything with YAML
// syntax in it (a stray quote, ':', '{', '[', '&', '*', ',') is not understood.
func yamlScalar(v string) (string, bool) {
	if len(v) >= 2 && (v[0] == '\'' || v[0] == '"') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	if strings.ContainsAny(v, `'":{}[]&*,!|>%`+"`") {
		return "", false
	}
	return v, true
}

// promptCmdMax is how much of one command the prompt shows before cutting.
const promptCmdMax = 4096

// askApprove asks q. When part of a command was hidden it will not take a yes
// for code the human hasn't seen: 'v' prints every command in full, and 'y'
// is refused (re-asked) until 'v' was chosen in this prompt. Default No.
func askApprove(q string, hidden bool, rep scanner.Report) bool {
	if !hidden {
		return promptYN(q)
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	viewed := false
	for {
		fmt.Printf("%s [v = view the full command / y / N] ", q)
		if !sc.Scan() {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(sc.Text())) {
		case "v", "view":
			phases := make([]string, 0, len(rep.Scripts))
			for p := range rep.Scripts {
				phases = append(phases, p)
			}
			sort.Strings(phases)
			for _, p := range phases {
				fmt.Printf("   %s (full): %s\n", printable(p), wrapIndent(printable(rep.Scripts[p]), 76, "      "))
			}
			viewed = true
		case "y", "yes":
			if viewed {
				return true
			}
			fmt.Println("   Part of the command is hidden — press v to read all of it before approving.")
		default:
			return false
		}
	}
}

// headTail keeps a long command readable at the prompt: past max bytes it
// shows the first and last max/2 bytes around "[N bytes hidden]" — the tail is
// where a payload behind a harmless prefix sits, so it is never the part cut.
func headTail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	head := strings.ToValidUTF8(s[:max/2], "")
	tail := strings.ToValidUTF8(s[len(s)-max/2:], "")
	return fmt.Sprintf("%s … [%d bytes hidden] … %s", head, len(s)-len(head)-len(tail), tail)
}

// wrapIndent hard-wraps s every width bytes (runes kept whole), continuing each
// further line with indent. Hard, not word, wrapping: a shell command's
// spacing is part of what the human is judging.
func wrapIndent(s string, width int, indent string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == width {
			b.WriteString("\n" + indent)
			n = 0
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
