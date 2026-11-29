package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"depguard/internal/config"
	"depguard/internal/freshness"
	"depguard/internal/lockfile"
	"depguard/internal/registry"
	"depguard/internal/ui"
	"depguard/internal/waivers"
)

// checkFreshness re-applies the cooldown to versions already in the lockfile.
// Which versions count as "new" depends on the PHASE:
//
//	--all       the full tree.
//	pre-push    what the pushed commits ADD over the remote side (refs non-empty).
//	otherwise   what the working tree ADDS over git HEAD.
//
// The pre-push case is the one that matters for enforcement: after a commit the
// working tree and HEAD agree, so a too-young version that got committed anyway
// (GUARD_SKIP, or a teammate without guard) is invisible to a HEAD diff yet is
// exactly what the push transmits. Comparing against the remote catches it.
// Ref snapshots come from whichever node lockfile the ref holds (InstalledAt).
func checkFreshness(snap snapshot, cfg config.Config, quiet, all, confirm bool, wf *waivers.File, refs []pushRef, remote string) error {
	dir := snap.dir
	pkgs, _, err := snap.pkgs()
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	// From the full snapshot, before scoping can shrink pkgs to nothing.
	eco := lockfile.Ecosystem(pkgs)

	scope := "lockfile additions"
	scoped := false
	if all {
		scope, scoped = "full tree (--all)", true
	} else if len(refs) > 0 {
		// One push can carry several refs (`git push --all`, or two branches at
		// once). Each has its own snapshot and its own base, so vet the UNION of
		// what they add — checking only the first would let a second branch
		// smuggle a too-young version through.
		//
		// ok is false when no pushed commit had a package-lock.json at all (a
		// pnpm/yarn repo): fall through to the working-tree view rather than
		// checking nothing.
		if np, s, ok := pushNewVersions(dir, refs, remote); ok {
			pkgs, scope, scoped = np, s, true
		}
	}
	if !scoped {
		if len(refs) > 0 {
			scope = "working tree vs HEAD (no npm lockfile in the pushed commits)"
		}
		if prev, ok := headLockfile(dir); ok {
			pkgs = newVersions(pkgs, prev)
		} else {
			scope = "full tree (no committed lockfile to diff against)"
		}
	}
	if len(pkgs) == 0 {
		if !quiet {
			fmt.Println("guard: no new lockfile versions to cooldown-check " + ui.OK())
		}
		return nil
	}

	violations, warnings := freshness.Check(cfg.RegistryFor(eco), pkgs, cfg.Cooldown, cfg.Allowed)
	// Per-package fetch errors are fail-open by default (a registry blip must
	// not block every commit in every repo) — but always loud, and gating under
	// on-check-error: fail. Collapsed to ONE line: a tree-wide registry outage
	// produces one warning per package, and hundreds of them is how a warning
	// stops being read.
	degraded := cfg.Degrade("freshness check", collapse(warnings))
	// Drop violations a human has reviewed and waived (still shown, muted); an
	// expired waiver re-gates and is reported.
	now := time.Now()
	var active []freshness.Violation
	for _, v := range violations {
		id := cooldownWaiverID(v)
		e, st := wf.Check(id, now)
		switch st {
		case waivers.Active:
			if !quiet {
				fmt.Fprintf(os.Stderr, "guard: %s cooldown waived %s%s\n", ui.Waived(), id, waiverReason(e))
			}
		case waivers.Expired:
			fmt.Fprintf(os.Stderr, "guard: %s cooldown waiver EXPIRED (%s) for %s — re-review or renew\n", ui.Warn(), e.Expires, id)
			active = append(active, v)
		default:
			active = append(active, v)
		}
	}
	if len(active) == 0 {
		if !quiet {
			fmt.Printf("guard: %d version(s) cooldown-checked (%s), all clear %s\n", len(pkgs), scope, ui.OK())
		}
		return degraded
	}
	fmt.Fprintf(os.Stderr, "guard: %d version(s) inside the %s cooldown:\n", len(active), cfg.Cooldown)
	for _, v := range active {
		if v.Age == 0 {
			fmt.Fprintf(os.Stderr, "  %s@%s — no publish timestamp (unknown age)\n", v.Name, v.Version)
		} else {
			fmt.Fprintf(os.Stderr, "  %s@%s — published %dd ago, clears cooldown in %s\n",
				v.Name, v.Version, int(v.Age.Hours()/24), fmtRemaining(v.Remaining))
		}
	}
	// Interactive gate (the git hooks pass --confirm; CI/no-terminal does not):
	// offer to accept all and waive, or auto-pin each package to its latest
	// version past the cooldown and reinstall. With no terminal we fall through to
	// the hard block below — install enforcement and CI stay strict.
	if confirm {
		resolved, interactive, cerr := confirmCooldown(dir, cfg, eco, active, wf)
		if cerr != nil {
			return cerr
		}
		if interactive {
			if resolved {
				return nil
			}
			return fmt.Errorf("commit/push aborted — %d version(s) inside the cooldown not accepted", len(active))
		}
	}
	fmt.Fprintln(os.Stderr, "guard: wait out the cooldown, pin an older version, allowlist in .guardrc, or — if reviewed — guard ignore cooldown:<name>@<version>")
	return fmt.Errorf("%d version(s) violate the cooldown", len(active))
}

// confirmCooldown is the interactive cooldown gate (the --confirm path). On the
// controlling terminal it offers three choices for the too-fresh versions:
//
//	[a] accept all      record a cooldown waiver for each and proceed
//	[p] pin & reinstall rewrite package.json's DIRECT deps to each package's
//	                    latest version past the cooldown, reinstall, re-verify
//	[N] abort
//
// interactive is false when there's no terminal and no askpass helper (CI, a
// piped hook) — the caller then falls through to the hard block. Prompts
// through GIT_ASKPASS/SSH_ASKPASS when set (see promptChoice), otherwise reads
// /dev/tty, not stdin: a git hook's stdin carries ref data, not the keyboard
// (mirrors confirmThroughWarnings).
func confirmCooldown(dir string, cfg config.Config, eco string, active []freshness.Violation, wf *waivers.File) (resolved, interactive bool, err error) {
	// One registry fetch per package to name the concrete pin target up front, so
	// the human chooses with the real version in hand rather than a guess.
	safe := map[string]string{}
	for _, v := range active {
		if s, e := freshness.LatestSafe(cfg.RegistryFor(eco), eco, v.Name, cfg.Cooldown); e == nil && s != "" {
			safe[v.Name] = s
		}
	}
	var detail []string
	detail = append(detail, "guard: cooldown options —")
	for _, v := range active {
		if s := safe[v.Name]; s != "" {
			detail = append(detail, fmt.Sprintf("  %s@%s  → latest past cooldown: %s", v.Name, v.Version, s))
		} else {
			detail = append(detail, fmt.Sprintf("  %s@%s  (no version past the cooldown yet)", v.Name, v.Version))
		}
	}
	// An askpass box shows only the question string, so the per-package detail
	// above isn't visible there — the choices get spelled out in the question
	// itself instead. Kept short and free of "password" (see
	// vscodeAskpassPrompt): VS Code's own askpass shows this verbatim as the
	// input box's placeholder.
	question := "Choose: [a] accept all (waive)  [p] pin & reinstall  [N] abort: "
	askpassQuestion := "Cooldown: [a] accept all  [p] pin & reinstall  [N] abort"
	// ponytail: pin & reinstall edits package.json and runs npm; a pip pin
	// means editing requirements.txt — accept/waive only until that lands.
	canPin := eco != "pypi"
	if !canPin {
		detail = append(detail, "  (pin & reinstall is npm-only — edit the pin in requirements.txt by hand)")
		question = "Choose: [a] accept all (waive)  [N] abort: "
		askpassQuestion = "Cooldown: [a] accept all  [N] abort"
	}

	out, line, interactiveTTY := promptChoice(detail, question, askpassQuestion)
	if !interactiveTTY {
		return false, false, nil // no terminal, no askpass — caller hard-blocks
	}
	choice := strings.ToLower(strings.TrimSpace(line))
	if !canPin && (choice == "p" || choice == "pin") {
		choice = "" // not offered → abort, like any other unknown answer
	}
	switch choice {
	case "a", "accept":
		reason := "accepted " + time.Now().UTC().Format("2006-01-02") + " via guard check --confirm"
		for _, v := range active {
			if e := wf.Set(cooldownWaiverID(v), reason, ""); e != nil {
				return false, true, e
			}
		}
		if e := wf.Save(dir); e != nil {
			return false, true, e
		}
		fmt.Fprintf(out, "guard: recorded %d cooldown acceptance(s) in %s\n", len(active), waivers.FileName)
		return true, true, nil
	case "p", "pin":
		if e := pinAndReinstall(dir, cfg, wf, active, safe, out); e != nil {
			fmt.Fprintln(out, "guard: pin failed:", e)
			return false, true, nil // failed pin = not resolved; caller aborts
		}
		return true, true, nil
	default:
		fmt.Fprintln(out, "guard: not accepted — aborting.")
		return false, true, nil
	}
}

// pinAndReinstall rewrites package.json so each cooldown-violating DIRECT
// dependency points at its latest version past the cooldown (from safe), then
// re-runs the install through guard's ephemeral proxy to refresh the lockfile.
// Transitive violations (not named in package.json) can't be pinned directly —
// they're reported; the reinstall may still resolve them to an older survivor.
// Errors if nothing could be pinned, the reinstall fails, or a violation
// survives the reinstall.
func pinAndReinstall(dir string, cfg config.Config, wf *waivers.File, active []freshness.Violation, safe map[string]string, out io.Writer) error {
	pinned, unpinnable, err := pinPackageJSON(dir, active, safe)
	if err != nil {
		return err
	}
	if len(pinned) == 0 {
		return fmt.Errorf("no DIRECT dependency to pin (%d transitive — update the dep that pulls them in, or wait out the cooldown)", len(unpinnable))
	}
	for name, ver := range pinned {
		fmt.Fprintf(out, "guard: pinned %s → %s in package.json\n", name, ver)
	}
	for _, n := range unpinnable {
		fmt.Fprintf(out, "guard: %s is transitive — not pinned directly; reinstall may still drop it\n", n)
	}
	// Reinstall through the proxy so the (older) versions are fetched under the
	// same cooldown/advisory protections; lifecycle scripts stay off.
	proxy, err := registry.Start(cfg, wf)
	if err != nil {
		return fmt.Errorf("start proxy: %w", err)
	}
	defer proxy.Stop()
	inv := buildInstall(detectManager(dir), "install", nil, proxy.URL(), cfg.IgnoreScripts)
	cmd := exec.Command(inv.name, inv.args...)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Env = append(os.Environ(), inv.env...)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("reinstall failed: %w", err)
	}
	fmt.Fprintln(out, "guard: reinstalled, lockfile refreshed.")
	// Re-verify: a pin that didn't actually clear every violation must NOT report
	// success (a transitive dep can drag a too-fresh version back in).
	pkgs, err := lockfile.Installed(dir)
	if err != nil {
		return err
	}
	if viol, _ := freshness.Check(cfg.Registry, pkgs, cfg.Cooldown, cfg.Allowed); len(viol) > 0 {
		return fmt.Errorf("%d version(s) still inside the cooldown after reinstall", len(viol))
	}
	return nil
}

// pinPackageJSON rewrites dir/package.json so each violating DIRECT dependency
// is set to its safe[name] version, returning what it pinned and which names it
// couldn't (transitive, or no safe version). The edit is a string replacement
// (setDepVersion), not a JSON re-encode, so the committed file's formatting and
// key order survive. The file is written only if at least one dep was pinned.
func pinPackageJSON(dir string, active []freshness.Violation, safe map[string]string) (pinned map[string]string, unpinnable []string, err error) {
	path := filepath.Join(dir, "package.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var pj struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	if err := json.Unmarshal(data, &pj); err != nil {
		return nil, nil, fmt.Errorf("parse package.json: %w", err)
	}
	direct := func(name string) bool {
		_, a := pj.Dependencies[name]
		_, b := pj.DevDependencies[name]
		_, c := pj.OptionalDependencies[name]
		return a || b || c
	}
	pinned = map[string]string{}
	content := string(data)
	seen := map[string]bool{}
	for _, v := range active {
		if seen[v.Name] {
			continue // one pin per package even if several versions violate
		}
		seen[v.Name] = true
		s := safe[v.Name]
		if s == "" || !direct(v.Name) {
			unpinnable = append(unpinnable, v.Name)
			continue
		}
		if next, ok := setDepVersion(content, v.Name, s); ok {
			content = next
			pinned[v.Name] = s
		} else {
			unpinnable = append(unpinnable, v.Name)
		}
	}
	if len(pinned) == 0 {
		return pinned, unpinnable, nil
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return nil, nil, err
	}
	return pinned, unpinnable, nil
}

// setDepVersion rewrites the version value of dependency name in package.json
// text, preserving every other byte (a targeted string edit, not a JSON
// re-encode — so a committed file's layout, key order, and spacing are
// untouched). Returns the new text and whether it changed.
func setDepVersion(content, name, version string) (string, bool) {
	re := regexp.MustCompile(`("` + regexp.QuoteMeta(name) + `"\s*:\s*")[^"]*(")`)
	if !re.MatchString(content) {
		return content, false
	}
	return re.ReplaceAllString(content, "${1}"+version+"${2}"), true
}
