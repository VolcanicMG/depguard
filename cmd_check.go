package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"depguard/internal/advisory"
	"depguard/internal/attestation"
	"depguard/internal/config"
	"depguard/internal/freshness"
	"depguard/internal/license"
	"depguard/internal/lockfile"
	"depguard/internal/maintainer"
	"depguard/internal/secrets"
	"depguard/internal/ui"
	"depguard/internal/waivers"
)

// ─── guard check ─────────────────────────────────────────────────────────────

// cmdCheck is the hook/CI trigger (§3): lockfile vs OSV advisory feed, plus
// cooldown re-verification on lockfile changes. The freshness half is what
// makes the hooks an ENFORCEMENT point: installs that bypassed guard (plain
// npm, a teammate without it) still can't push a too-young version past a
// commit or PR.
func cmdCheck(args []string) error {
	quiet, all, jsonOut, confirm, hook, remote := parseCheckArgs(args)
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	cfg, cfgErr := config.Load(dir)
	if cfgErr != nil {
		return cfgErr
	}

	// Machine-readable path: assemble the structured result and emit it, no
	// human prose. Same gather the MCP server uses, so the two never drift.
	if jsonOut {
		res, err := gatherCheck(dir, cfg, all)
		if errors.Is(err, lockfile.ErrAmbiguous) {
			// A machine reader still gets a verdict, not just a stderr line.
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": false, "error": err.Error()})
			return err
		}
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
		if !res.OK {
			return fmt.Errorf("guard check found issues")
		}
		return nil
	}
	wf, err := waivers.Load(dir)
	if err != nil {
		return err
	}
	// At pre-push git feeds the hook "<local ref> <local sha> <remote ref>
	// <remote sha>" lines on stdin, which the shim passes straight through.
	// They name what is actually being TRANSMITTED — the only correct snapshot
	// for the secret and freshness gates at this phase. No lines (someone ran
	// the command by hand) falls back to the working-tree view.
	// Only read stdin when it is actually a pipe. Run by hand on a terminal,
	// --hook=pre-push would otherwise block forever waiting for ref lines.
	var refs []pushRef
	if hook == "pre-push" && !stdinIsTTY() {
		refs = parsePushRefs(os.Stdin)
	}
	// Every lockfile gate judges the SAME snapshot: the index at pre-commit, the
	// pushed commits at pre-push, the working tree otherwise.
	snap := hookSnapshot(dir, hook, refs)
	if len(snap.refs) > 0 && !quiet {
		if _, _, err := snap.pkgs(); err != nil && os.IsNotExist(err) {
			if _, werr := lockfile.Installed(dir); werr == nil {
				fmt.Fprintf(os.Stderr, "guard: note — no lockfile in the %s; the working tree has one that is not being %s.\n",
					snap.label, map[bool]string{true: "committed", false: "pushed"}[hook == "pre-commit"])
			}
		}
	}
	remErr := unknownRemote(cfg, refs, remote)
	secErr := checkSecrets(dir, cfg, wf, quiet, refs, remote)
	advErr := checkAdvisories(snap, cfg, quiet, confirm, wf)
	freshErr := checkFreshness(snap, cfg, quiet, all, confirm, wf, refs, remote)
	intErr := checkLockfileIntegrity(snap, cfg, wf, quiet)
	// License, provenance and maintainer checks read node_modules / npm
	// packuments: skipped outright for a pip project, not reported as degraded.
	npm := snap.ecosystem() != "pypi"
	var licErr, provErr error
	if npm {
		licErr = checkLicenses(snap, cfg, wf, quiet)
	}
	if npm && cfg.Flagged("provenance") {
		provErr = checkProvenance(snap, cfg, quiet)
	}
	// Informational diff signals (never gate the commit/PR). Run here so a
	// new-deps heads-up rides the same `guard check` the hooks already run.
	if cfg.Flagged("new-deps") {
		reportNewDeps(dir, quiet)
	}
	var maintErr error
	if npm && cfg.Flagged("new-maintainer") {
		maintErr = checkMaintainers(dir, cfg, quiet)
	}
	// Opt-in unused-dependency report (flag: unused); informational, never gates.
	if !quiet {
		if rep, uerr := unusedFindings(dir, cfg); uerr == nil && rep != nil {
			printUnused(os.Stdout, rep)
		}
	}
	// One-line rollup so the overall verdict is scannable regardless of how many
	// checkers printed above (and lands as a single line in CI logs).
	if !quiet {
		printCheckSummary(dir, map[string]error{
			"secrets":     secErr,
			"destination": remErr,
			"advisories":  advErr,
			"cooldown":    freshErr,
			"integrity":   intErr,
			"licenses":    licErr,
			"provenance":  provErr,
			"maintainers": maintErr,
		})
	}
	// First gate to trip wins the exit code; all of them already printed. Secrets
	// lead — an uploaded credential is the highest-stakes, least-recoverable miss.
	if secErr != nil {
		return secErr
	}
	if remErr != nil {
		return remErr // the secret scan above ran with an imprecise scope
	}
	if advErr != nil {
		return advErr
	}
	if intErr != nil {
		return intErr
	}
	if licErr != nil {
		return licErr
	}
	if provErr != nil {
		return provErr
	}
	if freshErr != nil {
		return freshErr
	}
	return maintErr
}

// parseCheckArgs pulls the flags out of `guard check`'s argv. Split out so the
// --hook= phase wiring is testable without running the whole command.
//
// An unrecognized --hook= value yields "" rather than an error: a future shim
// naming a phase this binary doesn't know must degrade to the plain check, not
// break every commit in the repo.
func parseCheckArgs(args []string) (quiet, all, jsonOut, confirm bool, hook, remote string) {
	for _, a := range args {
		switch {
		case a == "--quiet":
			quiet = true
		case a == "--all":
			all = true // force full-tree freshness check, not just the git diff
		case a == "--json":
			jsonOut = true
		case a == "--confirm":
			// Interactive gate for warn-tier advisories: prompt on a terminal
			// before proceeding, recording acceptances. The git hooks pass this;
			// CI (no terminal) sees warnings print without prompting.
			confirm = true
		case strings.HasPrefix(a, "--hook="):
			switch v := strings.TrimPrefix(a, "--hook="); v {
			case "pre-commit", "pre-push":
				hook = v
			}
		case strings.HasPrefix(a, "--remote="):
			// git hands the pre-push hook the remote NAME as $1. It scopes
			// "what is outgoing" to the destination actually being pushed to.
			// Anything not shaped like a remote name is ignored — it reaches
			// git's argv.
			if v := strings.TrimPrefix(a, "--remote="); remoteNameRe.MatchString(v) {
				remote = v
			}
		}
	}
	return
}

// printCheckSummary prints the single-line verdict for guard check: the
// dependency count and either "no issues" or the list of gates that tripped.
// Skipped entirely when there's no lockfile (the checkers already said so).
func printCheckSummary(dir string, gates map[string]error) {
	pkgs, err := lockfile.Installed(dir)
	if err != nil {
		return // no lockfile / unreadable — the per-checker output already covered it
	}
	var tripped []string
	for name, gerr := range gates {
		if gerr != nil {
			tripped = append(tripped, name)
		}
	}
	sort.Strings(tripped) // deterministic order (map iteration is random)
	if len(tripped) == 0 {
		fmt.Printf("guard: %s %d dependency(s) checked — no issues\n", ui.OK(), len(pkgs))
		return
	}
	fmt.Fprintf(os.Stderr, "guard: %s %d dependency(s) — gating: %s\n", ui.Bad(), len(pkgs), strings.Join(tripped, ", "))
}

// CheckResult is the structured outcome of a `guard check` — the shape emitted
// by --json and returned by the MCP server's check tool.
type CheckResult struct {
	// Advisories are the BLOCKING advisory hits — severity at/above the
	// configured threshold, plus MAL-* and any unknown/unscored hit (fail
	// closed). These flip OK to false.
	Advisories []advisory.Vuln `json:"advisories"`
	// AdvisoryWarnings are hits BELOW the threshold (e.g. moderate/low when
	// threshold is high). Surfaced for visibility but never gate — OK ignores
	// them. On an interactive `guard check --confirm` the human is asked to
	// accept these before the commit/push proceeds.
	AdvisoryWarnings []advisory.Vuln       `json:"advisoryWarnings,omitempty"`
	Cooldown         []freshness.Violation `json:"cooldownViolations"`
	OffRegistry      []string              `json:"offRegistry"`
	Unhashed         []string              `json:"unhashed"`
	// UnhashedWarnings are pip pins without --hash. Unhashed pins are pip's
	// norm, so they warn instead of gating (npm's Unhashed above still gates).
	UnhashedWarnings []string `json:"unhashedWarnings,omitempty"`
	// Conflicting are name@version pairs the lockfile records at two paths with
	// DIFFERENT tarballs or hashes. The lockfile contradicts itself, so no
	// single answer about what will be installed is trustworthy — not waivable.
	Conflicting []string            `json:"conflicting,omitempty"`
	NewDeps     []string            `json:"newDeps"`
	Maintainers []maintainer.Change `json:"maintainerChanges"`
	License     []license.Violation `json:"licenseViolations,omitempty"`
	// Secrets are files matching a secret-paths pattern that are staged or already
	// tracked by git — a HARD block (like a critical advisory). These flip OK.
	Secrets    []secrets.Match      `json:"secrets,omitempty"`
	Provenance []attestation.Result `json:"provenance,omitempty"`
	// Unused is the opt-in (flag: unused) unused-dependency report. Informational:
	// it never feeds OK or Degraded.
	Unused *UnusedReport `json:"unused,omitempty"`
	Waived []string      `json:"waived,omitempty"`
	// Degraded names layers that could NOT run this check (e.g. OSV unreachable,
	// a registry fetch failed). The check stays fail-open — these don't flip OK —
	// but a non-empty Degraded means a green result is INCOMPLETE, not proven
	// clean. Surfacing it is what keeps --json/MCP from hiding an outage.
	Degraded []string `json:"degraded,omitempty"`
	OK       bool     `json:"ok"`
	// provenanceInvalid counts INVALID attestations; unexported because the
	// details already ride in Provenance and only the verdict needs the count.
	provenanceInvalid int
}

// ─── waiver identity + filtering ─────────────────────────────────────────────
//
// These build the stable, version-pinned ID under which a human waives a gating
// finding in .guard-ignores, and filter actively-waived findings out of the
// gates. They are the SINGLE source of truth for waiver IDs, shared by the
// human-prose path (cmdCheck's three checkers) and the structured path
// (gatherCheck / the MCP server), so the two never disagree about what is or
// isn't waived. The kind prefix keeps categories unambiguous; the name@version
// pin means a waiver lapses when the package moves — the new version is judged
// on its own (DESIGN.md §13).

// advisoryWaiverID is "advisory:<name>@<version>:<osv-id>".
func advisoryWaiverID(v advisory.Vuln) string {
	return waivers.AdvisoryID(v.Package, v.Version, v.ID)
}

// cooldownWaiverID is "cooldown:<name>@<version>".
func cooldownWaiverID(v freshness.Violation) string {
	return fmt.Sprintf("cooldown:%s@%s", v.Name, v.Version)
}

// offRegistryWaiverID / unhashedWaiverID take a lockfile key ("name@version").
func offRegistryWaiverID(key string) string { return "off-registry:" + key }

func unhashedWaiverID(key string) string { return "unhashed:" + key }

// licenseWaiverID is "license:<name>@<version>" — version-pinned like the rest,
// so the waiver lapses when the package moves (a new version is re-judged).
func licenseWaiverID(v license.Violation) string {
	return fmt.Sprintf("license:%s@%s", v.Name, v.Version)
}

// secretWaiverID is "secret:<repo-relative-path>" — waives a deliberate match
// (e.g. ".env.example" caught by ".env.*", or a fixture). Keyed on the path, not
// a version: the file either should ship or shouldn't.
func secretWaiverID(path string) string { return "secret:" + path }

// waiverReason renders " — <reason>" for display, or "" when none was given.
func waiverReason(e waivers.Entry) string {
	if e.Reason == "" {
		return ""
	}
	return " — " + e.Reason
}

// waivedActive reports whether id has an in-force (non-expired) waiver.
func waivedActive(wf *waivers.File, id string, now time.Time) bool {
	_, st := wf.Check(id, now)
	return st == waivers.Active
}

// activeAdvisories drops advisory hits an active waiver suppresses, recording
// each suppressed ID in *waived. Expired waivers do NOT suppress (fail closed).
func activeAdvisories(vulns []advisory.Vuln, wf *waivers.File, now time.Time, waived *[]string) []advisory.Vuln {
	var out []advisory.Vuln
	for _, v := range vulns {
		id := advisoryWaiverID(v)
		if waivedActive(wf, id, now) {
			*waived = append(*waived, id)
			continue
		}
		out = append(out, v)
	}
	return out
}

// activeCooldown is activeAdvisories for cooldown violations.
func activeCooldown(viol []freshness.Violation, wf *waivers.File, now time.Time, waived *[]string) []freshness.Violation {
	var out []freshness.Violation
	for _, v := range viol {
		id := cooldownWaiverID(v)
		if waivedActive(wf, id, now) {
			*waived = append(*waived, id)
			continue
		}
		out = append(out, v)
	}
	return out
}

// enrichSeverities populates each hit's Severity from OSV's per-vuln detail
// endpoint (querybatch carries none). Distinct ids are fetched once; a hit OSV
// could not score stays SevUnknown — which BLOCKS under the fail-closed policy,
// so a flaky detail fetch only ever makes the gate stricter.
func enrichSeverities(vulns []advisory.Vuln) []advisory.Vuln {
	if len(vulns) == 0 {
		return vulns
	}
	ids := make([]string, 0, len(vulns))
	for _, v := range vulns {
		ids = append(ids, v.ID)
	}
	sev := advisory.Severities(ids)
	for i := range vulns {
		if s, ok := sev[vulns[i].ID]; ok {
			vulns[i].Severity = s
		} else {
			vulns[i].Severity = advisory.SevUnknown
		}
	}
	return vulns
}

// partitionBySeverity splits enriched hits into blockers (gate the action) and
// warnings (surfaced, never gate) using each hit's Blocks(threshold) verdict.
func partitionBySeverity(vulns []advisory.Vuln, threshold advisory.Severity) (blockers, warnings []advisory.Vuln) {
	for _, v := range vulns {
		if v.Blocks(threshold) {
			blockers = append(blockers, v)
		} else {
			warnings = append(warnings, v)
		}
	}
	return blockers, warnings
}

// finalOK is the ONE place the overall verdict is computed, so every return path
// out of gatherCheck agrees. The early "no lockfile" return used to decide on
// secrets alone, which quietly ignored on-check-error: fail with a non-empty
// Degraded — a repo with no deps could report ok:true after a check that did not
// run.
func finalOK(res CheckResult, cfg config.Config) bool {
	if cfg.OnCheckErrorFail && len(res.Degraded) > 0 {
		return false // a check that could not COMPLETE is not a pass
	}
	return len(res.Advisories) == 0 && len(res.Cooldown) == 0 && len(res.OffRegistry) == 0 &&
		len(res.Unhashed) == 0 && len(res.Conflicting) == 0 && len(res.License) == 0 &&
		len(res.Secrets) == 0 && res.provenanceInvalid == 0
}

// gatherCheck runs every check over the lockfile and returns the structured
// result WITHOUT printing — the single source of truth behind both
// `guard check --json` and the MCP check tool. The human-prose path in
// cmdCheck stays separate (different output contract), but both read the same
// underlying internal packages.
func gatherCheck(dir string, cfg config.Config, all bool) (CheckResult, error) {
	var res CheckResult
	wf, err := waivers.Load(dir)
	if err != nil {
		return res, err
	}
	now := time.Now()
	// Secret-file gate runs FIRST and independent of the lockfile: it inspects
	// git's tracked/staged set, not node_modules, so it must gate even in a repo
	// with no dependencies. A git error means "no upload surface to assert about"
	// — recorded as degraded, never silently treated as a leak.
	if len(cfg.SecretPaths) > 0 {
		if m, serr := secrets.Find(dir, cfg.SecretPaths); serr != nil {
			res.Degraded = append(res.Degraded, "secret-paths check skipped: "+serr.Error())
		} else {
			for _, hit := range m {
				if waivedActive(wf, secretWaiverID(hit.Path), now) {
					res.Waived = append(res.Waived, secretWaiverID(hit.Path))
					continue
				}
				res.Secrets = append(res.Secrets, hit)
			}
		}
	}
	// InstalledAt, not Installed: the skipped-entry count is part of the answer.
	// Installed discards it, so a partially-understood lockfile never reached
	// res.Degraded and --json/MCP reported a clean result over a partial parse.
	pkgs, skipped, err := lockfile.InstalledAt(dir, "")
	if err != nil {
		if os.IsNotExist(err) {
			// No deps to vet, but a tracked secret still gates.
			res.OK = finalOK(res, cfg)
			return res, nil
		}
		return res, err
	}
	if skipped > 0 {
		res.Degraded = append(res.Degraded,
			fmt.Sprintf("lockfile parse: %d unrecognized entr(ies) skipped", skipped))
	}
	// OSV is meaningless for a loopback/mock registry (those versions aren't in
	// OSV's public npm namespace) — same skip the proxy applies. For a real
	// registry, a lookup failure is recorded as DEGRADED rather than swallowed:
	// the advisory layer stays fail-open (an OSV outage must not block every
	// commit), but a green --json/MCP result can no longer hide that it didn't run.
	eco := lockfile.Ecosystem(pkgs)
	reg := cfg.RegistryFor(eco)
	if !isLoopbackHost(hostOf(reg)) {
		if v, err := advisory.Check(pkgs); err != nil {
			res.Degraded = append(res.Degraded, "advisory check skipped: "+err.Error())
		} else {
			active := activeAdvisories(v, wf, now, &res.Waived)
			active = enrichSeverities(active)
			// Split into blocking (>= threshold, or MAL-*/unknown) and warn-only
			// (below threshold). Only blockers flip OK; warnings are surfaced.
			res.Advisories, res.AdvisoryWarnings = partitionBySeverity(active, cfg.AdvisoryThreshold)
		}
	}
	regHost := hostOf(reg)
	for _, p := range pkgs {
		if p.Conflict {
			res.Conflicting = append(res.Conflicting, p.Key())
		}
		if !checkableDep(p) {
			continue
		}
		// Only internal-scope names are exempt from the host check: they are
		// DECLARED to come from a private registry. `allow:` is a cooldown
		// escape hatch and buys nothing here.
		if hasTarballURL(p) && !cfg.Internal(p.Name) {
			if h := hostOf(p.Resolved); h != regHost && !isLoopbackHost(h) {
				if id := offRegistryWaiverID(p.Key()); waivedActive(wf, id, now) {
					res.Waived = append(res.Waived, id)
				} else {
					res.OffRegistry = append(res.OffRegistry, p.Key())
				}
			}
		}
		if p.Integrity == "" {
			if id := unhashedWaiverID(p.Key()); waivedActive(wf, id, now) {
				res.Waived = append(res.Waived, id)
			} else if p.Ecosystem == "pypi" {
				res.UnhashedWarnings = append(res.UnhashedWarnings, p.Key())
			} else {
				res.Unhashed = append(res.Unhashed, p.Key())
			}
		}
	}
	fresh := pkgs
	if !all {
		if prev, ok := headLockfile(dir); ok {
			vetted := map[string]bool{}
			for _, p := range prev {
				vetted[p.Key()] = true
			}
			var add []lockfile.Pkg
			for _, p := range pkgs {
				if !vetted[p.Key()] {
					add = append(add, p)
					res.NewDeps = append(res.NewDeps, p.Key())
				}
			}
			fresh = add
		}
	}
	viol, warns := freshness.Check(reg, fresh, cfg.Cooldown, cfg.Allowed)
	if len(viol) > 0 {
		res.Cooldown = activeCooldown(viol, wf, now, &res.Waived)
	}
	// Per-package fetch failures are fail-open too — but recorded, not dropped.
	res.Degraded = append(res.Degraded, warns...)
	// npm-only layers below (packuments, node_modules, Sigstore) are skipped
	// for pip, not reported as degraded.
	npm := eco != "pypi"
	if npm && cfg.Flagged("new-maintainer") {
		ch, mwarns := maintainer.Check(cfg.Registry, pkgs, cfg.Allowed, nil)
		if len(ch) > 0 {
			res.Maintainers = ch
		}
		// Fail-open per package, but recorded: a green result must not hide
		// that the publisher comparison never ran for some of the tree.
		res.Degraded = append(res.Degraded, mwarns...)
	}
	// License gate (no-op unless a deny/allow list is configured). Reads
	// node_modules; an absent tree is recorded as degraded, not a clean pass.
	if npm && (len(cfg.LicenseDeny) > 0 || len(cfg.LicenseAllow) > 0) {
		if entries, lerr := lockfile.InstalledPaths(dir); lerr == nil {
			lres := license.Check(dir, entries, cfg.LicenseDeny, cfg.LicenseAllow)
			if lres.Degraded {
				res.Degraded = append(res.Degraded, "license check incomplete: node_modules missing for some packages")
			}
			res.License = activeLicense(lres.Violations, wf, now, &res.Waived)
		}
	}
	// Build-provenance gate (flag-gated, opt-in). Only INVALID attestations gate.
	// A DEGRADED result is a check that could not complete, so it joins
	// res.Degraded like every other failed lookup — and therefore obeys
	// on-check-error via the OK computation below, instead of the JSON/MCP path
	// reporting ok:true while the text path gates. One registry fetch per
	// package, so it's off by default.
	invalidProv := 0
	if npm && cfg.Flagged("provenance") {
		apkgs := make([]attestation.Pkg, 0, len(pkgs))
		for _, p := range pkgs {
			apkgs = append(apkgs, attestation.Pkg{Name: p.Name, Version: p.Version, Integrity: p.Integrity})
		}
		client := &http.Client{Timeout: 30 * time.Second}
		res.Provenance = attestation.Check(client, cfg.Registry, apkgs, cfg.Internal, nil)
		degradedProv := 0
		for _, r := range res.Provenance {
			switch r.Status {
			case attestation.StatusInvalid:
				invalidProv++
			case attestation.StatusDegraded:
				degradedProv++
			}
		}
		if degradedProv > 0 {
			res.Degraded = append(res.Degraded, fmt.Sprintf("provenance check incomplete: %d package(s) could not be verified", degradedProv))
		}
	}
	// res.Advisories is blockers-only (warnings live in AdvisoryWarnings and do
	// not gate), so OK keys off it directly.
	res.provenanceInvalid = invalidProv
	// Informational only (opt-in via flag: unused); never feeds finalOK.
	if rep, uerr := unusedFindings(dir, cfg); uerr == nil {
		res.Unused = rep
	}
	res.OK = finalOK(res, cfg)
	return res, nil
}
