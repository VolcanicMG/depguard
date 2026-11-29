package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"depguard/internal/advisory"
	"depguard/internal/attestation"
	"depguard/internal/config"
	"depguard/internal/license"
	"depguard/internal/lockfile"
	"depguard/internal/maintainer"
	"depguard/internal/scanner"
	"depguard/internal/secrets"
	"depguard/internal/semver"
	"depguard/internal/ui"
	"depguard/internal/waivers"
)

// checkLockfileIntegrity flags lockfile entries whose tarball resolves OFF the
// configured registry (a poisoned lockfile silently redirecting a fetch to an
// attacker host) or that carry no integrity hash (npm can't verify the
// download). Both are tamper signatures a hand-edited or malicious lockfile
// leaves behind, as is the same name@version recorded twice with DIFFERENT
// tarballs or hashes (Conflict). Only internal-scope names are exempt from the
// host check — they are declared to live on a private registry. `allow:` is a
// cooldown escape hatch and exempts NOTHING here. Gates like the advisory layer.
func checkLockfileIntegrity(snap snapshot, cfg config.Config, wf *waivers.File, quiet bool) error {
	// PER REF, not over the union: an occurrence-level finding belongs to the
	// lockfile it appears in. Unioning first let a clean branch in the same push
	// lend its hash (or its registry host) to a bad occurrence in another.
	views, err := snap.perRef()
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var degraded error
	total, skipped := 0, 0
	for _, v := range views {
		total += len(v.pkgs)
		skipped += v.skipped
	}
	if skipped > 0 {
		degraded = cfg.Degrade("lockfile parse",
			fmt.Errorf("%d unrecognized entr(ies) skipped in the %s", skipped, snap.label))
	}
	// Only label findings by ref when there is more than one to tell apart.
	label := func(v refPkgs, key string) string {
		if len(views) < 2 {
			return key
		}
		return v.label + ": " + key
	}
	now := time.Now()
	var offReg, noHash, conflict []string
	// pip pins without --hash are the norm, so they warn (collapsed) instead of
	// gating; npm's unhashed finding stays a gate.
	pyPinned, pyUnhashed := 0, 0
	// waiveOrKeep routes one integrity finding: an active waiver suppresses it
	// (shown muted), an expired waiver re-gates it loudly, otherwise it gates.
	waiveOrKeep := func(id, display string, into *[]string) {
		e, st := wf.Check(id, now)
		switch st {
		case waivers.Active:
			if !quiet {
				fmt.Fprintf(os.Stderr, "guard: %s integrity waived %s%s\n", ui.Waived(), id, waiverReason(e))
			}
		case waivers.Expired:
			fmt.Fprintf(os.Stderr, "guard: %s integrity waiver EXPIRED (%s) for %s — re-review or renew\n", ui.Warn(), e.Expires, id)
			*into = append(*into, display)
		default:
			*into = append(*into, display)
		}
	}
	for _, v := range views {
		regHost := hostOf(cfg.RegistryFor(lockfile.Ecosystem(v.pkgs)))
		for _, p := range v.pkgs {
			// Not waivable: a self-contradicting lockfile has to be fixed, not
			// accepted — we can't say which of the two records will win.
			if p.Conflict {
				conflict = append(conflict, label(v, p.Key()))
			}
			// A bundled copy has no tarball of its own: its bytes are covered by
			// the parent's hash. Nothing here to verify, so nothing to report.
			if p.Bundled || !checkableDep(p) {
				continue
			}
			// The host comparison needs an actual tarball URL; pnpm normally
			// records none, and those entries are still hash-checked below.
			if hasTarballURL(p) && !cfg.Internal(p.Name) {
				if h := hostOf(p.Resolved); h != regHost && !isLoopbackHost(h) {
					waiveOrKeep(offRegistryWaiverID(p.Key()),
						label(v, fmt.Sprintf("%s — tarball host %q ≠ registry %q", p.Key(), h, regHost)), &offReg)
				}
			}
			if p.Ecosystem == "pypi" {
				pyPinned++
				if p.Integrity == "" && !waivedActive(wf, unhashedWaiverID(p.Key()), now) {
					pyUnhashed++
				}
				continue
			}
			if p.Integrity == "" {
				waiveOrKeep(unhashedWaiverID(p.Key()), label(v, p.Key()), &noHash)
			}
		}
	}
	if pyUnhashed > 0 {
		fmt.Fprintf(os.Stderr, "guard: %s %d of %d pinned requirements carry no --hash — run pip-compile --generate-hashes\n", ui.Warn(), pyUnhashed, pyPinned)
	}
	if len(offReg) == 0 && len(noHash) == 0 && len(conflict) == 0 {
		if !quiet && degraded == nil {
			fmt.Printf("guard: lockfile integrity ok (%d version(s), %s) %s\n", total, snap.label, ui.OK())
		}
		return degraded
	}
	if len(offReg) > 0 {
		fmt.Fprintf(os.Stderr, "guard: %d lockfile entr(ies) resolve OFF the configured registry:\n", len(offReg))
		for _, s := range offReg {
			fmt.Fprintln(os.Stderr, "  ", s)
		}
	}
	if len(noHash) > 0 {
		fmt.Fprintf(os.Stderr, "guard: %d registry entr(ies) carry NO integrity hash:\n", len(noHash))
		for _, s := range noHash {
			fmt.Fprintln(os.Stderr, "  ", s)
		}
	}
	if len(conflict) > 0 {
		fmt.Fprintf(os.Stderr, "guard: %d version(s) appear with conflicting tarball/integrity values:\n", len(conflict))
		for _, s := range conflict {
			fmt.Fprintln(os.Stderr, "  ", s)
		}
		fmt.Fprintln(os.Stderr, "guard: fix the lockfile — `npm install` regenerates consistent entries; review the diff before committing. Not waivable.")
	}
	if len(offReg) > 0 || len(noHash) > 0 {
		fmt.Fprintln(os.Stderr, "guard: a tarball off-registry or without a hash can't be verified — mark private scopes with internal-scopes in .guardrc, or — if reviewed — guard ignore off-registry:<name>@<version> / unhashed:<name>@<version>")
	}
	return fmt.Errorf("lockfile integrity check failed (%d off-registry, %d unhashed, %d conflicting)", len(offReg), len(noHash), len(conflict))
}

// maxPackumentBytes caps bytes read from a registry packument (see
// internal/freshness). var so a test can lower it cheaply.
var maxPackumentBytes int64 = 128 << 20 // 128 MiB

// hasTarballURL reports whether the entry records an http(s) tarball — the only
// shape whose host is comparable against the configured registry.
func hasTarballURL(p lockfile.Pkg) bool {
	return strings.HasPrefix(p.Resolved, "http://") || strings.HasPrefix(p.Resolved, "https://")
}

// checkableDep reports whether the lockfile integrity gates apply to an entry.
// git/file/link deps legitimately carry no registry host and no hash, so they
// are exempt — but a pnpm entry (FromRegistry, usually with no Resolved at all)
// IS a registry dep and must still be hash-checked.
func checkableDep(p lockfile.Pkg) bool { return p.FromRegistry || hasTarballURL(p) }

// hostOf extracts the hostname from a URL, "" on parse failure.
func hostOf(rawurl string) string {
	u, err := url.Parse(rawurl)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// isLoopbackHost reports whether h is a local address (test harnesses, local
// proxies) — never a wire-attack surface.
func isLoopbackHost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// priorCapabilityDiff fetches the highest published version strictly below
// `version` and reports the capabilities `current` adds over it (DESIGN §6).
// Best-effort: any network/parse failure yields no diff rather than blocking
// approval. The caller gates this on flag: new-network / new-fs.
func priorCapabilityDiff(cfg config.Config, name, version string, current scanner.Report) []scanner.Finding {
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(cfg.Registry + "/" + url.PathEscape(name))
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var doc struct {
		Versions map[string]json.RawMessage `json:"versions"`
	}
	// Capped like every other registry read; truncation surfaces as a decode
	// error, which yields no diff (the caller's fail-open path).
	if json.NewDecoder(io.LimitReader(resp.Body, maxPackumentBytes)).Decode(&doc) != nil {
		return nil
	}
	all := make([]string, 0, len(doc.Versions))
	for v := range doc.Versions {
		all = append(all, v)
	}
	prev := priorVersion(version, all)
	if prev == "" {
		return nil
	}
	prevRep, err := scanner.FetchReport(client, cfg.Registry, name, prev)
	if err != nil {
		return nil
	}
	return scanner.DiffNew(prevRep, current)
}

// priorVersion returns the highest version in all that is strictly less than
// current, or "" when there's no predecessor (or current doesn't parse).
func priorVersion(current string, all []string) string {
	cur, ok := semver.Parse(current)
	if !ok {
		return ""
	}
	var best *semver.Version
	for _, v := range all {
		pv, ok := semver.Parse(v)
		if !ok || !semver.Less(pv, cur) {
			continue
		}
		if best == nil || semver.Less(*best, pv) {
			b := pv
			best = &b
		}
	}
	if best == nil {
		return ""
	}
	return best.Raw
}

// checkMaintainers surfaces publisher changes on installed versions — the
// account-takeover signal (DESIGN §6). Opt-in via `flag: new-maintainer`
// because it fetches a packument per package; informational, never gates.
// It returns an error only under on-check-error: fail, when a publisher lookup
// could not complete — the CHANGES themselves are a signal to verify, never a
// gate (a legitimate maintainer handover looks identical to a takeover).
func checkMaintainers(dir string, cfg config.Config, quiet bool) error {
	pkgs, err := lockfile.Installed(dir)
	if err != nil {
		return nil
	}
	changes, warnings := maintainer.Check(cfg.Registry, pkgs, cfg.Allowed, progressPrinter("maintainers", quiet))
	degraded := cfg.Degrade("maintainer check", collapse(warnings))
	if len(changes) == 0 {
		if !quiet {
			fmt.Println("guard: no maintainer/publisher changes on installed versions " + ui.OK())
		}
		return degraded
	}
	fmt.Fprintf(os.Stderr, "guard: %d installed version(s) changed publisher or republished after dormancy (verify — account-takeover signal):\n", len(changes))
	for _, c := range changes {
		switch {
		case c.PrevUser != "" && c.NewUser != "" && c.PrevUser != c.NewUser:
			fmt.Fprintf(os.Stderr, "  %s@%s — published by %q, previous version by %q", c.Name, c.Version, c.NewUser, c.PrevUser)
			if c.GapDays > 0 {
				fmt.Fprintf(os.Stderr, " (after %dd gap)", c.GapDays)
			}
			fmt.Fprintln(os.Stderr)
		default:
			fmt.Fprintf(os.Stderr, "  %s@%s — published after %dd dormancy\n", c.Name, c.Version, c.GapDays)
		}
	}
	return degraded
}

// reportNewDeps surfaces the packages a lockfile change ADDS to the tree
// versus git HEAD — the "new-deps" diff signal (DESIGN.md §10 `flag:`). It is
// purely informational: a heads-up that an update widened your dependency
// surface (the cheapest, highest-signal half of §6's capability diff), never a
// gate. Silent when there's no committed lockfile to diff against.
func reportNewDeps(dir string, quiet bool) {
	prev, ok := headLockfile(dir)
	if !ok {
		return // no HEAD lockfile to diff against — nothing to say
	}
	curr, err := lockfile.Installed(dir)
	if err != nil {
		return
	}
	had := map[string]bool{}
	for _, p := range prev {
		had[p.Key()] = true
	}
	var added []string
	for _, p := range curr {
		if !had[p.Key()] {
			added = append(added, p.Key()) // curr is already key-sorted
		}
	}
	if len(added) == 0 {
		if !quiet {
			fmt.Println("guard: no new dependencies vs HEAD " + ui.OK())
		}
		return
	}
	fmt.Fprintf(os.Stderr, "guard: this change adds %d package(s) to the tree:\n", len(added))
	for _, a := range added {
		fmt.Fprintln(os.Stderr, "   +", a)
	}
}

// activeLicense drops license violations an active waiver suppresses, recording
// each suppressed ID in *waived. Mirrors activeAdvisories/activeCooldown.
func activeLicense(viol []license.Violation, wf *waivers.File, now time.Time, waived *[]string) []license.Violation {
	var out []license.Violation
	for _, v := range viol {
		id := licenseWaiverID(v)
		if waivedActive(wf, id, now) {
			*waived = append(*waived, id)
			continue
		}
		out = append(out, v)
	}
	return out
}

// checkLicenses gates on the .guardrc license policy (deny / allow lists). It's
// a no-op when neither list is set. Reads node_modules for each package's
// declared license; a missing tree DEGRADES the check (warned, never silently
// green) rather than gating. Non-waived violations fail the commit/PR.
func checkLicenses(snap snapshot, cfg config.Config, wf *waivers.File, quiet bool) error {
	dir := snap.dir
	if len(cfg.LicenseDeny) == 0 && len(cfg.LicenseAllow) == 0 {
		return nil // gate disabled
	}
	// The license gate is WORKING-TREE shaped, unavoidably: it reads each
	// package's own package.json out of node_modules, and node_modules only ever
	// reflects the tree. Pairing a staged or pushed lockfile's paths with
	// on-disk files would just report "incomplete" for every entry that differs.
	// So this one gate ignores snap and reads the tree — declared here and in
	// DESIGN §3 rather than silently approximated.
	entries, err := lockfile.InstalledPaths(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // no npm lockfile — nothing to check
		}
		return err
	}
	res := license.Check(dir, entries, cfg.LicenseDeny, cfg.LicenseAllow)
	var degraded error
	if res.Degraded {
		// An absent node_modules means we could not read some declared licenses
		// — same "the check didn't run" shape as an OSV outage, same policy.
		degraded = cfg.Degrade("license check",
			errors.New("node_modules missing for some packages (run an install first)"))
	}
	now := time.Now()
	var active []license.Violation
	for _, v := range res.Violations {
		id := licenseWaiverID(v)
		e, st := wf.Check(id, now)
		switch st {
		case waivers.Active:
			if !quiet {
				fmt.Fprintf(os.Stderr, "guard: %s license waived %s%s\n", ui.Waived(), id, waiverReason(e))
			}
		case waivers.Expired:
			fmt.Fprintf(os.Stderr, "guard: %s license waiver EXPIRED (%s) for %s — re-review or renew\n", ui.Warn(), e.Expires, id)
			active = append(active, v)
		default:
			active = append(active, v)
		}
	}
	if len(active) == 0 {
		if !quiet && len(res.Violations) == 0 && degraded == nil {
			fmt.Printf("guard: license policy OK %s\n", ui.OK())
		}
		return degraded
	}
	fmt.Fprintf(os.Stderr, "guard: %d license violation(s):\n", len(active))
	for _, v := range active {
		fmt.Fprintf(os.Stderr, "  %s@%s — %s (%s)\n", v.Name, v.Version, v.License, v.Reason)
	}
	fmt.Fprintf(os.Stderr, "guard: reviewed and accepting one? → guard ignore license:%s@%s --reason \"...\"\n",
		active[0].Name, active[0].Version)
	return fmt.Errorf("%d license violation(s)", len(active))
}

// checkProvenance verifies npm build-provenance (Sigstore) attestations for the
// installed packages — flag-gated ("provenance") and opt-in, because most
// packages don't publish attestations yet so an unconditional run would be
// noisy and slow (one registry fetch per package). A VERIFIED result reports
// the attested source repo; an INVALID one (attestation present but signature,
// cert chain, or digest binding failed) is a tamper signal that GATES. Absent
// attestations are not reported and never gate. A fetch/parse that couldn't
// complete is reported as DEGRADED (visible, never gating) — distinct from a
// clean "none published" so a transient/hostile failure isn't read as absence.
func checkProvenance(snap snapshot, cfg config.Config, quiet bool) error {
	// Per ref like the integrity gate: an attestation is bound to a specific
	// tarball HASH, so a union that borrowed a hash from another ref would verify
	// the wrong bytes.
	views, err := snap.perRef()
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	seen := map[string]bool{}
	var apkgs []attestation.Pkg
	for _, v := range views {
		for _, p := range v.pkgs {
			// Same identity the attestation binds to; fetch each once.
			k := p.Key() + "|" + p.Integrity
			if seen[k] {
				continue
			}
			seen[k] = true
			apkgs = append(apkgs, attestation.Pkg{Name: p.Name, Version: p.Version, Integrity: p.Integrity})
		}
	}
	client := &http.Client{Timeout: 30 * time.Second}
	verified, invalid, degraded := reportProvenance(attestation.Check(client, cfg.Registry, apkgs, cfg.Internal, progressPrinter("provenance", quiet)), quiet, os.Stdout, os.Stderr)
	if !quiet && verified > 0 {
		fmt.Printf("guard: %d package(s) with verified build provenance %s\n", verified, ui.OK())
	}
	if invalid > 0 {
		return fmt.Errorf("%d package(s) with INVALID provenance attestation", invalid)
	}
	if degraded > 0 {
		return cfg.Degrade("provenance check", fmt.Errorf("%d package(s) could not be verified", degraded))
	}
	return nil
}

// reportProvenance prints one line per attestation result and counts the
// verdicts that matter to the gate. UNLOGGED (signature verified, no
// transparency-log evidence) is shown as a warning but never counted: it
// neither gates nor degrades, and must never read as VERIFIED.
func reportProvenance(results []attestation.Result, quiet bool, out, errw io.Writer) (verified, invalid, degraded int) {
	for _, r := range results {
		switch r.Status {
		case attestation.StatusVerified:
			verified++
			if !quiet {
				fmt.Fprintf(out, "guard: %s provenance %s@%s ← %s\n", ui.OK(), r.Name, r.Version, r.Source)
			}
		case attestation.StatusUnlogged:
			if !quiet {
				fmt.Fprintf(errw, "guard: %s provenance unlogged for %s@%s — %s\n", ui.Warn(), r.Name, r.Version, printable(r.Note))
			}
		case attestation.StatusInvalid:
			invalid++
			fmt.Fprintf(errw, "guard: %s provenance INVALID for %s@%s — %s\n", ui.Bad(), r.Name, r.Version, r.Reason)
		case attestation.StatusDegraded:
			degraded++
			if !quiet {
				// Fail-open: a fetch/parse that couldn't complete is NOT a tamper
				// signal and never gates — but say so, don't read it as "none".
				fmt.Fprintf(errw, "guard: %s provenance check degraded for %s@%s — %s\n", ui.Warn(), r.Name, r.Version, r.Reason)
			}
		}
	}
	return verified, invalid, degraded
}

// checkAdvisories queries OSV for every installed version and fails when any
// advisory hits — the "installed last month, reported yesterday" recovery layer.
func checkAdvisories(snap snapshot, cfg config.Config, quiet, confirm bool, wf *waivers.File) error {
	dir := snap.dir
	threshold := cfg.AdvisoryThreshold
	pkgs, degraded, err := gatePkgs(snap, cfg)
	if err != nil {
		if os.IsNotExist(err) {
			if !quiet {
				fmt.Printf("guard: no lockfile in the %s — nothing to check\n", snap.label)
			}
			return nil
		}
		return err
	}
	_ = degraded // reported once, by the integrity gate
	vulns, err := advisory.Check(pkgs)
	if err != nil {
		// Advisory feed unreachable: report, don't block work on a network blip
		// (the cooldown + script layers still stand) — unless on-check-error is
		// 'fail', where an unproven tree stops the commit instead.
		return cfg.Degrade("advisory check", err)
	}
	// Partition into still-gating hits and the ones a human has reviewed and
	// waived in .guard-ignores. Waived hits are shown (muted) but never gate;
	// a lapsed waiver re-gates and is called out loudly.
	now := time.Now()
	var active []advisory.Vuln
	for _, v := range vulns {
		id := advisoryWaiverID(v)
		e, st := wf.Check(id, now)
		switch st {
		case waivers.Active:
			if !quiet {
				fmt.Fprintf(os.Stderr, "guard: %s advisory waived %s%s\n", ui.Waived(), id, waiverReason(e))
			}
		case waivers.Expired:
			fmt.Fprintf(os.Stderr, "guard: %s advisory waiver EXPIRED (%s) for %s — re-review or renew\n", ui.Warn(), e.Expires, id)
			active = append(active, v)
		default:
			active = append(active, v)
		}
	}
	if len(active) == 0 {
		if !quiet {
			fmt.Printf("guard: %d installed package(s), no advisory hits %s\n", len(pkgs), ui.OK())
		}
		return nil
	}
	// Score the live hits and split: at/above the threshold (plus MAL-* and any
	// unknown/unscored hit) BLOCKS; below the threshold WARNS (DESIGN.md §5).
	active = enrichSeverities(active)
	blockers, warns := partitionBySeverity(active, threshold)

	// Warnings are always shown and never gate on their own.
	if len(warns) > 0 {
		fmt.Fprintf(os.Stderr, "guard: %s %d advisory warning(s) below the %s threshold (not blocking):\n", ui.Warn(), len(warns), threshold)
		for _, v := range warns {
			fmt.Fprintf(os.Stderr, "  [%s] %s@%s — %s: %s\n", v.Severity, v.Package, v.Version, v.ID, truncate(v.Summary, 100))
		}
	}

	// Blockers gate unconditionally — the confirm flow does NOT apply to them.
	// (Accept a specific blocker deliberately with 'guard ignore'.)
	if len(blockers) > 0 {
		fmt.Fprintf(os.Stderr, "guard: %s %d blocking advisory hit(s) on installed packages:\n", ui.Bad(), len(blockers))
		for _, v := range blockers {
			fmt.Fprintf(os.Stderr, "  [%s] %s@%s — %s: %s\n", v.Severity, v.Package, v.Version, v.ID, truncate(v.Summary, 100))
		}
		fmt.Fprintf(os.Stderr, "guard: reviewed and accepting one? → guard ignore advisory:%s@%s:%s --reason \"...\"\n",
			blockers[0].Package, blockers[0].Version, blockers[0].ID)
		return fmt.Errorf("%d vulnerable package(s) installed", len(blockers))
	}

	// Only warnings remain. Without --confirm (a direct 'guard check' or CI),
	// they were printed above and don't gate — proceed.
	if !confirm || len(warns) == 0 {
		return nil
	}
	// Interactive --confirm: ask before proceeding, and record acceptances so
	// the human can later see what was waved through and when.
	accepted, interactive, err := confirmThroughWarnings(dir, warns, wf)
	if err != nil {
		return err
	}
	if !interactive {
		// No terminal to ask at (CI, a piped hook): warnings print, action proceeds.
		return nil
	}
	if !accepted {
		return fmt.Errorf("commit/push aborted — %d advisory warning(s) not accepted", len(warns))
	}
	return nil
}

// checkSecrets is the commit/push gate for credential files (DESIGN.md §11). It
// hard-blocks — like a critical advisory, with no interactive bypass — when a
// file matching a secret-paths pattern is staged or already tracked by git, so a
// secret can't be uploaded. A git error (not a repo, git missing) is fail-open
// and logged: there's no upload surface to assert about. A deliberate match is
// waived per-path with 'guard ignore secret:<path>'.
func checkSecrets(dir string, cfg config.Config, wf *waivers.File, quiet bool, refs []pushRef, remote string) error {
	if len(cfg.SecretPaths) == 0 {
		return nil
	}
	matches, err := secrets.Find(dir, cfg.SecretPaths)
	if err != nil {
		// Fail-open + loud by default, consistent with the advisory/freshness
		// network paths: a missing git binary or non-repo must not wedge every
		// check. Gates under on-check-error: fail.
		return cfg.Degrade("secret-paths check", err)
	}
	// At pre-push the tree is not the upload surface: a secret committed and
	// then deleted is absent from ls-files but still rides the outgoing history.
	// Merge those hits in, keeping the history flag so the remediation advice
	// can say "rewrite + rotate", not "git rm --cached".
	var histErr error
	if len(refs) > 0 {
		hist, herr := secrets.FindOutgoing(dir, cfg.SecretPaths, outgoingRevArgs(refs, remote))
		// A range we could not read is "I did not look", not "nothing there" —
		// a shallow clone fails every range. Report it (and gate under
		// on-check-error: fail) while still using whatever we did find.
		histErr = cfg.Degrade("outgoing-history secret scan", herr)
		have := map[string]bool{}
		for _, m := range matches {
			have[m.Path] = true
		}
		for _, m := range hist {
			if !have[m.Path] {
				matches = append(matches, m)
			}
		}
	}
	now := time.Now()
	var active []secrets.Match
	for _, m := range matches {
		id := secretWaiverID(m.Path)
		e, st := wf.Check(id, now)
		switch st {
		case waivers.Active:
			if !quiet {
				fmt.Fprintf(os.Stderr, "guard: %s secret-path waived %s%s\n", ui.Waived(), id, waiverReason(e))
			}
		case waivers.Expired:
			fmt.Fprintf(os.Stderr, "guard: %s secret-path waiver EXPIRED (%s) for %s — re-review or renew\n", ui.Warn(), e.Expires, id)
			active = append(active, m)
		default:
			active = append(active, m)
		}
	}
	if len(active) == 0 {
		if !quiet && histErr == nil {
			fmt.Printf("guard: no secret files staged or tracked %s\n", ui.OK())
		}
		return histErr
	}
	fmt.Fprintf(os.Stderr, "guard: %s %d secret file(s) would be committed/pushed:\n", ui.Bad(), len(active))
	inHistory := false
	for _, m := range active {
		where := ""
		if m.History {
			where, inHistory = "  [committed in outgoing history]", true
		}
		fmt.Fprintf(os.Stderr, "  %s  (matched secret-paths %q)%s\n", m.Path, m.Pattern, where)
	}
	fmt.Fprintln(os.Stderr, "guard: untrack it first — git rm --cached <file> (and add it to .gitignore).")
	if inHistory {
		fmt.Fprintln(os.Stderr, "guard: a file marked [committed in outgoing history] is ALREADY in a commit you are pushing —")
		fmt.Fprintln(os.Stderr, "guard: deleting it now does not take it back. Rewrite the history (git rebase -i / filter-repo) AND rotate the credential.")
	}
	fmt.Fprintf(os.Stderr, "guard: a deliberate file? → guard ignore secret:%s --reason \"...\"\n", active[0].Path)
	return fmt.Errorf("%d secret file(s) staged or tracked", len(active))
}
