package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"depguard/internal/approvals"
	"depguard/internal/config"
	"depguard/internal/lockfile"
	"depguard/internal/pyver"
	"depguard/internal/waivers"
)

// cmdApprove records a script decision outside the install flow — how CI
// skips get resolved and how teammates pre-approve for non-interactive runs.
func cmdApprove(args []string) error {
	var key string
	decision := approvals.ApprovedBoxed
	for _, a := range args {
		switch a {
		case "--uncontained":
			decision = approvals.ApprovedUncontained
		case "--deny":
			decision = approvals.Denied
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("unknown flag %s", a)
			}
			key = a
		}
	}
	if key == "" || !strings.Contains(key[1:], "@") {
		return fmt.Errorf("usage: guard approve <name@version> [--uncontained|--deny]")
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	cfg, err := config.Load(dir)
	if err != nil {
		return err
	}
	if decision == approvals.ApprovedUncontained && !uncontainedAllowed(cfg) {
		return fmt.Errorf("no-container-fallback is 'fail' in %s — refusing to record an uncontained approval (it would never run anyway)", config.FileName)
	}
	if detectManager(dir) == "pip" {
		// pip keys are PEP 503 names, as the sdist loop records them.
		at := strings.LastIndex(key, "@")
		key = pyver.NormalizeName(key[:at]) + key[at:]
	}
	appr, err := approvals.Load(dir)
	if err != nil {
		return err
	}
	// Bind the decision to the tarball currently in the lockfile, so it lapses
	// if the bytes behind this name@version ever change.
	appr.Set(key, decision, "recorded via guard approve", lockedIntegrity(dir, key))
	if err := appr.Save(dir); err != nil {
		return err
	}
	fmt.Printf("guard: %s → %s (saved to %s — commit it so the decision travels)\n",
		key, decision, approvals.FileName)
	return nil
}

// lockedIntegrity returns the integrity hash the lockfile records for a
// "name@version" key, or "" when the package isn't in this project's lockfile
// (approving ahead of an install stays possible — the entry just isn't bound).
func lockedIntegrity(dir, key string) string {
	entries, err := lockfile.InstalledPaths(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.Name+"@"+e.Version == key {
			return e.Integrity
		}
	}
	return ""
}

// ─── guard ignore ────────────────────────────────────────────────────────────

// cmdIgnore manages .guard-ignores — the per-issue waivers that stop a REVIEWED
// finding from gating commit/push/PR/CI (DESIGN.md §13). It is deliberately
// low-friction (one ID waives one finding — copy the `guard ignore …` line
// `guard check` prints for the finding you accept) but purposeful: the ID is
// pinned to an exact name@version + kind, and a --reason / --expires are
// encouraged so the waiver is auditable and self-retiring.
//
//	guard ignore <issue-id> [--reason "..."] [--expires 30d|YYYY-MM-DD]
//	guard ignore --list
//	guard ignore --remove <issue-id>
func cmdIgnore(args []string) error {
	var id, reason, expires string
	list, remove := false, false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "--list":
			list = true
		case "--remove", "--rm":
			remove = true
		case "--reason":
			if i+1 >= len(args) {
				return fmt.Errorf("--reason needs a value")
			}
			i++
			reason = args[i]
		case "--expires", "--expire":
			if i+1 >= len(args) {
				return fmt.Errorf("--expires needs a value (e.g. 30d or 2026-07-01)")
			}
			i++
			expires = args[i]
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("unknown flag %s", a)
			}
			id = a
		}
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	wf, err := waivers.Load(dir)
	if err != nil {
		return err
	}

	if list {
		ids := wf.IDs()
		if len(ids) == 0 {
			fmt.Println("guard: no waivers recorded (.guard-ignores is empty)")
			return nil
		}
		now := time.Now()
		fmt.Printf("guard: %d waiver(s) in %s:\n", len(ids), waivers.FileName)
		for _, w := range ids {
			e, st := wf.Check(w, now)
			tag := "active"
			if st == waivers.Expired {
				tag = "EXPIRED"
			}
			exp := "never"
			if e.Expires != "" {
				exp = e.Expires
			}
			fmt.Printf("  [%s] %s  (expires: %s)%s\n", tag, w, exp, waiverReason(e))
		}
		return nil
	}

	if id == "" {
		return fmt.Errorf("usage: guard ignore <issue-id> [--reason \"...\"] [--expires 30d|YYYY-MM-DD]\n" +
			"       guard ignore --list\n" +
			"       guard ignore --remove <issue-id>")
	}
	if !validWaiverID(id) {
		return fmt.Errorf("unrecognized issue id %q — expected one of: "+
			"advisory:<name>@<version>:<osv-id>, cooldown:<name>@<version>, "+
			"off-registry:<name>@<version>, unhashed:<name>@<version>, "+
			"license:<name>@<version>, secret:<path>", id)
	}

	if remove {
		if !wf.Remove(id) {
			return fmt.Errorf("no waiver for %q", id)
		}
		if err := wf.Save(dir); err != nil {
			return err
		}
		fmt.Printf("guard: removed waiver %s (commit %s)\n", id, waivers.FileName)
		return nil
	}

	if err := wf.Set(id, reason, expires); err != nil {
		return err
	}
	if err := wf.Save(dir); err != nil {
		return err
	}
	note := ""
	if reason == "" {
		note = " — no reason given; add --reason so the next reviewer knows why"
	}
	fmt.Printf("guard: waived %s (saved to %s — commit it so the waiver travels)%s\n", id, waivers.FileName, note)
	return nil
}

// validWaiverID checks the kind prefix so a typo'd id (which would silently
// never match any finding) is rejected at write time rather than rotting in the
// file. It validates the SHAPE, not that a matching finding currently exists —
// you may pre-empt a finding you expect.
func validWaiverID(id string) bool {
	for _, prefix := range []string{"advisory:", "cooldown:", "off-registry:", "unhashed:", "license:", "secret:"} {
		if strings.HasPrefix(id, prefix) && len(id) > len(prefix) {
			return true
		}
	}
	return false
}

// ─── guard allow ─────────────────────────────────────────────────────────────

// cmdAllow adds a name/scope to .guardrc's allow list — the command form of the
// cooldown-bypass escape hatch (and the clear for a typosquat name block), so a
// human doesn't hand-edit YAML. Symmetric with guard ignore: edits a committed
// file, dedups, tells you to commit.
func cmdAllow(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: guard allow <pattern>...  (e.g. @yourco/*)")
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	for _, pat := range args {
		added, err := config.AddAllow(dir, pat)
		if err != nil {
			return err
		}
		if added {
			fmt.Printf("guard: allow += %s  (saved to %s — commit it)\n", pat, config.FileName)
		} else {
			fmt.Printf("guard: %s is already allowed\n", pat)
		}
	}
	return nil
}

// cmdSecretAdd APPENDS one or more patterns to the secret-paths gate without
// restating the existing list — the convenience counterpart to `guard config set
// secret-paths …` (which replaces it). Mirrors cmdAllow.
func cmdSecretAdd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: guard secret-add <pattern>...  (e.g. .env \"secrets/\" \"*.pem\")")
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	for _, pat := range args {
		added, err := config.AddSecretPath(dir, pat)
		if err != nil {
			return err
		}
		if added {
			fmt.Printf("guard: secret-paths += %s  (saved to %s — commit it)\n", pat, config.FileName)
		} else {
			fmt.Printf("guard: %s is already a secret-path\n", pat)
		}
	}
	return nil
}
