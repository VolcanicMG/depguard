package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"depguard/internal/approvals"
	"depguard/internal/box"
	"depguard/internal/config"
	"depguard/internal/hooks"
	"depguard/internal/ui"
	"depguard/internal/waivers"
)

// ─── guard status ────────────────────────────────────────────────────────────

// cmdStatus answers "is this repo actually protected, right now?" on one screen:
// policy, the committed files, the trigger hooks, the sandbox runtime, and the
// recorded decisions. It is read-only and OFFLINE (no registry/OSV calls), so it
// is safe and instant to run anytime. Color is decoration — every state is also a
// word, so it reads fine piped or under NO_COLOR.
func cmdStatus(args []string) error {
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	fmt.Printf("%s · %s\n\n", ui.Bold("depguard status"), dir)

	row := func(label, val string) { fmt.Printf("  %-22s %s\n", label, val) }
	have := func(name string) bool {
		_, err := os.Stat(filepath.Join(dir, name))
		return err == nil
	}
	fileState := func(name string) string {
		if !have(name) {
			return ui.Dim("— absent")
		}
		if gitTracked(dir, name) {
			return ui.OK() + " present, tracked"
		}
		return ui.Warn() + " present, NOT committed"
	}

	// Policy
	cfg, cfgErr := config.Load(dir)
	fmt.Println(ui.Bold("policy") + " (.guardrc)")
	switch {
	case cfgErr != nil:
		row("status", ui.Red("✗ invalid: ")+cfgErr.Error())
	case !have(config.FileName):
		row("status", ui.Dim("— using built-in defaults (run 'guard init')"))
	default:
		row("status", ui.OK()+" loaded")
	}
	row("cooldown", fmtCooldown(cfg.Cooldown))
	row("ignore-scripts", fmt.Sprintf("%v", cfg.IgnoreScripts))
	row("allow", listOrNone(cfg.Allow))
	row("on-check-error", boolState(cfg.OnCheckErrorFail, "fail", "warn"))
	row("internal-scopes", listOrNone(cfg.InternalScopes))
	row("fallback", string(cfg.NoContainerFallback))
	row("flags", listOrNone(cfg.Flag))
	row("license-deny", listOrNone(cfg.LicenseDeny))
	row("license-allow", listOrNone(cfg.LicenseAllow))
	row("provenance", boolState(cfg.Flagged("provenance"), "on", "off (add 'provenance' to flag: to enable)"))
	if s := provenanceStatusLine(); s != "" {
		row("trust-root", s)
	}
	if s := unusedStatusLine(dir, cfg); s != "" {
		row("unused", s)
	}

	// Files
	fmt.Println("\n" + ui.Bold("protection files"))
	row(".guardrc", fileState(config.FileName))
	if detectManager(dir) != "pip" {
		row(".npmrc", npmrcState(dir)) // nothing reads .npmrc in a pip repo
	}
	row(".guard-approvals", fileState(approvals.FileName))
	row(".guard-ignores", fileState(waivers.FileName))

	// Triggers
	fmt.Println("\n" + ui.Bold("triggers"))
	st := hooks.Installed(dir)
	row("pre-commit hook", hookRow(st.PreCommit, st.PreCommitCurrent, st.PreCommitUnreachable))
	row("pre-push hook", hookRow(st.PrePush, st.PrePushCurrent, st.PrePushUnreachable))
	rel, relErr := filepath.Rel(dir, st.HookDir)
	if relErr != nil {
		rel = st.HookDir
	}
	row("hook dir", ui.Dim(rel))
	row("CI PR gate", boolState(st.CIWorkflow, "installed", "not installed (guard init --ci)"))
	if st.Husky {
		if st.HuskyInactive {
			row("husky", ui.Warn()+" .husky present but core.hooksPath is unset — git uses .git/hooks, not husky")
		} else {
			row("husky", ui.OK()+" detected (depguard chained onto it)")
		}
	}

	// Sandbox
	fmt.Println("\n" + ui.Bold("sandbox (the box)"))
	if rt := box.Runtime(); rt != "" {
		row("runtime", ui.OK()+" "+rt+ui.Dim("  (obs image builds on first approved script)"))
	} else {
		row("runtime", ui.Warn()+" none — approved builds follow '"+string(cfg.NoContainerFallback)+"'")
	}

	// Decisions
	fmt.Println("\n" + ui.Bold("decisions"))
	row("approvals", approvalSummary(dir))
	row("waivers", waiverSummary(dir))

	// Tools
	fmt.Println("\n" + ui.Bold("tools"))
	row("npm", lookState("npm"))
	row("git", lookState("git"))

	// Verdict — "protected" means policy loads, a hook carries depguard's CURRENT
	// managed shim, AND the guard binary resolves. A stale/foreign hook or a
	// missing binary is only PARTIAL protection, so the verdict says which.
	fmt.Println()
	_, guardErr := exec.LookPath("guard")
	if ok, msg := protectionVerdict(st, guardErr == nil, cfgErr == nil); ok {
		fmt.Println(ui.Green("→ "+msg+" ") + ui.OK())
	} else {
		fmt.Println(ui.Yellow("→ " + msg))
	}
	return nil
}

// hookRow renders a hook trigger row, distinguishing a current managed shim from
// a stale/foreign one that mentions guard but lacks the current marker.
func hookRow(present, current, unreachable bool) string {
	switch {
	case !present:
		return ui.Dim("— not installed (guard init)")
	case unreachable:
		return ui.Warn() + " installed but UNREACHABLE (hook exits before depguard's block)"
	case !current:
		return ui.Warn() + " present, stale shim — run 'guard init' to refresh"
	default:
		return ui.OK() + " installed"
	}
}

// protectionVerdict decides the one-line 'guard status' conclusion from the hook
// state, whether guard is on PATH, and whether policy loaded. Pure (no I/O) so
// the F4 degraded/stale/missing-binary cases are unit-testable without stdout
// capture. Returns (protected, message).
func protectionVerdict(st hooks.InstalledState, guardOnPath, policyOK bool) (bool, string) {
	switch {
	case !policyOK:
		return false, "not fully set up — policy invalid; fix .guardrc"
	case !(st.PreCommit || st.PrePush):
		return false, "not fully set up — run 'guard init'"
	case st.PreCommitUnreachable || st.PrePushUnreachable:
		return false, "degraded — depguard's block is installed but UNREACHABLE: the hook it was chained onto exits first; move the depguard block above that exit"
	case !(st.PreCommitCurrent || st.PrePushCurrent):
		return false, "degraded — a hook exists but is not depguard's current shim; run 'guard init' to refresh"
	case !guardOnPath:
		return false, "degraded — guard is not on PATH, so the hooks can't run; install the guard binary"
	default:
		return true, "this repo is protected"
	}
}

// fmtCooldown renders a duration as "Nd" when it's a whole number of days,
// else the Go duration string — matching how .guardrc is written.
func fmtCooldown(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
	return d.String()
}

// fmtRemaining renders a cooldown ETA in friendly, rounded-UP units so we never
// under-promise when a version clears: hours under a day, whole days otherwise.
func fmtRemaining(d time.Duration) string {
	if d <= 0 {
		return "moments"
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("~%dh", int((d+time.Hour-1)/time.Hour))
	}
	return fmt.Sprintf("~%dd", int((d+24*time.Hour-1)/(24*time.Hour)))
}

// listOrNone joins a list for display, dimmed "(none)" when empty.
func listOrNone(xs []string) string {
	if len(xs) == 0 {
		return ui.Dim("(none)")
	}
	return strings.Join(xs, ", ")
}

// boolState renders an on/off trigger row.
func boolState(on bool, yes, no string) string {
	if on {
		return ui.OK() + " " + yes
	}
	return ui.Dim("— " + no)
}

// npmrcState reports whether .npmrc pins ignore-scripts + save-exact and is
// committed.
func npmrcState(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, ".npmrc"))
	if err != nil {
		return ui.Dim("— absent")
	}
	s := string(b)
	if !strings.Contains(s, "ignore-scripts=true") {
		return ui.Warn() + " present, ignore-scripts NOT set"
	}
	if !strings.Contains(s, "save-exact=true") {
		return ui.Warn() + " ignore-scripts set, save-exact NOT set"
	}
	if gitTracked(dir, ".npmrc") {
		return ui.OK() + " ignore-scripts + save-exact set, tracked"
	}
	return ui.Warn() + " ignore-scripts + save-exact set, NOT committed"
}

// lookState reports whether a binary is on PATH.
func lookState(bin string) string {
	if _, err := exec.LookPath(bin); err == nil {
		return ui.OK() + " found"
	}
	return ui.Warn() + " not on PATH"
}

// gitTracked reports whether name is a committed file in dir's repo. False when
// there's no git, no repo, or the file isn't tracked — all "not committed".
func gitTracked(dir, name string) bool {
	err := exec.Command("git", "-C", dir, "ls-files", "--error-unmatch", name).Run()
	return err == nil
}

// approvalSummary counts recorded script decisions by kind.
func approvalSummary(dir string) string {
	appr, err := approvals.Load(dir)
	if err != nil || len(appr.Packages) == 0 {
		return ui.Dim("(none)")
	}
	var boxed, unc, denied int
	for _, e := range appr.Packages {
		switch e.Decision {
		case approvals.ApprovedBoxed:
			boxed++
		case approvals.ApprovedUncontained:
			unc++
		case approvals.Denied:
			denied++
		}
	}
	return fmt.Sprintf("%d (%d boxed, %d uncontained, %d denied)", len(appr.Packages), boxed, unc, denied)
}

// waiverSummary counts active vs expired waivers, flagging expiries loudly.
func waiverSummary(dir string) string {
	wf, err := waivers.Load(dir)
	if err != nil || len(wf.Ignores) == 0 {
		return ui.Dim("(none)")
	}
	now := time.Now()
	var active, expired int
	for _, id := range wf.IDs() {
		if _, s := wf.Check(id, now); s == waivers.Expired {
			expired++
		} else {
			active++
		}
	}
	out := fmt.Sprintf("%d active", active)
	if expired > 0 {
		out += ", " + ui.Yellow(fmt.Sprintf("%d EXPIRED", expired)) + " " + ui.Warn() + " (guard ignore --list)"
	}
	return out
}
