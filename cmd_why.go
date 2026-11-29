package main

import (
	"fmt"
	"os"
	"strings"

	"depguard/internal/lockfile"
	"depguard/internal/ui"
)

// ─── guard why ───────────────────────────────────────────────────────────────

// cmdWhy explains why a package is present: it prints the dependency path(s)
// from a direct dependency down to the named package — the first question when
// `guard check` flags a transitive dep you don't recognize ("which of MY deps
// dragged this in?"). The graph is name-level (versions are reported in the
// header but not used for routing). It reads the lockfile of the manager
// detectManager picks: package-lock.json, pnpm-lock.yaml (v6/v9; v5 is refused
// explicitly) or yarn.lock (classic and berry).
//
// Accepts a bare name or "name@version" (the version is ignored for routing).
// Without --all it caps output at whyMaxPaths to keep deep graphs readable.
func cmdWhy(args []string) error {
	const whyMaxPaths = 20
	target, maxPaths := "", whyMaxPaths
	for _, a := range args {
		switch {
		case a == "--all":
			maxPaths = 0 // uncapped
		case strings.HasPrefix(a, "-"):
			// ignore unknown flags — keep the surface forgiving
		case target == "":
			target = a
		}
	}
	if target == "" {
		return fmt.Errorf("usage: guard why <package> [--all]")
	}
	if at := strings.LastIndex(target, "@"); at > 0 { // tolerate name@version
		target = target[:at]
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	if err := lockfile.Ambiguous(dir); err != nil {
		return err
	}
	mgr := detectManager(dir)
	if mgr == "pip" {
		fmt.Fprintln(os.Stderr, "guard why: not supported for requirements.txt (it records no dependency graph)")
		os.Exit(2)
	}
	g, err := lockfile.BuildGraph(dir, mgr)
	if os.IsNotExist(err) {
		return fmt.Errorf("guard why needs a lockfile (package-lock.json, pnpm-lock.yaml or yarn.lock) — run guard install first")
	}
	if err != nil {
		return err
	}

	versions := g.SortedVersions(target)
	if len(versions) == 0 && !g.Roots[target] {
		fmt.Printf("%s %s is not in the lockfile (not installed)\n", ui.Warn(), printable(target))
		return nil
	}
	if len(versions) > 0 {
		fmt.Printf("%s %s @ %s\n", ui.OK(), printable(target), printable(strings.Join(versions, ", ")))
	} else {
		fmt.Printf("%s %s\n", ui.OK(), printable(target))
	}
	if g.Roots[target] {
		fmt.Printf("  %s direct dependency of this project\n", ui.Dim("•"))
	}

	// Only multi-hop paths are interesting; the root-only path restates the
	// "direct dependency" line above.
	var shown [][]string
	all, truncated := g.Paths(target, maxPaths)
	for _, p := range all {
		if len(p) > 1 {
			shown = append(shown, p)
		}
	}
	partial := func() {
		if truncated {
			fmt.Printf("  %s\n", ui.Dim("(search limit hit — partial results; the graph is unusually dense)"))
		}
	}
	if len(shown) == 0 {
		if !g.Roots[target] && !truncated {
			fmt.Printf("  %s present but not reachable from any direct dependency (orphaned lockfile entry)\n", ui.Dim("•"))
		}
		partial()
		return nil
	}
	fmt.Printf("  pulled in by:\n")
	for _, p := range shown {
		fmt.Println("    " + printable(strings.Join(p, " › ")))
	}
	if maxPaths > 0 && len(shown) >= maxPaths {
		fmt.Printf("  %s\n", ui.Dim(fmt.Sprintf("(showing first %d paths — run with --all for every path)", maxPaths)))
	}
	partial()
	return nil
}
