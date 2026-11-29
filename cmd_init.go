package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"depguard/internal/box"
	"depguard/internal/config"
	"depguard/internal/hooks"
	"depguard/internal/ui"
)

// ─── guard init ──────────────────────────────────────────────────────────────

// cmdInit drops the per-repo state: policy file + trigger shims (DESIGN.md §3, §10).
func cmdInit(args []string) error {
	ci, prebuildBox := false, false
	for _, a := range args {
		switch a {
		case "--ci":
			ci = true
		case "--prebuild-box":
			prebuildBox = true
		}
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}

	var wrote []string
	if err := config.WriteDefault(dir); err == nil {
		wrote = append(wrote, config.FileName)
	} else {
		fmt.Fprintln(os.Stderr, "guard:", err, "— keeping it")
	}
	// A pip project gets the hooks + policy but no .npmrc (nothing reads it).
	pip := detectManager(dir) == "pip"
	hookFiles, hookWarnings, err := hooks.Install(dir, ci, !pip)
	if err != nil {
		return err
	}
	wrote = append(wrote, hookFiles...)
	for _, w := range hookWarnings {
		fmt.Fprintf(os.Stderr, "guard: %s %s\n", ui.Warn(), w)
	}

	fmt.Println("depguard initialized:")
	for _, f := range wrote {
		fmt.Println("  +", f)
	}
	// Nudge committing only the repo-tracked policy files that actually landed —
	// the .git/hooks shims live inside .git (never committed), and the `wrote`
	// labels are display strings, not bare paths, so check the disk by name.
	var commit []string
	for _, f := range []string{config.FileName, ".npmrc", ".github/workflows/depguard.yml"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			commit = append(commit, f)
		}
	}
	if len(commit) > 0 {
		fmt.Println("\nCommit the policy so it travels with the repo + CI:")
		fmt.Printf("  git add %s && git commit -m \"chore: add depguard policy\"\n", strings.Join(commit, " "))
	}
	// --prebuild-box: build the sandbox image now so the first boxed run is
	// instant. Best-effort and OPT-IN — default init stays offline and never
	// needs docker (most repos have no script-bearing deps anyway).
	if prebuildBox {
		if rt := box.Runtime(); rt != "" {
			fmt.Println("\nguard: prebuilding the sandbox image (--prebuild-box)...")
			if _, traced := box.EnsureObsImage(rt); !traced {
				fmt.Fprintln(os.Stderr, "guard: ⚠ sandbox prebuild failed — it will build lazily on the first boxed run")
			}
		} else {
			fmt.Fprintln(os.Stderr, "guard: ⚠ --prebuild-box: no container runtime found; skipping")
		}
	}

	fmt.Println("\nNext steps:")
	if pip {
		fmt.Println("  1. use 'guard install <pkg>' / 'guard ci' instead of pip install (wheels only; pin in requirements.txt via pip-compile --generate-hashes)")
	} else {
		fmt.Println("  1. use 'guard install <pkg>' instead of 'npm install <pkg>'")
	}
	fmt.Println("  2. your commits & pushes now run 'guard check' automatically (the hooks above)")
	fmt.Println("  3. check protection anytime with 'guard status'")
	tip := "Optional: enable build-provenance + license gates in .guardrc (see the comments there)."
	if !ci {
		tip = "Optional: 'guard init --ci' adds a PR gate; provenance + license gates live in .guardrc."
	}
	fmt.Println(ui.Dim("  " + tip))
	return nil
}

// ─── guard install ───────────────────────────────────────────────────────────

// detectManager picks the package manager for an install from the lockfile
// present in dir: pnpm-lock.yaml -> pnpm, yarn.lock -> yarn, requirements.txt
// with no node lockfile -> pip, else npm (also the default in a fresh repo with
// no lockfile yet). Lockfile presence is each manager's own "this is a <mgr>
// project" signal, so we reuse it.
func detectManager(dir string) string {
	has := func(name string) bool {
		_, err := os.Stat(filepath.Join(dir, name))
		return err == nil
	}
	switch {
	case has("pnpm-lock.yaml"):
		return "pnpm"
	case has("yarn.lock"):
		return "yarn"
	case !has("package-lock.json") && !has("npm-shrinkwrap.json") && has("requirements.txt"):
		return "pip" // npm-shrinkwrap.json is an npm lockfile too (H-1)
	}
	return "npm"
}
