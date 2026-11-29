package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"depguard/internal/config"
	"depguard/internal/ui"
	"depguard/internal/unused"
)

// ─── guard unused ────────────────────────────────────────────────────────────

// UnusedReport is `guard unused`'s result: declared dependencies nothing imports.
type UnusedReport struct {
	unused.Report
}

// cmdUnused runs `guard unused [--json] [dir]`. Report-only: it exits 0 whatever
// it finds (an unused dep is hygiene, not a supply-chain verdict).
func cmdUnused(args []string) error {
	jsonOut, dir := false, ""
	for _, a := range args {
		switch {
		case a == "--json":
			jsonOut = true
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("usage: guard unused [--json] [dir]")
		case dir == "":
			dir = a
		default:
			return fmt.Errorf("usage: guard unused [--json] [dir] (one dir)")
		}
	}
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return err
		}
		dir = wd
	}
	rep, err := analyzeUnused(dir)
	if err != nil {
		return err
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	printUnused(os.Stdout, rep)
	return nil
}

func analyzeUnused(dir string) (*UnusedReport, error) {
	r, err := unused.Analyze(dir)
	if errors.Is(err, unused.ErrNoPackageJSON) {
		return nil, fmt.Errorf("guard unused needs a package.json in %s", dir)
	}
	if err != nil {
		return nil, err
	}
	return &UnusedReport{*r}, nil
}

// mcpUnusedMaxBytes bounds find_unused_dependencies output (a hostile
// package.json can declare any number of deps with any length of name).
const mcpUnusedMaxBytes = 256 << 10

// unusedForMCP is the find_unused_dependencies body: an absolute, real (not
// symlinked) directory in, a report trimmed to fit mcpUnusedMaxBytes out.
func unusedForMCP(dir string) (*UnusedReport, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("dir must be an absolute path")
	}
	if fi, err := os.Lstat(dir); err != nil {
		return nil, fmt.Errorf("dir does not exist or is unreadable")
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("dir is not a directory")
	}
	rep, err := analyzeUnused(dir)
	if err != nil {
		return nil, err
	}
	keepUsed, keepUnused := 200, len(rep.Unused)
	for {
		out := *rep
		out.Used = rep.Used[:min(keepUsed, len(rep.Used))]
		out.Unused = rep.Unused[:min(keepUnused, len(rep.Unused))]
		out.UsedTruncated = len(rep.Used) - len(out.Used)
		out.UnusedTruncated = len(rep.Unused) - len(out.Unused)
		// Measure what actually goes on the wire: the banner-wrapped tool result,
		// JSON-encoded again (escaping makes it ~1.3x the report JSON).
		if mcpUnusedWireSize(&out) <= mcpUnusedMaxBytes || (len(out.Used) == 0 && len(out.Unused) == 0) {
			return &out, nil
		}
		keepUsed, keepUnused = len(out.Used)/2, len(out.Unused)/2
	}
}

// mcpUnusedWireSize is the encoded size of the tool result for rep, plus
// headroom for the JSON-RPC envelope around it.
func mcpUnusedWireSize(rep *UnusedReport) int {
	b, _ := json.Marshal(toolText(rep))
	return len(b) + 128
}

// hasPackageJSON: the unused signal only applies to npm-family projects.
func hasPackageJSON(dir string) bool {
	fi, err := os.Lstat(filepath.Join(dir, "package.json"))
	return err == nil && fi.Mode().IsRegular()
}

// unusedFindings returns the report for `guard check` / MCP, or nil when the
// `unused` flag is off. It must never change the check's verdict.
func unusedFindings(dir string, cfg config.Config) (*UnusedReport, error) {
	if !cfg.Flagged("unused") || !hasPackageJSON(dir) {
		return nil, nil
	}
	return analyzeUnused(dir)
}

// printUnused writes the human-readable report for `guard check`. Names and
// paths come from the repo (attacker-controllable), so they go through printable.
func printUnused(w io.Writer, rep *UnusedReport) {
	if rep == nil {
		return
	}
	s := rep.Skipped
	if len(rep.Unused) == 0 {
		fmt.Fprintf(w, "%s unused: none (%d declared, %d file(s) scanned)\n", ui.OK(), rep.Declared, rep.FilesScanned)
	} else {
		fmt.Fprintf(w, "%s unused: %d of %d declared dep(s) look unused (%d file(s) scanned; report only)\n",
			ui.Warn(), len(rep.Unused), rep.Declared, rep.FilesScanned)
		for _, f := range rep.Unused {
			fmt.Fprintf(w, "  %s %s %s — %s\n", ui.Dim("•"), printable(f.Name), ui.Dim("("+f.Kind+")"), printable(f.Reason))
		}
	}
	if n := s.TooLarge + s.Symlinks + s.NotRegular + s.Unreadable; n > 0 || s.Truncated {
		note := fmt.Sprintf("skipped %d file(s): %d too large, %d symlink(s), %d special, %d unreadable",
			n, s.TooLarge, s.Symlinks, s.NotRegular, s.Unreadable)
		if s.Truncated {
			note += "; walk cap hit, results partial"
		}
		fmt.Fprintf(w, "  %s\n", ui.Dim(note))
	}
}

// unusedStatusLine is the `guard status` row; "" hides the row.
func unusedStatusLine(dir string, cfg config.Config) string {
	if !hasPackageJSON(dir) {
		return ""
	}
	return boolState(cfg.Flagged("unused"), "on (guard check lists unused deps; never gates)", "off (add 'unused' to flag: to enable)")
}
