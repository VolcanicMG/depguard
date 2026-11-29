package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"depguard/internal/scanner"
	"depguard/internal/ui"
)

// ─── guard scan ──────────────────────────────────────────────────────────────

// cmdScan static-scans a single package directory and prints its report —
// scripts, capability flags, and LLM-injection signals. The JSON form is the
// machine-readable primitive the MCP server and CI consume.
func cmdScan(args []string) error {
	jsonOut := false
	var path string
	for _, a := range args {
		switch {
		case a == "--json":
			jsonOut = true
		case !strings.HasPrefix(a, "-"):
			path = a
		}
	}
	if path == "" {
		return fmt.Errorf("usage: guard scan <package-dir> [--json]")
	}
	rep, err := scanner.ScanDir(path)
	if err != nil {
		return err
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	if len(rep.Scripts) > 0 {
		fmt.Println("install scripts:")
		for phase, cmd := range rep.Scripts {
			fmt.Printf("  %s: %s\n", phase, truncate(cmd, 100))
		}
	}
	if len(rep.Findings) == 0 {
		fmt.Println("guard: no capability/injection findings " + ui.OK())
		return nil
	}
	for _, f := range rep.Findings {
		fmt.Printf("[%s] %s (%s)\n", f.Severity, f.What, f.Where)
	}
	return nil
}
