package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Stubs committed by the teamup lead; the `provenance` role fills in the two
// functions below. Signatures are frozen by docs/teamup/depguard-trio.md.

// provenanceStatusLine is the `guard status` trust-root row (embedded root
// version / age); "" hides the row.
func provenanceStatusLine() string { return "" }

// provenanceCleanPaths lists provenance cache paths `guard clean` may remove.
func provenanceCleanPaths() []string { return nil }

// cleanProvenanceCache removes provenanceCleanPaths, refusing anything outside
// the user cache dir's depguard folder so a bad path can never delete elsewhere.
func cleanProvenanceCache() {
	base, err := os.UserCacheDir()
	if err != nil {
		return
	}
	root := filepath.Join(base, "depguard") + string(filepath.Separator)
	for _, p := range provenanceCleanPaths() {
		abs, err := filepath.Abs(p)
		if err != nil || !strings.HasPrefix(abs+string(filepath.Separator), root) || abs+string(filepath.Separator) == root {
			fmt.Fprintln(os.Stderr, "guard: refusing to clean", p)
			continue
		}
		if err := os.RemoveAll(abs); err == nil {
			fmt.Println("  removed", abs)
		}
	}
}
