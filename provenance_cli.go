package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"depguard/internal/sigstore"
)

// Stubs committed by the teamup lead; the `provenance` role fills in the two
// functions below. Signatures are frozen by docs/teamup/depguard-trio.md.

// statusNow is the clock for the trust-root age; a var so tests can pin it.
var statusNow = time.Now

// provenanceStatusLine is the `guard status` trust-root row (embedded root
// version / age); "" hides the row.
func provenanceStatusLine() string {
	if _, err := sigstore.Embedded(); err != nil {
		return "UNUSABLE (" + err.Error() + ")"
	}
	fetched, _ := time.Parse("2006-01-02", sigstore.RootFetched)
	days := int(statusNow().Sub(fetched).Hours() / 24)
	return fmt.Sprintf("sigstore trusted_root.json, embedded %s (%dd old, sha256 %s…), no TUF refresh",
		sigstore.RootFetched, days, sigstore.RootSHA256()[:12])
}

// provenanceCleanPaths lists provenance cache paths `guard clean` may remove.
// Verification is offline from the bundle and caches nothing, so: none.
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
