package main

import (
	"os"
	"path/filepath"
	"testing"
)

// `guard approve` binds the decision to the tarball in the lockfile. Tested via
// the extracted lookup (cmdApprove itself reads os.Getwd and writes files).
func TestLockedIntegrity(t *testing.T) {
	dir := t.TempDir()
	lock := `{"lockfileVersion":3,"packages":{
	  "":{"name":"root"},
	  "node_modules/tar":{"version":"6.0.0","resolved":"https://r/tar.tgz","integrity":"sha512-tar"}
	}}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := lockedIntegrity(dir, "tar@6.0.0"); got != "sha512-tar" {
		t.Errorf("lockedIntegrity = %q, want sha512-tar", got)
	}
	// Approving ahead of an install must stay possible — the entry is just not
	// bound to any bytes yet.
	if got := lockedIntegrity(dir, "notinstalled@1.0.0"); got != "" {
		t.Errorf("lockedIntegrity(absent) = %q, want empty", got)
	}
	if got := lockedIntegrity(t.TempDir(), "tar@6.0.0"); got != "" {
		t.Errorf("lockedIntegrity(no lockfile) = %q, want empty", got)
	}
}
