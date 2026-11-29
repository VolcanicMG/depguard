package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"depguard/internal/lockfile"
	"depguard/internal/sbom"
)

// cmdSbom writes a Software Bill of Materials for the installed dependency set
// to stdout — an audit/compliance artifact straight from the lockfile depguard
// already trusts as its source of truth. Default format is CycloneDX 1.5 JSON;
// --spdx switches to SPDX 2.3 JSON. Works for any lockfile lockfile.Installed
// understands (npm/pnpm/yarn).
func cmdSbom(args []string) error {
	format := "cyclonedx"
	for _, a := range args {
		switch a {
		case "--spdx":
			format = "spdx"
		case "--cyclonedx":
			format = "cyclonedx"
		}
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	pkgs, err := lockfile.Installed(dir)
	if os.IsNotExist(err) {
		return fmt.Errorf("no lockfile found (package-lock.json / pnpm-lock.yaml / yarn.lock / requirements.txt) — nothing to bill")
	}
	if err != nil {
		return err
	}
	meta := sbom.Meta{ToolVersion: version}
	meta.Name, meta.Version = projectMeta(dir)

	var out []byte
	if format == "spdx" {
		out, err = sbom.SPDX(meta, pkgs)
	} else {
		out, err = sbom.CycloneDX(meta, pkgs)
	}
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

// projectMeta reads name+version from the repo's package.json, falling back to
// the directory's base name when there's no manifest (a bare lockfile).
func projectMeta(dir string) (name, ver string) {
	name = filepath.Base(dir)
	if raw, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil {
		var pj struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &pj) == nil {
			if pj.Name != "" {
				name = pj.Name
			}
			ver = pj.Version
		}
	}
	return name, ver
}
