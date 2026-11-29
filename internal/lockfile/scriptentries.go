package lockfile

// Script-bearing package enumeration for boxed lifecycle-script approval. The
// approval flow needs each installed package's REAL directory plus the hash its
// decision binds to — and where that directory lives depends on the manager:
//
//	npm          package-lock keys            node_modules/a/node_modules/b
//	pnpm         lockfile + virtual store      node_modules/.pnpm/<flat>@<ver>[_peers]/node_modules/<name>
//	yarn classic node_modules walk ↔ yarn.lock node_modules/a/node_modules/b
//	yarn berry   unsupported (no SRI hash, PnP by default) → ErrBerryScripts
//
// Paths are lockfile-derived or walked and still go through box.PkgDir before
// anything runs. An entry with no integrity has nothing to bind an approval to;
// the caller must treat it as never-approved (fail closed).

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

// ErrBerryScripts: yarn Berry lifecycle-script approval is deferred — its
// lockfile has no SRI hash to bind an approval to.
var ErrBerryScripts = errors.New("boxed script approval does not support yarn Berry (v2+) yet: its lockfile records no integrity hash to bind an approval to")

// ScriptEntries returns every installed package (with its on-disk Path and
// binding Integrity) for the manager detectManager chose — never by probing
// lockfile names, so a stray second lockfile can't redirect enumeration.
// Returns os.ErrNotExist when that manager's lockfile is absent.
func ScriptEntries(dir, manager string) ([]Entry, error) {
	switch manager {
	case "npm":
		return parse(dir)
	case "pnpm":
		return pnpmScriptEntries(dir)
	case "yarn":
		return yarnScriptEntries(dir)
	}
	return nil, fmt.Errorf("boxed script approval does not support %q", manager)
}

// pnpmScriptEntries maps each lockfile name@version to its real directory in
// pnpm's virtual store. A package installed under several peer sets has several
// real dirs (each its own copy) and yields one Entry per dir.
//
// ponytail: dir names pnpm shortened with a hash (keys >120 chars) aren't
// matched, so those packages' scripts simply don't run; decode depPathToFilename
// if that ever matters.
func pnpmScriptEntries(dir string) ([]Entry, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "pnpm-lock.yaml"))
	if err != nil {
		return nil, err
	}
	pkgs, _, err := parsePnpm(raw)
	if err != nil {
		return nil, err
	}
	store, err := os.ReadDir(filepath.Join(dir, "node_modules", ".pnpm"))
	if os.IsNotExist(err) {
		return nil, nil // nothing installed yet
	}
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, p := range bindableIntegrity(pkgs) {
		want := strings.ReplaceAll(p.Name, "/", "+") + "@" + p.Version
		for _, d := range store {
			n := d.Name()
			if !d.IsDir() || (n != want && !strings.HasPrefix(n, want+"_") && !strings.HasPrefix(n, want+"(")) {
				continue
			}
			out = append(out, Entry{
				Name:      p.Name,
				Version:   p.Version,
				Path:      filepath.ToSlash(filepath.Join("node_modules", ".pnpm", n, "node_modules", p.Name)),
				Integrity: p.Integrity,
			})
		}
	}
	return out, nil
}

// yarnScriptEntries walks node_modules (yarn classic hoists like npm) and binds
// each package found to its yarn.lock integrity. A package on disk that the
// lockfile doesn't vouch for still gets an Entry — with no integrity, so it can
// never inherit an approval.
func yarnScriptEntries(dir string) ([]Entry, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "yarn.lock"))
	if err != nil {
		return nil, err
	}
	if isBerry(raw) {
		return nil, ErrBerryScripts
	}
	pkgs, _, err := parseYarn(raw)
	if err != nil {
		return nil, err
	}
	integ := map[string]string{}
	for _, p := range bindableIntegrity(pkgs) {
		integ[p.Key()] = p.Integrity
	}
	var out []Entry
	var walk func(rel string)
	// visit adds the package at rel (identified by its own package.json) and
	// descends into its nested node_modules.
	visit := func(rel string) {
		b, err := os.ReadFile(filepath.Join(dir, rel, "package.json"))
		if err != nil {
			return
		}
		var m struct{ Name, Version string }
		if json.Unmarshal(b, &m) != nil || m.Name == "" || m.Version == "" {
			return
		}
		out = append(out, Entry{Name: m.Name, Version: m.Version, Path: rel, Integrity: integ[m.Name+"@"+m.Version]})
		walk(rel + "/node_modules")
	}
	walk = func(rel string) {
		names, err := os.ReadDir(filepath.Join(dir, rel))
		if err != nil {
			return
		}
		for _, d := range names {
			n := d.Name()
			if !d.IsDir() || strings.HasPrefix(n, ".") { // .bin, .cache; symlinks aren't dirs here
				continue
			}
			if !strings.HasPrefix(n, "@") {
				visit(rel + "/" + n)
				continue
			}
			scoped, _ := os.ReadDir(filepath.Join(dir, rel, n))
			for _, sc := range scoped {
				if sc.IsDir() {
					visit(rel + "/" + n + "/" + sc.Name())
				}
			}
		}
	}
	walk("node_modules")
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// bindableIntegrity collapses pkgs to one per name@version; a pair recorded
// with two different integrities gets none (fail closed: which bytes would an
// approval be about?).
func bindableIntegrity(pkgs []Pkg) []Pkg {
	by := map[string]*Pkg{}
	var order []string
	for _, p := range pkgs {
		if p.Version == "" {
			continue
		}
		if cur, ok := by[p.Key()]; ok {
			if cur.Integrity != p.Integrity {
				cur.Integrity = ""
			}
			continue
		}
		cp := p
		by[p.Key()] = &cp
		order = append(order, p.Key())
	}
	sort.Strings(order)
	out := make([]Pkg, 0, len(order))
	for _, k := range order {
		out = append(out, *by[k])
	}
	return out
}

// isBerry reports whether a yarn.lock is the Berry (v2+) dialect, which opens
// with a __metadata block.
func isBerry(raw []byte) bool {
	for _, ln := range lines(raw) {
		if strings.HasPrefix(ln, "__metadata:") {
			return true
		}
	}
	return false
}

// ValidPath reports whether rel is a plain package path as a lockfile or the
// virtual store spells it: (<seg>/)*node_modules/<npm-name>, '/'-separated,
// with no empty, "." or ".." segment and no '\\', ':', ',' or control byte
// anywhere. Paths come from attacker-writable lockfile keys and end up as
// mount sources, so this is a grammar, not a cleanup.
func ValidPath(rel string) bool {
	segs := strings.Split(rel, "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "\\:,") || strings.IndexFunc(s, unicode.IsControl) >= 0 {
			return false
		}
	}
	n := len(segs)
	if n >= 2 && segs[n-2] == "node_modules" && !strings.HasPrefix(segs[n-1], "@") && validNpmName(segs[n-1]) {
		return true
	}
	return n >= 3 && segs[n-3] == "node_modules" && validNpmName(segs[n-2]+"/"+segs[n-1])
}

// validNpmName reports whether name is an npm package name: "[@scope/]name",
// each part 1+ of [A-Za-z0-9._~-] not starting with '.', at most 214 bytes.
// (Legacy names may carry capitals, so case is not enforced.)
func validNpmName(name string) bool {
	if name == "" || len(name) > 214 {
		return false
	}
	if strings.HasPrefix(name, "@") {
		scope, rest, ok := strings.Cut(name[1:], "/")
		return ok && npmNamePart(scope) && npmNamePart(rest)
	}
	return npmNamePart(name)
}

func npmNamePart(p string) bool {
	if p == "" || p[0] == '.' {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._~-", c) >= 0) {
			return false
		}
	}
	return true
}
