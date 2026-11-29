package lockfile

// Script-bearing package enumeration for boxed lifecycle-script approval. The
// approval flow needs each installed package's REAL directory plus the hash its
// decision binds to — and where that directory lives depends on the manager:
//
//	npm   package-lock keys        node_modules/a/node_modules/b
//	pnpm  lockfile + virtual store  node_modules/.pnpm/<flat>@<ver>[_peers]/node_modules/<name>
//	yarn  deferred → ErrYarnScripts (classic: a node_modules walk can't prove
//	      which lockfile entry a dir is; berry: no SRI hash to bind to)
//
// Paths are lockfile-derived and still go through box.PkgDir before
// anything runs. An entry with no integrity has nothing to bind an approval to;
// the caller must treat it as never-approved (fail closed).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

// ErrYarnScripts: yarn lifecycle-script approval is deferred. Classic: a dir
// found by walking node_modules can't be proven to be the lockfile entry it
// claims (a bundled copy can impersonate one); Berry: no SRI hash to bind to.
var ErrYarnScripts = errors.New("boxed script approval does not support yarn yet (classic and Berry are deferred)")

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
		return nil, ErrYarnScripts
	}
	return nil, fmt.Errorf("boxed script approval does not support %q", manager)
}

// pnpmScriptEntries maps each lockfile name@version to its real directory in
// pnpm's virtual store. A package installed under several peer sets has several
// real dirs (each its own copy) and yields one Entry per dir.
//
// ponytail: dir names pnpm shortened with a hash (keys >120 chars) aren't
// matched, so those packages' scripts don't run (PnpmUnmatched lists them);
// decode depPathToFilename if that ever matters.
func pnpmScriptEntries(dir string) ([]Entry, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "pnpm-lock.yaml"))
	if err != nil {
		return nil, err
	}
	pkgs, _, err := parsePnpm(raw)
	if err != nil {
		return nil, err
	}
	if err := pnpmLayoutOK(dir); err != nil {
		return nil, err
	}
	store, err := os.ReadDir(filepath.Join(dir, "node_modules", ".pnpm"))
	if os.IsNotExist(err) {
		if _, nerr := os.Lstat(filepath.Join(dir, "node_modules")); os.IsNotExist(nerr) {
			return nil, nil // nothing installed yet
		}
		return nil, fmt.Errorf("%w: node_modules has no .pnpm virtual store", ErrPnpmLayout)
	}
	if err != nil {
		return nil, err
	}
	bindable := bindableIntegrity(pkgs)
	out, _ := pnpmMatch(bindable, store)
	if len(bindable) > 0 && len(out) == 0 {
		return nil, fmt.Errorf("%w: the lockfile lists %d package(s) but none matched a node_modules/.pnpm dir", ErrPnpmLayout, len(bindable))
	}
	return out, nil
}

// pnpmMatch pairs lockfile packages with virtual-store dirs by name
// ("<flat>@<ver>", optionally "_peers" / "(peers)"), returning the entries and
// the store dirs no package claimed.
func pnpmMatch(pkgs []Pkg, store []os.DirEntry) (out []Entry, unmatched []string) {
	claimed := map[string]bool{}
	for _, p := range pkgs {
		want := strings.ReplaceAll(p.Name, "/", "+") + "@" + p.Version
		for _, d := range store {
			n := d.Name()
			if !d.IsDir() || (n != want && !strings.HasPrefix(n, want+"_") && !strings.HasPrefix(n, want+"(")) {
				continue
			}
			claimed[n] = true
			out = append(out, Entry{
				Name:      p.Name,
				Version:   p.Version,
				Path:      filepath.ToSlash(filepath.Join("node_modules", ".pnpm", n, "node_modules", p.Name)),
				Integrity: p.Integrity,
			})
		}
	}
	for _, d := range store {
		if n := d.Name(); d.IsDir() && n != "node_modules" && !claimed[n] {
			unmatched = append(unmatched, n)
		}
	}
	return out, unmatched
}

// PnpmUnmatched lists the real package dirs (relative paths) inside virtual
// store dirs that no lockfile entry matched — typically names pnpm shortened
// with a hash (keys over 120 chars). Their scripts never run; the caller says
// so. Symlinks (a package's deps) are skipped: only the store's own copy counts.
func PnpmUnmatched(dir string) []string {
	raw, err := os.ReadFile(filepath.Join(dir, "pnpm-lock.yaml"))
	if err != nil {
		return nil
	}
	pkgs, _, err := parsePnpm(raw)
	if err != nil {
		return nil
	}
	storeDir := filepath.Join(dir, "node_modules", ".pnpm")
	store, err := os.ReadDir(storeDir)
	if err != nil {
		return nil
	}
	_, unmatched := pnpmMatch(bindableIntegrity(pkgs), store)
	var out []string
	for _, n := range unmatched {
		base := filepath.ToSlash(filepath.Join("node_modules", ".pnpm", n, "node_modules"))
		names, _ := os.ReadDir(filepath.Join(dir, base))
		for _, d := range names {
			if !d.IsDir() { // symlinks report as non-dirs here
				continue
			}
			if !strings.HasPrefix(d.Name(), "@") {
				out = append(out, base+"/"+d.Name())
				continue
			}
			scoped, _ := os.ReadDir(filepath.Join(dir, base, d.Name()))
			for _, sc := range scoped {
				if sc.IsDir() {
					out = append(out, base+"/"+d.Name()+"/"+sc.Name())
				}
			}
		}
	}
	return out
}

// ErrPnpmLayout: the install isn't pnpm's default isolated layout (store dirs
// under node_modules/.pnpm), so package dirs can't be located — and may sit
// outside the repo. Fail closed: no scripts run.
var ErrPnpmLayout = errors.New("pnpm layout guard can't box")

// pnpmLayoutOK refuses any configuration that moves package dirs away from
// node_modules/.pnpm: a custom virtualStoreDir, the global virtual store, or a
// non-isolated nodeLinker (hoisted / pnp), as recorded by pnpm itself in
// node_modules/.modules.yaml or set in .npmrc / pnpm-workspace.yaml. That
// config is only ever used to REFUSE, never followed to find dirs.
func pnpmLayoutOK(dir string) error {
	defaultStore := map[string]bool{
		".pnpm": true, "node_modules/.pnpm": true,
		filepath.Join(dir, "node_modules", ".pnpm"): true,
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		defaultStore[filepath.Join(real, "node_modules", ".pnpm")] = true
	}
	for _, f := range []string{filepath.Join("node_modules", ".modules.yaml"), ".npmrc", "pnpm-workspace.yaml"} {
		raw, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			continue
		}
		for _, ln := range lines(raw) {
			k, v, ok := strings.Cut(strings.TrimSpace(ln), ":")
			if f == ".npmrc" {
				k, v, ok = strings.Cut(strings.TrimSpace(ln), "=")
			}
			if !ok {
				continue
			}
			v = strings.Trim(strings.TrimSpace(v), `'"`)
			switch strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "-", "") {
			case "virtualstoredir":
				if !defaultStore[v] {
					return fmt.Errorf("%w: virtual store is %s (%s), not node_modules/.pnpm", ErrPnpmLayout, v, f)
				}
			case "enableglobalvirtualstore":
				if v == "true" {
					return fmt.Errorf("%w: the global virtual store is enabled (%s)", ErrPnpmLayout, f)
				}
			case "nodelinker":
				if v != "isolated" {
					return fmt.Errorf("%w: nodeLinker is %s (%s); only the default isolated layout is supported", ErrPnpmLayout, v, f)
				}
			}
		}
	}
	return nil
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

// YarnBerry reports whether dir/yarn.lock is the Berry (v2+) dialect, which
// opens with a __metadata block.
func YarnBerry(dir string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "yarn.lock"))
	if err != nil {
		return false
	}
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
