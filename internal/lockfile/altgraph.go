package lockfile

// Name-level dependency graphs for pnpm-lock.yaml and yarn.lock (`guard why`).
// Same line-regular, zero-dep approach as altlock.go: only the indentation
// levels that carry package keys and dependency maps are read.
//
//	pnpm v6 (pnpm 8):  roots = top-level deps or importers; edges = packages.<key>.dependencies
//	pnpm v9 (pnpm 9+): roots = importers; edges = snapshots.<key>.dependencies
//	yarn classic:      roots = package.json; edges = <entry>.dependencies (`child "range"`)
//	yarn berry:        roots = workspace entries + package.json; edges = `child: "npm:range"`
//
// Only lockfileVersion 6.x and 9.x are read: v5 (pnpm 7) and anything unknown
// are refused with an explicit error, never parsed into an empty graph.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func newGraph() *Graph {
	return &Graph{Roots: map[string]bool{}, Edges: map[string]map[string]bool{}, Versions: map[string]map[string]bool{}}
}

func (g *Graph) addVersion(name, ver string) {
	if g.Versions[name] == nil {
		g.Versions[name] = map[string]bool{}
	}
	g.Versions[name][ver] = true
}

func (g *Graph) addEdge(from, to string) {
	if g.Edges[from] == nil {
		g.Edges[from] = map[string]bool{}
	}
	g.Edges[from][to] = true
}

// depMaps are the per-package maps whose keys are dependency names.
var depMaps = map[string]bool{"dependencies": true, "devDependencies": true, "optionalDependencies": true, "peerDependencies": true}

// indentOf counts leading spaces.
func indentOf(ln string) int { return len(ln) - len(strings.TrimLeft(ln, " ")) }

// mapKey returns the key of a `key: value` / `key value` line, unquoting a
// quoted key ('@s/x': 1.0.0), plus the rest of the line.
func mapKey(t string) (key, rest string) {
	if t != "" && (t[0] == '\'' || t[0] == '"') {
		if end := strings.IndexByte(t[1:], t[0]); end >= 0 {
			return t[1 : end+1], strings.TrimSpace(strings.TrimPrefix(t[end+2:], ":"))
		}
	}
	i := strings.IndexAny(t, ": ")
	if i < 0 {
		return t, ""
	}
	return t[:i], strings.TrimSpace(strings.TrimPrefix(t[i:], ":"))
}

// pnpmLockMajor reads lockfileVersion ('9.0', '6.0', 5.4 …) → major.
func pnpmLockMajor(raw []byte) (int, error) {
	for _, ln := range lines(raw) {
		if v, ok := strings.CutPrefix(ln, "lockfileVersion:"); ok {
			v = strings.Trim(strings.TrimSpace(v), `'"`)
			major, _, _ := strings.Cut(v, ".")
			n, err := strconv.Atoi(major)
			if err != nil {
				return 0, fmt.Errorf("pnpm-lock.yaml: unreadable lockfileVersion %q", v)
			}
			return n, nil
		}
	}
	return 0, errors.New("pnpm-lock.yaml has no lockfileVersion")
}

// pnpmGraph builds the graph from a v6/v9 pnpm-lock.yaml.
func pnpmGraph(raw []byte) (*Graph, error) {
	major, err := pnpmLockMajor(raw)
	if err != nil {
		return nil, err
	}
	if major != 6 && major != 9 {
		return nil, fmt.Errorf("unsupported pnpm-lock.yaml lockfileVersion %d: guard why reads v6 (pnpm 8) and v9 (pnpm 9/10) — regenerate the lockfile with a current pnpm", major)
	}
	g := newGraph()
	section, pkg, depMap := "", "", ""
	sawPkg := false
	for _, ln := range lines(raw) {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		ind := indentOf(ln)
		if ind == 0 {
			section, pkg, depMap = strings.TrimSuffix(t, ":"), "", ""
			continue
		}
		key, rest := mapKey(t)
		switch section {
		case "dependencies", "devDependencies", "optionalDependencies": // v6 single-project roots
			if ind == 2 && validPnpmName(key) {
				g.Roots[key] = true
			}
		case "importers":
			switch ind {
			case 4:
				depMap = key
			case 6:
				if depMaps[depMap] && validPnpmName(key) {
					g.Roots[key] = true
				}
			}
		case "packages", "snapshots":
			switch ind {
			case 2:
				sawPkg = true
				name, ver, ok := splitPnpmKey(key)
				pkg, depMap = "", ""
				if ok {
					pkg = name
					g.addVersion(name, ver)
				}
			case 4:
				depMap = key
			case 6:
				if dep := pnpmDepName(key, rest); pkg != "" && depMaps[depMap] && validPnpmName(dep) {
					g.addEdge(pkg, dep)
				}
			}
		}
	}
	if sawPkg && len(g.Versions) == 0 {
		return nil, errors.New("unrecognized pnpm-lock.yaml packages format")
	}
	return g, nil
}

// pnpmDepName resolves an alias: `alias: real@1.0.0` (v9) or `/real@1.0.0`
// (v6) names the package actually installed; a plain version keeps the key.
// Peer suffixes nest ("1.0.0(a@1(b@2))"); splitPnpmKey cuts at the FIRST '(',
// so the depth never matters.
func pnpmDepName(key, val string) string {
	val = strings.Trim(val, `'"`)
	if val == "" || (val[0] >= '0' && val[0] <= '9') {
		return key
	}
	if name, _, ok := splitPnpmKey(val); ok {
		return name
	}
	return key // link:, file: …
}

// yarnGraph builds the graph from a classic or berry yarn.lock. roots seeds the
// direct deps from the root package.json (classic records none in the lockfile).
func yarnGraph(raw []byte, roots []string) (*Graph, error) {
	g := newGraph()
	for _, r := range roots {
		if validNpmName(r) {
			g.Roots[r] = true
		}
	}
	cur, workspace, depMap := "", false, ""
	sawDesc := false
	for _, ln := range lines(raw) {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		ind := indentOf(ln)
		if ind == 0 {
			desc := strings.TrimSuffix(t, ":")
			first := strings.Trim(strings.TrimSpace(strings.SplitN(desc, ",", 2)[0]), `"`)
			cur, depMap = "", ""
			if first == "__metadata" {
				continue
			}
			sawDesc = true
			cur, workspace = yarnDescName(first), strings.Contains(desc, "@workspace:")
			if !validNpmName(cur) {
				cur = "" // not a package name: nothing of it enters the graph
			}
			continue
		}
		if cur == "" {
			continue
		}
		key, rest := mapKey(t)
		switch ind {
		case 2:
			depMap = key
			if key == "version" && !workspace {
				g.addVersion(cur, strings.Trim(rest, `"`))
			}
		case 4:
			if !depMaps[depMap] || !validNpmName(key) {
				continue
			}
			if workspace {
				g.Roots[key] = true
			} else {
				g.addEdge(cur, key)
			}
		}
	}
	if sawDesc && len(g.Versions) == 0 && len(g.Roots) == 0 {
		return nil, errors.New("unrecognized yarn.lock format (no entry carried a version)")
	}
	return g, nil
}

// yarnDescName is the package name of a descriptor ("a@^1", "@s/a@npm:^1",
// "alias@npm:real@^1"): everything before the first '@' past the scope.
func yarnDescName(spec string) string {
	if i := strings.IndexByte(spec[min(1, len(spec)):], '@'); i >= 0 {
		return spec[:i+1]
	}
	return spec
}

// rootDeps lists the dependency names declared in dir/package.json.
func rootDeps(dir string) []string {
	b, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return nil
	}
	var p lockPkgDeps
	if json.Unmarshal(b, &p) != nil {
		return nil
	}
	return p.allDeps()
}
