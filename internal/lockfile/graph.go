package lockfile

// Dependency-graph reconstruction for `guard why` — the only consumer that
// needs PARENT→CHILD edges, not just the flat name@version set the checks use.
// The graph is name-level on purpose: the question a human asks is "which of
// MY direct deps drags this transitive package in", and a name-level path
// answers that without resolving exact versions. npm's package-lock.json
// (v2/v3) records each package's own dependency maps; pnpm (v6/v9) and yarn
// (classic/berry) are parsed in altgraph.go.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Graph is the name-level dependency graph of a lockfile.
type Graph struct {
	// Roots are the project's DIRECT dependency names (prod + dev + optional):
	// the entries declared in the root package, i.e. the only legitimate
	// "reasons" a transitive package can be present.
	Roots map[string]bool
	// Edges maps a package name to the set of names it directly depends on.
	Edges map[string]map[string]bool
	// Versions maps a package name to the set of installed versions of it,
	// so `why` can report exactly which version(s) of the target are present.
	Versions map[string]map[string]bool
}

// lockPkgDeps is the subset of a lockfile package entry the graph needs: the
// declared dependency maps (values are version RANGES we deliberately ignore —
// only the names matter for a "why" path).
type lockPkgDeps struct {
	Version              string            `json:"version"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

// allDeps returns the union of every declared dependency name for an entry.
func (p lockPkgDeps) allDeps() []string {
	var out []string
	for _, m := range []map[string]string{p.Dependencies, p.DevDependencies, p.OptionalDependencies, p.PeerDependencies} {
		for name := range m {
			out = append(out, name)
		}
	}
	return out
}

// BuildGraph reconstructs the name-level dependency graph from the lockfile of
// manager (the one detectManager chose: "npm", "pnpm" or "yarn"). Returns
// os.ErrNotExist when that lockfile is absent, and an explicit error for a
// format it can't read (pnpm v5) — never an empty graph standing in for one.
func BuildGraph(dir, manager string) (*Graph, error) {
	name := map[string]string{"npm": "package-lock.json", "pnpm": "pnpm-lock.yaml", "yarn": "yarn.lock"}[manager]
	if name == "" {
		return nil, fmt.Errorf("no dependency graph for %q", manager)
	}
	if manager == "npm" {
		var err error
		if name, err = npmLockName(dir); err != nil {
			return nil, err
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err // includes os.ErrNotExist — caller maps it to a helpful message
	}
	switch manager {
	case "pnpm":
		return pnpmGraph(raw)
	case "yarn":
		return yarnGraph(raw, rootDeps(dir))
	}
	return npmGraph(raw)
}

// npmGraph builds the graph from package-lock.json (v2/v3) bytes.
func npmGraph(raw []byte) (*Graph, error) {
	var lock struct {
		LockfileVersion int                    `json:"lockfileVersion"`
		Packages        map[string]lockPkgDeps `json:"packages"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return nil, fmt.Errorf("parse package-lock.json: %w", err)
	}
	if lock.Packages == nil {
		return nil, fmt.Errorf("package-lock.json v%d has no packages map (npm <7?)", lock.LockfileVersion)
	}

	g := newGraph()
	for path, p := range lock.Packages {
		// The root project is the "" key: its declared deps are the Roots.
		if path == "" {
			for _, name := range p.allDeps() {
				g.Roots[name] = true
			}
			continue
		}
		idx := strings.LastIndex(path, "node_modules/")
		if idx < 0 {
			continue // workspace/link entry — not a registry package
		}
		name := path[idx+len("node_modules/"):]
		if name == "" {
			continue
		}
		if p.Version != "" {
			g.addVersion(name, p.Version)
		}
		for _, dep := range p.allDeps() {
			g.addEdge(name, dep)
		}
	}
	return g, nil
}

// pathBudget caps the edges Paths may walk in one call: a hostile cyclic graph
// can still make the walk explode, so it stops with what it found. A var so a
// test can trip it cheaply.
var pathBudget = 1_000_000

// Paths returns dependency paths from a direct (root) dependency down to
// target, each path a name slice like ["express", "body-parser", "qs"],
// shortest first within each root, roots in sorted order. maxPaths caps the
// result (0 = no cap). An empty result means target isn't reachable from any
// root (not installed, or only present as an unreferenced entry).
//
// It never walks a node that cannot reach target (a reverse reachability set
// computed first), and walks depth-first, so every step heads toward an
// answer: an unreachable target costs one pass over the edges, and a capped
// query costs about maxPaths × depth instead of every simple path in the graph
// (the old breadth-first walk enumerated all of them — exponential on a dense
// crafted DAG).
func (g *Graph) Paths(target string, maxPaths int) [][]string {
	rev := map[string][]string{}
	for from, tos := range g.Edges {
		for to := range tos {
			rev[to] = append(rev[to], from)
		}
	}
	reaches := map[string]bool{target: true}
	for q := []string{target}; len(q) > 0; q = q[1:] {
		for _, p := range rev[q[0]] {
			if !reaches[p] {
				reaches[p] = true
				q = append(q, p)
			}
		}
	}
	roots := make([]string, 0, len(g.Roots))
	for r := range g.Roots {
		if reaches[r] {
			roots = append(roots, r)
		}
	}
	sort.Strings(roots) // deterministic output

	var out [][]string
	full := func() bool { return maxPaths > 0 && len(out) >= maxPaths }
	budget := pathBudget
	for _, root := range roots {
		if root == target {
			out = append(out, []string{root})
			if full() {
				return out
			}
			continue
		}
		from := len(out)
		var walk func(path []string) bool // true = stop everything
		walk = func(path []string) bool {
			kids := make([]string, 0, len(g.Edges[path[len(path)-1]]))
			for k := range g.Edges[path[len(path)-1]] {
				if reaches[k] && !inPath(path, k) { // cycle guard
					kids = append(kids, k)
				}
			}
			sort.Strings(kids)
			for _, k := range kids {
				if budget--; budget < 0 {
					return true
				}
				next := append(append([]string{}, path...), k)
				if k == target {
					out = append(out, next)
					if full() {
						return true
					}
					continue
				}
				if walk(next) {
					return true
				}
			}
			return false
		}
		stop := walk([]string{root})
		mine := out[from:]
		sort.SliceStable(mine, func(i, j int) bool { return len(mine[i]) < len(mine[j]) })
		if stop {
			break
		}
	}
	return out
}

// inPath reports whether name already appears in path (cycle guard).
func inPath(path []string, name string) bool {
	for _, p := range path {
		if p == name {
			return true
		}
	}
	return false
}

// SortedVersions returns the installed versions of name, sorted, or nil.
func (g *Graph) SortedVersions(name string) []string {
	vs := g.Versions[name]
	if len(vs) == 0 {
		return nil
	}
	out := make([]string, 0, len(vs))
	for v := range vs {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
