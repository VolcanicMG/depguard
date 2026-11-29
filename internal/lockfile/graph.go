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
				if validNpmName(name) {
					g.Roots[name] = true
				}
			}
			continue
		}
		idx := strings.LastIndex(path, "node_modules/")
		if idx < 0 {
			continue // workspace/link entry — not a registry package
		}
		// Names land on the human's terminal: anything that isn't an npm name
		// (control bytes, traversal, junk) never enters the graph.
		name := path[idx+len("node_modules/"):]
		if !validNpmName(name) {
			continue
		}
		if p.Version != "" {
			g.addVersion(name, p.Version)
		}
		for _, dep := range p.allDeps() {
			if validNpmName(dep) {
				g.addEdge(name, dep)
			}
		}
	}
	return g, nil
}

// pathBudget caps the edges Paths may scan in one call, so a hostile graph
// (dense, cyclic) can't make `guard why` hang: past it the search stops and
// says so. A var so a test can trip it cheaply.
var pathBudget = 1_000_000

// Paths returns dependency paths from a direct (root) dependency down to
// target, each path a name slice like ["express", "body-parser", "qs"].
//
// The SHORTEST path through every root comes first, roots in sorted order:
// one reverse BFS from the target gives every node its distance (O(V+E)),
// then each root walks greedily down that field — no per-root search, no
// budget. Further paths follow (depth-first, each root's shortest first),
// and only those charge pathBudget per edge scanned; truncated reports that
// it ran out, so the extra paths are incomplete. maxPaths caps the result
// (0 = no cap). Nodes that can't reach target are never walked.
func (g *Graph) Paths(target string, maxPaths int) (paths [][]string, truncated bool) {
	rev := map[string][]string{}
	for from, tos := range g.Edges {
		for to := range tos {
			rev[to] = append(rev[to], from)
		}
	}
	// One reverse BFS from the target: dist[n] = hops from n to target; a node
	// with no dist can't reach it and is never walked. O(V+E), unbudgeted.
	dist := map[string]int{target: 0}
	for q := []string{target}; len(q) > 0; q = q[1:] {
		for _, p := range rev[q[0]] {
			if _, ok := dist[p]; !ok {
				dist[p] = dist[q[0]] + 1
				q = append(q, p)
			}
		}
	}
	reaches := func(n string) bool { _, ok := dist[n]; return ok }
	// Each node's next hop toward target (smallest name one step closer),
	// cached in one O(V+E) pass so a walk never rescans a node's fan-out.
	hop := map[string]string{}
	for from, tos := range g.Edges {
		d, ok := dist[from]
		if !ok {
			continue
		}
		for to := range tos {
			if dt, ok := dist[to]; ok && dt == d-1 && (hop[from] == "" || to < hop[from]) {
				hop[from] = to
			}
		}
	}
	roots := make([]string, 0, len(g.Roots))
	for r := range g.Roots {
		if reaches(r) {
			roots = append(roots, r)
		}
	}
	sort.Strings(roots) // deterministic output

	budget := pathBudget
	// kids lists n's children that can reach target, sorted, charging every
	// edge scanned (phase 2 only); ok=false once the budget is gone.
	kids := func(n string) (out []string, ok bool) {
		for k := range g.Edges[n] {
			if budget--; budget < 0 {
				truncated = true
				return nil, false
			}
			if reaches(k) {
				out = append(out, k)
			}
		}
		sort.Strings(out)
		return out, true
	}
	full := func() bool { return maxPaths > 0 && len(paths) >= maxPaths }

	// Phase 1: the shortest path through each root — follow the cached hops,
	// so it costs exactly the path length, never a search.
	first := map[string]string{}
	for _, root := range roots {
		if full() {
			return paths, false
		}
		p := make([]string, 1, dist[root]+1)
		p[0] = root
		for cur := root; cur != target; cur = hop[cur] {
			p = append(p, hop[cur])
		}
		paths = append(paths, p)
		first[root] = strings.Join(p, "\x00")
	}

	// Phase 2: further paths, depth-first (each step heads toward target). One
	// shared stack + on-path set: a step is O(1); only an emitted path is copied.
	for _, root := range roots {
		if root == target {
			continue
		}
		from := len(paths)
		stack := []string{root}
		onPath := map[string]bool{root: true}
		var walk func() bool // true = stop everything
		walk = func() bool {
			ks, ok := kids(stack[len(stack)-1])
			if !ok {
				return true
			}
			for _, k := range ks {
				if onPath[k] { // cycle guard
					continue
				}
				if k == target {
					next := append(append(make([]string, 0, len(stack)+1), stack...), k)
					if strings.Join(next, "\x00") == first[root] {
						continue // already shown in phase 1
					}
					if paths = append(paths, next); full() {
						return true
					}
					continue
				}
				stack, onPath[k] = append(stack, k), true
				stop := walk()
				stack, onPath[k] = stack[:len(stack)-1], false
				if stop {
					return true
				}
			}
			return false
		}
		stop := full() || walk()
		extra := paths[from:]
		sort.SliceStable(extra, func(i, j int) bool { return len(extra[i]) < len(extra[j]) })
		if stop {
			break
		}
	}
	return paths, truncated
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

// SetPathBudgetForTest swaps pathBudget and returns the old value (tests only:
// the root package's why tests need to trip it).
func SetPathBudgetForTest(n int) int { old := pathBudget; pathBudget = n; return old }
