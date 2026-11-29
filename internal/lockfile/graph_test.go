package lockfile

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// a small npm v3 lockfile: root depends on express (direct); express → qs and
// body-parser; body-parser → qs too. lodash is a direct dep with no children.
const sampleLock = `{
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "express": "^4.0.0", "lodash": "^4.0.0" }, "devDependencies": { "jest": "^29.0.0" } },
    "node_modules/express": { "version": "4.18.2", "dependencies": { "qs": "6.11.0", "body-parser": "1.20.1" } },
    "node_modules/body-parser": { "version": "1.20.1", "dependencies": { "qs": "6.11.0" } },
    "node_modules/qs": { "version": "6.11.0" },
    "node_modules/lodash": { "version": "4.17.21" },
    "node_modules/jest": { "version": "29.7.0" }
  }
}`

// writeLock drops sampleLock into a temp dir and returns the dir.
func writeLock(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestBuildGraphRootsAndVersions(t *testing.T) {
	g, err := BuildGraph(writeLock(t, sampleLock), "npm")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"express", "lodash", "jest"} {
		if !g.Roots[want] {
			t.Errorf("expected %q to be a root dependency", want)
		}
	}
	if g.Roots["qs"] {
		t.Error("qs is transitive, must not be a root")
	}
	if got := g.SortedVersions("qs"); !reflect.DeepEqual(got, []string{"6.11.0"}) {
		t.Errorf("qs versions = %v, want [6.11.0]", got)
	}
}

func TestPathsTransitive(t *testing.T) {
	g, err := BuildGraph(writeLock(t, sampleLock), "npm")
	if err != nil {
		t.Fatal(err)
	}
	paths, _ := g.Paths("qs", 0)
	// qs is reachable two ways: express→qs and express→body-parser→qs.
	want := map[string]bool{
		"express › qs":               true,
		"express › body-parser › qs": true,
	}
	got := map[string]bool{}
	for _, p := range paths {
		got[join(p)] = true
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("paths to qs = %v, want %v", got, want)
	}
}

func TestPathsDirectDep(t *testing.T) {
	g, _ := BuildGraph(writeLock(t, sampleLock), "npm")
	// lodash is direct: it's a root, and its only path is the root-only one.
	paths, _ := g.Paths("lodash", 0)
	if len(paths) != 1 || len(paths[0]) != 1 || paths[0][0] != "lodash" {
		t.Errorf("lodash paths = %v, want [[lodash]]", paths)
	}
}

func TestPathsMaxCap(t *testing.T) {
	g, _ := BuildGraph(writeLock(t, sampleLock), "npm")
	if got, _ := g.Paths("qs", 1); len(got) != 1 {
		t.Errorf("maxPaths=1 returned %d paths, want 1", len(got))
	}
}

func TestBuildGraphMissingLockfile(t *testing.T) {
	_, err := BuildGraph(t.TempDir(), "npm")
	if !os.IsNotExist(err) {
		t.Errorf("expected os.ErrNotExist for missing lockfile, got %v", err)
	}
}

// join renders a path for comparison.
func join(p []string) string {
	out := ""
	for i, s := range p {
		if i > 0 {
			out += " › "
		}
		out += s
	}
	return out
}

// layered builds a complete layered DAG: root → L0 (w nodes) → … → L(d-1),
// every node linked to every node of the next layer.
func layered(d, w int) *Graph {
	g := newGraph()
	g.Roots["root"] = true
	prev := []string{"root"}
	for l := 0; l < d; l++ {
		var cur []string
		for i := 0; i < w; i++ {
			n := fmt.Sprintf("n%d_%d", l, i)
			cur = append(cur, n)
			for _, p := range prev {
				g.addEdge(p, n)
			}
		}
		prev = cur
	}
	for _, p := range prev {
		g.addEdge(p, "bottom")
	}
	return g
}

// L1: a dense crafted DAG (2^25 simple paths) must not hang `guard why`:
// unreachable target, capped reachable target, and the budget on --all.
func TestPathsDenseDAGBounded(t *testing.T) {
	g := layered(25, 2)
	start := time.Now()
	if p, _ := g.Paths("absent", 20); len(p) != 0 {
		t.Errorf("unreachable target returned %d paths", len(p))
	}
	if p, _ := g.Paths("bottom", 20); len(p) != 20 {
		t.Errorf("capped reachable: %d paths, want 20", len(p))
	}
	orig := pathBudget
	pathBudget = 10_000
	defer func() { pathBudget = orig }()
	if p, tr := g.Paths("bottom", 0); len(p) == 0 || !tr {
		t.Errorf("--all under a small budget: %d paths, truncated=%v (want some, truncated)", len(p), tr)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("dense DAG took %v", d)
	}
}

// M-3 (reviewer repro): a long branch sorted first (a→b→m00..m29→t) must not
// hide the short one (a→z→t) — the shortest path per root always comes first.
func TestPathsShortestFirst(t *testing.T) {
	g := newGraph()
	g.Roots["a"] = true
	g.addEdge("a", "b")
	prev := "b"
	for i := 0; i < 30; i++ {
		n := fmt.Sprintf("m%02d", i)
		g.addEdge(prev, n)
		// a second rung per level makes the long branch exponential
		alt := n + "x"
		g.addEdge(prev, alt)
		g.addEdge(alt, n)
		prev = n
	}
	g.addEdge(prev, "t")
	g.addEdge("a", "z")
	g.addEdge("z", "t")
	start := time.Now()
	p, _ := g.Paths("t", 20)
	if len(p) == 0 || strings.Join(p[0], "›") != "a›z›t" {
		t.Fatalf("first path = %v, want a›z›t", p[:min(1, len(p))])
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
	}
}

// M-3: a 200-clique between the root and the target still answers fast with
// the 2-hop path first.
func TestPathsCliqueFast(t *testing.T) {
	g := newGraph()
	g.Roots["R"] = true
	var nodes []string
	for i := 0; i < 200; i++ {
		nodes = append(nodes, fmt.Sprintf("c%03d", i))
	}
	nodes = append(nodes, "zz")
	for _, a := range nodes {
		g.addEdge("R", a)
		for _, b := range nodes {
			if a != b {
				g.addEdge(a, b)
			}
		}
	}
	g.addEdge("zz", "target")
	start := time.Now()
	p, _ := g.Paths("target", 20)
	if len(p) == 0 || strings.Join(p[0], "›") != "R›zz›target" {
		t.Fatalf("first path = %v, want R›zz›target", p[:min(1, len(p))])
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("200-clique took %v", d)
	}
}

// N2: phase 1 is one reverse BFS + a greedy walk per root, so even a
// 1000-clique shows a path at once, and 3000 roots over a 3000-long chain
// with --all finishes fast (each shortest path is appended, never prepended).
func TestPathsPhase1Linear(t *testing.T) {
	g := newGraph()
	g.Roots["R"] = true
	var nodes []string
	for i := 0; i < 1000; i++ {
		nodes = append(nodes, fmt.Sprintf("k%04d", i))
	}
	for _, a := range nodes {
		g.addEdge("R", a)
		for _, b := range nodes {
			if a != b {
				g.addEdge(a, b)
			}
		}
	}
	g.addEdge("k0999", "target")
	start := time.Now()
	if p, _ := g.Paths("target", 20); len(p) == 0 || strings.Join(p[0], "›") != "R›k0999›target" {
		t.Errorf("1000-clique first path = %v", p[:min(1, len(p))])
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("1000-clique took %v", d)
	}

	g = newGraph()
	prev := "c0000"
	for i := 1; i < 3000; i++ {
		n := fmt.Sprintf("c%04d", i)
		g.addEdge(prev, n)
		prev = n
	}
	g.addEdge(prev, "end")
	for i := 0; i < 3000; i++ {
		r := fmt.Sprintf("r%04d", i)
		g.Roots[r] = true
		g.addEdge(r, "c0000")
	}
	start = time.Now()
	p, _ := g.Paths("end", 0)
	if len(p) != 3000 || len(p[0]) != 3002 {
		t.Errorf("chain: %d paths, first len %d; want 3000 of 3002", len(p), len(p[0]))
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("3000 roots x 3000 chain --all took %v", d)
	}
}

// NEW-3: a 2000-step shortest path whose every node fans out to 500 children,
// shared by 300 roots, --all: the hop cache keeps phase 1 linear.
func TestPathsHopCacheFanout(t *testing.T) {
	g := newGraph()
	prev := "p0000"
	for i := 1; i < 2000; i++ {
		n := fmt.Sprintf("p%04d", i)
		g.addEdge(prev, n)
		for j := 0; j < 499; j++ {
			g.addEdge(prev, fmt.Sprintf("leaf%04d_%03d", i, j)) // dead ends: can't reach target
		}
		prev = n
	}
	g.addEdge(prev, "target")
	for i := 0; i < 300; i++ {
		r := fmt.Sprintf("r%03d", i)
		g.Roots[r] = true
		g.addEdge(r, "p0000")
	}
	start := time.Now()
	p, _ := g.Paths("target", 0)
	if len(p) != 300 || len(p[0]) != 2002 {
		t.Errorf("%d paths, first len %d; want 300 of 2002", len(p), len(p[0]))
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("fan-out 500 x 2000 x 300 roots took %v", d)
	}
}
