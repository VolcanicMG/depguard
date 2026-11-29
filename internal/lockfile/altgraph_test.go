package lockfile

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// graphFrom writes files into a temp dir and builds manager's graph.
func graphFrom(t *testing.T, manager string, files map[string]string) (*Graph, error) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return BuildGraph(dir, manager)
}

// pathStrings renders Paths as "a › b" strings, sorted, for comparison.
func pathStrings(g *Graph, target string) []string {
	var out []string
	all, _ := g.Paths(target, 0)
	for _, p := range all {
		out = append(out, strings.Join(p, " › "))
	}
	sort.Strings(out)
	return out
}

func sortedRoots(g *Graph) []string {
	var out []string
	for r := range g.Roots {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// pnpm v9: roots from importers (every workspace), edges from snapshots: —
// including peer-suffixed keys, quoted scoped names and an alias whose value
// names the real package.
const pnpmV9 = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    dependencies:
      express:
        specifier: ^4.0.0
        version: 4.18.2
    devDependencies:
      '@types/node':
        specifier: ^20.0.0
        version: 20.1.0

  packages/web:
    dependencies:
      react-dom:
        specifier: ^18.0.0
        version: 18.2.0(react@18.2.0)

packages:

  express@4.18.2:
    resolution: {integrity: sha512-E}
    engines: {node: '>= 0.10.0'}

  body-parser@1.20.1:
    resolution: {integrity: sha512-B}

  qs@6.11.0:
    resolution: {integrity: sha512-Q}

  '@types/node@20.1.0':
    resolution: {integrity: sha512-T}

  react@18.2.0:
    resolution: {integrity: sha512-R}

  react-dom@18.2.0:
    resolution: {integrity: sha512-RD}
    peerDependencies:
      react: ^18.2.0

  string-width@4.2.3:
    resolution: {integrity: sha512-S}

snapshots:

  express@4.18.2:
    dependencies:
      body-parser: 1.20.1
      qs: 6.11.0
      sw-alias: string-width@4.2.3

  body-parser@1.20.1:
    dependencies:
      qs: 6.11.0

  qs@6.11.0: {}

  '@types/node@20.1.0': {}

  react@18.2.0: {}

  react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0

  string-width@4.2.3: {}
`

func TestPnpmV9Graph(t *testing.T) {
	g, err := graphFrom(t, "pnpm", map[string]string{"pnpm-lock.yaml": pnpmV9})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sortedRoots(g), []string{"@types/node", "express", "react-dom"}; !reflect.DeepEqual(got, want) {
		t.Errorf("roots = %v, want %v", got, want)
	}
	if got, want := pathStrings(g, "qs"), []string{"express › body-parser › qs", "express › qs"}; !reflect.DeepEqual(got, want) {
		t.Errorf("qs paths = %v, want %v", got, want)
	}
	if got, want := pathStrings(g, "react"), []string{"react-dom › react"}; !reflect.DeepEqual(got, want) {
		t.Errorf("react paths (peer-suffixed snapshot) = %v, want %v", got, want)
	}
	if got, want := pathStrings(g, "string-width"), []string{"express › string-width"}; !reflect.DeepEqual(got, want) {
		t.Errorf("alias edge = %v, want %v", got, want)
	}
	if got := g.SortedVersions("@types/node"); !reflect.DeepEqual(got, []string{"20.1.0"}) {
		t.Errorf("@types/node versions = %v", got)
	}
}

// pnpm v6: single-project roots are top-level maps; edges live in packages:
// under "/name@ver(peer)" keys, and v6 aliases are "/real@ver".
const pnpmV6 = `lockfileVersion: '6.0'

dependencies:
  express:
    specifier: ^4.0.0
    version: 4.18.2

devDependencies:
  '@scope/tool':
    specifier: ^1.0.0
    version: 1.0.0

packages:

  /express@4.18.2:
    resolution: {integrity: sha512-E}
    dependencies:
      qs: 6.11.0
      sw-alias: /string-width@4.2.3
    dev: false

  /qs@6.11.0:
    resolution: {integrity: sha512-Q}
    dev: false

  /string-width@4.2.3:
    resolution: {integrity: sha512-S}

  /@scope/tool@1.0.0(react@18.2.0):
    resolution: {integrity: sha512-T}
    optionalDependencies:
      qs: 6.11.0
    dev: true
`

func TestPnpmV6Graph(t *testing.T) {
	g, err := graphFrom(t, "pnpm", map[string]string{"pnpm-lock.yaml": pnpmV6})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sortedRoots(g), []string{"@scope/tool", "express"}; !reflect.DeepEqual(got, want) {
		t.Errorf("roots = %v, want %v", got, want)
	}
	if got, want := pathStrings(g, "qs"), []string{"@scope/tool › qs", "express › qs"}; !reflect.DeepEqual(got, want) {
		t.Errorf("qs paths = %v, want %v", got, want)
	}
	if got, want := pathStrings(g, "string-width"), []string{"express › string-width"}; !reflect.DeepEqual(got, want) {
		t.Errorf("v6 alias edge = %v, want %v", got, want)
	}
}

// pnpm v5 is refused by name, never parsed into an empty graph.
func TestPnpmV5Unsupported(t *testing.T) {
	_, err := graphFrom(t, "pnpm", map[string]string{"pnpm-lock.yaml": "lockfileVersion: 5.4\n\nspecifiers:\n  a: ^1.0.0\n\ndependencies:\n  a: 1.0.0\n\npackages:\n\n  /a/1.0.0:\n    resolution: {integrity: sha512-A}\n"})
	if err == nil || !strings.Contains(err.Error(), "unsupported pnpm-lock.yaml lockfileVersion 5") {
		t.Errorf("v5: err = %v, want explicit unsupported error", err)
	}
	if _, err := graphFrom(t, "pnpm", map[string]string{"pnpm-lock.yaml": "packages:\n  /a@1.0.0:\n    resolution: {integrity: x}\n"}); err == nil {
		t.Error("a pnpm lockfile without lockfileVersion must error")
	}
	if _, err := graphFrom(t, "pnpm", map[string]string{"pnpm-lock.yaml": "lockfileVersion: '9.0'\n\npackages:\n  ???:\n    x: y\n"}); err == nil {
		t.Error("a packages section with nothing recognizable must error, not yield an empty graph")
	}
}

// yarn classic: roots from package.json, edges from `child "range"` lines
// (quoted scoped names, optionalDependencies too).
func TestYarnClassicGraph(t *testing.T) {
	g, err := graphFrom(t, "yarn", map[string]string{
		"package.json": `{"dependencies":{"express":"^4.0.0"},"devDependencies":{"@s/tool":"^1.0.0"}}`,
		"yarn.lock": `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@s/tool@^1.0.0":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/@s/tool/-/tool-1.0.0.tgz"
  integrity sha512-T
  optionalDependencies:
    qs "^6.0.0"

body-parser@1.20.1:
  version "1.20.1"
  dependencies:
    qs "6.11.0"

express@^4.0.0:
  version "4.18.2"
  dependencies:
    body-parser "1.20.1"
    "@s/inner" "^2.0.0"

"@s/inner@^2.0.0":
  version "2.1.0"

qs@6.11.0, qs@^6.0.0:
  version "6.11.0"
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := pathStrings(g, "qs"), []string{"@s/tool › qs", "express › body-parser › qs"}; !reflect.DeepEqual(got, want) {
		t.Errorf("qs paths = %v, want %v", got, want)
	}
	if got, want := pathStrings(g, "@s/inner"), []string{"express › @s/inner"}; !reflect.DeepEqual(got, want) {
		t.Errorf("@s/inner paths = %v, want %v", got, want)
	}
	if got := g.SortedVersions("express"); !reflect.DeepEqual(got, []string{"4.18.2"}) {
		t.Errorf("express versions = %v", got)
	}
}

// yarn berry: workspace entries supply the roots, `child: "npm:range"` the
// edges; dependenciesMeta and the __metadata block are not dependencies.
func TestYarnBerryGraph(t *testing.T) {
	g, err := graphFrom(t, "yarn", map[string]string{
		"package.json": `{"name":"root"}`,
		"yarn.lock": `# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 8
  cacheKey: 10c0

"express@npm:^4.0.0":
  version: 4.18.2
  resolution: "express@npm:4.18.2"
  dependencies:
    qs: "npm:6.11.0"
  dependenciesMeta:
    fsevents:
      optional: true
  checksum: 10c0/abc
  languageName: node
  linkType: hard

"qs@npm:6.11.0":
  version: 6.11.0
  resolution: "qs@npm:6.11.0"
  languageName: node
  linkType: hard

"@s/b@npm:^1.0.0":
  version: 1.0.0
  resolution: "@s/b@npm:1.0.0"
  peerDependencies:
    qs: "*"

"root@workspace:.":
  version: 0.0.0-use.local
  resolution: "root@workspace:."
  dependencies:
    express: "npm:^4.0.0"
  devDependencies:
    "@s/b": "npm:^1.0.0"
  languageName: unknown
  linkType: soft
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sortedRoots(g), []string{"@s/b", "express"}; !reflect.DeepEqual(got, want) {
		t.Errorf("roots = %v, want %v", got, want)
	}
	if got, want := pathStrings(g, "qs"), []string{"@s/b › qs", "express › qs"}; !reflect.DeepEqual(got, want) {
		t.Errorf("qs paths = %v, want %v", got, want)
	}
	if g.Edges["express"]["fsevents"] {
		t.Error("dependenciesMeta was read as a dependency map")
	}
	if len(g.Versions["root"]) != 0 {
		t.Error("the workspace itself was recorded as an installed package")
	}
}

func TestBuildGraphManagerPicksLockfile(t *testing.T) {
	// Only a pnpm lockfile exists: asking for npm must not silently read it.
	if _, err := graphFrom(t, "npm", map[string]string{"pnpm-lock.yaml": pnpmV9}); !os.IsNotExist(err) {
		t.Errorf("npm with only pnpm-lock.yaml: err = %v, want not-exist", err)
	}
	if _, err := graphFrom(t, "pip", nil); err == nil {
		t.Error("pip has no graph")
	}
}

// L2: only v6/v9 are read; nested peer parens and junk edge names don't leak
// into the graph.
func TestPnpmGraphVersionGateAndEdgeNames(t *testing.T) {
	for _, v := range []string{"'5.4'", "'7.0'", "'10.0'", "'banana'"} {
		if _, err := graphFrom(t, "pnpm", map[string]string{"pnpm-lock.yaml": "lockfileVersion: " + v + "\n\npackages:\n  a@1.0.0:\n    resolution: {integrity: x}\n"}); err == nil {
			t.Errorf("lockfileVersion %s accepted", v)
		}
	}
	g, err := graphFrom(t, "pnpm", map[string]string{"pnpm-lock.yaml": `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      a:
        specifier: ^1
        version: 1.0.0(b@2.0.0(c@3.0.0))

packages:
  a@1.0.0:
    resolution: {integrity: x}
  b@2.0.0:
    resolution: {integrity: y}

snapshots:
  a@1.0.0(b@2.0.0(c@3.0.0)):
    dependencies:
      b: 2.0.0(c@3.0.0)
      '../../etc': 1.0.0
  b@2.0.0(c@3.0.0): {}
`})
	if err != nil {
		t.Fatal(err)
	}
	if got := pathStrings(g, "b"); !reflect.DeepEqual(got, []string{"a › b"}) {
		t.Errorf("nested-peer edge: %v", got)
	}
	if g.Edges["a"]["../../etc"] {
		t.Error("an invalid edge name entered the graph")
	}
}
