package lockfile

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// mk creates dir/rel (a directory) and, when pkgJSON != "", its package.json.
func mk(t *testing.T, dir, rel, pkgJSON string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if pkgJSON != "" {
		if err := os.WriteFile(filepath.Join(p, "package.json"), []byte(pkgJSON), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func paths(es []Entry) map[string]string {
	m := map[string]string{}
	for _, e := range es {
		m[e.Path] = e.Name + "@" + e.Version + " " + e.Integrity
	}
	return m
}

const pnpmV9Lock = `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      esbuild:
        specifier: 0.20.0
        version: 0.20.0

packages:
  esbuild@0.20.0:
    resolution: {integrity: sha512-ESB}
  '@scope/pkg@1.0.0':
    resolution: {integrity: sha512-SCOPED}
  react-dom@18.2.0:
    resolution: {integrity: sha512-RD}
  nohash@1.0.0:
    resolution: {tarball: https://example.com/nohash.tgz}

snapshots:
  esbuild@0.20.0: {}
`

// pnpm: each lockfile name@version maps to its REAL virtual-store dir(s),
// including peer-suffixed copies; a look-alike version dir must not match.
func TestScriptEntriesPnpm(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "pnpm-lock.yaml", pnpmV9Lock)
	for _, d := range []string{
		"esbuild@0.20.0/node_modules/esbuild",
		"esbuild@0.20.0-beta.1/node_modules/esbuild", // not in the lockfile
		"@scope+pkg@1.0.0/node_modules/@scope/pkg",
		"react-dom@18.2.0_react@18.2.0/node_modules/react-dom",
		"react-dom@18.2.0_react@18.3.0/node_modules/react-dom",
		"nohash@1.0.0/node_modules/nohash",
	} {
		mk(t, dir, "node_modules/.pnpm/"+d, "")
	}
	got, err := ScriptEntries(dir, "pnpm")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"node_modules/.pnpm/esbuild@0.20.0/node_modules/esbuild":                  "esbuild@0.20.0 sha512-ESB",
		"node_modules/.pnpm/@scope+pkg@1.0.0/node_modules/@scope/pkg":             "@scope/pkg@1.0.0 sha512-SCOPED",
		"node_modules/.pnpm/react-dom@18.2.0_react@18.2.0/node_modules/react-dom": "react-dom@18.2.0 sha512-RD",
		"node_modules/.pnpm/react-dom@18.2.0_react@18.3.0/node_modules/react-dom": "react-dom@18.2.0 sha512-RD",
		"node_modules/.pnpm/nohash@1.0.0/node_modules/nohash":                     "nohash@1.0.0 ", // nothing to bind
	}
	if !reflect.DeepEqual(paths(got), want) {
		t.Errorf("pnpm entries:\n got %v\nwant %v", paths(got), want)
	}
}

// v6 keys ("/name@ver(peer)") resolve the same way, and two peer variants
// disagreeing on integrity leave NO binding hash (fail closed).
func TestScriptEntriesPnpmV6ConflictingIntegrity(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "pnpm-lock.yaml", `lockfileVersion: '6.0'

packages:
  /a@1.0.0(react@18.2.0):
    resolution: {integrity: sha512-ONE}
  /a@1.0.0(react@18.3.0):
    resolution: {integrity: sha512-TWO}
  /b@2.0.0:
    resolution: {integrity: sha512-B}
`)
	mk(t, dir, "node_modules/.pnpm/a@1.0.0_react@18.2.0/node_modules/a", "")
	mk(t, dir, "node_modules/.pnpm/b@2.0.0/node_modules/b", "")
	got, err := ScriptEntries(dir, "pnpm")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"node_modules/.pnpm/a@1.0.0_react@18.2.0/node_modules/a": "a@1.0.0 ",
		"node_modules/.pnpm/b@2.0.0/node_modules/b":              "b@2.0.0 sha512-B",
	}
	if !reflect.DeepEqual(paths(got), want) {
		t.Errorf("got %v\nwant %v", paths(got), want)
	}
}

// Nothing installed yet (no virtual store) is empty, not an error.
func TestScriptEntriesPnpmNoStore(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "pnpm-lock.yaml", pnpmV9Lock)
	if got, err := ScriptEntries(dir, "pnpm"); err != nil || len(got) != 0 {
		t.Errorf("got %v, %v; want empty", got, err)
	}
}

// yarn script approval is deferred for both dialects (Amendment 1).
func TestScriptEntriesYarnDeferred(t *testing.T) {
	for _, lock := range []string{
		"# yarn lockfile v1\n\na@^1.0.0:\n  version \"1.0.0\"\n  integrity sha512-A\n",
		"__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version: 1.0.0\n  checksum: 10c0/abc\n",
	} {
		dir := t.TempDir()
		write(t, dir, "yarn.lock", lock)
		mk(t, dir, "node_modules/a", `{"name":"a","version":"1.0.0"}`)
		if _, err := ScriptEntries(dir, "yarn"); !errors.Is(err, ErrYarnScripts) {
			t.Errorf("yarn: err = %v, want ErrYarnScripts", err)
		}
	}
}

// The manager decides; a different lockfile sitting next to it is ignored.
func TestScriptEntriesUsesGivenManager(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/n":{"version":"1.0.0","integrity":"sha512-N"}}}`)
	if _, err := ScriptEntries(dir, "pnpm"); !os.IsNotExist(err) {
		t.Errorf("pnpm with only package-lock.json: err = %v, want not-exist", err)
	}
	got, err := ScriptEntries(dir, "npm")
	if err != nil || len(got) != 1 || got[0].Path != "node_modules/n" || got[0].Integrity != "sha512-N" {
		t.Errorf("npm: %v %v", got, err)
	}
	if _, err := ScriptEntries(dir, "pip"); err == nil {
		t.Error("pip must be refused")
	}
}

// The package-path grammar every script dir must match (contract #12, S2).
func TestValidPath(t *testing.T) {
	for _, ok := range []string{
		"node_modules/a", "node_modules/@s/a", "node_modules/a/node_modules/@s/b",
		"packages/web/node_modules/a", // npm workspace key
		"node_modules/.pnpm/@s+a@1.0.0_react@18.2.0/node_modules/@s/a",
		"node_modules/Legacy_Name", "node_modules/a.b-c~d",
	} {
		if !ValidPath(ok) {
			t.Errorf("ValidPath(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{
		"", "node_modules", "node_modules/", "/node_modules/a", "node_modules//a",
		"node_modules/../a", "node_modules/a/..", "node_modules/./a", "../node_modules/a",
		"node_modules/.bin", "node_modules/@s", "node_modules/@s/.x", "node_modules/@/a",
		"node_modules/a:b", "node_modules/a,b", `node_modules\a`, "node_modules/a\x1b",
		"src/a", "node_modules/a/src", "node_modules/a b",
	} {
		if ValidPath(bad) {
			t.Errorf("ValidPath(%q) = true, want false", bad)
		}
	}
}

// P2: any layout that moves package dirs away from node_modules/.pnpm fails
// closed (the config is only used to refuse); the default layout passes.
func TestPnpmLayoutFailsClosed(t *testing.T) {
	cases := map[string]map[string]string{
		"custom store (.modules.yaml)": {"node_modules/.modules.yaml": "nodeLinker: isolated\nvirtualStoreDir: /home/u/elsewhere\n"},
		"global virtual store":         {"node_modules/.modules.yaml": "enableGlobalVirtualStore: true\n"},
		"hoisted (.npmrc)":             {".npmrc": "node-linker=hoisted\n"},
		"pnp (workspace yaml)":         {"pnpm-workspace.yaml": "nodeLinker: pnp\n"},
		"custom store (.npmrc)":        {".npmrc": "virtual-store-dir=../vs\n"},
		"no .pnpm dir":                 {"node_modules/x/package.json": "{}"},
	}
	for name, files := range cases {
		dir := t.TempDir()
		write(t, dir, "pnpm-lock.yaml", pnpmV9Lock)
		for f, body := range files {
			mk(t, dir, filepath.Dir(f), "")
			write(t, dir, f, body)
		}
		if name != "no .pnpm dir" {
			mk(t, dir, "node_modules/.pnpm/esbuild@0.20.0/node_modules/esbuild", "")
		}
		if _, err := ScriptEntries(dir, "pnpm"); !errors.Is(err, ErrPnpmLayout) {
			t.Errorf("%s: err = %v, want ErrPnpmLayout", name, err)
		}
	}
	dir := t.TempDir()
	write(t, dir, "pnpm-lock.yaml", pnpmV9Lock)
	mk(t, dir, "node_modules/.pnpm/esbuild@0.20.0/node_modules/esbuild", "")
	write(t, dir, "node_modules/.modules.yaml", "nodeLinker: isolated\nvirtualStoreDir: .pnpm\n")
	if got, err := ScriptEntries(dir, "pnpm"); err != nil || len(got) != 1 {
		t.Errorf("default layout: %v %v", got, err)
	}
}

// L-3: lockfile packages with NO matching store dir is a layout we don't
// understand (fail closed), and store dirs nobody claimed are listed.
func TestPnpmZeroMatchAndUnmatched(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "pnpm-lock.yaml", pnpmV9Lock)
	mk(t, dir, "node_modules/.pnpm/somethingelse@1.0.0/node_modules/somethingelse", "")
	if _, err := ScriptEntries(dir, "pnpm"); !errors.Is(err, ErrPnpmLayout) {
		t.Errorf("zero matches: err = %v, want ErrPnpmLayout", err)
	}
	long := "very-long-scope+" + strings.Repeat("x", 90) + "_0123456789abcdef0123456789abcdef"
	mk(t, dir, "node_modules/.pnpm/esbuild@0.20.0/node_modules/esbuild", "")
	mk(t, dir, "node_modules/.pnpm/"+long+"/node_modules/@s/longpkg", "")
	mk(t, dir, "node_modules/.pnpm/node_modules/hoisted", "")
	got := PnpmUnmatched(dir)
	want := []string{
		"node_modules/.pnpm/" + long + "/node_modules/@s/longpkg",
		"node_modules/.pnpm/somethingelse@1.0.0/node_modules/somethingelse",
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("unmatched = %v\nwant %v", got, want)
	}
}
