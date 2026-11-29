package lockfile

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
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

// yarn classic: node_modules walk (scoped + nested), bound to yarn.lock's
// integrity; a dir the lockfile doesn't vouch for gets no hash; dot-dirs and
// symlinks are not walked.
func TestScriptEntriesYarnClassic(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "yarn.lock", `# yarn lockfile v1

a@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz"
  integrity sha512-A

c@^3.0.0:
  version "3.0.0"
  integrity sha512-C
`)
	mk(t, dir, "node_modules/a", `{"name":"a","version":"1.0.0"}`)
	mk(t, dir, "node_modules/a/node_modules/c", `{"name":"c","version":"3.0.0"}`)
	mk(t, dir, "node_modules/@s/b", `{"name":"@s/b","version":"2.0.0"}`)
	mk(t, dir, "node_modules/.bin", "")
	mk(t, dir, "node_modules/nopkgjson", "")
	outside := t.TempDir()
	mk(t, outside, "x", `{"name":"x","version":"1.0.0"}`)
	if err := os.Symlink(filepath.Join(outside, "x"), filepath.Join(dir, "node_modules", "x")); err != nil {
		t.Fatal(err)
	}
	got, err := ScriptEntries(dir, "yarn")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"node_modules/a":                "a@1.0.0 sha512-A",
		"node_modules/a/node_modules/c": "c@3.0.0 sha512-C",
		"node_modules/@s/b":             "@s/b@2.0.0 ",
	}
	if !reflect.DeepEqual(paths(got), want) {
		t.Errorf("got %v\nwant %v", paths(got), want)
	}
}

func TestScriptEntriesYarnBerryDeferred(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "yarn.lock", "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version: 1.0.0\n  checksum: 10c0/abc\n")
	if _, err := ScriptEntries(dir, "yarn"); !errors.Is(err, ErrBerryScripts) {
		t.Errorf("berry: err = %v, want ErrBerryScripts", err)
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
