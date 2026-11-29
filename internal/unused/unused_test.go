package unused

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, dir, rel, body string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func unusedNames(r *Report) map[string]bool {
	m := map[string]bool{}
	for _, f := range r.Unused {
		m[f.Name] = true
	}
	return m
}

func evidence(r *Report, name string) string {
	for _, u := range r.Used {
		if u.Name == name {
			return u.Evidence
		}
	}
	return ""
}

func analyze(t *testing.T, dir string) *Report {
	t.Helper()
	r, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFindImports(t *testing.T) {
	src := `
import a from "a";
import { b } from 'b/sub';
import 'side-effect';
export * from "re-export";
const c = require('c');
const d = await import("d");
require.resolve("e");
import type { T } from "type-only";
export type { U } from "type-reexport";
import type from "typenamed";
// import x from "commented-line";
/* const y = require("commented-block"); */
const s = "require('in-string')";
const t2 = 'import z from "in-string-2"';
const re = /from 'in-regex'/;
const tmpl = ` + "`import(\"in-template\")`" + `;
obj.require("member-call");
const n = 4 / 2; const m = "after-division";
`
	got := map[string]bool{}
	typeOnly := map[string]bool{}
	for _, im := range findImports([]byte(src)) {
		got[im.spec] = true
		typeOnly[im.spec] = im.typeOnly
	}
	for _, want := range []string{"a", "b/sub", "side-effect", "re-export", "c", "d", "e", "type-only", "type-reexport", "typenamed"} {
		if !got[want] {
			t.Errorf("missing %q (got %v)", want, got)
		}
	}
	for _, bad := range []string{"commented-line", "commented-block", "in-string", "in-string-2", "in-regex", "in-template", "member-call", "after-division"} {
		if got[bad] {
			t.Errorf("false positive %q", bad)
		}
	}
	if !typeOnly["type-only"] || !typeOnly["type-reexport"] || typeOnly["a"] || typeOnly["typenamed"] {
		t.Errorf("typeOnly wrong: %v", typeOnly)
	}
}

func TestPkgName(t *testing.T) {
	for in, want := range map[string]string{
		"lodash": "lodash", "lodash/fp": "lodash", "@scope/pkg/x": "@scope/pkg", "@scope": "",
		"./rel": "", "../up": "", "/abs": "", "#internal": "", "node:fs": "", "https://x": "",
		"": "", "a b": "",
	} {
		if got := pkgName(in); got != want {
			t.Errorf("pkgName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAnalyzeBasic(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{
	  "dependencies": {"used-dep": "1", "unused-dep": "1", "@scope/lib": "1", "typed": "1"},
	  "devDependencies": {"vitest": "1", "@types/typed": "1", "@types/node": "1", "@types/gone": "1",
	    "eslint-plugin-react": "1", "@typescript-eslint/eslint-plugin": "1", "@babel/preset-env": "1",
	    "ts-node": "1", "tool-with-bin": "1", "only-in-dist": "1"},
	  "optionalDependencies": {"opt-unused": "1"},
	  "scripts": {"test": "vitest run && node -r ts-node/register x.ts", "lint": "./node_modules/.bin/tw --fix"}
	}`)
	write(t, dir, "node_modules/tool-with-bin/package.json", `{"name":"tool-with-bin","bin":{"tw":"cli.js"}}`)
	write(t, dir, "src/index.ts", `import x from "used-dep"; import y from "@scope/lib/deep"; import fs from "node:fs";
import type { Z } from "typed";`)
	write(t, dir, ".eslintrc.json", `{"plugins": ["react"], "extends": ["plugin:@typescript-eslint/recommended"]}`)
	write(t, dir, "babel.config.json", `{"presets": ["@babel/env"]}`)
	write(t, dir, "dist/bundle.js", `require("only-in-dist")`)
	write(t, dir, "node_modules/x/index.js", `require("unused-dep")`)

	r := analyze(t, dir)
	un := unusedNames(r)
	for _, want := range []string{"unused-dep", "opt-unused", "@types/gone", "only-in-dist"} {
		if !un[want] {
			t.Errorf("%s should be unused; unused=%v", want, un)
		}
	}
	for _, used := range []string{"used-dep", "@scope/lib", "typed", "vitest", "@types/typed", "@types/node",
		"eslint-plugin-react", "@typescript-eslint/eslint-plugin", "@babel/preset-env", "ts-node", "tool-with-bin"} {
		if un[used] {
			t.Errorf("%s reported unused; used=%v", used, r.Used)
		}
	}
	if r.Declared != 15 {
		t.Errorf("declared = %d", r.Declared)
	}
	if ev := evidence(r, "typed"); !strings.Contains(ev, "type-only import in src/index.ts") {
		t.Errorf("typed evidence = %q", ev)
	}
	if ev := evidence(r, "eslint-plugin-react"); !strings.Contains(ev, ".eslintrc.json") {
		t.Errorf("eslint evidence = %q", ev)
	}
	if ev := evidence(r, "tool-with-bin"); !strings.Contains(ev, `script "lint"`) {
		t.Errorf("bin evidence = %q", ev)
	}
	for _, f := range r.Unused {
		if f.Name == "opt-unused" && f.Kind != "optionalDependencies" {
			t.Errorf("kind = %q", f.Kind)
		}
	}
}

func TestAnalyzeMonorepoAndSFC(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"workspaces": ["packages/*", "../outside/*"], "devDependencies": {"turbo": "1", "vue-only": "1", "ws-script": "1"}}`)
	write(t, dir, "packages/a/package.json", `{"name":"a","dependencies":{"x":"1"},"scripts":{"build":"ws-script build"}}`)
	write(t, dir, "packages/a/src/App.vue", `<template><p>don't import "nope"</p></template>
<script setup lang="ts">import V from "vue-only"</script>`)
	r := analyze(t, dir)
	un := unusedNames(r)
	if !un["turbo"] || un["vue-only"] || un["ws-script"] {
		t.Errorf("unused = %v used = %v", un, r.Used)
	}
}

func TestVitestCoverageProvider(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"devDependencies":{"vitest":"1","@vitest/coverage-v8":"1","@vitest/coverage-istanbul":"1"},"scripts":{"cov":"vitest run --coverage"}}`)
	if un := unusedNames(analyze(t, dir)); len(un) != 0 {
		t.Errorf("script --coverage: unused = %v", un)
	}
	dir = t.TempDir()
	write(t, dir, "package.json", `{"devDependencies":{"@vitest/coverage-istanbul":"1","@vitest/coverage-v8":"1"}}`)
	write(t, dir, "vitest.config.ts", `export default { test: { coverage: { provider: "istanbul" } } }`)
	if un := unusedNames(analyze(t, dir)); un["@vitest/coverage-istanbul"] || !un["@vitest/coverage-v8"] {
		t.Errorf("config provider: unused = %v", un)
	}
}

// A scoped package has no default bin: `npm test` must not "run" @playwright/test.
func TestScopedNoDefaultBin(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"devDependencies":{"@playwright/test":"1"},"scripts":{"all":"npm test"}}`)
	if !unusedNames(analyze(t, dir))["@playwright/test"] {
		t.Error("scoped package matched by its last segment")
	}
}

func TestNoPackageJSON(t *testing.T) {
	if _, err := Analyze(t.TempDir()); err != ErrNoPackageJSON {
		t.Fatalf("err = %v", err)
	}
}

// U1: a committed symlinked file (src/x.js -> a secret) must never be read.
func TestU1SymlinkedFileNotRead(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "id_rsa.js")
	write(t, filepath.Dir(secret), "id_rsa.js", `require("leaked")`)
	write(t, dir, "package.json", `{"dependencies":{"leaked":"1"}}`)
	if err := os.Symlink(secret, filepath.Join(dir, "x.js")); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	r := analyze(t, dir)
	if !unusedNames(r)["leaked"] {
		t.Fatalf("symlinked file was read: %v", r.Used)
	}
	if r.Skipped.Symlinks != 1 {
		t.Errorf("symlinks skipped = %d", r.Skipped.Symlinks)
	}
	// A symlinked package.json is refused too.
	dir2 := t.TempDir()
	os.Symlink(filepath.Join(dir, "package.json"), filepath.Join(dir2, "package.json"))
	if _, err := Analyze(dir2); err != ErrNoPackageJSON {
		t.Errorf("symlinked package.json: err = %v", err)
	}
}

// U1: a 5 MiB file is skipped and counted, not read.
func TestU1LargeFileSkipped(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"dependencies":{"big":"1"}}`)
	write(t, dir, "big.js", `require("big");`+strings.Repeat(" ", 5<<20))
	r := analyze(t, dir)
	if r.Skipped.TooLarge != 1 || !unusedNames(r)["big"] {
		t.Errorf("too_large = %d unused = %v", r.Skipped.TooLarge, unusedNames(r))
	}
}

// U1: a symlinked dir that loops back to the root ends (never followed).
func TestU1SymlinkDirLoopEnds(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"dependencies":{"a":"1"}}`)
	write(t, dir, "src/a.js", `require("a")`)
	if err := os.Symlink(dir, filepath.Join(dir, "src", "loop")); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	r := analyze(t, dir)
	if r.Skipped.Symlinks != 1 || unusedNames(r)["a"] {
		t.Errorf("symlinks = %d unused = %v", r.Skipped.Symlinks, unusedNames(r))
	}
}

// U1: the file-count and byte caps stop the walk and mark it partial.
func TestU1CapsTruncate(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"dependencies":{"late":"1"}}`)
	for _, n := range []string{"a", "b", "c", "d"} {
		write(t, dir, "src/"+n+".js", `require("late")`)
	}
	defer func(f int, b int64) { maxFiles, maxTotalBytes = f, b }(maxFiles, maxTotalBytes)
	maxFiles = 1 // package.json alone fills it
	r := analyze(t, dir)
	if !r.Skipped.Truncated || !unusedNames(r)["late"] || !strings.Contains(r.Unused[0].Reason, "partial") {
		t.Errorf("file cap: %+v", r)
	}
	maxFiles, maxTotalBytes = 20000, 60
	r = analyze(t, dir)
	if !r.Skipped.Truncated {
		t.Errorf("byte cap not hit: %+v", r.Skipped)
	}
}

// installedBins must not follow node_modules/<dep> outside the project.
func TestInstalledBinsContained(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	write(t, out, "evil/package.json", `{"bin":{"evilbin":"x"}}`)
	write(t, dir, "package.json", `{"devDependencies":{"evil":"1"},"scripts":{"x":"evilbin"}}`)
	os.MkdirAll(filepath.Join(dir, "node_modules"), 0o755)
	if err := os.Symlink(filepath.Join(out, "evil"), filepath.Join(dir, "node_modules", "evil")); err != nil {
		t.Skip(err)
	}
	if !unusedNames(analyze(t, dir))["evil"] {
		t.Error("bin read through a symlink escaping the project")
	}
}

func timed(t *testing.T, limit time.Duration, fn func()) {
	t.Helper()
	start := time.Now()
	fn()
	if d := time.Since(start); d > limit {
		t.Errorf("took %v, limit %v", d, limit)
	}
}

// Review #1: a script with ~430 KB of tokens must not keep a string per token,
// and every kept evidence string is bounded.
func TestHugeScriptBoundedEvidence(t *testing.T) {
	dir := t.TempDir()
	var sb strings.Builder
	for i := 0; sb.Len() < 429<<10; i++ {
		fmt.Fprintf(&sb, "tok%d ", i)
	}
	long := strings.Repeat("s", 5000)
	write(t, dir, "package.json", fmt.Sprintf(`{"dependencies":{"d":"1"},"scripts":{"a":%q,%q:"d run"}}`, sb.String(), long))
	var r *Report
	timed(t, 2*time.Second, func() { r = analyze(t, dir) })
	for _, u := range r.Used {
		if len(u.Evidence) > maxEvidence {
			t.Errorf("evidence %d bytes", len(u.Evidence))
		}
	}
	if len(r.Used) != 1 {
		t.Errorf("used = %v", r.Used)
	}
}

// Review #2: binIndex is built once per Analyze (one lookup per dep), not per
// nested package.json.
func TestBinIndexOncePerAnalyze(t *testing.T) {
	dir := t.TempDir()
	var deps strings.Builder
	for i := 0; i < 30000; i++ {
		if i > 0 {
			deps.WriteString(",")
		}
		fmt.Fprintf(&deps, `"d%d":"1"`, i)
	}
	write(t, dir, "package.json", `{"dependencies":{`+deps.String()+`}}`)
	for i := 0; i < 500; i++ {
		write(t, dir, fmt.Sprintf("packages/p%d/package.json", i), `{"scripts":{"b":"d1 build"}}`)
	}
	a := &analyzer{}
	timed(t, 2*time.Second, func() {
		var err error
		a, err = analyzeWith(dir)
		if err != nil {
			t.Fatal(err)
		}
	})
	if a.binReads != 30000 {
		t.Errorf("bin lookups = %d, want 30000", a.binReads)
	}
}

// Review #3: many --coverage tokens stay linear.
func TestCoverageTokensLinear(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"devDependencies":{"vitest":"1"},"scripts":{"c":"vitest `+strings.Repeat("--coverage ", 90000)+`"}}`)
	timed(t, time.Second, func() { analyze(t, dir) })
}

// Review #7: a wide tree of empty dirs trips the entry cap.
func TestEntryCapTruncates(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"dependencies":{"a":"1"}}`)
	for i := 0; i < 50; i++ {
		os.MkdirAll(filepath.Join(dir, "w", fmt.Sprint(i)), 0o755)
	}
	defer func(n int) { maxEntries = n }(maxEntries)
	maxEntries = 20
	if r := analyze(t, dir); !r.Skipped.Truncated {
		t.Errorf("entry cap not hit: %+v", r.Skipped)
	}
}

// Review #8: a long export list still resolves its `from` (no token window).
func TestLongExportList(t *testing.T) {
	names := make([]string, 300)
	for i := range names {
		names[i] = fmt.Sprintf("Icon%d", i)
	}
	src := "export { " + strings.Join(names, ", ") + " } from 'icons'\nimport {\n" + strings.Join(names, ",\n") + "\n} from \"icons2\""
	got := map[string]bool{}
	for _, im := range findImports([]byte(src)) {
		got[im.spec] = true
	}
	if !got["icons"] || !got["icons2"] {
		t.Errorf("got %v", got)
	}
}

// Review #9: loader chains and query suffixes resolve to the package.
func TestPkgNameLoadersAndQueries(t *testing.T) {
	for in, want := range map[string]string{
		"pkg?raw": "pkg", "@s/p/x?url": "@s/p", "style-loader!css-loader": "style-loader",
		"!!raw-loader!./x.txt": "raw-loader", "-!file-loader!./y": "file-loader", "./x?raw": "",
	} {
		if got := pkgName(in); got != want {
			t.Errorf("pkgName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Review #10: template prefixes holding a full name, and import.meta.resolve.
func TestTemplateAndMetaResolve(t *testing.T) {
	src := "import(`pkg-a/${x}`); require(`@s/b/${y}`); import(`pkg-${z}`); import(`@s/${w}`); import.meta.resolve('meta-pkg');"
	got := map[string]bool{}
	for _, im := range findImports([]byte(src)) {
		got[pkgName(im.spec)] = true
	}
	for _, w := range []string{"pkg-a", "@s/b", "meta-pkg"} {
		if !got[w] {
			t.Errorf("missing %s in %v", w, got)
		}
	}
	if got["pkg-"] || got["pkg"] || len(got) != 3 {
		t.Errorf("partial-name template matched: %v", got)
	}
}

// Review #11: no node_modules — common bin/package mismatches still resolve,
// and the reason says node_modules is missing.
func TestKnownBinsWithoutNodeModules(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"devDependencies":{"typescript":"1","@angular/cli":"1","webpack":"1","webpack-cli":"1","left-pad":"1"},
	  "scripts":{"b":"tsc -p . && ng build && webpack"}}`)
	r := analyze(t, dir)
	un := unusedNames(r)
	if un["typescript"] || un["@angular/cli"] || un["webpack"] || un["webpack-cli"] || !un["left-pad"] {
		t.Errorf("unused = %v", un)
	}
	if !strings.Contains(r.Unused[0].Reason, "node_modules missing") {
		t.Errorf("reason = %q", r.Unused[0].Reason)
	}
}

// Review #12: a dep listed in dev AND optional reports a stable kind; .VUE ext.
func TestDeterministicKindAndUpperExt(t *testing.T) {
	for i := 0; i < 20; i++ {
		dir := t.TempDir()
		write(t, dir, "package.json", `{"devDependencies":{"x":"1"},"optionalDependencies":{"x":"1"},"dependencies":{"v":"1"}}`)
		write(t, dir, "App.VUE", `<template>it's</template><script>import v from "v"</script>`)
		r := analyze(t, dir)
		if len(r.Unused) != 1 || r.Unused[0].Kind != "devDependencies" {
			t.Fatalf("unused = %+v", r.Unused)
		}
	}
}

// Review round 3 #1: script flags are never packages; webpack's -! / !! loader
// prefixes still are.
func TestScriptFlagsNotPackages(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"devDependencies":{"webpack":"1","progress":"1","watch":"1"},"scripts":{"b":"webpack --progress -watch"}}`)
	un := unusedNames(analyze(t, dir))
	if !un["progress"] || !un["watch"] || un["webpack"] {
		t.Errorf("unused = %v", un)
	}
	for in, want := range map[string]string{"-!file-loader!./y": "file-loader", "!!raw-loader!./x": "raw-loader", "--progress": "", "-x": ""} {
		if got := pkgName(in); got != want {
			t.Errorf("pkgName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Review round 3 #3: installed-bin manifests have their own budget; exhausting
// it must not stop the source walk.
func TestBinBudgetDoesNotStarveWalk(t *testing.T) {
	dir := t.TempDir()
	var deps strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&deps, `"b%d":"1",`, i)
		write(t, dir, fmt.Sprintf("node_modules/b%d/package.json", i), `{"bin":{"x":"y"}}`)
	}
	write(t, dir, "package.json", `{"dependencies":{`+deps.String()+`"src-dep":"1"}}`)
	write(t, dir, "src/a.js", `require("src-dep")`)
	defer func(b int64) { maxBinBytes = b }(maxBinBytes)
	maxBinBytes = maxManifestBytes + 64 // room for ~3 tiny manifests, then capped
	r := analyze(t, dir)
	if !r.Skipped.BinsCapped || r.Skipped.Truncated || unusedNames(r)["src-dep"] {
		t.Errorf("skipped=%+v unused=%v", r.Skipped, unusedNames(r))
	}
}
