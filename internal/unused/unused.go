// Package unused finds declared npm dependencies that nothing in the project
// uses: no import/require in JS/TS sources, no bin run from a package.json
// script, no mention in a tool config file. Report-only and offline.
//
// The walk treats the tree as hostile (it can be any dir an MCP client names):
// the source walk never follows a symlink (file or dir), reads regular files
// only, and is bounded by per-file, file-count, entry and total-byte caps. The
// one place a symlink IS followed is node_modules/<dep>/package.json (for bin
// names; pnpm links deps there): EvalSymlinks, then it must resolve inside dir.
package unused

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Caps on the walk; vars so tests can trip them cheaply.
var (
	maxFileBytes     int64 = 1 << 20  // a bigger file is skipped and counted
	maxFiles               = 20000    // files read before the walk stops
	maxTotalBytes    int64 = 64 << 20 // bytes read before the walk stops
	maxDepth               = 64
	maxEntries             = 200000    // dir entries listed (files + dirs) before the walk stops
	maxManifestBytes int64 = 256 << 10 // node_modules/<dep>/package.json read for bins
	maxEvidence            = 200
	maxEvidenceToken       = 64
)

// skipDirs are never descended into: installed code, VCS data, build output.
var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, ".hg": true, ".svn": true, "vendor": true,
	"dist": true, "build": true, "out": true, "coverage": true, ".next": true,
	".nuxt": true, ".svelte-kit": true, ".turbo": true, ".cache": true, ".output": true,
}

var srcExt = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".jsx": true,
	".ts": true, ".mts": true, ".cts": true, ".tsx": true,
	".vue": true, ".svelte": true, ".astro": true,
}

// Finding is one declared dependency nothing uses.
type Finding struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"` // dependencies | devDependencies | optionalDependencies
	Reason string `json:"reason"`
}

// Use is the first evidence that a declared dependency is used.
type Use struct {
	Name     string `json:"name"`
	Evidence string `json:"evidence"`
}

// Skipped counts what the bounded walk refused to read.
type Skipped struct {
	TooLarge   int  `json:"too_large"`
	Symlinks   int  `json:"symlinks"`
	NotRegular int  `json:"not_regular"`
	Unreadable int  `json:"unreadable"`
	Truncated  bool `json:"truncated"` // file-count or byte cap hit: results are partial
}

// Report is the result of Analyze.
type Report struct {
	Declared     int       `json:"declared"`
	FilesScanned int       `json:"files_scanned"`
	Unused       []Finding `json:"unused"`
	Used         []Use     `json:"used"`
	Skipped      Skipped   `json:"skipped"`
	// Set only when a caller (the MCP tool) trims the lists to bound its output.
	UnusedTruncated int `json:"unused_truncated,omitempty"`
	UsedTruncated   int `json:"used_truncated,omitempty"`
}

// ErrNoPackageJSON means dir has no (readable, regular) package.json.
var ErrNoPackageJSON = errors.New("no package.json")

type manifest struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	Scripts              map[string]string `json:"scripts"`
}

type analyzer struct {
	root, rootReal string
	declared       map[string]string   // name -> kind
	used           map[string]string   // declared name -> evidence
	seen           map[string]bool     // any package name referenced (declared or not)
	builtinUsed    string              // evidence a node builtin was imported (for @types/node)
	bins           map[string][]string // bin name -> declared deps providing it, built once
	rep            *Report
	bytes          int64
	entries        int
	binReads       int // test hook: node_modules manifest lookups
	noModules      bool
}

// Analyze reports the declared dependencies of the package.json in dir that
// nothing in dir uses. It reads only inside dir and never touches the network.
func Analyze(dir string) (*Report, error) {
	a, err := analyzeWith(dir)
	if err != nil {
		return nil, err
	}
	return a.rep, nil
}

func analyzeWith(dir string) (*analyzer, error) {
	a := &analyzer{root: dir, declared: map[string]string{}, used: map[string]string{}, seen: map[string]bool{}, rep: &Report{}}
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		a.rootReal = r
	} else {
		return nil, err
	}
	raw, err := a.read(filepath.Join(dir, "package.json"))
	if raw == nil && err == nil && a.rep.Skipped.TooLarge > 0 {
		return nil, fmt.Errorf("package.json is over the %d-byte read cap", maxFileBytes)
	}
	if err != nil || raw == nil {
		return nil, ErrNoPackageJSON
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("package.json: %w", err)
	}
	// Fixed order, first wins: a dep listed twice reports its strongest kind.
	for _, d := range []struct {
		kind string
		deps map[string]string
	}{{"dependencies", m.Dependencies}, {"devDependencies", m.DevDependencies}, {"optionalDependencies", m.OptionalDependencies}} {
		for name := range d.deps {
			if _, dup := a.declared[name]; !dup {
				a.declared[name] = d.kind
			}
		}
	}
	a.rep.Declared = len(a.declared)
	_, err = os.Stat(filepath.Join(dir, "node_modules"))
	a.noModules = err != nil
	a.bins = a.binIndex()
	a.manifestUses("package.json", raw, m.Scripts)
	a.walk(dir, "", 0)
	a.typesUses()

	for name, kind := range a.declared {
		if ev, ok := a.used[name]; ok {
			a.rep.Used = append(a.rep.Used, Use{Name: name, Evidence: ev})
			continue
		}
		a.rep.Unused = append(a.rep.Unused, Finding{Name: name, Kind: kind, Reason: a.reason(name)})
	}
	sort.Slice(a.rep.Unused, func(i, j int) bool { return a.rep.Unused[i].Name < a.rep.Unused[j].Name })
	sort.Slice(a.rep.Used, func(i, j int) bool { return a.rep.Used[i].Name < a.rep.Used[j].Name })
	if a.rep.Unused == nil {
		a.rep.Unused = []Finding{}
	}
	return a, nil
}

func (a *analyzer) reason(name string) string {
	r := fmt.Sprintf("no import/require in %d scanned file(s), no script runs it, no tool config names it", a.rep.FilesScanned)
	if strings.HasPrefix(name, "@types/") {
		r = "type package whose runtime package is unused or absent; " + r
	}
	if a.noModules && !strings.HasPrefix(name, "@types/") {
		r += " (node_modules missing: bins of uninstalled deps resolved from a built-in list only)"
	}
	if a.rep.Skipped.Truncated {
		r += " (walk hit its cap: partial)"
	}
	return r
}

// read returns a file's bytes only if it is a regular, non-symlink file within
// the caps. nil, nil means "skipped" (counted in rep.Skipped).
func (a *analyzer) read(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		a.rep.Skipped.Symlinks++
		return nil, nil
	case !fi.Mode().IsRegular():
		a.rep.Skipped.NotRegular++
		return nil, nil
	case fi.Size() > maxFileBytes:
		a.rep.Skipped.TooLarge++
		return nil, nil
	}
	if a.rep.FilesScanned >= maxFiles || a.bytes+fi.Size() > maxTotalBytes {
		a.rep.Skipped.Truncated = true
		return nil, nil
	}
	b, err := readRegular(path, fi, maxFileBytes)
	if err != nil {
		a.rep.Skipped.Unreadable++
		return nil, nil
	}
	a.rep.FilesScanned++
	a.bytes += int64(len(b))
	return b, nil
}

// readRegular opens path without following a symlink or blocking on a FIFO,
// and reads it only if it is still a regular file (the one lstat'ed as fi, when
// given) of at most limit bytes. Closes the lstat→open swap race.
func readRegular(path string, fi os.FileInfo, limit int64) ([]byte, error) {
	f, err := openNoFollow(path, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi2, err := f.Stat()
	if err != nil || !fi2.Mode().IsRegular() || (fi != nil && !os.SameFile(fi, fi2)) || fi2.Size() > limit {
		return nil, errors.New("not the regular file that was checked")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("read failed or over limit")
	}
	return b, nil
}

// listDir lists a directory (no-follow), batched, charging every entry to the
// maxEntries budget so a huge or wide tree ends the walk instead of the host.
func (a *analyzer) listDir(dir string) []os.DirEntry {
	f, err := openNoFollow(dir, true)
	if err != nil {
		a.rep.Skipped.Unreadable++
		return nil
	}
	defer f.Close()
	var ents []os.DirEntry
	for {
		batch, err := f.ReadDir(256)
		a.entries += len(batch)
		if a.entries > maxEntries {
			a.rep.Skipped.Truncated = true
			return nil
		}
		ents = append(ents, batch...)
		if err != nil || len(batch) == 0 {
			break
		}
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	return ents
}

func (a *analyzer) walk(dir, rel string, depth int) {
	if depth > maxDepth || a.rep.Skipped.Truncated {
		return
	}
	for _, e := range a.listDir(dir) {
		if a.rep.Skipped.Truncated {
			return
		}
		name, path := e.Name(), filepath.Join(dir, e.Name())
		relPath := filepath.ToSlash(filepath.Join(rel, name))
		// ReadDir reports the entry itself (lstat): a symlink is never followed.
		if e.Type()&os.ModeSymlink != 0 {
			a.rep.Skipped.Symlinks++
			continue
		}
		if e.IsDir() {
			if !skipDirs[name] {
				a.walk(path, relPath, depth+1)
			}
			continue
		}
		cfg := configKind(name)
		isSrc := srcExt[strings.ToLower(filepath.Ext(name))]
		isNestedManifest := name == "package.json" && rel != ""
		if !isSrc && cfg == "" && !isNestedManifest {
			continue
		}
		if !e.Type().IsRegular() {
			a.rep.Skipped.NotRegular++
			continue
		}
		b, err := a.read(path)
		if err != nil || b == nil {
			continue
		}
		if isNestedManifest {
			var m manifest
			if json.Unmarshal(b, &m) == nil {
				a.manifestUses(relPath, b, m.Scripts)
			}
			continue
		}
		if isSrc {
			code := b
			switch strings.ToLower(filepath.Ext(name)) {
			case ".vue", ".svelte", ".astro":
				code = scriptBlocks(b)
			}
			for _, im := range findImports(code) {
				how := "import"
				if im.typeOnly {
					how = "type-only import"
				}
				a.markSpec(im.spec, func() string { return how + " in " + relPath })
			}
		}
		if cfg != "" {
			a.configUses(cfg, relPath, b)
		}
	}
}

var (
	scriptTagRe   = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script>`)
	frontmatterRe = regexp.MustCompile(`(?s)\A\s*---\n(.*?)\n---`)
)

// scriptBlocks keeps only the code parts of a .vue/.svelte/.astro file.
func scriptBlocks(b []byte) []byte {
	var out []byte
	if m := frontmatterRe.FindSubmatch(b); m != nil {
		out = append(out, m[1]...)
		out = append(out, '\n')
	}
	for _, m := range scriptTagRe.FindAllSubmatch(b, -1) {
		out = append(out, m[1]...)
		out = append(out, '\n')
	}
	return out
}

var builtins = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`assert async_hooks buffer child_process cluster console constants crypto
		dgram diagnostics_channel dns domain events fs http http2 https inspector module net os path
		perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls
		trace_events tty url util v8 vm wasi worker_threads zlib test`) {
		builtins[n] = true
	}
}

var nameRe = regexp.MustCompile(`^(@[a-zA-Z0-9][\w.~-]*/)?[a-zA-Z0-9][\w.~-]*$`)

// pkgName maps a module specifier to its package name ("" if it is relative,
// absolute, a URL, a subpath import or otherwise not a package).
func pkgName(spec string) string {
	// webpack loader chains ("!!raw-loader!./x", "style-loader!css-loader") and
	// query suffixes ("pkg?raw"): the package is the first segment.
	spec = strings.TrimLeft(spec, "!-")
	if i := strings.IndexAny(spec, "?!"); i >= 0 {
		spec = spec[:i]
	}
	if spec == "" || strings.ContainsAny(spec, ":\\ ") || spec[0] == '.' || spec[0] == '/' || spec[0] == '#' {
		return ""
	}
	parts := strings.Split(spec, "/")
	name := parts[0]
	if spec[0] == '@' {
		if len(parts) < 2 {
			return ""
		}
		name = parts[0] + "/" + parts[1]
	}
	if !nameRe.MatchString(name) {
		return ""
	}
	return name
}

// markSpec records a module specifier seen in code.
func (a *analyzer) markSpec(spec string, evidence func() string) {
	name := pkgName(spec)
	if strings.HasPrefix(spec, "node:") || (builtins[name] && a.declared[name] == "") {
		if a.builtinUsed == "" {
			a.builtinUsed = clip("node builtin " + evidence())
		}
		return
	}
	if name != "" {
		a.mark(name, evidence)
	}
}

// mark records a use of name. Evidence is built lazily and only for the first
// use of a declared dep, so hostile input can't make us keep a string per token.
func (a *analyzer) mark(name string, evidence func() string) {
	if len(a.seen) < maxEntries || a.seen[name] {
		a.seen[name] = true
	}
	if _, ok := a.declared[name]; !ok {
		return
	}
	if _, done := a.used[name]; !done {
		a.used[name] = clip(evidence())
	}
}

// clip bounds a string kept in the report (evidence, tokens from the repo).
func clip(s string) string {
	if len(s) > maxEvidence {
		return s[:maxEvidence-3] + "..."
	}
	return s
}

func clipToken(s string) string {
	if len(s) > maxEvidenceToken {
		return s[:maxEvidenceToken-3] + "..."
	}
	return s
}

// manifestUses handles a package.json: bins/packages its scripts run, and the
// tool configs that can live inside it (eslintConfig, babel, prettier, …).
func (a *analyzer) manifestUses(relPath string, raw []byte, scripts map[string]string) {
	names := make([]string, 0, len(scripts))
	for k := range scripts {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, s := range names {
		toks := scriptTokens(scripts[s])
		hasVitest := false
		for _, tok := range toks {
			hasVitest = hasVitest || tok == "vitest"
		}
		for _, tok := range toks {
			ev := func() string {
				return fmt.Sprintf("script %q in %s runs %s", clipToken(s), clipToken(relPath), clipToken(tok))
			}
			// vitest --coverage loads its provider package implicitly.
			if tok == "--coverage" && hasVitest {
				a.mark("@vitest/coverage-v8", ev)
				a.mark("@vitest/coverage-istanbul", ev)
			}
			for _, dep := range a.bins[tok] {
				a.mark(dep, ev)
			}
			if n := pkgName(tok); n != "" {
				a.mark(n, ev)
			}
		}
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil {
		return
	}
	for key, kind := range map[string]string{"eslintConfig": "eslint", "babel": "babel", "prettier": "prettier", "postcss": "postcss", "jest": "generic", "stylelint": "generic"} {
		if v, ok := top[key]; ok {
			a.configUses(kind, relPath+" ("+key+")", v)
		}
	}
}

// scriptTokens splits a shell command line into words, also splitting
// --flag=value and stripping a node_modules/.bin/ prefix.
func scriptTokens(cmd string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(cmd, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || strings.ContainsRune("&|;()<>\"'`=", r)
	}) {
		w = strings.TrimPrefix(w, "./")
		w = strings.TrimPrefix(w, "node_modules/.bin/")
		if w != "" {
			out = append(out, w)
		}
	}
	return out
}

// binIndex maps bin name -> declared dep, from each installed dep's own
// package.json (only when it resolves inside the project), falling back to the
// unscoped package name.
func (a *analyzer) binIndex() map[string][]string {
	idx := map[string][]string{}
	for bin, pkgs := range knownBins {
		for _, p := range pkgs {
			if _, ok := a.declared[p]; ok {
				idx[bin] = append(idx[bin], p)
			}
		}
	}
	for name := range a.declared {
		if !strings.HasPrefix(name, "@") { // a scoped pkg has no default bin name
			idx[name] = append(idx[name], name)
		}
		for _, b := range a.installedBins(name) {
			idx[b] = append(idx[b], name)
		}
	}
	return idx
}

func (a *analyzer) installedBins(name string) []string {
	a.binReads++
	if !nameRe.MatchString(name) {
		return nil
	}
	p, err := filepath.EvalSymlinks(filepath.Join(a.root, "node_modules", filepath.FromSlash(name), "package.json"))
	if err != nil || !strings.HasPrefix(p, a.rootReal+string(filepath.Separator)) {
		return nil
	}
	if a.bytes+maxManifestBytes > maxTotalBytes {
		a.rep.Skipped.Truncated = true
		return nil
	}
	raw, err := readRegular(p, nil, maxManifestBytes)
	if err != nil {
		return nil
	}
	a.bytes += int64(len(raw))
	var m struct {
		Bin json.RawMessage `json:"bin"`
	}
	if json.Unmarshal(raw, &m) != nil || len(m.Bin) == 0 {
		return nil
	}
	var one string
	if json.Unmarshal(m.Bin, &one) == nil {
		return []string{name[strings.LastIndex(name, "/")+1:]}
	}
	var many map[string]string
	if json.Unmarshal(m.Bin, &many) != nil {
		return nil
	}
	out := make([]string, 0, len(many))
	for k := range many {
		out = append(out, k)
	}
	return out
}

// knownBins: common bins whose name differs from their package, so a fresh
// clone (no node_modules) still credits them.
var knownBins = map[string][]string{
	"tsc": {"typescript"}, "tsserver": {"typescript"}, "ng": {"@angular/cli"},
	"nest": {"@nestjs/cli"}, "vue-cli-service": {"@vue/cli-service"},
	"playwright": {"@playwright/test", "playwright"}, "babel": {"@babel/cli"},
	"changeset": {"@changesets/cli"}, "commitlint": {"@commitlint/cli"},
	"firebase": {"firebase-tools"}, "sequelize": {"sequelize-cli"},
	"biome": {"@biomejs/biome"}, "svelte-kit": {"@sveltejs/kit"},
	"storybook": {"storybook", "@storybook/cli"}, "sb": {"storybook", "@storybook/cli"},
	"gulp": {"gulp-cli", "gulp"}, "grunt": {"grunt-cli"}, "postcss": {"postcss-cli"},
	"_mocha": {"mocha"}, "webpack": {"webpack-cli", "webpack"}, "cdk": {"aws-cdk"},
	"wdio": {"@wdio/cli"}, "lerna": {"lerna"}, "remix": {"@remix-run/dev"},
	"expo": {"expo", "expo-cli"}, "react-native": {"react-native", "@react-native-community/cli"},
	"swc": {"@swc/cli"}, "tsx": {"tsx"}, "vercel": {"vercel"}, "eas": {"eas-cli"},
}

// configKind classifies a tool config file by basename ("" = not a config).
func configKind(name string) string {
	l := strings.ToLower(name)
	switch {
	case strings.HasPrefix(l, ".eslintrc") || strings.HasPrefix(l, "eslint.config."):
		return "eslint"
	case strings.HasPrefix(l, ".babelrc") || strings.HasPrefix(l, "babel.config."):
		return "babel"
	case strings.HasPrefix(l, ".prettierrc") || strings.HasPrefix(l, "prettier.config."):
		return "prettier"
	case strings.HasPrefix(l, ".postcssrc") || strings.HasPrefix(l, "postcss.config."):
		return "postcss"
	case strings.HasPrefix(l, "tsconfig") && strings.HasSuffix(l, ".json"), l == "jsconfig.json":
		return "tsconfig"
	case strings.Contains(l, ".config."), strings.HasPrefix(l, ".") && strings.Contains(l, "rc"):
		return "generic"
	}
	return ""
}

var wordRe = regexp.MustCompile(`@?[A-Za-z0-9][\w.~-]*(?:/[\w.~-]+)*`)

// configUses marks deps a tool config names, expanding each tool's shorthand
// (eslint "react" -> eslint-plugin-react, babel "@babel/env" -> @babel/preset-env…).
func (a *analyzer) configUses(kind, relPath string, b []byte) {
	for _, w := range wordRe.FindAllString(strings.ReplaceAll(string(b), "plugin:", " "), -1) {
		base := pkgName(w)
		if base == "" {
			continue
		}
		ev := func() string { return fmt.Sprintf("named in %s (%s config)", relPath, kind) }
		for _, c := range configCandidates(kind, base) {
			a.mark(c, ev)
		}
	}
}

func configCandidates(kind, n string) []string {
	out := []string{n}
	scope, short := "", n
	if i := strings.Index(n, "/"); i > 0 {
		scope, short = n[:i], n[i+1:]
	}
	prefixed := func(prefixes ...string) {
		for _, p := range prefixes {
			if scope == "" {
				out = append(out, p+n)
			} else {
				out = append(out, scope+"/"+p+short, scope+"/"+strings.TrimSuffix(p, "-"))
			}
		}
	}
	switch kind {
	case "eslint":
		prefixed("eslint-plugin-", "eslint-config-")
	case "babel":
		prefixed("babel-plugin-", "babel-preset-", "plugin-", "preset-")
	case "prettier":
		prefixed("prettier-plugin-")
	case "postcss":
		prefixed("postcss-")
	case "tsconfig":
		out = append(out, "@types/"+n)
	case "generic":
		if n == "v8" || n == "istanbul" { // vitest coverage.provider
			out = append(out, "@vitest/coverage-"+n)
		}
	}
	return out
}

// typesUses: @types/x is used when x is used (or, for @types/node, when a node
// builtin is imported).
func (a *analyzer) typesUses() {
	for name := range a.declared {
		if !strings.HasPrefix(name, "@types/") {
			continue
		}
		if _, ok := a.used[name]; ok {
			continue
		}
		base := strings.TrimPrefix(name, "@types/")
		if base == "node" {
			if a.builtinUsed != "" {
				a.used[name] = a.builtinUsed
			}
			continue
		}
		if i := strings.Index(base, "__"); i > 0 {
			base = "@" + base[:i] + "/" + base[i+2:]
		}
		if a.seen[base] {
			ev := a.used[base]
			if ev == "" {
				ev = "referenced"
			}
			a.used[name] = clip("types for " + base + " (" + ev + ")")
		}
	}
}
