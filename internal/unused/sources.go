package unused

// Non-import evidence of use: package.json scripts (bins), tool config files
// and their plugin shorthands, and @types packages.

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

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
			if strings.HasPrefix(tok, "-") { // a flag, never a package or bin
				continue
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
	if a.binBytes+maxManifestBytes > maxBinBytes {
		a.rep.Skipped.BinsCapped = true
		return nil
	}
	raw, err := readRegular(p, nil, maxManifestBytes)
	if err != nil {
		return nil
	}
	a.binBytes += int64(len(raw))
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
