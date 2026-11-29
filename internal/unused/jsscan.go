package unused

import "strings"

// A tiny JS/TS tokenizer: just enough to find module specifiers in real code
// and NOT in comments, strings or regex literals. Not a parser; it never fails,
// it only under- or over-reports on very odd input.

type tokKind uint8

const (
	tIdent  tokKind = iota // identifiers, keywords and numbers
	tString                // '…' "…" and `…` without ${}
	tPunct                 // any other single char
	tTmpl                  // a template with ${}: text is its static prefix
)

type token struct {
	kind tokKind
	text string
}

// keywords after which a `/` starts a regex literal rather than a division.
var regexAfterKeyword = map[string]bool{
	"return": true, "typeof": true, "instanceof": true, "in": true, "of": true,
	"new": true, "delete": true, "void": true, "throw": true, "case": true,
	"do": true, "else": true, "yield": true, "await": true,
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func tokenize(src []byte) []token {
	var toks []token
	n := len(src)
	for i := 0; i < n; {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '/' && i+1 < n && src[i+1] == '/':
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && src[i+1] == '*':
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i += 2
		case c == '\'' || c == '"':
			j := i + 1
			for j < n && src[j] != c && src[j] != '\n' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			if j > n {
				j = n
			}
			toks = append(toks, token{tString, string(src[i+1 : j])})
			i = j + 1
		case c == '`':
			j, plain := i+1, true
			for j < n && src[j] != '`' {
				switch {
				case src[j] == '\\':
					j += 2
				case src[j] == '$' && j+1 < n && src[j+1] == '{':
					plain = false
					depth := 0
					for j < n {
						if src[j] == '{' {
							depth++
						} else if src[j] == '}' {
							depth--
							if depth == 0 {
								break
							}
						}
						j++
					}
					j++
				default:
					j++
				}
			}
			if j > n {
				j = n
			}
			if plain {
				toks = append(toks, token{tString, string(src[i+1 : j])})
			} else {
				pre := string(src[i+1 : j])
				if k := strings.Index(pre, "${"); k >= 0 {
					pre = pre[:k]
				}
				toks = append(toks, token{tTmpl, pre})
			}
			i = j + 1
		case c == '/' && startsRegex(toks):
			j, inClass := i+1, false
			for j < n && src[j] != '\n' {
				if src[j] == '\\' {
					j += 2
					continue
				}
				if src[j] == '[' {
					inClass = true
				} else if src[j] == ']' {
					inClass = false
				} else if src[j] == '/' && !inClass {
					break
				}
				j++
			}
			i = j + 1
			toks = append(toks, token{tPunct, "/re/"})
		case isIdentByte(c):
			j := i
			for j < n && isIdentByte(src[j]) {
				j++
			}
			toks = append(toks, token{tIdent, string(src[i:j])})
			i = j
		default:
			toks = append(toks, token{tPunct, string(c)})
			i++
		}
	}
	return toks
}

// startsRegex: a `/` after an operand (identifier, literal, `)` or `]`) is a
// division; anywhere else it opens a regex literal.
func startsRegex(toks []token) bool {
	if len(toks) == 0 {
		return true
	}
	t := toks[len(toks)-1]
	switch t.kind {
	case tIdent:
		return regexAfterKeyword[t.text]
	case tString, tTmpl:
		return false
	}
	return t.text != ")" && t.text != "]"
}

// importSpec is one module specifier found in code.
type importSpec struct {
	spec     string
	typeOnly bool // `import type … from` / `export type … from`
}

// findImports returns the specifiers of static import/export-from, side-effect
// imports, dynamic import(), require(), require.resolve() and
// import.meta.resolve(). A template argument (`pkg/${x}`) counts when its
// static prefix already holds the whole package name.
func findImports(src []byte) []importSpec {
	toks := tokenize(src)
	var out []importSpec
	at := func(i int, k tokKind, text string) bool {
		return i < len(toks) && toks[i].kind == k && (text == "" || toks[i].text == text)
	}
	// arg reports the specifier at i: a string, or a template whose prefix is
	// "<package-name>/…".
	arg := func(i int) (string, bool) {
		if i >= len(toks) {
			return "", false
		}
		switch toks[i].kind {
		case tString:
			return toks[i].text, true
		case tTmpl:
			p := toks[i].text
			if n := pkgName(p); n != "" && strings.HasPrefix(p, n+"/") {
				return n, true
			}
		}
		return "", false
	}
	stmt := -1 // index of the current statement's import/export keyword
	for i, t := range toks {
		if t.text == ";" {
			stmt = -1
		}
		if t.kind != tIdent {
			continue
		}
		// Skip property accesses like obj.require(…) / obj.import(…).
		if i > 0 && toks[i-1].text == "." && t.text != "resolve" {
			continue
		}
		switch t.text {
		case "require":
			if s, ok := arg(i + 2); ok && at(i+1, tPunct, "(") {
				out = append(out, importSpec{spec: s})
			} else if s, ok := arg(i + 4); ok && at(i+1, tPunct, ".") && at(i+2, tIdent, "resolve") && at(i+3, tPunct, "(") {
				out = append(out, importSpec{spec: s})
			}
		case "import", "export":
			if t.text == "import" {
				if s, ok := arg(i + 2); ok && at(i+1, tPunct, "(") {
					out = append(out, importSpec{spec: s})
					continue
				}
				if s, ok := arg(i + 6); ok && at(i+1, tPunct, ".") && at(i+2, tIdent, "meta") && at(i+3, tPunct, ".") && at(i+4, tIdent, "resolve") && at(i+5, tPunct, "(") {
					out = append(out, importSpec{spec: s})
					continue
				}
				if at(i+1, tString, "") {
					out = append(out, importSpec{spec: toks[i+1].text})
					continue
				}
			}
			stmt = i
		case "from":
			// Linear: the statement's keyword is tracked going forward, so a
			// long `export { …hundreds of names } from 'pkg'` still resolves.
			if !at(i+1, tString, "") || stmt < 0 {
				continue
			}
			typeOnly := at(stmt+1, tIdent, "type") && !at(stmt+2, tIdent, "from") && !at(stmt+2, tPunct, ",") && !at(stmt+2, tPunct, "=")
			out = append(out, importSpec{spec: toks[i+1].text, typeOnly: typeOnly})
			stmt = -1
		}
	}
	return out
}
