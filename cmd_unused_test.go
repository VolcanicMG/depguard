package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"depguard/internal/config"
)

func unusedProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"),
		[]byte(`{"dependencies":{"used":"1","evil\u001b[31mname":"1"}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "index.js"), []byte(`require("used")`), 0o644)
	return dir
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	err := fn()
	w.Close()
	os.Stdout = old
	b, _ := io.ReadAll(r)
	return string(b), err
}

func TestCmdUnusedText(t *testing.T) {
	out, err := captureStdout(t, func() error { return cmdUnused([]string{unusedProject(t)}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "1 of 2 declared") || !strings.Contains(out, "evil[31mname") || strings.Contains(out, "\x1b[31mname") {
		t.Errorf("text output (escape must be stripped):\n%q", out)
	}
}

func TestCmdUnusedJSON(t *testing.T) {
	out, err := captureStdout(t, func() error { return cmdUnused([]string{"--json", unusedProject(t)}) })
	if err != nil {
		t.Fatal(err)
	}
	var rep UnusedReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if len(rep.Unused) != 1 || len(rep.Used) != 1 || rep.Used[0].Evidence != "import in index.js" {
		t.Errorf("json = %+v", rep)
	}
	for _, k := range []string{`"unused"`, `"used"`, `"evidence"`, `"skipped"`, `"files_scanned"`} {
		if !strings.Contains(out, k) {
			t.Errorf("json missing %s", k)
		}
	}
}

func TestCmdUnusedNoPackageJSON(t *testing.T) {
	if err := cmdUnused([]string{t.TempDir()}); err == nil || !strings.Contains(err.Error(), "package.json") {
		t.Errorf("err = %v", err)
	}
	if err := cmdUnused([]string{"--bogus"}); err == nil {
		t.Error("unknown flag accepted")
	}
	if err := cmdUnused([]string{t.TempDir(), t.TempDir()}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Errorf("extra positional arg: err = %v", err)
	}
}

// The check signal is opt-in: nil unless flag: unused, and nil for non-npm dirs.
func TestUnusedFindingsOptIn(t *testing.T) {
	dir := unusedProject(t)
	cfg := config.Defaults()
	if rep, err := unusedFindings(dir, cfg); rep != nil || err != nil {
		t.Errorf("flag off: %v %v", rep, err)
	}
	if unusedStatusLine(dir, cfg) == "" || unusedStatusLine(t.TempDir(), cfg) != "" {
		t.Error("status row: shown for npm dirs only")
	}
	cfg.Flag = append(cfg.Flag, "unused")
	rep, err := unusedFindings(dir, cfg)
	if err != nil || rep == nil || len(rep.Unused) != 1 {
		t.Fatalf("flag on: %+v %v", rep, err)
	}
	if rep, err := unusedFindings(t.TempDir(), cfg); rep != nil || err != nil {
		t.Errorf("no package.json: %v %v", rep, err)
	}
	var buf bytes.Buffer
	printUnused(&buf, nil)
	if buf.Len() != 0 {
		t.Error("nil report printed")
	}
}

func TestMCPFindUnused(t *testing.T) {
	found := false
	for _, d := range toolDefs() {
		found = found || d["name"] == "find_unused_dependencies"
	}
	if !found {
		t.Fatal("tool not listed")
	}
	params, _ := json.Marshal(map[string]any{"name": "find_unused_dependencies", "arguments": map[string]string{"dir": unusedProject(t)}})
	res := callTool(params)
	text := res["content"].([]map[string]any)[0]["text"].(string)
	if res["isError"] != false || !strings.HasPrefix(text, untrustedBanner) || !strings.Contains(text, `"evidence"`) {
		t.Errorf("result = %v", res)
	}
	params, _ = json.Marshal(map[string]any{"name": "find_unused_dependencies", "arguments": map[string]string{}})
	if callTool(params)["isError"] != true {
		t.Error("missing dir accepted")
	}
}

// Review #4: MCP output is bounded however many deps a package.json declares.
func TestMCPUnusedBounded(t *testing.T) {
	dir := t.TempDir()
	var deps, src strings.Builder
	for i := 0; i < 50000; i++ {
		if i > 0 {
			deps.WriteString(",")
		}
		fmt.Fprintf(&deps, `"d%d":"1"`, i)
		if i%2 == 0 {
			fmt.Fprintf(&src, "require(\"d%d\");\n", i)
		}
	}
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{`+deps.String()+`}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "a.js"), []byte(src.String()), 0o644)
	params, _ := json.Marshal(map[string]any{"name": "find_unused_dependencies", "arguments": map[string]string{"dir": dir}})
	res := callTool(params)
	text := res["content"].([]map[string]any)[0]["text"].(string)
	if wire, _ := json.Marshal(res); len(wire) > mcpUnusedMaxBytes || res["isError"] != false {
		t.Fatalf("text = %d bytes, isError=%v: %.200s", len(text), res["isError"], text)
	}
	if !strings.Contains(text, `"used_truncated"`) || !strings.Contains(text, `"unused_truncated"`) {
		t.Error("truncation counts missing")
	}
}

// Review #5: the MCP dir must be an absolute directory.
func TestMCPUnusedDirValidation(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	os.WriteFile(file, []byte("x"), 0o644)
	for _, d := range []string{"relative/dir", ".", file, "/no/such/dir/x"} {
		params, _ := json.Marshal(map[string]any{"name": "find_unused_dependencies", "arguments": map[string]string{"dir": d}})
		if callTool(params)["isError"] != true {
			t.Errorf("dir %q accepted", d)
		}
	}
}

// Review round 3 #2: the cap holds on the ENCODED result (escaping inflates it)
// at every size around the boundary, and a report that fits is not trimmed.
func TestMCPUnusedCapAtBoundary(t *testing.T) {
	for _, n := range []int{100, 1500, 2000, 2500, 3000, 3500, 4000} {
		dir := t.TempDir()
		var deps strings.Builder
		for i := 0; i < n; i++ {
			if i > 0 {
				deps.WriteString(",")
			}
			fmt.Fprintf(&deps, `"dep-%d":"1"`, i)
		}
		os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{`+deps.String()+`}}`), 0o644)
		params, _ := json.Marshal(map[string]any{"name": "find_unused_dependencies", "arguments": map[string]string{"dir": dir}})
		res := callTool(params)
		wire, _ := json.Marshal(res)
		if len(wire) > mcpUnusedMaxBytes-64 {
			t.Errorf("n=%d: encoded result %d bytes > cap", n, len(wire))
		}
		if n == 100 && strings.Contains(res["content"].([]map[string]any)[0]["text"].(string), "unused_truncated") {
			t.Error("small report was trimmed")
		}
	}
}
