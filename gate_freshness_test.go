package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"depguard/internal/config"
	"depguard/internal/freshness"
	"depguard/internal/waivers"
)

func TestConfirmCooldownAskpassAccept(t *testing.T) {
	t.Setenv("GIT_ASKPASS", writeAskpass(t, "echo a\n"))
	dir := t.TempDir()
	cfg := config.Config{Registry: noSafeVersionServer(t), Cooldown: 14 * 24 * time.Hour}
	wf := &waivers.File{Schema: 1, Ignores: map[string]waivers.Entry{}}
	active := []freshness.Violation{{Name: "lodash", Version: "4.17.21", Age: time.Hour}}

	resolved, interactive, err := confirmCooldown(dir, cfg, "npm", active, wf)
	if err != nil {
		t.Fatal(err)
	}
	if !interactive || !resolved {
		t.Fatalf("resolved=%v interactive=%v, want true/true", resolved, interactive)
	}
	if _, err := os.Stat(filepath.Join(dir, waivers.FileName)); err != nil {
		t.Errorf(".guard-ignores not written: %v", err)
	}
}

func TestConfirmCooldownAskpassReject(t *testing.T) {
	t.Setenv("GIT_ASKPASS", writeAskpass(t, "exit 1\n"))
	dir := t.TempDir()
	cfg := config.Config{Registry: noSafeVersionServer(t), Cooldown: 14 * 24 * time.Hour}
	wf := &waivers.File{Schema: 1, Ignores: map[string]waivers.Entry{}}
	active := []freshness.Violation{{Name: "lodash", Version: "4.17.21", Age: time.Hour}}

	resolved, interactive, err := confirmCooldown(dir, cfg, "npm", active, wf)
	if err != nil {
		t.Fatal(err)
	}
	if !interactive || resolved {
		t.Fatalf("resolved=%v interactive=%v, want false/true (non-zero exit = not accepted)", resolved, interactive)
	}
}

func TestConfirmCooldownAskpassTimeout(t *testing.T) {
	old := askpassTimeout
	askpassTimeout = 200 * time.Millisecond
	defer func() { askpassTimeout = old }()
	t.Setenv("GIT_ASKPASS", writeAskpass(t, "sleep 2\necho a\n"))
	dir := t.TempDir()
	cfg := config.Config{Registry: noSafeVersionServer(t), Cooldown: 14 * 24 * time.Hour}
	wf := &waivers.File{Schema: 1, Ignores: map[string]waivers.Entry{}}
	active := []freshness.Violation{{Name: "lodash", Version: "4.17.21", Age: time.Hour}}

	resolved, interactive, err := confirmCooldown(dir, cfg, "npm", active, wf)
	if err != nil {
		t.Fatal(err)
	}
	if !interactive || resolved {
		t.Fatalf("resolved=%v interactive=%v, want false/true (a dead askpass must never hang or count as accepted)", resolved, interactive)
	}
}

// A pip project has no package.json to pin: "p" is not offered and must abort,
// never reach the npm reinstall path.
func TestConfirmCooldownPyPINoPin(t *testing.T) {
	t.Setenv("GIT_ASKPASS", writeAskpass(t, "echo p\n"))
	dir := t.TempDir()
	cfg := config.Config{PyPI: noSafeVersionServer(t), Cooldown: 14 * 24 * time.Hour}
	wf := &waivers.File{Schema: 1, Ignores: map[string]waivers.Entry{}}
	active := []freshness.Violation{{Name: "requests", Version: "2.31.0", Age: time.Hour}}

	resolved, interactive, err := confirmCooldown(dir, cfg, "pypi", active, wf)
	if err != nil {
		t.Fatal(err)
	}
	if !interactive || resolved {
		t.Fatalf("resolved=%v interactive=%v, want false/true", resolved, interactive)
	}
}

// At pre-commit the cooldown judges what the INDEX adds over HEAD, not the tree.
func TestCheckFreshnessPreCommitScopePip(t *testing.T) {
	url, asked := pypiRecorder(t)
	cfg := config.Defaults()
	cfg.PyPI = url
	dir := pipRepo(t, "a==1.0\n")
	writeReq(t, dir, "a==1.0\nb==2.0\n")
	if out, err := exec.Command("git", "-C", dir, "add", "requirements.txt").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v %s", err, out)
	}
	writeReq(t, dir, "a==1.0\nb==2.0\nunstaged==9.9\n")
	wf := &waivers.File{Schema: 1, Ignores: map[string]waivers.Entry{}}
	if err := checkFreshness(hookSnapshot(dir, "pre-commit", nil), cfg, true, false, false, wf, nil, ""); err != nil {
		t.Fatal(err)
	}
	if got := asked(); !reflect.DeepEqual(got, []string{"b/2.0"}) {
		t.Errorf("pre-commit asked %v, want only the staged addition b/2.0", got)
	}
}

// pip cooldown confirm: "a" waives every version; anything else aborts.
func TestConfirmCooldownPyPIAnswers(t *testing.T) {
	active := []freshness.Violation{{Name: "a", Version: "1.0", Age: time.Hour}, {Name: "b", Version: "2.0", Age: time.Hour}}
	for answer, resolved := range map[string]bool{"a": true, "accept": true, "N": false, "": false, "garbage": false, "pin": false, "p": false} {
		t.Run("answer="+answer, func(t *testing.T) {
			t.Setenv("GIT_ASKPASS", writeAskpass(t, "echo '"+answer+"'\n"))
			dir := t.TempDir()
			cfg := config.Config{PyPI: noSafeVersionServer(t), Cooldown: 14 * 24 * time.Hour}
			wf := &waivers.File{Schema: 1, Ignores: map[string]waivers.Entry{}}
			got, interactive, err := confirmCooldown(dir, cfg, "pypi", active, wf)
			if err != nil || !interactive || got != resolved {
				t.Fatalf("resolved=%v interactive=%v err=%v, want resolved=%v", got, interactive, err, resolved)
			}
			if resolved && !reflect.DeepEqual(wf.IDs(), []string{"cooldown:a@1.0", "cooldown:b@2.0"}) {
				t.Errorf("waivers = %v", wf.IDs())
			}
			if !resolved && len(wf.IDs()) != 0 {
				t.Errorf("abort recorded waivers: %v", wf.IDs())
			}
		})
	}
}
