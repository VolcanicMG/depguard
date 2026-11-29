package box

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestScrubbedEnv is the crown-jewel check: an uncontained script inherits a
// toolchain + home but NONE of the caller's secrets.
func TestScrubbedEnv(t *testing.T) {
	t.Setenv("NPM_TOKEN", "supersecret")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "leakme")
	env := scrubbedEnv()

	joined := strings.Join(env, "\n")
	for _, bad := range []string{"NPM_TOKEN", "supersecret", "AWS_SECRET_ACCESS_KEY", "leakme"} {
		if strings.Contains(joined, bad) {
			t.Errorf("scrubbedEnv leaked %q: %v", bad, env)
		}
	}
	keys := map[string]bool{}
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i > 0 {
			keys[kv[:i]] = true
		}
	}
	for _, want := range []string{"PATH", "HOME", "LANG", "TMPDIR"} {
		if !keys[want] {
			t.Errorf("scrubbedEnv missing required %q: %v", want, env)
		}
	}
	if len(env) != 4 {
		t.Errorf("scrubbedEnv should expose exactly 4 vars, got %d: %v", len(env), env)
	}
}

// TestSeccompProfileValid pins the profile: valid JSON, denies the keyring +
// io_uring + kernel-attack syscalls, and never denies what strace needs.
func TestSeccompProfileValid(t *testing.T) {
	var p struct {
		DefaultAction string `json:"defaultAction"`
		Syscalls      []struct {
			Names  []string `json:"names"`
			Action string   `json:"action"`
		} `json:"syscalls"`
	}
	if err := json.Unmarshal([]byte(seccompProfile), &p); err != nil {
		t.Fatalf("seccompProfile is not valid JSON: %v", err)
	}
	denied := map[string]bool{}
	for _, s := range p.Syscalls {
		if s.Action == "SCMP_ACT_ERRNO" {
			for _, n := range s.Names {
				denied[n] = true
			}
		}
	}
	for _, want := range []string{"io_uring_setup", "keyctl", "add_key", "request_key", "bpf", "perf_event_open", "userfaultfd"} {
		if !denied[want] {
			t.Errorf("seccomp profile must deny %q", want)
		}
	}
	for _, keep := range []string{"ptrace", "process_vm_readv"} {
		if denied[keep] {
			t.Errorf("seccomp profile must NOT deny %q (breaks strace observation)", keep)
		}
	}
}

// TestSweepArtifacts confirms a stray pre-run backup is reclaimed.
func TestSweepArtifacts(t *testing.T) {
	dir := t.TempDir()
	bak := filepath.Join(dir, "node_modules", "foo", "bar.guard-backup")
	if err := os.MkdirAll(bak, 0o755); err != nil {
		t.Fatal(err)
	}
	if n := SweepArtifacts(dir); n < 1 {
		t.Errorf("expected to sweep >=1 artifact, got %d", n)
	}
	if _, err := os.Stat(bak); !os.IsNotExist(err) {
		t.Errorf(".guard-backup dir survived the sweep")
	}
}

func hasNpm() bool { _, err := exec.LookPath("npm"); return err == nil }

// TestRunUncontainedScrubsEnv runs a real script uncontained and proves both
// that it executed AND that a secret in the parent env did not leak into it.
func TestRunUncontainedScrubsEnv(t *testing.T) {
	if !hasNpm() {
		t.Skip("npm not on PATH")
	}
	t.Setenv("GUARD_LEAK_PROBE", "tok-should-not-leak")
	proj, dir := pkgUnder(t, "u")
	writeFile(t, dir, "package.json", `{"name":"u","version":"1.0.0","scripts":{"postinstall":"node mark.js"}}`)
	writeFile(t, dir, "mark.js", `const fs=require('fs');fs.writeFileSync('marker.txt','ran');fs.writeFileSync('leak.txt',String(process.env.GUARD_LEAK_PROBE||''));`)

	res, err := RunUncontained(proj, "node_modules/u")
	if err != nil {
		t.Fatalf("RunUncontained: %v (out: %s)", err, res.Output)
	}
	if _, err := os.Stat(filepath.Join(dir, "marker.txt")); err != nil {
		t.Fatalf("script did not run (no marker); out=%s", res.Output)
	}
	leak, _ := os.ReadFile(filepath.Join(dir, "leak.txt"))
	if strings.Contains(string(leak), "tok-should-not-leak") {
		t.Errorf("uncontained env LEAKED the probe token: %q", leak)
	}
}

func dockerUp() bool {
	rt := Runtime()
	return rt != "" && exec.Command(rt, "version").Run() == nil
}

// TestSweepContainersNoRuntime: a no-op without a container runtime.
func TestSweepContainersNoRuntime(t *testing.T) {
	if n := SweepContainers(""); n != 0 {
		t.Errorf("SweepContainers(\"\") = %d, want 0", n)
	}
}

// TestSweepContainersRemovesOrphan creates a stray depguard-run container and
// confirms the sweep force-removes it. Docker-gated.
func TestSweepContainersRemovesOrphan(t *testing.T) {
	rt := Runtime()
	if !dockerUp() {
		t.Skip("docker daemon not reachable")
	}
	name := fmt.Sprintf("depguard-run-test-%d", os.Getpid())
	// A created-but-not-started container off the box base image (already local).
	if err := exec.Command(rt, "create", "--name", name, buildImage, "true").Run(); err != nil {
		t.Skipf("could not create test container (image missing?): %v", err)
	}
	defer exec.Command(rt, "rm", "-f", name).Run() // belt-and-suspenders

	if n := SweepContainers(rt); n < 1 {
		t.Errorf("expected to sweep >=1 orphan, got %d", n)
	}
	out, _ := exec.Command(rt, "ps", "-aq", "--filter", "name="+name).Output()
	if strings.TrimSpace(string(out)) != "" {
		t.Error("orphan container survived the sweep")
	}
}

// capWriter keeps at most max bytes and says so — the container's pipes are
// attacker-controllable firehoses, so an unbounded host-side buffer was a
// memory-exhaustion lever. It must never report a short write: that would make
// the child see EPIPE and change the run we're observing.
func TestCapWriterTruncates(t *testing.T) {
	w := &capWriter{max: 10}
	for _, chunk := range []string{"12345", "67890", "overflow"} {
		n, err := w.Write([]byte(chunk))
		if err != nil || n != len(chunk) {
			t.Fatalf("Write(%q) = (%d, %v), want (%d, nil)", chunk, n, err, len(chunk))
		}
	}
	if got := w.String(); got != "1234567890" {
		t.Errorf("buffered %q, want the first 10 bytes", got)
	}
	if !w.truncated {
		t.Error("truncated = false after overflowing the cap")
	}
	small := &capWriter{max: 10}
	small.Write([]byte("short"))
	if small.truncated {
		t.Error("truncated = true for a write that fit")
	}
}

// verdict is the whole post-run observation decision. Traced may only be true
// when we hold a COMPLETE trace: a missing one (strace never ran) and a
// truncated one (we stopped reading) both mean we did not see everything.
func TestVerdict(t *testing.T) {
	clean := []byte("1 openat(AT_FDCWD, \"/app/package.json\", O_RDONLY) = 3\n1 +++ exited with 0 +++\n")
	cases := []struct {
		name            string
		raw             []byte
		truncated, want bool // want = Traced
	}{
		{"complete trace", clean, false, true},
		{"truncated trace", clean, true, false},
		{"empty trace", nil, false, false},
		{"whitespace-only trace", []byte("\n  \n"), false, false},
	}
	for _, c := range cases {
		traced, _, _, _ := verdict(c.raw, c.truncated, true, false)
		if traced != c.want {
			t.Errorf("%s: Traced = %v, want %v", c.name, traced, c.want)
		}
	}
	// Tracing not requested: never claim observation, whatever arrived.
	if traced, _, _, _ := verdict(clean, false, false, false); traced {
		t.Error("untraced run reported Traced = true")
	}
}

// A truncated trace is still PARSED: evidence already captured convicts even
// though the observation as a whole is incomplete.
func TestVerdictTruncatedStillConvicts(t *testing.T) {
	raw := []byte(`1 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}, 16) = 0` + "\n")
	traced, findings, unsafe, _ := verdict(raw, true, true, false)
	if traced {
		t.Error("Traced = true on a truncated trace")
	}
	if !unsafe || len(findings) == 0 {
		t.Errorf("truncated trace dropped its evidence: unsafe=%v findings=%d", unsafe, len(findings))
	}
}

// restore is what makes "the output was discarded" real: the package dir comes
// back byte-for-byte from the pre-run backup.
func TestRestoreRollsBack(t *testing.T) {
	root := t.TempDir()
	pkgDir := filepath.Join(root, "pkg")
	backupDir := pkgDir + ".guard-backup"
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, pkgDir, "index.js", "original")
	if err := os.CopyFS(backupDir, os.DirFS(pkgDir)); err != nil {
		t.Fatal(err)
	}
	writeFile(t, pkgDir, "index.js", "TAMPERED")
	writeFile(t, pkgDir, "dropper.sh", "curl evil")

	keep, err := restore(pkgDir, backupDir)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if keep {
		t.Error("keepBackup = true after a SUCCESSFUL restore — the backup would be left behind")
	}
	b, err := os.ReadFile(filepath.Join(pkgDir, "index.js"))
	if err != nil || string(b) != "original" {
		t.Errorf("index.js = %q (%v), want the pre-run content", b, err)
	}
	if _, err := os.Stat(filepath.Join(pkgDir, "dropper.sh")); !os.IsNotExist(err) {
		t.Error("a file the script wrote survived the rollback")
	}
}

// The trace must travel on the container's STDOUT — a pipe the traced script
// cannot reach (see TestObsImageMakesTracerNonDumpable) — with the script's own
// output pushed to stderr. A shared file in a bind mount was the old design and
// the script, running as the same uid, could truncate it.
func TestTracedScriptUsesStdoutPipe(t *testing.T) {
	if !strings.Contains(tracedScript("cd /app"), "-o /dev/stdout") {
		t.Error("strace does not write the trace to stdout")
	}
	if !strings.HasPrefix(tracedScript("cd /app"), "exec strace ") {
		t.Error("strace is not exec'd: a dumpable sh at PID 1 would hold the trace pipe as fd 1 and reopen /proc/1/fd/1 forgery")
	}
	if !strings.Contains(tracedScript("cd /app"), "exec 1>&2") {
		t.Error("the traced script's own stdout is not redirected to stderr — it would mix into the trace")
	}
}

// Summary is the only thing the human sees for a run that was NOT discarded, so
// it has to say when the observation was incomplete. Under `untraced-boxed: run`
// a script that floods syscalls to trip the trace cap is otherwise reported in
// exactly the same words as a fully watched clean run.
func TestSummaryFlagsIncompleteObservation(t *testing.T) {
	clean := Result{ExitCode: 0, Requested: true, Traced: true}
	if s := clean.Summary(); strings.Contains(s, "INCOMPLETE") || strings.Contains(s, "cap") {
		t.Errorf("a fully watched run should read clean, got %q", s)
	}
	// An untraced-by-design box never asked, so it must not cry incomplete.
	if s := (Result{}).Summary(); strings.Contains(s, "INCOMPLETE") {
		t.Errorf("an untraced run reported INCOMPLETE: %q", s)
	}
	blinded := Result{Requested: true, Traced: false, Truncated: []string{"trace"}}
	s := blinded.Summary()
	if !strings.Contains(s, "INCOMPLETE") {
		t.Errorf("Summary hid an unobserved run: %q", s)
	}
	if !strings.Contains(s, "size cap") {
		t.Errorf("Summary did not mention the size cap that blinded it: %q", s)
	}
}

// traceFixture builds a realistic `strace -f -q` trace: root pid 100 spawns 101,
// and each process ends with its own marker line.
func traceFixture(rootMarker, childMarker bool) []byte {
	s := "100 execve(\"/bin/sh\", [\"sh\"], 0x0) = 0\n" +
		"100 openat(AT_FDCWD, \"/app/package.json\", O_RDONLY) = 3\n" +
		"101 openat(AT_FDCWD, \"/tmp/build\", O_RDONLY) = 4\n"
	if childMarker {
		s += "101 +++ exited with 0 +++\n"
	}
	if rootMarker {
		s += "100 +++ exited with 0 +++\n"
	}
	return []byte(s)
}

// The tracee can kill its tracer (`kill -9 $PPID`). strace dies, its pipe closes,
// and the trace guard reads looks completely ordinary — non-empty, under the cap,
// nothing incriminating. The script is DETACHED by that kill, not stopped, so
// everything it does next is unseen. Only the root tracee's exit marker proves
// the observer outlived it.
func TestVerdictRequiresRootCompletionMarker(t *testing.T) {
	if traced, _, _, lost := verdict(traceFixture(true, true), false, true, false); !traced || lost {
		t.Errorf("complete trace: traced=%v observerLost=%v, want (true, false)", traced, lost)
	}
	// Tracer killed: no root marker at all.
	traced, _, _, lost := verdict(traceFixture(false, true), false, true, false)
	if traced {
		t.Error("a trace with no completion marker was accepted as fully observed")
	}
	if !lost {
		t.Error("observerLost = false, so nothing would tell the human the observer died")
	}
	// A child exiting first must NOT satisfy it — a script can arrange exactly
	// that before killing strace.
	if traced, _, _, _ := verdict(traceFixture(false, true), false, true, false); traced {
		t.Error("a CHILD pid's exit marker satisfied the root completion check")
	}
	// A root killed by a signal is still a proven ending.
	killed := []byte("100 execve(\"/bin/sh\", [\"sh\"], 0x0) = 0\n100 +++ killed by SIGKILL +++\n")
	if traced, _, _, _ := verdict(killed, false, true, false); !traced {
		t.Error("'+++ killed by SIGKILL +++' is a completion marker too")
	}
	// Real strace -f pads the pid to a column ("11    +++ exited"), not one
	// space — captured from a live depguard-box run; a single-space regex
	// classified EVERY genuine run as observer-lost.
	padded := []byte("11    execve(\"/usr/bin/sh\", [\"sh\", \"-c\", \"exec 1>&2; node -e 1\"], 0x7ffd /* 6 vars */) = 0\n12    +++ exited with 0 +++\n11    --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=12} ---\n11    +++ exited with 0 +++\n")
	if traced, _, _, lost := verdict(padded, false, true, false); !traced || lost {
		t.Errorf("column-padded live trace: traced=%v observerLost=%v, want (true, false)", traced, lost)
	}
	// Truncation is a different failure and must not be relabelled.
	if _, _, _, lost := verdict(traceFixture(true, true), true, true, false); lost {
		t.Error("a truncated trace was reported as a lost observer")
	}
}

// The trace must keep strace's exit lines, or there is no marker to check.
func TestTracedScriptKeepsExitMarkers(t *testing.T) {
	got := tracedScript("cd /app")
	if strings.Contains(got, "-qq") {
		t.Error("-qq suppresses the '+++ exited with N +++' lines the completion check needs")
	}
	if !strings.Contains(got, "-q ") {
		t.Errorf("expected -q in %q", got)
	}
}

// A lost observer has to be visible to the human under `untraced-boxed: run`,
// where the output is kept.
func TestSummaryFlagsLostObserver(t *testing.T) {
	s := Result{Requested: true, Traced: false, ObserverLost: true}.Summary()
	if !strings.Contains(s, "observer terminated") {
		t.Errorf("Summary hid a killed observer: %q", s)
	}
}

// If the rename fails, the package dir is already deleted and the backup is the
// ONLY surviving copy. The caller's deferred cleanup must be told to leave it —
// otherwise a recoverable error becomes data loss.
func TestRestoreKeepsBackupWhenRenameFails(t *testing.T) {
	root := t.TempDir()
	pkgDir := filepath.Join(root, "pkg")
	backupDir := pkgDir + ".guard-backup"
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, backupDir, "index.js", "original")
	// pkgDir's PARENT is missing, so RemoveAll succeeds (nothing there) and the
	// rename into it cannot.
	missing := filepath.Join(root, "gone", "pkg")
	keep, err := restore(missing, backupDir)
	if err == nil {
		t.Fatal("restore into a missing parent succeeded, want an error")
	}
	if !keep {
		t.Fatal("keepBackup = false after a failed rename — the deferred cleanup would delete the only copy")
	}
	if !strings.Contains(err.Error(), backupDir) {
		t.Errorf("error = %q, want it to name where the pre-run copy survived", err)
	}
	if _, statErr := os.Stat(filepath.Join(backupDir, "index.js")); statErr != nil {
		t.Errorf("the backup itself is gone: %v", statErr)
	}
}

// The round-3 completion marker was FORGEABLE: a tracee knows its own pid, so it
// could write "<$$> +++ exited with 0 +++" into /proc/<tracer>/fd/1 and only then
// kill strace. What closes that is not a smarter parse — it is making the tracer
// non-dumpable, so /proc/<tracer>/ becomes root-only and the trace pipe is
// unreachable from the script's uid.
//
// Only the recipe is pinnable without Docker; the live behaviour (write → EACCES,
// read → EACCES, no inherited fd to the pipe) was verified by hand in the box.
func TestObsImageMakesTracerNonDumpable(t *testing.T) {
	// 0111, not 0711: 0711 leaves the OWNER read bit, so a box run as root (sudo
	// guard, a root CI runner) kept strace dumpable and the forgery worked again.
	if !strings.Contains(obsDockerfile, "chmod 0111 /usr/bin/strace") {
		t.Error("obsDockerfile does not make strace execute-only for EVERY uid — /proc/<tracer>/fd stays reachable and the completion marker is forgeable")
	}
	if strings.Contains(obsDockerfile, "0711") {
		t.Error("obsDockerfile still uses 0711, which is owner-readable and therefore dumpable under a root box")
	}
	// EnsureObsImage reuses any local image with this tag, so a recipe change
	// without a tag bump would leave every existing install on the old one.
	for _, stale := range []string{"depguard-box:1", "depguard-box:2", "depguard-box:3"} {
		if obsImage == stale {
			t.Errorf("obsImage still %s — existing installs would keep the old, forgeable image", stale)
		}
	}
}

// Killing your own tracer has no build-time excuse, so that output is discarded
// under EVERY policy — including `untraced-boxed: run`, where an ordinarily
// unobserved run is kept.
func TestShouldDiscard(t *testing.T) {
	cases := []struct {
		name                                               string
		strict, requested, observed, lost, truncated, want bool
	}{
		{"observed, nothing to decide", true, true, true, false, false, false},
		{"untraced box never asked", true, false, false, false, false, false},
		{"unobserved under run → kept", false, true, false, false, false, false},
		{"unobserved under fail → discarded", true, true, false, false, false, true},
		{"observer killed under run → DISCARDED anyway", false, true, false, true, false, true},
		{"observer killed under fail → discarded", true, true, false, true, false, true},
		{"trace flooded past the cap under run → DISCARDED (same class as a kill)", false, true, false, false, true, true},
	}
	for _, c := range cases {
		if got := shouldDiscard(c.strict, c.requested, c.observed, c.lost, c.truncated); got != c.want {
			t.Errorf("%s: shouldDiscard(%v,%v,%v,%v) = %v, want %v",
				c.name, c.strict, c.requested, c.observed, c.lost, got, c.want)
		}
	}
}

// We kill the container ourselves at the wall-clock limit, so strace never gets
// to write its exit line. Blaming the script for that would put "observer
// terminated by the script" next to "box killed after 10m" on every slow build.
func TestVerdictTimeoutIsNotObserverLoss(t *testing.T) {
	noMarker := traceFixture(false, true)
	traced, _, _, lost := verdict(noMarker, false, true, true)
	if traced {
		t.Error("a timed-out run was reported as fully observed — we still did not see the end")
	}
	if lost {
		t.Error("our own timeout was blamed on the script as observer loss")
	}
	// Without the timeout, the same trace IS observer loss.
	if _, _, _, lost := verdict(noMarker, false, true, false); !lost {
		t.Error("a missing marker with no timeout should be observer loss")
	}
}

// The uncontained path buffered output with CombinedOutput — unbounded. An
// uncontained script is the LEAST trustworthy thing guard runs, so it must not
// be the one place a runaway printer can exhaust the host's memory.
func TestRunUncontainedBoundsOutput(t *testing.T) {
	if !hasNpm() {
		t.Skip("npm not on PATH")
	}
	orig := maxScriptOutput
	maxScriptOutput = 512
	defer func() { maxScriptOutput = orig }()

	proj, dir := pkgUnder(t, "u")
	writeFile(t, dir, "package.json", `{"name":"u","version":"1.0.0","scripts":{"postinstall":"node flood.js"}}`)
	writeFile(t, dir, "flood.js", `process.stdout.write("x".repeat(200000));`)

	res, err := RunUncontained(proj, "node_modules/u")
	if err != nil {
		t.Fatalf("RunUncontained: %v", err)
	}
	if len(res.Output) > maxScriptOutput {
		t.Errorf("buffered %d bytes, cap is %d", len(res.Output), maxScriptOutput)
	}
	if len(res.Truncated) == 0 {
		t.Error("output was cut but Truncated is empty — the human would never know")
	}
}

// Characterizes the npm box invocation exactly as it was before Run's arg
// assembly moved into runSpec/runArgs: every hardening flag, in order.
func TestRunArgsNpmUnchanged(t *testing.T) {
	proj, _ := pkgUnder(t, "pkg")
	s, err := npmSpec("img", false, proj, "node_modules/pkg")
	if err != nil {
		t.Fatal(err)
	}
	s.name = "N"
	got, err := runArgs(s, "/tmp/sec.json")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"run", "--rm", "--name", "N",
		"--network", "none",
		"--read-only",
		"--tmpfs", "/tmp:size=512m",
		"--tmpfs", "/home/node:size=64m",
		"-e", "HOME=/home/node",
		"-e", "WORK=/app/node_modules/pkg",
		"-e", "npm_config_update_notifier=false",
		"-e", "npm_config_audit=false",
		"-e", "npm_config_fund=false",
		"-e", "CI=true",
		"--mount", "type=bind,source=" + proj + "/node_modules,target=/app/node_modules,readonly",
		"--mount", "type=bind,source=" + proj + "/node_modules/pkg,target=/app/node_modules/pkg",
		"-w", "/app/node_modules/pkg",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "512",
		"--memory", boxMemory,
		"--memory-swap", boxMemory,
		"--cpus", boxCPUs,
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"--security-opt", "seccomp=/tmp/sec.json",
		"img", "sh", "-c", `cd "$WORK" && for s in preinstall install postinstall; do npm run "$s" --if-present --foreground-scripts || exit $?; done`,
	}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("npm args changed:\n got %q\nwant %q", got, want)
	}
	if s, _ := npmSpec("img", true, proj, "node_modules/pkg"); !strings.HasPrefix(s.script, "exec strace ") {
		t.Error("traced npm run is not wrapped in strace")
	}
	if a, _ := runArgs(s, ""); strings.Contains(strings.Join(a, " "), "seccomp=") {
		t.Error("an empty seccomp path must omit the flag")
	}
}

// The sdist trial build: read-only stash, everything writable on tmpfs, no
// index, same hardening as npm, traced through the same strace wrapper.
func TestRunArgsPyBuild(t *testing.T) {
	s := pySpec("img", true, "/host/stash", "pkg-1.0.tar.gz")
	args, err := runArgs(s, "/tmp/sec.json")
	if err != nil {
		t.Fatal(err)
	}
	a := strings.Join(args, " ")
	for _, want := range []string{
		"--network none", "--read-only", "--tmpfs /tmp:size=1g", "--tmpfs /home/node:size=64m",
		"-e HOME=/home/node", "-e PIP_NO_INDEX=1", "-e PIP_NO_CACHE_DIR=1", "-e PIP_DISABLE_PIP_VERSION_CHECK=1",
		"--mount type=bind,source=/host/stash,target=/stash,readonly", "-w /tmp", "--cap-drop ALL", "--security-opt no-new-privileges",
		"--pids-limit 512", "--security-opt seccomp=/tmp/sec.json",
		`pip wheel --no-index --find-links /stash --no-deps --no-cache-dir -w /tmp/out "/stash/pkg-1.0.tar.gz"`,
	} {
		if !strings.Contains(a, want) {
			t.Errorf("py build args missing %q:\n%s", want, a)
		}
	}
	if !strings.HasPrefix(s.script, "exec strace ") || strings.Count(a, "--mount") != strings.Count(a, ",readonly") {
		t.Errorf("py build must be traced and mount nothing writable: %s", a)
	}
}

// The sdist filename lands inside a shell command, so only plain names pass.
func TestRunPyBuildRefusesOddNames(t *testing.T) {
	for _, bad := range []string{"x.zip", "../x.tar.gz", "a b.tar.gz", "a'b.tar.gz", "a\"$(id).tar.gz", "a;b.tar.gz", ".tar.gz", "a/b.tar.gz"} {
		if _, err := RunPyBuild("docker", "img", true, false, "/s", bad); err == nil {
			t.Errorf("RunPyBuild accepted %q", bad)
		}
	}
	for _, ok := range []string{"pkg-1.0.tar.gz", "My_Pkg-2.0.post1+local.tar.gz"} {
		if !sdistNameRe.MatchString(ok) {
			t.Errorf("rejected plain name %q", ok)
		}
	}
}

func TestObsImageHasPip(t *testing.T) {
	if !strings.Contains(obsDockerfile, "python3-pip") || !strings.Contains(obsDockerfile, "python3-venv") || obsImage != "depguard-box:4" {
		t.Errorf("obs image recipe/tag: %s %q", obsImage, obsDockerfile)
	}
}

// pkgUnder makes <tmp>/node_modules/<name> and returns (project, pkgDir).
func pkgUnder(t *testing.T, name string) (string, string) {
	t.Helper()
	proj := t.TempDir()
	dir := filepath.Join(proj, "node_modules", name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return proj, dir
}

// Lockfile keys are attacker-writable: a key that climbs out with "..", is
// absolute, isn't under node_modules, or routes through a symlink must never
// become the rw mount or the uncontained cwd (skeptic #1/#12).
func TestPkgDirContainment(t *testing.T) {
	proj, _ := pkgUnder(t, "ok")
	if err := os.MkdirAll(filepath.Join(proj, "node_modules", "a", "node_modules", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(proj, "node_modules", "evil")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(proj, "node_modules", "ok"), filepath.Join(proj, "node_modules", "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(proj, "src"), 0o755); err != nil {
		t.Fatal(err)
	}

	for _, rel := range []string{"node_modules/ok", "node_modules/a/node_modules/b"} {
		got, err := PkgDir(proj, rel)
		if err != nil {
			t.Errorf("PkgDir(%q) refused a plain package dir: %v", rel, err)
			continue
		}
		if real, _ := filepath.EvalSymlinks(filepath.Join(proj, rel)); got != real {
			t.Errorf("PkgDir(%q) = %q, want %q", rel, got, real)
		}
	}
	if err := os.MkdirAll(filepath.Join(proj, "packages", "web", "node_modules", "@s", "w"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"packages/web/node_modules/@s/w"} { // npm workspace key (Amendment 1)
		if _, err := PkgDir(proj, rel); err != nil {
			t.Errorf("PkgDir(%q) refused a workspace package dir: %v", rel, err)
		}
	}
	for _, rel := range []string{
		"node_modules/../src",                  // climbs out
		"node_modules/ok/../../src",            // climbs out mid-path
		"node_modules/ok/..",                   // trailing ..
		"node_modules/./ok",                    // "." segment
		"node_modules//ok",                     // empty segment
		"node_modules/ok/",                     // trailing empty segment
		`node_modules\ok`,                      // backslash
		"node_modules/a:b",                     // ':' would rewrite a -v spec
		"node_modules/a,readonly=0",            // ',' would inject a --mount field
		"node_modules/.bin",                    // not a package name
		"src",                                  // not under node_modules
		"",                                     // the project root itself
		"node_modules",                         // no package
		filepath.Join(proj, "node_modules/ok"), // absolute
		"node_modules/evil",                    // symlink pointing outside
		"node_modules/alias",                   // symlink, even to an inside dir
	} {
		if got, err := PkgDir(proj, rel); err == nil {
			t.Errorf("PkgDir(%q) = %q, want refusal", rel, got)
		}
	}
}

// A path that can't be expressed as a --mount field is refused, never quoted
// into a different spec.
func TestMountArgRefusesSeparators(t *testing.T) {
	for _, src := range []string{"/p/a,readonly=false", `/p/a"b`, "/p/a\nb"} {
		if _, err := (mount{src: src, dst: "/x"}).arg(); err == nil {
			t.Errorf("mount %q accepted", src)
		}
	}
	if a, err := (mount{src: "/p/has:colon", dst: "/x", ro: true}).arg(); err != nil || a != "type=bind,source=/p/has:colon,target=/x,readonly" {
		t.Errorf("colon path: %q %v", a, err)
	}
}

// The uncontained path enforces the same containment: a refused key never
// gets a shell.
func TestRunUncontainedRefusesEscape(t *testing.T) {
	proj := t.TempDir()
	if _, err := RunUncontained(proj, "node_modules/../"); err == nil {
		t.Error("RunUncontained ran outside node_modules")
	}
}

// pnpm hardlinks package files into its global store: the box must run on
// fresh inodes so a script writing "its own" file can't rewrite the store copy
// every other project shares. isolate moves the original aside (the backup)
// and hands the box a copy; restore brings the untouched original back.
func TestIsolateBreaksHardlinks(t *testing.T) {
	proj, dir := pkgUnder(t, "linked")
	store := filepath.Join(t.TempDir(), "store-index.js")
	if err := os.WriteFile(store, []byte("pristine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(store, filepath.Join(dir, "index.js")); err != nil {
		t.Skipf("hardlinks unsupported here: %v", err)
	}
	backup := dir + ".guard-backup"
	if err := isolate(dir, backup); err != nil {
		t.Fatalf("isolate: %v", err)
	}
	// What the script would do: rewrite its own file in place.
	if err := os.WriteFile(filepath.Join(dir, "index.js"), []byte("PWNED"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(store); string(b) != "pristine" {
		t.Fatalf("a write in the box's package dir reached the shared store: %q", b)
	}
	if _, err := restore(dir, backup); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(proj, "node_modules", "linked", "index.js")); string(b) != "pristine" {
		t.Errorf("restore did not bring back the original: %q", b)
	}
}

// A failed copy must leave the original exactly where it was.
func TestIsolatePutsOriginalBackOnCopyFailure(t *testing.T) {
	_, dir := pkgUnder(t, "p")
	writeFile(t, dir, "index.js", "orig")
	backup := dir + ".guard-backup"
	// A stale backup with a clashing file makes the rename fail up front.
	if err := os.MkdirAll(backup, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, backup, "stale", "x")
	if err := isolate(dir, backup); err == nil {
		t.Fatal("isolate succeeded onto a stale non-empty backup")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "index.js")); err != nil || string(b) != "orig" {
		t.Errorf("original disturbed: %q %v", b, err)
	}
}

// The copy itself failing (an unreadable file) also puts the original back.
func TestIsolateRestoresWhenCopyFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-000 files")
	}
	_, dir := pkgUnder(t, "p")
	writeFile(t, dir, "index.js", "orig")
	writeFile(t, dir, "secret", "x")
	if err := os.Chmod(filepath.Join(dir, "secret"), 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(dir, "secret"), 0o644)
	backup := dir + ".guard-backup"
	if err := isolate(dir, backup); err == nil {
		t.Fatal("isolate succeeded with an unreadable file")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "index.js")); err != nil || string(b) != "orig" {
		t.Errorf("original not put back: %q %v", b, err)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Error("backup dir left behind after a failed isolate")
	}
}

// S1: a parent's script must not be able to rewrite (or symlink away) a nested
// dependency before that dependency's own run, so the package's own
// node_modules is bound read-only over its rw mount; a symlinked one is refused.
func TestNpmSpecNestedNodeModulesReadOnly(t *testing.T) {
	proj, dir := pkgUnder(t, "a")
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	s, err := npmSpec("img", false, proj, "node_modules/a")
	if err != nil {
		t.Fatal(err)
	}
	want := mount{src: filepath.Join(dir, "node_modules"), dst: "/app/node_modules/a/node_modules", ro: true}
	if last := s.mounts[len(s.mounts)-1]; last != want {
		t.Errorf("nested mount = %+v, want %+v", last, want)
	}

	proj2, dir2 := pkgUnder(t, "a")
	if err := os.Symlink(t.TempDir(), filepath.Join(dir2, "node_modules")); err != nil {
		t.Fatal(err)
	}
	if _, err := npmSpec("img", false, proj2, "node_modules/a"); err == nil {
		t.Error("a symlinked nested node_modules became a mount source")
	}
	proj3, _ := pkgUnder(t, "c")
	if s, err := npmSpec("img", false, proj3, "node_modules/c"); err != nil || len(s.mounts) != 2 {
		t.Errorf("no nested node_modules: %d mounts, %v (want the 2 base mounts)", len(s.mounts), err)
	}
}

// S1: symlinks are refused at ANY component, final or intermediate.
func TestPkgDirRefusesIntermediateSymlink(t *testing.T) {
	proj, dir := pkgUnder(t, "real")
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(proj, "node_modules", "a")); err != nil {
		t.Fatal(err)
	}
	if _, err := PkgDir(proj, "node_modules/a/node_modules/b"); err == nil {
		t.Error("an intermediate symlink (node_modules/a) was followed")
	}
	if _, err := PkgDir(proj, "node_modules/real/node_modules/b"); err != nil {
		t.Errorf("the real path was refused: %v", err)
	}
}

// P2: the fresh copy keeps permission bits (exe stays exe, private stays
// private, a read-only dir is still filled), recreates symlinks as symlinks
// instead of copying what they point at, and breaks every hardlink.
func TestIsolateKeepsModesAndLinks(t *testing.T) {
	_, dir := pkgUnder(t, "m")
	writeFile(t, dir, "run.sh", "#!/bin/sh")
	os.Chmod(filepath.Join(dir, "run.sh"), 0o755)
	writeFile(t, dir, "private", "x")
	os.Chmod(filepath.Join(dir, "private"), 0o600)
	os.MkdirAll(filepath.Join(dir, "ro"), 0o755)
	writeFile(t, filepath.Join(dir, "ro"), "f", "y")
	os.Chmod(filepath.Join(dir, "ro"), 0o555)
	defer os.Chmod(filepath.Join(dir, "ro"), 0o755)
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("hush"), 0o600)
	if err := os.Symlink(secret, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(t.TempDir(), "store")
	os.WriteFile(store, []byte("pristine"), 0o644)
	if err := os.Link(store, filepath.Join(dir, "linked.js")); err != nil {
		t.Skipf("hardlinks unsupported: %v", err)
	}

	backup := dir + ".guard-backup"
	if err := isolate(dir, backup); err != nil {
		t.Fatalf("isolate: %v", err)
	}
	defer os.Chmod(filepath.Join(backup, "ro"), 0o755)
	for name, want := range map[string]os.FileMode{"run.sh": 0o755, "private": 0o600, "ro": 0o555 | os.ModeDir} {
		if fi, err := os.Lstat(filepath.Join(dir, name)); err != nil || fi.Mode() != want {
			t.Errorf("%s mode = %v (%v), want %v", name, fi.Mode(), err, want)
		}
	}
	if fi, err := os.Lstat(filepath.Join(dir, "link")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("symlink was followed instead of recreated: %v %v", fi.Mode(), err)
	}
	boxFile, _ := os.Stat(filepath.Join(dir, "linked.js"))
	storeFile, _ := os.Stat(store)
	if os.SameFile(boxFile, storeFile) {
		t.Error("linked.js in the box copy is still the store's inode")
	}
	os.WriteFile(filepath.Join(dir, "linked.js"), []byte("PWNED"), 0o644)
	if b, _ := os.ReadFile(store); string(b) != "pristine" {
		t.Errorf("store poisoned: %q", b)
	}
}

// L-1: the ro tree mount source must be the project's real node_modules, not
// a symlink docker would resolve on the host.
func TestNpmSpecRefusesSymlinkedNodeModules(t *testing.T) {
	real, _ := pkgUnder(t, "pkg")
	proj := t.TempDir()
	if err := os.Symlink(filepath.Join(real, "node_modules"), filepath.Join(proj, "node_modules")); err != nil {
		t.Fatal(err)
	}
	if _, err := npmSpec("img", false, proj, "node_modules/pkg"); err == nil {
		t.Error("a symlinked project node_modules became the ro mount source")
	}
}

// L-2: an uncontained run also gets a fresh copy, so its writes can't reach
// the pnpm store through a hardlink.
func TestRunUncontainedBreaksHardlinks(t *testing.T) {
	if !hasNpm() {
		t.Skip("npm not on PATH")
	}
	proj, dir := pkgUnder(t, "u")
	store := filepath.Join(t.TempDir(), "store.js")
	os.WriteFile(store, []byte("pristine"), 0o644)
	if err := os.Link(store, filepath.Join(dir, "index.js")); err != nil {
		t.Skipf("hardlinks unsupported: %v", err)
	}
	writeFile(t, dir, "package.json", `{"name":"u","version":"1.0.0","scripts":{"postinstall":"node w.js"}}`)
	writeFile(t, dir, "w.js", `require('fs').writeFileSync('index.js','PWNED')`)
	res, err := RunUncontained(proj, "node_modules/u")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("RunUncontained: %v exit %d %s", err, res.ExitCode, res.Output)
	}
	if b, _ := os.ReadFile(store); string(b) != "pristine" {
		t.Errorf("uncontained write reached the store: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "index.js")); string(b) != "PWNED" {
		t.Errorf("the script's own write was lost: %q", b)
	}
	if _, err := os.Stat(dir + ".guard-backup"); !os.IsNotExist(err) {
		t.Error("backup left behind")
	}
}
