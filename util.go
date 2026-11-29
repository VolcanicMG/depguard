package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"depguard/internal/tty"
)

// ─── helpers ─────────────────────────────────────────────────────────────────

// stdinIsTTY reports whether a human is attached — the gate between
// "ask now" and "skip + tell them how to approve later" (§9).
// Delegates to the termios-based check: /dev/null masquerades as a char
// device and must not count as a human.
func stdinIsTTY() bool { return tty.IsTerminal() }

// promptYN asks a yes/no question, defaulting to NO — every unanswered or
// garbled response must land on the safe side.
func promptYN(q string) bool {
	fmt.Printf("%s [y/N] ", q)
	sc := bufio.NewScanner(os.Stdin)
	if !sc.Scan() {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(sc.Text()))
	return ans == "y" || ans == "yes"
}

// truncate shortens s for single-line display.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// tail returns the last n lines of s — enough output to diagnose a script
// failure without flooding the terminal.
func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return "    " + strings.Join(lines, "\n    ")
}

// progressPrinter returns a (done,total) callback that redraws "label N/M" on a
// single stderr line for liveness during slow per-package network checks, or
// nil when output is quiet or not a TTY (so piped/CI logs stay clean). It emits
// the closing newline itself once done reaches total.
func progressPrinter(label string, quiet bool) func(done, total int) {
	if quiet || !tty.IsTerminalFd(os.Stderr.Fd()) {
		return nil
	}
	return func(done, total int) {
		fmt.Fprintf(os.Stderr, "\rguard: %s %d/%d ", label, done, total)
		if done >= total {
			fmt.Fprintln(os.Stderr)
		}
	}
}
