package main

import (
	"errors"
	"io"

	"depguard/internal/config"
)

// Stubs committed by the teamup lead; the `unused` role fills them in.
// Signatures are frozen by docs/teamup/depguard-trio.md.

// UnusedReport is `guard unused`'s result: declared dependencies nothing imports.
type UnusedReport struct{}

// cmdUnused runs `guard unused [--json] [dir]`.
func cmdUnused(args []string) error { return errors.New("guard unused: not implemented yet") }

// unusedFindings returns the report for `guard check` / MCP, or nil when the
// `unused` flag is off. It must never change the check's verdict.
func unusedFindings(dir string, cfg config.Config) (*UnusedReport, error) { return nil, nil }

// printUnused writes the human-readable report for `guard check`.
func printUnused(w io.Writer, rep *UnusedReport) {}

// unusedStatusLine is the `guard status` row; "" hides the row.
func unusedStatusLine(dir string, cfg config.Config) string { return "" }
