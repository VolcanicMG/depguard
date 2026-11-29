# teamup: depguard-trio — contract (rev 2, after skeptic pass)

Base: `teamup/depguard-trio/integration` from `main` 4b90fd1 (v1.3.0). Step 0 on it: root `package main` split into topic files (pure move, proven by a decl-hash inventory). Then this contract + the lead's stubs are committed on it, and role branches `teamup/depguard-trio/<role>` start from that commit. `main` is untouched until Ethan approves the final merge. Release 1.4.0 by the lead.

## Goals
1. **lockgraph** — pnpm/yarn reach parity on the two npm-only layers that really are npm-only:
   - `guard why`: all four formats (pnpm v6 + v9 incl. the v9 `snapshots:` edges, yarn classic, yarn Berry). pnpm v5/5.4 → an explicit "unsupported lockfile version" error, never an empty graph.
   - Boxed lifecycle-script approval: **pnpm** (and yarn classic if time allows). yarn Berry scripts: deferred, says so.
   - Not in scope (already works, skeptic #4): per-ref snapshots / `newVersions` / hook diffs already go through `InstalledAt`/`parseNamed`. Only fix the stale comment + docs.
   - Also fixes a **pre-existing** risk (skeptic #12): npm script paths come straight from package-lock keys with no containment check.
2. **unused** — `guard unused [--json] [dir]`: declared deps nothing imports. Report-only, plus an opt-in signal in `guard check` behind the existing `flag:` mechanism (`cfg.Flagged("unused")`, **off by default** — a repo-wide source walk must not slow every pre-commit hook), plus a read-only MCP tool.
3. **provenance** — Rekor transparency-log verification for npm Sigstore attestations, offline from the bundle:
   - parse `verificationMaterial.tlogEntries[]`; verify the SET (canonical JSON of `{body, integratedTime, logID, logIndex}`), the RFC 6962 inclusion proof + signed-note checkpoint, `logID == sha256(Rekor key)`;
   - **binding**: the tlog entry body must hash-match this exact envelope/signature + cert (no replayed proof);
   - **time**: `NotBefore <= integratedTime <= NotAfter` once the SET authenticates `integratedTime` (replaces `CurrentTime: leaf.NotBefore`); else INVALID;
   - keys from an **embedded pinned `trusted_root.json`** (Fulcio + Rekor + CT keys).
   - Stretch: embedded SCT. **Deferred to its own later run: TUF** root rotation.

## Ownership (edit ONLY your paths; anything else → ask `depguard-trio-lead`)
| Role | Owns |
|---|---|
| lockgraph | `internal/lockfile/**`, `internal/approvals/**`, `internal/box/**`, `scripts.go`, `cmd_install.go`, `cmd_why.go` (+ their `_test.go`) |
| unused | new `internal/unused/**`, `cmd_unused.go` (+ test); the MCP tool definition it adds to `mcp.go` (only that block) |
| provenance | `internal/attestation/**`, new `internal/sigstore/**`, new `provenance_cli.go` (+ test) |
| qa | `test/*.test.mjs`, `test/helpers/**`, `test/fixtures/<feature>/**` |
| lead | `main.go`, `cmd_check.go`, `cmd_status.go`, `cmd_clean.go`, `snapshot.go`, every other root file, CHANGELOG/version |
| security, reviewer, skeptic | nothing — findings go to the lead, who routes them to the owner |

Shared, append-only: the docs (`README.md`, `docs/DESIGN.md`, `docs/CODEMAP.md`, `docs/SETUP.md`): each role edits only its own sections, in the same commit as the behaviour (repo CLAUDE.md table). Each role also fixes the "npm-only" text its feature makes false (DESIGN ~766, ~1016, ~1023; the graph.go header; the `cmdWhy` message). The lead resolves merge conflicts.

## Stubs the lead commits before launch (calls into role-owned files; signatures frozen — change = ask the lead)
- `main.go` dispatch: `case "unused": err = cmdUnused(args)` + help line.
- `cmd_unused.go`: `cmdUnused(args []string) error`; `unusedFindings(dir string, cfg config.Config) (*UnusedReport, error)` (nil when the flag is off); `printUnused(w io.Writer, rep *UnusedReport)`; `unusedStatusLine(dir string, cfg config.Config) string` ("" hides the row); `type UnusedReport struct` (fields added by unused).
- `cmd_check.go`: `CheckResult.Unused *UnusedReport` (JSON `unused`, omitempty) filled via `unusedFindings` in `gatherCheck` (so the text, `--json` and MCP paths all see it); printed in text mode only through `unused`-owned `printUnused(w, rep)`. **Never** affects exit code or `ok`.
- `provenance_cli.go`: `provenanceStatusLine() string` (embedded trust-root version/age; "" hides the row) and `provenanceCleanPaths() []string` (cache paths). `cmd_status.go` shows the row; `cmd_clean.go` calls the lead-owned `cleanProvenanceCache()`, which only removes paths inside `os.UserCacheDir()/depguard`.

## Interfaces that must not move
- `attestation.Check(client, registry, pkgs, internal, progress)` signature (called from `cmd_check.go` twice). Caches/clock live inside the package with unexported test hooks.
- Status semantics: VERIFIED / NONE / DEGRADED / INVALID; only INVALID gates. **New rule (skeptic #7):** new Rekor checks must not turn green repos red under `on-check-error: fail`: an absent proof with a valid SET = VERIFIED + note; a bundle with no tlog entry = today's behaviour; only proven tampering/mismatch = INVALID. One recorded fixture per bundle version (v0.1 SET-only, v0.2+ with proof) plus forged/replayed/out-of-window negatives.
- Script approval works on `lockfile.Entry` (Path + Integrity), not `Pkg`/`Graph` (skeptic #2). Freeze one entry point that takes the manager: `lockfile.ScriptEntries(dir, manager string) ([]Entry, error)`; enumeration uses the manager `detectManager` chose, never `lockfileNames`' order (skeptic #3). Where paths come from: npm = package-lock keys; pnpm = lockfile + the real `.pnpm/<name>@<ver>/node_modules/<name>` dir; yarn classic = node_modules walk matched to yarn.lock. **No binding hash (e.g. Berry checksum, missing integrity) → fail closed: always re-prompt, never `AppliesTo("")`.**
- Box safety (skeptic #1/#12, all managers incl. npm): the script dir is `EvalSymlinks`-resolved and must sit under `<dir>/node_modules`; reject anything else; for pnpm, break hardlinks (copy to fresh inodes) before the rw mount so a script can't write into the shared store; restore must restore the real dir, not replace a symlink. Tests for each, incl. a symlink path rejected and a `..` key rejected.
- Existing npm behaviour byte-identical (characterize first).

## Invariants
Zero dependencies (stdlib only). Nothing in the background. Fail closed on name/confusion gates. Tests offline (record real Sigstore/npm data once as fixtures; inject clocks so fixtures never expire). pnpm 10's default of skipping dep build scripts (`onlyBuiltDependencies`) is respected, not expanded — depguard only ever narrows what runs. yarn Berry install keeps working (check `--ignore-scripts` vs `YARN_ENABLE_SCRIPTS=false`).

## Tests and done
- A role's `done` = its Go unit tests in the same commits, `~/.local/go/bin/go test ./...` green, docs for its feature, `gitreach_finish` verdict pasted.
- A feature merges only after qa's e2e for it is green. pnpm/yarn are not installed (only corepack, which downloads) → e2e for pnpm/yarn uses lockfile + node_modules fixtures (Ethan 2026-11-28: **fixtures only, no new installs** — nothing gets installed for this run).

## Process
Each role: `gitreach_begin` (task + its owned paths as scope, cwd = its worktree), notes/describes as it goes, `gitreach_finish` before `done`. Commit on its branch as it goes. Ask the lead over the bus instead of guessing.

## Amendment 1 (lead, after the security threat model — `security pass 1`)
Decisions:
- **Workspace keys (S2):** npm workspace keys like `packages/x/node_modules/y` are legit. Containment = the key matches the strict grammar `(<seg>/)*node_modules/<npm-name>(/node_modules/<npm-name>)*` (no `.`, `..`, empty segment, `\`, `:`, `,`) AND `EvalSymlinks(pkgDir)` sits under `EvalSymlinks(dir)` with no symlink in any component (Lstat each). Mounts use `--mount type=bind,source=,target=[,readonly]`, never `-v` string concat.
- **Two node lockfiles (S4):** more than one of package-lock.json / pnpm-lock.yaml / yarn.lock present → fail closed with "ambiguous lockfiles: <list>" in install, ci and check (text, --json, MCP). lockgraph owns this; for it lockgraph may edit `snapshot.go`, `gates.go` and the call sites in `cmd_check.go` (nothing else in those files). Helper lives in `internal/lockfile`.
- **No Rekor data (R1):** new informational status **UNLOGGED** (signature verified, but no transparency-log evidence: no tlog entry, v0.2+ bundle without inclusionProof, or unknown bundle mediaType). UNLOGGED never gates and never counts as Degraded (so `on-check-error: fail` repos stay green), and is never shown as VERIFIED. VERIFIED now requires SET + (proof when the bundle version carries one) + binding + time all on ONE entry. INVALID only for a proven mismatch. DEGRADED stays "couldn't complete" (fetch/parse failure, trusted_root parse failure per R7).
- **yarn classic scripts: deferred** (Y1's identity rules make it a run of its own). yarn classic + Berry `why` stay in scope.
- **lockgraph order:** the pre-existing npm fixes first, each with its tests, each its own commit: S2 → S1 → S3 → S5 → S4 → L1; then the pnpm work with P1, P2, P3, L2.
- **provenance:** R1–R8 are requirements (R6 EKU/issuer and R8 cache-name/URL-escape included).
- **unused:** U1 is a requirement.
- **Docs (lead):** Y2 limit line in DESIGN.
