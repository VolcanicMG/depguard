# depguard — Code Map

Where everything lives, what calls what, and where to make which kind of change.
Companion to [DESIGN.md](DESIGN.md) (the *why*) and [README.md](../README.md) (the *how to use*).

> **Before you finish a change, update the docs.** [CLAUDE.md](../CLAUDE.md) maps every
> `.md` file to what triggers an edit (change a flag → README; change a layer guarantee →
> DESIGN + README; move a file → this code map).

## Layout

```
 depguard/
 ├── main.go                     `main()`, command dispatch switch, usage text
 ├── cmd_install.go              install / ci / pip install: buildInstall, cmdInstall, installPip, installGates, blocked/waiver reports
 ├── scripts.go                  lifecycle-script approval + boxed run: handleScripts, promptApproval, runApproved, runRootScripts
 ├── cmd_check.go                `guard check` flow: cmdCheck, gatherCheck, CheckResult, waiver-ID + advisory/cooldown filtering helpers
 ├── gates.go                    check gates: integrity, maintainers, new-deps, licenses, provenance, advisories, secrets
 ├── gate_freshness.go           cooldown gate: checkFreshness, confirmCooldown, pinAndReinstall / pinPackageJSON
 ├── prompt.go                   interactive confirms: confirmThroughWarnings, askpass / /dev/tty promptChoice
 ├── snapshot.go                 git-ref lockfile snapshots for hooks/check: snapshot, hookSnapshot, refLockfile, push-ref parsing
 ├── cmd_init.go / cmd_clean.go / cmd_prewarm.go / cmd_scan.go / cmd_why.go / cmd_sbom.go
 │                               one file per command: init (+ detectManager), clean, prewarm, scan, why, sbom
 ├── cmd_waivers.go              approve / ignore / allow / secret-add (+ validWaiverID)
 ├── cmd_unused.go               `guard unused` + the opt-in check row (unusedFindings/printUnused) + status row
 ├── cmd_status.go / cmd_config.go   `guard status` rows, `guard config`
 ├── provenance_cli.go          `guard status` trust-root row (embedded Sigstore root age) + provenance clean paths (none: no cache)
 ├── util.go                     shared helpers: stdinIsTTY, promptYN, truncate, tail, progressPrinter
 ├── *_test.go                   tests sit next to the file they exercise; shared fixtures in helpers_test.go
 ├── mcp.go                      `guard mcp`: stdio JSON-RPC MCP server (zero-dep)
 ├── pip_sdist.go                pip --allow-sdist: the sdist admission loop (scan →
 │                               approve → boxed trial build) before pip builds
 ├── go.mod                      module def — ZERO dependencies, on purpose
 ├── .github/workflows/
 │   └── release.yml            CI: cross-compile + attest + publish binaries on a vX.Y.Z tag
 │                               (all actions SHA-pinned; attest-build-provenance signs dist/guard-*)
 ├── internal/
 │   ├── config/config.go        .guardrc policy: parse, defaults, validation
 │   ├── approvals/approvals.go  .guard-approvals: ask-once script decisions
 │   ├── waivers/waivers.go      .guard-ignores: reviewed-finding waivers (check gates + install OSV filter); AdvisoryID
 │   ├── ui/ui.go                tiny NO_COLOR-aware ANSI color helper (status + check glyphs)
 │   ├── registry/pypi.go        PyPI twin: PEP 691 JSON /simple/<name>/ filter
 │                               (SuspicionPyPI name gate → cooldown by earliest
 │                               upload-time → OSV "pypi"); JSON only (406), fail
 │                               closed (500); artifacts never proxied
 │   ├── registry/proxy.go       ephemeral filtering proxy (cooldown + typosquat +
 │   │                           OSV + signature + dependency-confusion gates)
 │   ├── scanner/scanner.go      static scan: scripts + capability (JS set, Python set
 │                               for .py, .pth fact) + LLM-injection
 │   ├── scanner/tarball.go      scan a published tarball → capability diff;
 │                               ScanSdist (root-stripped walk + build facts)
 │   ├── typosquat/typosquat.go  name-level filter: Damerau-1 + homoglyph
 │   ├── provenance/provenance.go npm ECDSA dist.signature verification (stdlib)
 │   ├── attestation/attestation.go npm build-provenance: Sigstore/SLSA DSSE + Rekor + Fulcio chain + digest bind (flag:)
 │   │   └── testdata/          recorded npm attestation responses, one per bundle version (v0.1/0.2/0.3)
 │   ├── sigstore/              embedded pinned trusted_root.json + offline Rekor checks (SET, RFC 6962 proof, checkpoint, body binding) + embedded-SCT check
 │   ├── maintainer/maintainer.go publisher-change / account-takeover detection
 │   ├── freshness/freshness.go  cooldown re-check on lockfile versions + LatestSafe (pin target)
 │   ├── secrets/secrets.go      secret-file gate: Find = git staged/tracked;
 │                               FindOutgoing = files added/modified in the commits
 │                               a push transmits (pre-push), vs secret-paths globs
 │   ├── license/license.go      license-deny/allow gate on installed deps' SPDX ids
 │   ├── unused/unused.go        declared-but-unused deps: bounded Lstat walk (no symlinks,
 │                               regular files, size/count caps), script bins, tool-config
 │                               shorthands, @types; unused/sources.go = scripts/bins, tool
 │                               configs, @types; unused/jsscan.go = comment/string-aware
 │                               import finder (tokenizer, not a parser); open_*.go = no-follow open
 │   ├── advisory/osv.go         OSV.dev known-bad feed client (Check = batch ids;
 │   │                           Severities = per-vuln detail for tiering; Blocks;
 │   │                           BlockingVersions = severity-tiered resolve-time filter, all ids/version)
 │   ├── box/box.go              docker/podman sealed+traced+seccomp runner: runSpec
 │                               (npmSpec / pySpec) → runArgs → execBox, shared by
 │                               Run (npm scripts) and RunPyBuild (sdist trial build)
 │   ├── trace/trace.go          strace-log → evidence + safe/unsafe verdict
 │   ├── hooks/hooks.go          git hooks (chains onto husky), .npmrc, CI writers
 │   ├── lockfile/lockfile.go    package-lock.json reader (source of truth);
 │                               InstalledAt(dir, ref) reads a snapshot from git
 │                               ("" tree, ":" index, sha commit) and parseNamed
 │                               dispatches on the FILENAME (git bytes carry no
 │                               other format hint); Union folds multi-ref pushes;
 │                               dedupe MERGES duplicate records of one
 │                               name@version (union, not first-wins — first-wins
 │                               let an info-empty duplicate erase the real URL and
 │                               hash and skip the integrity gates) and flags a
 │                               Conflict when two non-empty values disagree
 │   ├── lockfile/altlock.go     pnpm-lock.yaml (v5 + v6 keys) and yarn.lock
 │                               (classic + berry) parsers for the check path; pnpm
 │                               entries are marked Pkg.FromRegistry so the integrity
 │                               gates apply without a tarball URL. Both parsers
 │                               ERROR when they read content but recognize none of
 │                               it — an unparsed lockfile must not look empty
 │   ├── lockfile/requirements.go pip requirements.txt parser (check path): exact
 │                               `name==version` pins (+ --hash → Integrity) become
 │                               Pkg{Ecosystem:"pypi", FromRegistry}; ranges, -e,
 │                               paths, URLs, -r/-c/-f count as skipped; option-only
 │                               lines are ignored. lockfileNames tries it LAST, so
 │                               a node lockfile wins in a mixed repo
 │   ├── sdist/sdist.go          pip sdists without executing them: Fetch (sha256-
 │                               verified, capped), BuildRequires ([build-system]
 │                               mini-TOML), Satisfies (PEP 440 subset), NeedSdist
 │                               (parses pip's "no matching distribution")
 │   ├── pyver/pyver.go          PyPI NormalizeName / Stable / Compare / FileVersion
 │                               (shared by freshness, registry/pypi, sdist)
 │   ├── lockfile/graph.go       `guard why` graph: BuildGraph(dir, manager) + Paths; npm edges
 │   ├── lockfile/altgraph.go    pnpm v6/v9 (v9 snapshots:) + yarn classic/berry graphs;
 │                               lockfileVersion ≠ 6/9 → explicit unsupported error
 │   ├── lockfile/scriptentries.go ScriptEntries(dir, manager): script-approval dirs +
 │                               binding integrity — npm keys, pnpm .pnpm real dirs;
 │                               yarn → ErrYarnScripts (deferred); ValidPath grammar
 │   ├── sbom/sbom.go            CycloneDX 1.5 / SPDX 2.3 SBOM renderer (`guard sbom`)
 │   ├── semver/semver.go        minimal version compare (dist-tag repointing)
 │   └── tty/                    "is a human attached?" (termios; /dev/null lies)
 ├── assets/                     README images (committed)
 │   ├── depguard.png            project logo (README header)
 │   └── depguard-*.svg          generated infographics (why/pipeline/layers/commands/different)
 ├── docs/                       deep docs (linked from README)
 │   ├── CODEMAP.md              this file
 │   ├── DESIGN.md               the agreed design contract
 │   └── SETUP.md                step-by-step per-repo onboarding + tips
 ├── demo/                       runnable live demo (safe; unroutable doc IPs)
 │   ├── packages.mjs            the cast: benign, false-positive, exfil, etc.
 │   └── run.mjs                 narrates guard handling each, asserts outcomes
 └── test/                       vitest black-box e2e suite (runs the real binary)
     ├── helpers/registry.mjs    mock npm registry w/ fabricated publish ages
     ├── helpers/pypi.mjs        mock PyPI (PEP 691 index + JSON API) w/ fabricated upload ages;
     │                           real sdists + inTreeSdist (in-tree PEP 517 backend fixture)
     ├── helpers/tar.mjs         hand-rolled USTAR+gzip (zero test deps)
     ├── helpers/run.mjs         temp projects + binary spawner
     └── *.test.mjs              cooldown / additions / scripts / init / secrets / python / pip-check / pip-install / pip-sdist suites
```

## Flow: `guard install` (and `guard ci`)

```
 main.cmdInstall
   │
   ├─ config.Load ──────────── .guardrc (validates registry is https/loopback)
   ├─ approvals.Load ───────── .guard-approvals
   │
   ├─ mgr == "pip" → installPip: registry.StartPyPI → pip install --index-url
   │     <proxy>/simple/ --only-binary=:all: → reportProxy → installGates over
   │     requirements.txt; pipEnv strips PIP_INDEX_URL/PIP_EXTRA_INDEX_URL.
   │     --allow-sdist → pip_sdist.go installPipSdists: loop { runPip download
   │     wheels-only (+ --no-binary per admitted pkg) → sdist.NeedSdist → admit:
   │     pickSdist via the proxy → sdist.Fetch → scanner.ScanSdist → approvals
   │     (bound to sha256) → build deps as wheels (sdist.ValidRequirement first)
   │     → box.RunPyBuild verdict → append name==ver to <stash>/guard-constraints.txt }
   │     → verifyStash (every sdist approved for its sha256) → pip install --no-index
   │     --find-links <stash> -c <constraints>. pickSdist honors requires-python
   │     (hostPython seam). runPip / boxRuntime /
   │     ensureObsImage / runPyBuild are vars (test seams)
   ├─ waivers.Load ─────────── .guard-ignores, injected into the proxy + installGates
   ├─ registry.Start(cfg, wf)  proxy on 127.0.0.1:random, THIS command only
   │     └─ servePackument → rewrite():  allowlist bypass → typosquat/homoglyph
   │                          NAME gate (empties versions, fail closed) →
   │                          cooldown filter → ledger.filterOSV (shared with
   │                          pypi.go: keeps a version only if every blocking
   │                          id has an active waivers.AdvisoryID waiver, never
   │                          MAL-*; records a Waivable when nothing survives,
   │                          .Cooldown = a newer cooldown-held version; ledger
   │                          dedupes by name@version for pip's refetches) →
   │                          signatures + dist-tags.latest repoint
   │                          (semver.MaxStable); fails CLOSED on rewrite errors
   │
   ├─ exec npm install/ci ──── --registry=proxy --ignore-scripts (flags win over .npmrc)
   ├─ reportProxy ──────────── BlockedVersions + reportWaivers (kept-by-waiver lines,
   │                           a `guard ignore` hint per AllFlagged package; upstream
   │                           text via printable(), ids via shellQuote())
   │
   ├─ installGates ────────── advisories → integrity → cooldown, BEFORE any script
   │                           runs (node_modules is on disk, nothing has executed);
   │                           firstErr keeps cmdCheck's exit-code precedence
   │
   ├─ handleScripts            for each entry (lockfile.ScriptEntries, detectManager's mgr):
   │     ├─ box.PkgDir ────────── refuse ../abs/symlinked/non-node_modules paths
   │     ├─ pnpmBuildPolicy ───── pnpm only: skip what onlyBuiltDependencies wouldn't build
   │     ├─ scanner.ReadScripts ── cheap gate: ~90% exit here (no scripts)
   │     ├─ scanner.ScanDir ────── full capability sweep, script-bearing only
   │     ├─ approvals.Get → Entry.AppliesTo(lockfile integrity): a changed
   │     │                   tarball invalidates the remembered decision → re-prompt
   │     ├─ promptApproval (tty.IsTerminal gates the ask)
   │     ├─ box.EnsureObsImage ─── lazy: builds strace image on first script
   │     └─ runApproved
   │           ├─ box.Run ──────────── docker: net=none, ro tree, own dir rw,
   │           │     │                 cap-drop ALL, no-new-privileges,
   │           │     │                 pids-limit, digest-pinned image,
   │           │     │                 strace -f over network/openat/execve
   │           │     ├─ box.verdict ── trace (from stdout, capWriter-bounded) →
   │           │     │                  observations + Unsafe; missing, truncated,
   │           │     │                  or lacking the root exit marker
   │           │     │                  (traceComplete) ⇒ Traced=false (unobserved)
   │           │     ├─ Unsafe? ────── box.restore: pkg dir RESTORED from pre-run
   │           │     │                 backup, approval auto-flipped to Denied
   │           │     └─ strict? ────── untraced-boxed:fail + unobserved ⇒ restore,
   │           │                       res.Discarded (no denial — just not kept)
   │           ├─ box.RunUncontained ─ ONLY if explicitly approved AND
   │           │                       no-container-fallback != fail (checked per RUN)
   │           └─ skip + explain ───── approved-boxed but no runtime here
   │
   └─ runRootScripts ───────── the repo's OWN lifecycle scripts (trusted, incl. prepare)
```

## Flow: `guard check` (what hooks + CI run)

```
 main.cmdCheck (--confirm enables the interactive warn-tier accept flow;
                --hook=pre-commit|pre-push names the git phase)
   ├─ parsePushRefs ─── pre-push only: git's "<local ref> <local sha> <remote ref>
   │                    <remote sha>" lines on stdin (inherited through the shim);
   │                    --remote=$1 names the DESTINATION, so "outgoing" means
   │                    --not --remotes=<remote>, not --remotes (any remote);
   │                    an UNKNOWN remote (old shim, URL push) falls back to
   │                    --remotes via cfg.Degrade: warn by default, gate under fail
   ├─ hookSnapshot ──── the lockfile state THIS phase acts on: ":" (index) at
   │                    pre-commit, the pushed shas at pre-push, else the working
   │                    tree. Every lockfile gate reads it via snapshot.pkgs() →
   │                    lockfile.InstalledAt; gatePkgs also routes the parsers'
   │                    unrecognized-entry count through cfg.Degrade
   ├─ checkSecrets ──── secrets.Find (tree) + at pre-push secrets.FindOutgoing over
   │                    outgoingRevArgs(refs): a secret committed then DELETED is
   │                    gone from the index but still rides the outgoing history
   ├─ checkAdvisories ── lockfile.Installed → advisory.Check (OSV)
   │                     fail-open on network errors (loud warning)
   │                     → enrichSeverities (advisory.Severities, per-vuln detail)
   │                     → partitionBySeverity: blockers gate, warns don't
   │                     → confirmThroughWarnings (--confirm, promptChoice: GIT_ASKPASS/
   │                       SSH_ASKPASS then /dev/tty): on "yes" records acceptances
   │                       via waivers.Set → .guard-ignores
   ├─ ecosystem gate ── snapshot.ecosystem() / lockfile.Ecosystem(pkgs): "pypi"
   │                    skips license/provenance/maintainer SILENTLY (they read
   │                    node_modules / npm packuments); cfg.RegistryFor(eco) feeds
   │                    freshness + the off-registry host; OSV queries per-pkg
   │                    ecosystem (osvEcosystem); pip unhashed pins WARN (one
   │                    collapsed line, CheckResult.unhashedWarnings), npm's gate
   ├─ checkFreshness ─── scope = the versions THIS action adds:
   │                     pre-commit → staged lockfile vs HEAD
   │                     pre-push   → pushed sha vs pushBaseRef (remote sha, or the
   │                                  oldest outgoing commit's parent for a new
   │                                  branch) — refLockfile via `git show <ref>:`
   │                     --all      → full tree
   │                     → freshness.Check: publish dates from registry,
   │                       violations fail the commit/PR; allowlist skipped
   └─ checkLockfileIntegrity ── PER REF (snapshot.perRef, not the union — the
                         union lets a clean branch lend its hash to a bad
                         occurrence in another): off-registry host
                         (internal-scopes exempt), missing hash, and Pkg.Conflict
                         (same name@version, two records, different
                         tarball/integrity — not waivable). Pkg.Bundled entries
                         are inventory-only and skipped here. checkProvenance
                         loops the same way (an attestation binds to a HASH).

Every fail-open lookup routes through `config.Degrade(quiet, what, err)` —
`advisory check`, `freshness check`, `maintainer check`, `provenance check`,
`license check` (node_modules missing), `secret-paths check` and
`outgoing-history secret scan` — so `on-check-error: fail` turns "couldn't run"
into a gate everywhere at once. The warning line is printed even under `--quiet`
(which the hooks pass): a silent fail-open is the thing the degraded-reporting
stance exists to prevent. Per-package spam is collapsed by `main.collapse` to one
line naming the count and an example, so volume never becomes the reason to mute it. `gatherCheck`
mirrors it: anything that lands in `CheckResult.degraded` (including a DEGRADED
provenance result) flips `ok` to false under that policy, so `--json`/MCP can't
report green while the prose path gates.
```

Every gating finding is first run through `.guard-ignores` (`internal/waivers`): an
actively-waived `<kind>:<name>@<version>` is shown muted and does **not** gate; an
expired waiver re-gates (fail closed). The same filter runs inside `gatherCheck`, so
`--json` / MCP (`CheckResult.waived`) agree with the human output.

This is the enforcement point for installs that **bypassed guard** (plain npm,
npx, a teammate without it): the bad version can reach node_modules, but not
the shared history.

## Flow: `guard init`

```
 main.cmdInit
   ├─ config.WriteDefault ── .guardrc (refuses to overwrite)
   └─ hooks.Install
        ├─ installNpmrc ──── ignore-scripts=true (appends; never duplicates,
        │                    never overrides an existing human choice); skipped
        │                    when detectManager says "pip" (Install's npmrc arg)
        ├─ pre-commit/pre-push shims → call global `guard check --quiet`
        └─ --ci: .github/workflows/depguard.yml (deliberate FIXME — you must
                 pin YOUR release URL + checksum; no floating tags)
```

## Where to change what

| Change | Touch |
|---|---|
| New version-filter rule | `registry/proxy.go` `rewrite()` — add a filter, keep fail-closed |
| Typosquat list / distance rule | `typosquat/typosquat.go` (`popular`, `known`, `Suspicion`; PyPI: `pypiPopular`, `pypiKnown`, `SuspicionPyPI`) |
| New static-scan capability signal | `scanner/scanner.go` `capabilityPatterns` table |
| New LLM-injection signal | `scanner/scanner.go` `injectionPatterns` / `isBidiControl` / `isZeroWidth` |
| New MCP tool | `mcp.go` `toolDefs()` + `callTool()` — keep the untrusted-data banner |
| Signature/keyring behavior | `provenance/provenance.go`; wired in `proxy.go` `rewrite()` |
| Maintainer-change heuristic | `maintainer/maintainer.go` `changesFor()` |
| Build-provenance verification | `attestation/attestation.go` — `verifyOne` (DSSE, then `sigstore.VerifyTlog` for the Rekor entry (no evidence → `StatusUnlogged`), then Fulcio chain at the logged time + `VerifySCT`) then `bindStatement` (digest bind + signer↔source repo via `githubRepoPath`); gated by `flag: provenance`, wired in `gates.go` `checkProvenance` |
| License-policy gate | `license/license.go` (SPDX deny/allow); wired in `gates.go` `checkLicenses` |
| SBOM output (CycloneDX / SPDX) | `sbom/sbom.go`; `cmd_sbom.go` `cmdSbom` |
| `guard unused` heuristics (what counts as "used") | `unused/jsscan.go` `findImports` (code); `unused/sources.go` `manifestUses` (scripts/bins, `knownBins`), `configKind` + `configCandidates` (tool configs), `typesUses` (@types); walk + caps (`max*` vars) in `unused/unused.go` |
| `guard why` dependency graph | `lockfile/graph.go` (`BuildGraph` / `Paths`), pnpm/yarn in `lockfile/altgraph.go`; `cmd_why.go` `cmdWhy` |
| Script approval for a manager | `lockfile/scriptentries.go` `ScriptEntries`; policy/fail-closed in `scripts.go` `handleScripts` / `pnpmBuildPolicy`; containment in `box.PkgDir`, fresh-copy run dir in `box.isolate` |
| Another lockfile format | `lockfile/altlock.go` + dispatch in `lockfile.go` `parseNamed`; set `Pkg.FromRegistry` if the format omits tarball URLs, `Pkg.Ecosystem` if it isn't npm |
| pip / requirements.txt behavior | parser `lockfile/requirements.go`; PyPI lookups `freshness.go` (`pypiPublishTime`/`pypiLatestSafe`); `config.RegistryFor`; install filter `registry/pypi.go`; `cmd_init.go` `detectManager` ("pip"), `cmd_install.go` `installPip` / `buildInstall("pip")` / `pipEnv`, ecosystem gates in `cmdCheck`/`gatherCheck`/`installGates`/`checkLockfileIntegrity` |
| Lockfile-integrity gate scope | `gates.go` `checkableDep` / `hasTarballURL` — used by BOTH `gatherCheck` and `checkLockfileIntegrity` |
| New `.guardrc` key | `config/config.go` `Load()` switch + `WriteDefault` starter |
| Secret-file gate behavior | `secrets/secrets.go` (`Find` / `matchAny` / `gitFiles`); wired in `gates.go` `checkSecrets` + `cmd_check.go` `gatherCheck` |
| Cooldown accept-all / auto-pin | `gate_freshness.go` `confirmCooldown` / `pinAndReinstall` / `pinPackageJSON` / `setDepVersion`; pin target from `freshness.LatestSafe` |
| Interactive-confirm prompt path (askpass vs /dev/tty) | `prompt.go` `promptChoice` / `promptViaAskpass` / `askpassProgram`; used by `confirmCooldown` + `confirmThroughWarnings` |
| VS Code askpass argv shaping (why the question isn't a single argument there) | `prompt.go` `vscodeAskpassArgs` — called from `promptViaAskpass` when `VSCODE_GIT_ASKPASS_MAIN` is set |
| New waiver-id kind | `cmd_waivers.go` `validWaiverID` + a `<kind>WaiverID` helper in `cmd_check.go` |
| Append-to-a-list command | `config.AddSecretPath` / `AddAllow` (Load → dedup → SetValue); `cmd_waivers.go` `cmdSecretAdd` / `cmdAllow` + dispatch case |
| Box hardening / seccomp | `box/box.go` `runArgs()` (shared by Run + RunPyBuild) + `seccompProfile` |
| New dynamic (syscall) signal | `trace/trace.go` — add a matcher; convict only on no-build-excuse behavior |
| Box hardening / different runtime | `box/box.go` `runArgs()`; image digest + obs Dockerfile at top (bump `obsImage` on any recipe change) |
| New Python capability signal | `scanner/scanner.go` `pyCapabilityPatterns` |
| pip sdist admission (what gets trial-built, refusals) | `pip_sdist.go` `resolve` / `admit` / `trialBuild`; box side `box.RunPyBuild` / `pySpec` |
| pip builds only what was observed (version pin, stash re-check, build-requirement validation) | `pip_sdist.go` `constraintsFile` (+ `-c` on every pip call), `verifyStash`, `pickSdist` requires-python filter; `sdist.ValidRequirement` in `BuildRequires` |
| Demo scenarios | `demo/packages.mjs` (entry + `expect` + `why`) |
| Policy file keys | `config/config.go` `Load()` switch + `WriteDefault` starter |
| New CLI command | `main.go` dispatch switch + a `cmdX` func in its own `cmd_x.go` |
| Waiver kind / ID scheme | `internal/waivers/waivers.go` (`AdvisoryID`, shared with the proxy) + `cmd_check.go` `*WaiverID` helpers + `cmd_waivers.go` `validWaiverID` |
| `guard status` rows | `cmd_status.go` `cmdStatus` (+ `hooks.Installed`, `box.Runtime`) — read-only, OFFLINE |
| Editable `.guardrc` key (allow/config) | `config/config.go` `canonicalValue` + `writeKeyLine`; surfaced by `cmdAllow`/`cmdConfig` |
| Terminal color | `internal/ui/ui.go` (gate = NO_COLOR + both streams TTY) |
| Approval semantics | `approvals/approvals.go` (decisions) + `scripts.go` `promptApproval`/`runApproved` |
| Hook/CI behavior | `hooks/hooks.go` — `HookDir` follows ONLY `core.hooksPath` (a bare `.husky` dir is inert; `huskyInactive` flags it so init/status say so). `hooks/hooks.go` (the shims) — they only ever call `guard check --hook=<phase>`; bump `shimVersion` on any body change or installed shims never upgrade. `HookDir` resolves `core.hooksPath` / husky / `.git/hooks` and is shared by `Install` and `Installed` |
| Another ecosystem | PyPI check path is the template: a parser setting `Pkg.Ecosystem`, `advisory.osvEcosystem`, `freshness` dispatch on eco, `config.RegistryFor`; install path (proxy/scanner/box) is still npm-shaped |

## Invariants — do not break

1. **Zero Go dependencies.** The guard must not be attackable through its own supply chain.
2. **Fail closed in the filter path** (proxy rewrite errors, missing timestamps); **fail open with loud warnings in the check path** (registry/OSV blips must not block every commit).
3. **Nothing persistent.** No daemon, no schedule; the proxy dies with the command.
4. **Never auto-run an unvetted script** — non-interactive contexts skip and explain, never decide.
5. **Prompts default to NO** (EOF, garbage input → deny).
6. **Approvals/policy are committed files** — changes are PR-reviewable security decisions.
7. **The trace convicts only on no-build-excuse behavior** (network reach-out, real-secret access). Spawns and writes are context, never convictions — false positives train humans to disable the tool. New `trace` matchers must hold this line.
8. **The strace log leaves the container on its STDOUT**, never through a shared file, and the pipe is **unreachable from the tracee** — it inherits no fd to it (`exec 1>&2`; strace's `-o` fd is CLOEXEC), and `/proc/<tracer>/fd` is root-only because `obsDockerfile` chmods strace to 0111 (0711 leaves the owner read bit, so a box run as root stayed dumpable), which makes the kernel mark the running tracer non-dumpable. So the trace can be neither truncated nor appended to by the tracee (guard's own 64 MiB cap is the only truncation, and it counts as unobserved). That is what makes the completion check meaningful: without the exec-only binary a tracee could write its own `+++ exited with 0 +++` (it knows its `$$`) and then `kill -9` the tracer. **Completion is proven, not assumed** — `strace -f -q` (never `-qq`) emits `<root pid> +++ exited with N +++`, and `box.traceComplete` requires that marker for the ROOT tracee (the pid on the first line; a child's marker is not enough). Missing, truncated, or unterminated ⇒ **unobserved**, never "observed clean"; `box.shouldDiscard` then drops the output under `untraced-boxed: fail`, or under ANY policy when the observer was killed or the trace was flooded past its cap (neither has a build-time excuse). `tracedScript` `exec`s strace so it is PID 1 — otherwise dash sits there, dumpable, with the trace pipe as fd 1 (`/proc/1/fd/1` forgery, verified live); PID 1 also cannot be SIGKILLed from inside the namespace, so the tracer is unkillable by the tracee. Changing `obsDockerfile` requires bumping `obsImage`'s tag or existing installs keep the old image.

## Generated reference

A per-package symbol index (types + funcs with `file:line`), auto-generated from a
stdlib-only Go AST walk, used to live here. It drifted out of sync with the source
(line numbers and the package list go stale on every edit), so it was removed rather
than left misleading — regenerate it from the current tree if you want it back. The
hand-written map above (layout, flows, where-to-change, invariants) is the durable,
maintained reference.
