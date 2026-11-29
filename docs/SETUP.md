# depguard — Setup

Getting depguard protecting a repo, end to end — plus the tips that make it quiet
and unannoying in day-to-day use. For the *why* behind each layer see
[DESIGN.md](DESIGN.md); for the command reference see [README.md](../README.md).

```
 ① install the binary ONCE on the machine        (global, signed, zero-dep)
 ② guard init  in each repo                       (drops policy + hooks, commit them)
 ③ use guard install / guard ci instead of npm    (filtered + scripts neutralized)
 ④ hooks + CI run guard check on commit/push/PR    (catch deps that go bad later)
 ⑤ tune .guardrc + waive reviewed findings          (keep it quiet, stay honest)
```

---

## 0. Prerequisites

| Need | Why | Note |
|---|---|---|
| Go 1.26.4 | build the binary (once) | only the person *building* needs it; end users get the binary |
| git | hooks + the `guard check` HEAD-diff | a repo without git still works, just no commit-diff scoping |
| Docker or Podman | the box (run approved build scripts sandboxed + traced) | **optional** — every other layer works without it (see §5) |

Zero npm packages are involved in installing depguard — on purpose. A tool that
guards the npm ecosystem must not be installed *through* it.

---

## 1. Install the binary (once per machine)

depguard ships **prebuilt binaries** on the
[Releases page](https://github.com/VolcanicMG/depguard/releases/latest) for every major
OS/arch — no Go toolchain needed. Pick the asset that matches your platform:

| OS | amd64 (Intel / AMD) | arm64 (Apple Silicon / ARM) |
|---|---|---|
| Linux | `guard-linux-amd64` | `guard-linux-arm64` |
| macOS | `guard-darwin-amd64` | `guard-darwin-arm64` |
| Windows | `guard-windows-amd64.exe` | `guard-windows-arm64.exe` |

### Linux / macOS

```sh
ASSET=guard-linux-amd64        # ← change to your asset from the table above
base=https://github.com/VolcanicMG/depguard/releases/latest/download

curl -fsSL -O "$base/$ASSET"
curl -fsSL -O "$base/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS    # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS

chmod +x "$ASSET"
sudo mv "$ASSET" /usr/local/bin/guard       # or anywhere on your PATH
guard version                               # -> guard 1.4.0
```

#### Verify the release came from this repo's CI (recommended)

The checksums prove the file wasn't corrupted; the **build attestation** proves who
built it. Releases are attested by the tagged GitHub Actions workflow, so with the
[`gh` CLI](https://cli.github.com):

```sh
gh attestation verify "$ASSET" --repo VolcanicMG/depguard
```

A green result means that exact binary was built by depguard's own release workflow —
not uploaded by someone with write access to the repo. Assets published before attestation
shipped report none — fall back to `SHA256SUMS` for those.

> **macOS Gatekeeper:** the binary is unsigned, so the first run may be blocked. Clear
> the quarantine flag once — `xattr -d com.apple.quarantine /usr/local/bin/guard` — or
> right-click the file in Finder → **Open**.

### Windows (PowerShell)

```powershell
$asset = "guard-windows-amd64.exe"          # or guard-windows-arm64.exe
$base  = "https://github.com/VolcanicMG/depguard/releases/latest/download"

Invoke-WebRequest "$base/$asset" -OutFile guard.exe
(Get-FileHash guard.exe -Algorithm SHA256).Hash.ToLower()   # compare against SHA256SUMS

New-Item -ItemType Directory -Force "$env:USERPROFILE\bin" | Out-Null
Move-Item -Force guard.exe "$env:USERPROFILE\bin\guard.exe"   # a dir already on your PATH
guard version                               # -> guard 1.4.0
```

> **Windows:** SmartScreen may warn on the unsigned binary — *More info → Run anyway*.
> Git hooks run as `sh` shims, so they use Git-for-Windows' bash (ships with Git).

### Build from source (optional)

Needs Go 1.26.4; produces the same single, zero-dependency binary.

```sh
cd /path/to/depguard
go build -o guard .            # zero dependencies
sudo mv guard /usr/local/bin/
guard version                  # -> guard 1.4.0
```

(On this machine Go lives at `~/.local/go/bin/go`, not on PATH — use that path to build.)
Sign/checksum the binary if you distribute it to a team (the CI gate, §6, takes a
pinned URL + checksum).

### Cross-compiling for another OS/arch

depguard is pure Go (no cgo), so you can build for any target from any machine —
`CGO_ENABLED=0` is implied when `GOOS` differs:

| Target | Command |
|--------|---------|
| macOS (Apple silicon) | `GOOS=darwin GOARCH=arm64 go build -o guard .` |
| macOS (Intel) | `GOOS=darwin GOARCH=amd64 go build -o guard .` |
| Windows | `GOOS=windows GOARCH=amd64 go build -o guard.exe .` |
| Linux (x86-64) | `GOOS=linux GOARCH=amd64 go build -o guard .` |
| Linux (arm64) | `GOOS=linux GOARCH=arm64 go build -o guard .` |

The core (proxy, cooldown, OSV, scan, `why`, `sbom`, license, provenance) runs on
all of them. **Script sandboxing** additionally needs Docker/Podman — and because
`strace` + seccomp run *inside* the Linux container (not on the host), it works on
macOS and Windows hosts too; without a runtime it follows `no-container-fallback`
(§5). Git hooks are `sh` shims: native on macOS/Linux, Git-for-Windows' bash on
Windows.

---

## 2. Initialize a repo

```sh
cd your-project
guard init          # local protection (hooks + policy + .npmrc)
guard init --ci     # ALSO writes a GitHub Actions PR gate (.github/workflows/depguard.yml)
```

`guard init` is idempotent-ish: it **refuses to overwrite** an existing `.guardrc`
and never clobbers a human-edited `.npmrc` (it appends, never duplicates). The git
hook shims carry a **version marker** (`# depguard-shim-version: N`) wrapped in
`# >>> depguard managed shim >>>` sentinels: re-running `guard init` **upgrades an
out-of-date managed shim in place** (and is a no-op when it's already current), so a
shim can actually be refreshed. A foreign hook that merely mentions `guard` (no
marker) is chained onto, never clobbered. What lands:

**Where the hooks go.** `guard init` writes to the directory git will actually
read: `core.hooksPath` if set (husky v9 points it at `.husky/_`, which husky
regenerates, so guard targets the `.husky` parent instead), else `.git/hooks`.
A bare `.husky` directory does **not** redirect anything — husky only takes
effect once `husky install` has set `core.hooksPath` — so if one is present while
that config is unset, `guard init` installs to `.git/hooks` and says so, and
`guard status` shows the same warning. `guard status` resolves the same directory and prints
it — and it reports a hook as installed only when it is also **executable**, since
git skips a non-executable hook in silence.

**Which lockfile the hooks check.** Not the one in your working tree: pre-commit
checks the **staged** lockfile (the index) and pre-push the **pushed commits**, so
staging a poisoned lockfile and editing the file back does not slip past. `guard
check` run by hand checks the working tree.

**Chained pre-push hooks and stdin.** git feeds the pre-push hook its ref lines
(`<local ref> <local sha> <remote ref> <remote sha>`) on **stdin**, and that
stream can only be read once. depguard's shim uses them to check the *outgoing
commits*. If depguard is chained onto an existing pre-push hook that consumes
stdin first, guard sees no refs and quietly falls back to the working-tree check
(the pre-commit behavior) — still useful, but it won't catch a secret or a
too-young version that is already committed. If you chain, put the depguard block
**first**, or `tee` the refs to both consumers.

```
 your-project/
 ├── .guardrc            ◄ policy (cooldown, scopes, fallback) — COMMIT IT
 ├── .npmrc              ◄ ignore-scripts=true (raw `npm install` can't run scripts) + save-exact=true (deps pinned, no ^/~)
 ├── .git/hooks/         ◄ pre-commit + pre-push shims that call the global `guard check`
 └── .github/workflows/  ◄ (--ci only) the PR gate template — see §6
```

`.guard-approvals` and `.guard-ignores` are created the first time you approve a
script or waive a finding — they don't exist until needed.

### Python (pip) repos

A repo with a `requirements.txt` and **no** node lockfile is detected as pip.
`guard init` writes `.guardrc` + the hooks (no `.npmrc` — nothing would read it).
What pip gets in this version:

- `guard check` (hooks, CI, `--json`, MCP) reads `requirements.txt`: OSV advisories
  in the PyPI namespace, the cooldown (publish age from PyPI's JSON API), and
  conflicting pins (same `name==version` with different `--hash` values — gates).
- `guard install <pkg>` / `guard ci` run `pip install --index-url <proxy> --only-binary=:all:`
  (`ci` adds `-r requirements.txt`) against an ephemeral PyPI index proxy that hides
  too-fresh, OSV-blocked and typosquat versions. Needs pip ≥ 22.3 (PEP 691 JSON index;
  older pip gets a 406). Pass pip's own flags through as usual (`--target`, `--upgrade`, …).
- **Wheels only by default.** A wheel runs no code at install; an sdist runs setup.py /
  a PEP 517 backend. When pip needs an sdist guard says so; rerun with `--allow-sdist`:
  guard fetches the sdist (sha256-checked), shows its scan + build facts, and asks once
  (`guard approve <name@version>` records it ahead of time / for CI; it binds to the
  sdist's hash on first use). An approved sdist is **trial-built in the box** first
  (docker/podman, strace, no network); only a clean verdict lets pip build it on your
  machine. A malicious build flips the approval to `denied` in `.guard-approvals`.
  No container runtime? `guard approve <name@version> --uncontained` (policy permitting)
  builds it unboxed, as for npm scripts. Run `guard prewarm` once so the first trial
  build doesn't wait for the `depguard-box` image.
- pip doesn't edit `requirements.txt` — pin what you installed (`pip freeze | grep -i <pkg>`)
  or `guard check` won't cover it.
- guard strips `PIP_INDEX_URL` / `PIP_EXTRA_INDEX_URL` from pip's environment, but an
  `extra-index-url` in **`pip.conf`** is still consulted unfiltered (same caveat class
  as registry flags in `.npmrc`). Remove it, or run pip with `PIP_CONFIG_FILE=/dev/null`.
- Refused pip flags (exit 2, before anything runs): `--index-url`/`-i`, `--extra-index-url`,
  `--find-links`/`-f`, `--no-index` — they route around the proxy; set `pypi:` instead.
- `--no-binary` / `--only-binary=:none:` are refused: without `--allow-sdist` they'd skip
  the review; with it guard decides which packages may build from source.
- No provenance, maintainer or license checks for pip yet; `guard why` reads node lockfiles only.
- **Generate the file with hashes:** `pip-compile --generate-hashes` (pip-tools). Only
  exact pins (`name==version`) are checked; ranges, `-e`, paths, VCS/URL requirements
  and `-r`/`-c` includes are counted as skipped and reported (gate under
  `on-check-error: fail`). Pins without `--hash` produce one warning line, not a block.
- `pypi:` in `.guardrc` sets the PyPI base (default `https://pypi.org`; https or
  loopback only, like `registry:`) — point it at a mirror if you use one.
- `PYSEC-*` advisories usually have no severity label; guard scores them through
  their `GHSA-*` alias. One with no scored alias scores unknown and **blocks**
  (fail closed); review, then `guard ignore advisory:<name>@<version>:<id>`.

### Commit the state

```sh
git add .guardrc .npmrc            # (pip repo: no .npmrc) + .guard-approvals / .guard-ignores once they exist
git commit -m "chore: add depguard policy"
```

These travel with the repo so every teammate and CI share one policy. They are
**security decisions** — review changes to them in PRs.

---

## 3. Daily workflow

| Instead of… | Run | What it does |
|---|---|---|
| `npm install <pkg>` | `guard install <pkg>` | filters versions through the ephemeral proxy (cooldown, typosquat, OSV, signature), neutralizes scripts, re-checks the final lockfile |
| `npm ci` | `guard ci` | lockfile-exact install with the same script-neutralization + approval + advisory checks |
| (manual audit) | `guard check [--all] [--json]` | what the hooks/CI run: advisories + cooldown + lockfile integrity |
| (inspect one dep) | `guard scan <dir> [--json]` | static scan of one package: scripts, capabilities, LLM/agent-injection signals |
| (is it set up?) | `guard status` | **offline** health screen: policy, files, hooks, sandbox, decisions (incl. expired waivers) |
| (edit policy) | `guard allow <scope>` · `guard config set <k> <v>` | change `.guardrc` via a command instead of hand-editing YAML |

First protected install:

```sh
guard install lodash
#  → npm only ever sees versions older than the cooldown; it picks a safe one
#  → if a package wants to run a setup script, you're asked once (remembered in
#    .guard-approvals); with Docker present it runs sandboxed + strace-traced
```

### The local escape hatch

A commit/push hook can be skipped for **one** action — depguard only, so any
co-located lint/format hooks still run:

```sh
GUARD_SKIP=1 git push       # skips depguard's hook for this push only
```

This lives in the shell shim, never in the binary, so it cannot weaken the CI
gate — CI calls `guard check` directly and ignores the env var.

---

## 4. Tune the policy (`.guardrc`)

`guard init` writes a fully-commented starter. The knobs you'll actually touch:

```yaml
cooldown: 14d                      # min age a version must reach before npm sees it
ignore-scripts: true               # never auto-run lifecycle scripts (the default; keep it)
allow: ["@yourco/*"]               # YOUR scopes bypass the cooldown (you publish them)
internal-scopes: ["@yourco/*"]     # MUST come from a private registry — blocked from public (confusion guard)
no-container-fallback: warn-approve # no Docker? warn + ask (CI fails closed unless pre-approved) | or: fail
flag: [new-deps, new-maintainer, provenance]  # extra opt-in signals guard check surfaces (see below)
advisory-threshold: high           # lowest advisory severity that BLOCKS; below it warns | critical|high|moderate|low
untraced-boxed: run                # box can't observe the run? run caged-but-unwatched | or: fail (discard its output)
on-check-error: warn               # a check that couldn't COMPLETE (OSV/registry down): warn | or: fail (gate on it)
secret-paths: [".env", ".env.*", "secrets/", "*.pem"]  # files that must NEVER be committed/pushed (off by default)
license-deny: ["GPL-3.0", "AGPL-3.0"]   # SPDX ids to BLOCK on installed deps (off by default; deny applied first)
# license-allow: ["MIT", "Apache-2.0", "ISC", "BSD-3-Clause"]  # allowlist mode: ONLY these pass (stricter — pick one mode)
# registry: https://registry.npmjs.org   # upstream; must be https (loopback http ok for tests)
# pypi: https://pypi.org                  # PyPI base for pip repos' guard check (same https rule)
```

Tips:

- **Edit policy by command, not by hand:** `guard allow @yourco/*` appends to the
  allow list; `guard config set cooldown 7d` (or `flag`, `registry`, …) sets a key —
  both validate before writing and tell you to commit. `guard config get` prints the
  effective policy. Hand-editing `.guardrc` still works for anything fancier.
- **`allow:` is the cooldown bypass, not a trust-everything switch.** Use it for
  scopes you publish yourself; waiting out a cooldown on your own package is
  pointless. It also clears a typosquat/homoglyph **name** block (the only escape
  for that fail-closed gate).
- **`internal-scopes:` + `allow:` together** for your private scopes: bypass the
  cooldown *and* refuse to resolve them from the public registry.
- **`flag:` is opt-in extra signal.** `new-deps` (on by default) lists packages a
  lockfile change adds — cheap, non-blocking. `new-maintainer` flags publisher
  changes / long-dormancy republishes (account-takeover fingerprint). `provenance`
  verifies a package's npm build-provenance attestation (Sigstore/SLSA — DSSE
  signature, Rekor transparency-log entry, Fulcio cert chain, tarball-digest
  binding) and blocks a tampered claim. Both `new-maintainer` and `provenance`
  fetch per package, so they're off by default.
  `unused` lists declared deps nothing imports, runs from a script or
  names in a tool config — report-only, never gates; off by default because it
  walks the source tree on every `guard check`. Run `guard unused` once first to
  see what it reports; it's a heuristic, so confirm before removing a dep.
- **Rotating the Sigstore trust root.** `provenance` checks against an embedded
  `internal/sigstore/trusted_root.json` (no TUF). `guard status` shows its
  `trust-root` row (fetch date, age, sha256). If Sigstore rotates a Fulcio CA or
  Rekor key, verified packages start reporting **unlogged** (with a note) or
  failing the chain. To fix it, replace the file with the current
  `targets/trusted_root.json` from `github.com/sigstore/root-signing`, bump
  `RootFetched` in `internal/sigstore/trustroot.go`, run `go test ./...`
  (the recorded bundles must still verify) and rebuild.
- **Refreshing the provenance fixtures.** The SCT check rebuilds the
  precertificate from the Fulcio leaf, so a future Fulcio cert shape could
  show a real package as INVALID. If that happens, record a current bundle
  (`GET <registry>/-/npm/v1/attestations/<name>@<version>`, read-only) into
  `internal/attestation/testdata/` next to the existing ones, add it to the
  `fixtures` table in `rekor_test.go`, and fix the check until it verifies.
- **`license-deny:` / `license-allow:` gate dependency licenses.** Deny-list SPDX
  ids (`GPL-3.0`, `AGPL-3.0`, …) to BLOCK installed packages that declare them, or
  switch to allowlist mode with `license-allow:` so only the listed licenses pass
  (deny is applied first). Off by default; both read each installed package's
  declared license, so they need `node_modules` present.
- **`advisory-threshold:` grades advisories.** Hits at/above it BLOCK; below it
  WARN. Default `high` (critical+high block, moderate+low warn). `MAL-*`
  malicious-package hits and advisories OSV couldn't score **always** block,
  whatever the threshold (fail closed). On a commit/push the hook runs
  `guard check --confirm`: it lists any warnings and asks before proceeding, and
  recording your acceptance writes a waiver into `.guard-ignores` so it's
  auditable later. It prompts through `GIT_ASKPASS`/`SSH_ASKPASS` when either is
  set (e.g. VS Code's Source Control "Sync Changes" pops a real VS Code input
  box instead of hanging), otherwise through `/dev/tty` on a real terminal. CI
  (no terminal, no askpass) never prompts — warnings print, blockers gate.
- **`secret-paths:` stops YOUR secrets from leaking.** List the files that must
  never reach the remote (`.env`, `secrets/`, `*.pem`, keys). If any matching file
  is staged or already tracked by git, `guard check` HARD-BLOCKS the commit/push —
  same weight as a critical advisory — so the secret can't be uploaded. Untracked /
  gitignored files are ignored (git wouldn't push them); a file already committed
  keeps blocking until you `git rm --cached` it (and rotate the secret).
  At **pre-push** the gate also reads the OUTGOING COMMITS, so a secret you
  committed and then deleted is still caught — those hits are marked
  `[committed in outgoing history]`, and `git rm --cached` does NOT fix them:
  the bytes are already in a commit you're about to send. Rewrite the history
  (`git rebase -i`, `git filter-repo`) **and rotate the credential**. A
  deliberate match (`.env.example`) is waived with `guard ignore secret:<path>`.
  The list is fully yours to extend — nothing is baked in. `guard secret-add
  "*.pem" "secrets/"` APPENDS patterns without restating the list (the convenience
  twin of `guard config set secret-paths …`, which replaces it).
- **A cooldown hit is recoverable in place, interactively.** On a commit/push the
  hook's `guard check --confirm` offers, over all violations at once: **[a] accept
  all** (waive them) or **[p] pin & reinstall** — drop each direct dep to its
  latest version past the cooldown, reinstall, and re-verify. Same
  askpass-then-`/dev/tty` prompt path as the advisory confirm above. CI keeps the
  strict block; pinning never happens unattended.
- **A typo in a bool fails closed.** `ignore-scripts: tru` errors out rather than
  silently disabling script neutralization. A typo'd `advisory-threshold` errors
  the same way (it never silently arms an unknown level). Unknown keys warn
  (likely a misspelt known key).

---

## 5. The box (running approved build scripts)

Native packages (`better-sqlite3`, `bcrypt`, esbuild, puppeteer…) need their
build script. depguard runs **only approved** scripts, and only inside a sandbox:

```
 Docker/Podman present → script runs: no network, read-only tree, only its own
                         dir writable, cap-drop ALL, no-new-privileges, pids/mem
                         capped, strace watching syscalls. A connect() to a real
                         host or a read of ~/.ssh auto-convicts: output discarded,
                         approval auto-revoked (and the revocation is committed).
 No container runtime  → no-container-fallback policy:
                           warn-approve → warn + ask; CI fails closed unless the
                                          decision is already in .guard-approvals
                           fail         → always skip the script
```

Tips:

- **No Docker is fine** for pure-JS dependency trees (~90%+ have no scripts).
  Cooldown, scan, advisory, integrity all still run. You only feel the gap when an
  *approved native build* must run.
- **Pre-approve for CI** locally so a vetted package builds non-interactively:
  `guard approve better-sqlite3@11.0.0` (add `--uncontained` to allow a bare run
  where there's no sandbox, or `--deny` to refuse). Commit `.guard-approvals`.
- **`untraced-boxed: fail`** for shops that won't accept output they couldn't
  observe. It covers both cases: the strace image failed to build (the script is
  skipped before it runs), and the run happened but the trace came back missing or
  truncated (the script's output is discarded and the package dir rolled back).
  Neither is a conviction — the approval stands; guard just doesn't keep output it
  couldn't watch.
- **`on-check-error: fail`** if you'd rather stop than proceed on an unproven
  tree. By default an OSV outage or a failed registry lookup warns and lets you
  work (a blip elsewhere shouldn't wedge your commits); under `fail` it gates, and
  `guard check --json` reports `ok: false` whenever `degraded` is non-empty.
- **`no-container-fallback: fail` is enforced at every run**, not only when an
  approval is recorded: an existing `approved-uncontained` entry is skipped under
  that policy, and `guard approve --uncontained` refuses to record a new one.
- **An uncontained run is still env-scrubbed** — even when you approve a bare run
  (no sandbox), the script inherits only `PATH`/`HOME`/`LANG`/`TMPDIR`, never the
  API tokens in your shell. It's damage limitation, not containment.
- **Skip the first-run wait with `guard prewarm`** — builds the sandbox (strace)
  image ahead of time so the first approved native build isn't slow. The image is
  tagged by version, so an upgrade that changes the sandbox recipe rebuilds it
  once on the next approved script (or run `guard prewarm` to get it over with);
  the old image is left behind and `guard clean --image` reclaims it. Or pass
  `--prebuild-box` to `guard init`. Needs docker + network; pure-JS installs
  never touch it.
- **Tidy up with `guard clean`** — sweeps stray containers + any backup/trace
  leftovers from a hard-killed run, KEEPING the image so the next boxed run stays
  instant. `guard clean --image` also removes the ~1.6 GB image (it rebuilds
  lazily next time). Offline and idempotent.

---

## 6. CI gate (`--ci`)

`guard init --ci` writes `.github/workflows/depguard.yml` as a **deliberate
FIXME** — it refuses to run until you pin a real release:

1. Build + publish a `guard` binary as a release artifact.
2. Edit the workflow: set the release **URL** and its **sha256 checksum** (no
   floating tags — the gate must not pull an unpinned binary).
3. Commit. The PR check now runs `guard check` and blocks merge on a flagged dep.

This closes the "a teammate without depguard adds a bad dep" gap: the bad version
can reach their `node_modules`, but not past the merge gate.

---

## 7. Waiving a reviewed finding (`.guard-ignores`)

`guard check` gates on advisories, cooldown, lockfile integrity, and secret files.
When you've **reviewed** a finding and accept it, waive that one issue so it stops
holding up commits/PRs — without weakening the check for anything else.

```sh
guard check
#  ...prints, under each gating finding, the exact line to waive it, e.g.:
#  → guard ignore cooldown:lodash@4.17.21 --reason "..."

guard ignore cooldown:lodash@4.17.21 --reason "vendored fork, vetted" --expires 90d
guard ignore --list                       # active / EXPIRED, with reasons
guard ignore --remove cooldown:lodash@4.17.21
```

How to think about it:

- **One waiver = one finding**, pinned to an exact `name@version` + kind. IDs:
  `cooldown:<name>@<version>`, `secret:<path>`, `off-registry:<name>@<version>`,
  `unhashed:<name>@<version>`, `advisory:<name>@<version>:<osv-id>`.
- **It lapses when the package moves.** A new version is a new finding — you'll be
  asked to review it fresh. A waiver can't silently cover a version nobody saw.
- **`--expires` makes it self-retiring.** `30d` (relative) or `2026-09-01`
  (absolute). An expired waiver re-gates (fail closed) and is reported loudly.
- **Add a `--reason`.** It's optional but it's the audit trail the next reviewer
  reads. Commit `.guard-ignores` so the waiver + reason travel.
- **Not for name blocks.** A typosquat/confusion block is cleared with `allow:` in
  `.guardrc`, not a waiver — clearing a fail-closed block is a different decision.

### Unblocking a dep where EVERY version is flagged

A transitive dep with no fixed release (e.g. `braces` ≤ 3.0.3 under
`micromatch`) makes the install proxy hide every version, and npm fails with
`ENOVERSIONS`. `guard install` then prints the exact command for the newest one:

```sh
guard: every version of braces is blocked by an advisory (nothing to resolve).
       Prefer upgrading the dependency that pulls it in. If you've reviewed the risk,
       waive braces@3.0.3 for install + check:
         guard ignore 'advisory:braces@3.0.3:GHSA-vfj7-8cjw-p6xm' --reason "<why>" --expires 90d
```

First try upgrading whatever pulls it in. If you've reviewed the risk, run the
command and re-run `guard install`. If a newer release exists but is still inside
the cooldown, guard says so above the waiver commands — prefer waiting for it (it
hasn't been OSV-checked yet, so the waiver stays on offer). Advisory waivers apply at install time too:
the version is kept only when **every** blocking advisory on that exact version is
waived and active (one per id — the hint lists each), and it's printed as
`kept by waiver` on every install. `MAL-*` (known-malicious) is never waivable at
install. Don't raise `advisory-threshold` for this — that loosens every package.

---

## 8. Agents / MCP

Expose the scanners to an AI agent over stdio:

```sh
guard mcp        # tools: scan_package, check_dependencies, find_unused_dependencies
```

Every result is wrapped as **untrusted data**, and the scanner flags
prompt-injection prose, Trojan-Source bidi chars, and zero-width hiding in a
package's files — so an agent reviewing your deps treats a package's text as data,
not instructions.

---

## 9. Verify it's working

```sh
guard status                # offline: policy, files, hooks, sandbox, decisions — "protected ✓" or "run guard init"
guard check                 # clean tree -> "no advisory hits ✓ / cooldown ✓ / integrity ✓"
guard install left-pad      # a fresh version is hidden by the cooldown; npm picks an older one
git commit                  # the pre-commit hook runs guard check; a flagged dep blocks it
```

Run the bundled live demo (safe — uses unroutable doc IPs) to watch every layer
fire: `node demo/run.mjs` ([demo/README.md](../demo/README.md)).

---

## 10. Troubleshooting

### Upgrading to 1.4.0 — what behaves differently

All deliberate hardening; each one can turn a previously green repo red or change a prompt:

- **Two node lockfiles fail closed.** Any two of `package-lock.json`, `npm-shrinkwrap.json`,
  `pnpm-lock.yaml`, `yarn.lock` (a stray `yarn.lock` beside `package-lock.json` counts) →
  `guard install` / `ci` / `check` (text, `--json`, MCP) refuse with `ambiguous lockfiles`.
  Delete the one your package manager doesn't use.
- **`npm-shrinkwrap.json` is read** as npm's lockfile (npm installs it over package-lock).
- **Approvals without a tarball hash are not saved**, and such a package re-prompts every
  run; an unbound decision never replaces a bound one.
- **A package's own nested `node_modules` is read-only** to its boxed script, and an entry
  dir that appears after scripts start is refused.
- **The approval prompt** strips control/bidi bytes; a command over ~4 KB is shown
  head + tail, and `y` is refused until you press `v` to view all of it.
- **yarn**: dialect is taken from the yarn binary (run in the repo), and a
  `packageManager` pin that disagrees is refused; Berry repos with a committed `yarnPath`
  get a notice.
- **provenance**: bundles with no transparency-log evidence print `unlogged` (never gates).
- **pnpm build scripts are approved one by one only for simple `pnpm-workspace.yaml` files.**
  guard reads that file through a strict allowlist grammar (plain `key:` lines, plain
  `- item` lists, plain `[a, b]` flow lists). Anything richer (quoted globs, `catalog:` /
  `overrides:` maps, anchors) makes it run **no** dependency builds and say why — the
  same as 1.3.0, where pnpm scripts never ran. Put the build allowlist in package.json
  `"pnpm": {"onlyBuiltDependencies": [...]}` to keep it readable.

| Symptom | Cause / fix |
|---|---|
| `guard check` blocks on a dep you trust | review it, then `guard ignore <id> --reason "…"` (the exact line is printed under the finding) |
| Cooldown blocks your own package | add its scope to `allow:` in `.guardrc` |
| Approved native build won't run | no container runtime → see `no-container-fallback` (§5); pre-approve with `guard approve` for CI |
| Hook blocks an urgent push | `GUARD_SKIP=1 git push` (this push only; CI still enforces) |
| `unknown key "…" (ignored)` warning | a misspelt `.guardrc` key — fix the spelling |
| `ignore-scripts …: expected true or false` | a typo'd bool fails closed by design; correct the value |
| `ambiguous lockfiles: package-lock.json, pnpm-lock.yaml` | more than one node lockfile (`npm-shrinkwrap.json` counts): the manager would install one while every check vets another, so install, ci and check refuse. Delete the one you don't use (and see who added it) |
| pnpm / yarn project | `guard install` proxies all three managers (auto-detected); boxed **script approval** covers npm and pnpm. Under yarn (classic and Berry) scripts stay disabled. Root-project scripts aren't replayed under pnpm/yarn — run them with `pnpm run` / `yarn run` |
| pnpm: "pnpm layout guard can't box" | the install doesn't use pnpm's default isolated `node_modules/.pnpm` store (custom `virtualStoreDir`, `enableGlobalVirtualStore`, `node-linker=hoisted`/`pnp`), or no lockfile package matched a store dir — so package dirs can't be located inside the repo and guard runs no dependency scripts. Use the default layout for boxed approval |
| pnpm: "store package(s) … match no lockfile entry — not run" | pnpm shortened that store dir's name with a hash (very long name + peers), so guard can't pair it with its lockfile entry and doesn't run its script. Run it by hand after review if it's needed |
| pnpm: "build scripts pnpm's policy does not allow" | guard only runs what pnpm would: list the package in `onlyBuiltDependencies` (`pnpm approve-builds`), then re-run `guard install`. `neverBuiltDependencies` / `ignoredBuiltDependencies` always win |
| pnpm: "… no dependency build scripts will run" | `pnpm-workspace.yaml` is read through a strict allowlist: only column-0 `key:` lines (optionally with an inline `[a, 'b']` list), indented `- item` lines, comments and a leading `---` — any other line (scalars like `nodeLinker: isolated`, maps like `catalog:`, anchors, indented keys…) means guard runs no dependency scripts; keep build settings in `package.json` `"pnpm"` instead if the workspace file needs more. Otherwise: the build config is something guard can't read exactly (unparseable `package.json`, a case-variant or quoted build key, `key :`, a duplicated YAML key, `onlyBuiltDependenciesFile`, `allowBuilds`, a non-list value, an anchor/alias/tag/merge key/flow mapping at top level, or an escape in a double-quoted string) — it runs nothing rather than guess. Use one plain `onlyBuiltDependencies` list. With no list, guard follows the pnpm that actually installed (`node_modules/.modules.yaml`): pnpm <10 builds all, ≥10 / unknown / disagreeing with `packageManager` builds nothing |
| "has no integrity hash … re-review" every install | the lockfile entry (bundled / git / `file:` / tarball dep) has nothing to bind an approval to — guard fails closed: a yes runs it once and is not saved. Non-interactive runs skip it; vet it and run it by hand, or depend on a registry version. (`guard approve` ahead of an install still works: that unbound entry is pinned to the first tarball it meets.) |
| `refusing script dir …` | a lockfile key pointed outside `node_modules` or through a symlink — guard won't run it. Regenerate the lockfile and look at who edited it |
| Waiver isn't suppressing | it may have **expired** (`guard ignore --list` shows EXPIRED) or the package version changed (re-waive the new `name@version`) |
| pnpm repo suddenly reports `unhashed:` / `off-registry:` | expected on first `guard check` after upgrading: pnpm entries previously reached NEITHER integrity gate (pnpm records no tarball URL, so both loops skipped them). Review the findings — a missing hash is real — then `guard ignore unhashed:<name>@<version>` / `off-registry:<name>@<version>` for reviewed ones |
| Private registry / mirror flags off-registry pnpm entries | a pnpm `resolution: {tarball: …}` is now host-checked against `.guardrc` `registry:`. Point `registry:` at your mirror, add the scope to `allow:`, or waive with `guard ignore off-registry:<name>@<version>` |
| Hooks installed but nothing is checked | the shim now prints `guard binary not found on PATH — depguard check SKIPPED` when `guard` isn't installed (it stays fail-open so a teammate without guard can still commit). Install the binary, or remove the `.git/hooks` shims. The managed shim carries a version marker, so **re-running `guard init` upgrades an out-of-date shim in place** (a pre-marker/old shim is chained onto — the current warning-shim then runs alongside it). |
| `guard status` says *degraded* / *stale shim* | a hook exists but doesn't carry the **current** managed shim marker (an old or foreign hook), or `guard` isn't on PATH — so it's only partial protection. Re-run `guard init` to refresh the shim, and make sure the `guard` binary is installed. |
| `Text file busy` overwriting `guard` | the MCP server (`guard mcp`) is running — unlink first, it won't disturb the live process: `sudo rm -f /usr/local/bin/guard && sudo cp guard /usr/local/bin/guard` |
