<div align="center">

<img src="assets/depguard.png" alt="depguard — protect against supply-chain attacks" width="440">

<br>

![Go](https://img.shields.io/badge/Go-1.26.4-00ADD8?logo=go&logoColor=white)
![dependencies](https://img.shields.io/badge/dependencies-zero-2ea44f)
![version](https://img.shields.io/badge/version-1.4.0-2ea44f)
![platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-555)
![local-first](https://img.shields.io/badge/local--first-no%20cloud%20%C2%B7%20no%20telemetry-2ea44f)
![license](https://img.shields.io/badge/license-Apache%202.0-blue)

**Your next `npm install` is the easiest way into your machine. depguard closes it.**

One self-contained binary · zero dependencies · nothing running in the background.
Protection fires only when *you* act — install, commit, PR.

</div>

---

## Contents

- [Why](#why) · [How it works](#how-it-works) · [How it's different](#how-its-different) · [Quickstart](#quickstart)
- [The five layers](#the-five-layers) · [What each layer stops](#what-each-layer-stops)
- [Command reference](#command-reference) · [Use from an AI agent (MCP)](#use-it-from-your-ai-agent-mcp) · [Per-repo files](#per-repo-files-commit-them)
- [Python (pip)](#python-pip--whats-covered-today) · [Honest limits](#honest-limits) · [What's next](#whats-next) · [Tests](#tests) · [Docs](#docs)

## Why

Modern supply-chain attacks don't exploit your code — they *become* your code:

<div align="center">
  <img src="assets/depguard-why.svg" alt="Four ways your next npm install becomes your problem, with depguard's answer to each: account takeover (cooldown + OSV), typosquat (name gate), install script (scripts off + boxed/traced), latent malware (guard check re-scans every commit)." width="900">
</div>

Audits and scanners react *after* the damage. depguard sits in the install path
and makes the malicious version something npm **never even sees**.

> **Not installed through npm — on purpose.** A security tool that ships through
> the ecosystem it protects is itself a supply-chain target. depguard's binary
> lives on your machine; only policy lives in your repo (committed files — no
> accounts, no cloud, no telemetry).

## How it works

A package's full journey — from `guard install` through every layer to a trusted merge:

<div align="center">
  <img src="assets/depguard-pipeline.svg" alt="depguard how it works: guard install → name gate → cooldown + OSV filter → npm resolves & installs → lifecycle script? → scan + box + strace → commit/PR re-check → installed & trusted. A right-hand column shows what each gate stops." width="860">
</div>

Each numbered gate is one of depguard's defense layers — see [the five layers](#the-five-layers) and [what each one stops](#what-each-layer-stops) for the deeper dive.

<details><summary><b>Text version of the flow</b></summary>

```
 guard install lodash
       │
       ▼
 ┌─────────────────────────────┐
 │ ephemeral proxy (this cmd   │  versions younger than the cooldown are
 │ only) filters what npm SEES │  invisible → npm picks a safe one itself
 └─────────────────────────────┘
       │  --ignore-scripts: lifecycle scripts never auto-run
       │  save-exact: new deps pinned to the exact version (no ^/~)
       ▼
 script-bearing packages (the few) → static scan shown → you approve once
       │                              → script runs BOXED + TRACED (docker:
       │                                no network, read-only tree, own dir
       │                                writable, strace watching syscalls)
       │                              → exfil/secret-access attempt? output
       │                                discarded, approval auto-revoked
       ▼
 OSV advisory check on the final lockfile
```

</details>

See it live: `node demo/run.mjs` ([demo/README.md](demo/README.md)).

**What a block looks like** — `guard check` stops a staged secret before it ever leaves your machine:

```console
$ guard check
guard: ✗ 1 secret file(s) would be committed/pushed:
  .env  (matched secret-paths ".env")
guard: untrack it first — git rm --cached <file> (and add it to .gitignore).
guard: a deliberate file? → guard ignore secret:.env --reason "..."
guard: 1 secret file(s) staged or tracked
```

## How it's different

Most tools in this space **report** — they tell you, after the fact, that
something you already installed is bad. depguard sits *in the install path* — so npm
never resolves the bad version in the first place.

<div align="center">
  <img src="assets/depguard-different.svg" alt="How depguard is different: other tools react and report after install; depguard prevents before npm resolves. Per-tool comparison plus three structural choices — a binary not an npm package, avoid don't recover, no background process or cloud." width="900">
</div>

| You might use… | What it does | Where depguard differs |
|---|---|---|
| **Dependabot / `npm audit`** | alert on known CVEs *after* install, from a public advisory DB | filters bad versions out **before npm resolves**, and adds a **cooldown** that stops day-zero malware no advisory has named yet |
| **Snyk / socket.dev** | cloud service scans your manifest, dashboards + per-seat pricing, your dep graph leaves the building | **local-first, zero cloud, zero telemetry, no accounts** — state is committed files; nothing about your repo is uploaded |
| **Lockfile pinning / `npm ci`** | reproducible installs of whatever you already trusted — including a version poisoned before you pinned it | re-checks the locked versions against fresh advisories on **every commit/PR**, and verifies registry signatures + lockfile integrity |
| **`--ignore-scripts` by hand** | blocks *all* lifecycle scripts; native packages break, so teams turn it back off | ignore-by-default **plus** an ask-once approval that runs the few real build scripts **boxed and syscall-traced** — protection without the breakage |
| **OS sandboxes / per-OS jails** | contain script execution, but per-OS, escapable, complex to set up | a digest-pinned container that both **cages and observes** (strace convicts on exfil intent) — and when no runtime exists, every other layer still works |
| **Scanner-only tools** | flag suspicious *static* patterns; obfuscation hides from a code reader | pairs static signals with **dynamic syscall evidence** — you can hide a `connect()` from a reader, not from the trace |

## Quickstart

depguard ships **prebuilt binaries for every major OS** — no build step. Download the
asset for your platform from the [latest release](../../releases/latest), drop it on your
`PATH`, and you're set.

```sh
# 1. Install (Linux x86-64 shown — pick your asset from the release list)
curl -fsSL -o guard https://github.com/VolcanicMG/depguard/releases/latest/download/guard-linux-amd64
chmod +x guard && sudo mv guard /usr/local/bin/
guard version                       # -> guard 1.4.0

# 2. Protect a repo
cd your-project
guard init                          # drops .guardrc, .npmrc, pre-commit/pre-push hooks
guard install lodash                # instead of npm install
```

Python? `guard init` in a repo with a `requirements.txt` (and no node lockfile) sets up
the policy + hooks, `guard install <pkg>` runs pip through the filtering index proxy
(wheels only), and `guard check` vets your pins — see
[Python (pip)](#python-pip--whats-covered-today).

**Per-OS install steps** (the right asset for Linux/macOS/Windows, checksum
verification, macOS Gatekeeper, Windows PATH) and building from source live in
**[docs/SETUP.md §1](docs/SETUP.md)**. Only the sandboxed-script layer needs
Docker/Podman — everything else runs from the single binary.

## The five layers

Defense in depth — five independent layers, no single one claimed to certify a
package clean:

```
 ① AVOID        cooldown + advisory filtering — risky versions become invisible
 ② CATCH        static scan — scripts, capabilities, obfuscation, injection prose
 ③ NEUTRALIZE   ignore-scripts by default — untrusted setup code never auto-runs
 ④ CONTAIN      approved scripts run boxed (no network, no secrets) + syscall-traced
 ⑤ RECOVER      every commit/PR re-checks the lockfile against fresh advisories
```

The *why* and the per-layer guarantees: **[docs/DESIGN.md](docs/DESIGN.md)** (the contract).

## What each layer stops

The same layered defenses — but they don't all fire at once. Here they're grouped by **when** each runs:

<div align="center">
  <img src="assets/depguard-layers.svg" alt="What each layer stops, grouped by when each fires: at install (name &amp; version), at install (lifecycle scripts), on commit/PR (guard check), and opt-in flag checks." width="900">
</div>

### At install · name & version safety — *before npm even resolves*

`guard install` / `guard ci`, via the ephemeral proxy:

| Layer | Stops |
|---|---|
| Typosquat / homoglyph name gate | impostor names: one-edit look-alikes (`lodahs`) and non-ASCII homoglyphs (`reаct`) |
| Dependency-confusion gate | `internal-scopes` names resolving against the public registry |
| Cooldown (default 14d) | freshly-published malicious versions (most are yanked within days) |
| OSV at resolve time | known-bad versions — those carrying an advisory that **blocks** at `advisory-threshold` (MAL-*, unscored, or ≥ threshold) — dropped *before* npm resolves; moderate/low-only versions are left for `guard check` to warn on, same tiering as the check path. A version whose every blocking advisory is waived in `.guard-ignores` is kept and listed as *kept by waiver*; `MAL-*` is never waivable here |
| Registry signature verification | a present-but-invalid npm ECDSA signature on a version |
| Exact version pinning (`.npmrc` `save-exact`) | silent `^`/`~` range drift on a later `npm install` |

These all run inside the ephemeral proxy, so a blocked version is simply one npm
never resolves — no error to handle. The name gate is **fail-closed**; clear a false
match with `allow:`. **`allow:` is a narrow escape hatch — it bypasses the cooldown
and the typosquat name gate ONLY** ("I want this exact name, and I accept it may be
fresh"). It does **not** disable OSV advisory blocking, registry-signature
verification, or the dependency-confusion (`internal-scopes`) gate: an allowlisted
package with a known-malicious or tampered version still has that version dropped.
And it bypasses **nothing in `guard check`** — an allowed package is still
advisory-checked, still needs an integrity hash, and must still resolve to the
configured registry. Only `internal-scopes` names are exempt from the
off-registry host check and the provenance fetch, because a private registry and
no public attestation are expected for them.
The cooldown makes too-fresh versions invisible, so npm picks a
safe one itself. Signature verification catches registry/account tampering the
integrity hash can't — but only blocks *present-but-invalid* signatures (unsigned
versions still pass). With `save-exact`, deps stay at the version you vetted until you
bump them by hand, so a later `npm install` can't pull a freshly-compromised patch.

### At install · lifecycle scripts — *only the few packages that ship them*

| Layer | Stops |
|---|---|
| Ignore-scripts (`guard` + `.npmrc`) | install-time code execution, the #1 npm attack vector — even via plain npm |
| Static scan at approval | network, child_process, secret-path, and eval signals, **plus LLM/agent-injection** (prompt-injection prose, Trojan-Source bidi, zero-width hiding) for when an agent reviews your deps |
| Boxed + traced script run | exfil from approved scripts — the container both **cages and watches** (detail below); the writable dir must be a plain `node_modules` package path with no symlink in it, and is a fresh copy so pnpm-store hardlinks can't be written through |
| pip: wheels only, sdists trial-built | a Python sdist's `setup.py` / build backend: never run by pip until guard has scanned it (Python set), you approved it once (bound to its sha256), and a **boxed + traced trial build** came back clean — `--allow-sdist` |

When you approve a script, it runs in a **digest-pinned container**: no network, no
secrets, no-new-privileges, pids-limited, and **seccomp**-filtered (io_uring, the
kernel keyring, and bpf/perf are blocked). On top of that, **strace watches every
syscall**. A `connect()` to a real host or a read of `/root/.ssh` auto-convicts: the
output is discarded and the approval revoked. The trace travels out on the
container's **stdout** — a pipe the traced script cannot reach at all (it inherits
no handle to it, and `/proc/<tracer>/fd` is root-only because the image's strace is
execute-only, which makes the kernel mark the tracer non-dumpable), so a script can
neither erase nor forge its own evidence. On top of that guard requires the tracer's
own **exit marker** before it will call a run watched: a script that kills strace and
carries on leaves a trace that otherwise looks perfectly clean. If the trace comes
back missing, truncated, or unterminated the run counts as **unobserved** — and if
the observer was *killed* or the trace *flooded past its cap*, the output is discarded under **every** policy, not just
`untraced-boxed: fail` (not a conviction — we just don't keep what we couldn't
watch). The container is named and force-removed on timeout; `guard prewarm` builds
the image ahead of the first run, `guard clean --image` reclaims it.

### On commit / push / PR — *`guard check`, run by the git hooks & CI gate*

Catches deps that go bad *after* you installed them — and your own secrets on the way out:

| Layer | Stops |
|---|---|
| `guard check` (advisories + cooldown) | newly-reported advisories + cooldown violations across **every version** in the tree, on every commit/PR (detail below) |
| Lockfile integrity check | entries whose tarball resolves off-registry, carry no integrity hash, or record the **same `name@version` twice with conflicting tarball/integrity values** (poisoned or hand-edited lockfile) — npm, pnpm and yarn classic; npm `file:`/`link:`/git deps and yarn-berry entries are exempt by design (nothing verifiable is recorded), `internal-scopes` names are exempt from the host check only, and a conflict is not waivable |
| Secret-file gate (opt-in) | **your own** credential files (`.env`, `secrets/`, keys) staged or already tracked by git — hard-blocks commit/push so they never reach the remote (`secret-paths` in .guardrc); at **pre-push** it also scans the **outgoing commit history**, so a secret committed and later deleted is still caught (that one needs a history rewrite + rotation, not `git rm --cached`); waive a deliberate match with `guard ignore secret:<path>` |
| License-policy gate (opt-in) | installed packages under a denied (or, in allowlist mode, non-allowed) license — `license-deny` / `license-allow` in .guardrc |

**How `guard check` grades and recovers.** Advisories are tiered: high+/`MAL-*`/unscored
**block**, moderate/low **warn** (tune with `advisory-threshold`). Cooldown violations
are caught across every distinct version in the tree, whichever install path introduced
them; `flag: new-deps` also lists packages a change adds. With `--confirm` (which
the hooks pass) a cooldown hit offers **accept-all** (waive them) or **pin &
reinstall** (drop each direct dep to its latest version past the cooldown, then
re-verify) — prompted through `GIT_ASKPASS`/`SSH_ASKPASS` when set (e.g. a VS
Code input box), otherwise a terminal. CI always keeps the strict block.

### Opt-in deeper trust checks — *`flag:`, fetched per package (too heavy for every commit)*

| Layer | Stops |
|---|---|
| Build-provenance attestation | a published Sigstore/SLSA attestation that fails to verify (DSSE signature, Fulcio cert chain, tarball-digest binding, or a signer identity that doesn't belong to the GitHub source repo it claims), or whose Rekor transparency-log entry or CT timestamp (SCT) is forged, replayed from another artifact, or logged outside the cert's validity window — i.e. a tampered or impersonated provenance claim. Non-GitHub sources report *not bound*, not tampered; a bundle with no transparency-log evidence reports *unlogged* (shown, never blocking, never "verified") (`flag: [provenance]`) |
| Maintainer-change | publisher changes / long-dormancy republishes on installed versions — the account-takeover fingerprint |

`flag: [unused]` adds a report-only line to `guard check` listing declared deps nothing
imports, runs or configures (`guard unused` on demand). Not a defense — fewer deps is
less attack surface. Off by default (it walks the source tree); never gates.

**Which lockfile gets checked.** Not the working tree — what git is about to act
on. The hook shim passes `--hook=` (and `--remote=`), and every lockfile gate
(advisories, integrity, licenses, provenance, cooldown) reads that snapshot: at
**pre-commit** the **staged** lockfile, at **pre-push** the **pushed commits**
(unioned across refs). `git add` a poisoned lockfile and edit the file back and a
tree-based check sees nothing — this one doesn't. `guard check` by hand, and
`guard install`, use the working tree.

The cooldown re-check is additionally scoped to the versions the action **adds**,
so each version is vetted once, at the change that introduces it: vs git HEAD at
pre-commit, vs what that **specific remote** already has at pre-push (a branch
already pushed to a fork is still new to upstream). `--all` forces a full-tree
sweep.

`guard install` runs these same lockfile gates (advisories → integrity →
cooldown) **before** it replays any lifecycle script: node_modules is on disk, but
nothing has executed, so a tree that fails a gate never gets to run a postinstall.

The OSV advisory and registry-cooldown lookups are **fail-open**: a network blip
or an OSV outage must not block every commit, so the check never *gates* on them.
But it is never silent about it — the prose output warns (`advisory check
skipped: …`), and `guard check --json` (and the MCP `check_dependencies` tool)
list what couldn't run in a **`degraded`** array. A `degraded` result with
`ok: true` means *no findings were seen, but some layers didn't run* — treat it as
"incomplete," not "proven clean." CI that wants to be strict can fail on a
non-empty `degraded`. Set `on-check-error: fail` in `.guardrc` to make guard do
that for you: every lookup that could not complete then gates instead of warning.
The warning prints even under `--quiet` (which the hooks pass) — collapsed to one
line per check, so a tree-wide outage is one message, not one per package.

## Command reference

<div align="center">
  <img src="assets/depguard-commands.svg" alt="depguard command reference: setup (init, status), install (install, ci), audit (check, scan, why, sbom), decisions & waivers (approve, ignore, allow, secret-add), config & maintenance (config, prewarm, clean, mcp)" width="900">
</div>

<details><summary><b>Full reference with every flag (copy-paste)</b></summary>

```sh
# ── Setup ──────────────────────────────────────────────────
guard init [--ci] [--prebuild-box]   # drop .guardrc, .npmrc, git hooks (--ci adds a PR gate;
                                     #   --prebuild-box builds the sandbox image now;
                                     #   pip repo: no .npmrc)
guard status                         # offline read: policy, hooks, sandbox, recorded decisions
#   bypass a hook once (depguard only, other hooks still run): GUARD_SKIP=1 git push

# ── Install · instead of npm ───────────────────────────────
guard install <pkg>                  # protected install through the cooldown proxy
guard ci                             # lockfile-exact install (npm ci), same protections
                                     #   pip repo: pip install via the PyPI index proxy, WHEELS ONLY
                                     #   (ci = -r requirements.txt); --allow-sdist admits sdists,
                                     #   each scanned, approved once and trial-built in the box first

# ── Audit ──────────────────────────────────────────────────
guard check [--all] [--json] [--confirm] [--quiet] [--hook=pre-commit|pre-push]
                                     # advisories + cooldown + integrity + secrets (hooks run this)
                                     #   reads npm-shrinkwrap.json / package-lock.json / pnpm-lock.yaml /
                                     #   yarn.lock, or a pip requirements.txt; two node lockfiles = error
                                     #   ("ambiguous lockfiles"), here and in install/ci;
                                     #   --json then prints {"ok":false,"error":"…"}
                                     #   --hook= tells guard which git phase called it; at pre-push it
                                     #   reads git's ref lines on stdin and checks the OUTGOING commits
guard scan <dir> [--json]            # static-scan one package dir (scripts, caps, injection)
guard why <pkg> [--all]              # which direct dep(s) pull a package in (npm / pnpm v6+ / yarn; not pip)
guard unused [--json] [dir]          # declared deps nothing imports/runs/configures (report only)
guard sbom [--spdx]                  # write an SBOM (CycloneDX, or SPDX) to stdout

# ── Decisions & waivers ────────────────────────────────────
guard approve <name@version> [--uncontained|--deny]            # script decisions
guard ignore <issue-id> [--reason ".."] [--expires 30d]        # waive a REVIEWED finding (--list, --remove); advisory: waivers also apply at install
guard allow <pattern>...             # add a name/scope to .guardrc allow (bypass cooldown + typosquat ONLY; not OSV/signature/internal)
guard secret-add <pattern>...        # append a file/dir pattern to secret-paths (never-commit gate)

# ── Config & maintenance ───────────────────────────────────
guard config [get | set <k> <v>]     # show or edit .guardrc policy
guard prewarm                        # build the sandbox image now so the first boxed run isn't slow
guard clean [--image]                # sweep stray containers + run artifacts (--image reclaims the image)
guard mcp                            # MCP server over stdio (tools: scan_package, check_dependencies, find_unused_dependencies)
```

</details>

Run `guard status` anytime for an offline, instant read on whether the repo is
protected — policy, the committed files, hooks, sandbox runtime, and recorded
approvals/waivers (it flags expired ones). Output is colorized on a terminal and
respects `NO_COLOR`.

## Use it from your AI agent (MCP)

`guard mcp` runs depguard as an MCP server over stdio, exposing three read-only tools —
`scan_package` (static-scan a package directory), `check_dependencies` (full
lockfile check: OSV advisories + cooldown + integrity) and `find_unused_dependencies`
(declared deps nothing uses, with evidence — report only). Your AI coding agent vets
dependencies through the **same engine** as the CLI.

```sh
# Claude Code
claude mcp add depguard -- guard mcp
```

Any MCP client (generic stdio):

```json
{
  "mcpServers": {
    "depguard": { "command": "guard", "args": ["mcp"] }
  }
}
```

Every result is wrapped as **untrusted data**, with a banner telling the agent not to
follow instructions embedded in a package's files — the one spot a dependency could
attempt prompt injection. The MCP surface is **vetting-only**; state-changing actions
(`install`, `init`, `approve`, …) stay on the human-driven CLI.

## Per-repo files (commit them)

| File | Holds |
|---|---|
| `.guardrc` | policy: cooldown, allowed scopes, fallback mode, advisory severity threshold, secret-file paths — **review changes in PRs** (it controls the filter) |
| `.guard-approvals` | ask-once script decisions, each bound to the tarball's integrity hash so a re-pointed or republished `name@version` re-prompts instead of inheriting the old yes — **review changes in PRs** (they're security decisions) |
| `.guard-ignores` | reviewed-finding waivers — one per issue, version-pinned + optional expiry — **review changes in PRs** |
| `.npmrc` (npm repos only) | `ignore-scripts=true` (even raw `npm install` can't run scripts) + `save-exact=true` (new deps pinned to the exact installed version — no `^`/`~`) |

## Python (pip) — what's covered today

**Phases 1–3: the check path, the install proxy, and boxed sdist builds.** `guard check` (so the hooks,
CI, `--json` and the MCP `check_dependencies` tool) reads `requirements.txt` as the
lockfile. `guard install <pkg>` / `guard ci` run pip against an ephemeral PEP 691
index proxy that hides too-fresh, OSV-blocked and typosquat versions, with
`--only-binary=:all:` — pip's equivalent of `--ignore-scripts`.

| Layer | pip today |
|---|---|
| OSV advisories (PyPI namespace) | ✅ every pinned `name==version` |
| Cooldown (publish age from PyPI's JSON API) | ✅ same scope as npm (staged / pushed additions, `--all`) |
| Conflicting pins (same `name==version`, different `--hash`) | ✅ gates, not waivable |
| Missing `--hash` | ⚠ one collapsed **warning**, never a gate — unhashed pins are pip's norm |
| Secret-file gate, waivers, `on-check-error` | ✅ ecosystem-agnostic |
| `guard sbom` | ✅ `pkg:pypi/…` purls + one `--hash` (hashes are sorted, so a reordered list is not a conflict) |
| Install-time cooldown + OSV + name gate (index proxy) | ✅ `guard install` / `guard ci` (JSON Simple API: pip ≥ 22.3) |
| Install-time code | ✅ wheels only by default; with `--allow-sdist` each sdist is scanned, **approved once** and **trial-built in the box** (strace, no network) before pip builds it on the host |
| Provenance, maintainer, licenses, `guard why` | ❌ npm only (skipped silently for pip) |

Only exact pins (`name==version` / `===`) are checked. Ranges, bare names, `-e`,
paths, VCS/URL requirements and `-r`/`-c` includes are **counted as skipped** and
reported through `on-check-error` — never silently dropped. Generate the file with
`pip-compile --generate-hashes` for full coverage. A repo with both a node lockfile
and `requirements.txt` is checked as npm only (for now). PyPI advisories
(`PYSEC-*`) usually carry only a CVSS vector, so guard scores them through their
`GHSA-*` alias; one with **no scored alias still blocks** (fail closed) — review
and `guard ignore` it. pip doesn't edit `requirements.txt`: pin what `guard install`
added (`pip freeze`) so `guard check` covers it. A `pip.conf` `extra-index-url` is
still consulted **unfiltered** (guard strips only the `PIP_INDEX_URL` /
`PIP_EXTRA_INDEX_URL` env vars), and the name gate's PyPI list is a small curated set.
pip flags that would route around the proxy (`--index-url`/`-i`, `--extra-index-url`,
`--find-links`/`-f`, `--no-index`) are refused (exit 2); `--no-binary` /
`--only-binary=:none:` too — without `--allow-sdist` they'd skip the review, with it
guard decides per package. The sdist trial build is a **double build**: the box run
yields a verdict, then pip builds again on the host — code that behaves differently
outside the box is the residual risk ([DESIGN §8](docs/DESIGN.md)).

## Honest limits

No layer claims 100%. Each raises attacker cost; together they close the gaps the
others leave.

- **Runtime malice is out of scope** — a dep that behaves badly when your app runs
  in production needs different tooling.
- The box needs Docker/Podman; without one, approved scripts follow the
  `no-container-fallback` policy (warn-then-approve; CI fails closed). Uncontained
  runs get a scrubbed environment (PATH/HOME/LANG only) — damage limitation, not
  containment.
- Static scan is signals, not proof — that's why approved scripts still run boxed
  and traced.
- Syscall observation uses `strace` inside the box (built locally from signed
  Debian packages — nothing installed on the host). It catches network reach-out,
  DNS queries, secret-path access, and process spawns. A kernel-level eBPF/Falco
  upgrade stays future work; if the strace image can't be built (offline), scripts
  still run CAGED but UNTRACED, and guard says so.
- A `.bin` entry from a malicious package still executes when *invoked* — install
  protection can't help once you run the code on purpose.
- `guard install` routes **npm, pnpm, and yarn** through the cooldown proxy
  (manager auto-detected from the lockfile). **Boxed lifecycle-script approval**
  covers npm and pnpm (only what pnpm's own `onlyBuiltDependencies` policy would
  build, and only in pnpm's default isolated `node_modules/.pnpm` layout — a custom
  virtual store, the global virtual store or a hoisted/pnp linker runs nothing); under
  **yarn** scripts stay disabled (classic: `--ignore-scripts` + `YARN_IGNORE_PATH=1`;
  Berry, which has no such flag: `YARN_ENABLE_SCRIPTS=false`, and `guard ci` →
  `install --immutable` — which one is decided by the yarn **binary's** version, probed
  in the repo exactly as the install runs it, never by the repo's `yarn.lock`; an
  unknown yarn, a `packageManager` pin of the other dialect, or a Berry lockfile under a
  classic yarn refuses the install; both run with `YARN_IGNORE_PATH=1`, so a committed
  `yarnPath` binary is never used) and guard
  says so. An entry with no integrity hash (any manager: bundled, git,
  `file:`) re-prompts every time and a yes for it is never saved — there's nothing to
  bind it to, and an unbound approval would match any bytes. An unbound decision
  never overwrites a bound one. The project's own root scripts are
  replayed only under npm.
- **How much of each lockfile is checked.** npm (`package-lock.json`) gets
  everything. pnpm (`pnpm-lock.yaml`, v5/pnpm-7 and v6+/pnpm-8 key shapes) gets
  advisories, cooldown *and* the integrity gates — its entries are marked as
  registry deps so a missing hash still gates. yarn **classic** gets all of it
  too. yarn **berry** (v2+) gets advisories and cooldown but **not** the
  integrity gates: berry records a `checksum` (its own `10c0/<hex>` cache key,
  not an SRI hash) and no tarball URL, so there is nothing guard can verify —
  it says nothing rather than claiming a check it didn't do. A lockfile guard
  cannot parse is an **error**, never a silent "no dependencies".
- Signature verification **blocks only present-but-invalid** signatures; unsigned
  versions pass, because most of the ecosystem still is. Maintainer-change, the
  per-version capability diff, and build-provenance are **opt-in** (`flag:`) — they
  fetch per package, too heavy to run on every commit by default.
- Build-provenance verification checks the **DSSE signature, the Fulcio cert chain
  to a pinned Sigstore root, the subject↔tarball digest binding, and that the
  signing identity belongs to the source repo the statement claims**, then reports
  the attested source repo. Identity binding covers **GitHub-sourced** provenance;
  attestations from other forges are reported as **not bound** (never "verified",
  and never flagged as tampering either). It also verifies the
  **Rekor** transparency-log entry offline from the bundle (SET, inclusion proof +
  checkpoint, entry bound to this exact signature + cert, cert valid at the logged
  time) and the cert's embedded **SCT**, against an embedded, pinned Sigstore trust
  root. A bundle without that log evidence (stripped, or a log/format we don't pin)
  reports **unlogged**: never "verified", never blocking. It does
  **not** contact Rekor (no split-view detection) or rotate the trust root via TUF — a
  green result is a high bar, not the full Sigstore guarantee.
- The MCP server returns scan/check results wrapped as **untrusted data**; an agent
  must still be told (as the banner says) not to follow instructions embedded in a
  package's files.

## What's next

Directional, not commitments — depguard is **npm-first** today. On the radar:

- **More ecosystems.** PyPI (Python) **phases 1–3 shipped: the check path over
  `requirements.txt`, the install-time index proxy, and sdists reviewed + trial-built
  in the box** ([details](#python-pip--whats-covered-today)). Next (phase 3c):
  PyPI attestations (PEP 740) and uv / poetry lockfiles, then following `-r` includes. After that NuGet (.NET / C#),
  Cargo (Rust), and RubyGems. The layered model
  (cooldown, name gate, scan, box, advisory re-check) is ecosystem-agnostic; each needs
  its own registry + lockfile adapter.
- **yarn script approval.** npm and pnpm get boxed approval. yarn classic needs a way to
  prove which lockfile entry a `node_modules` dir really is (a bundled copy can
  impersonate one); Berry needs a binding hash (its `checksum` is a cache key, not SRI)
  and a PnP-aware box.
- **Richer tracing.** A kernel-level **eBPF / Falco**-style probe to complement `strace`
  inside the box.
- **Deeper provenance.** **TUF** trust-root rotation (Rekor inclusion + SCT landed
  in 1.4.0) — closing the gap to the full Sigstore guarantee.
- **Unused-dependency detection.** Surface declared deps that nothing actually
  imports — dead weight and needless attack surface — so they can be pruned
  (a `guard unused` report / a non-blocking `guard check` signal).
- **Signed releases.** Prebuilt binaries ship via CI on each tag with SHA256SUMS
  **and a GitHub build-provenance attestation** (`gh attestation verify` — see
  [SETUP.md](docs/SETUP.md)). Full cosign/Sigstore keyless signing of the assets,
  and depguard verifying its own provenance, are the next step.

## Tests

Three layers of verification, all zero-dep:

- **Go unit tests** — `~/.local/go/bin/go test ./...` covers internal logic in
  isolation: parsers, matchers, the scan/trace/proxy decision functions, and the
  fail-closed branches.
- **Black-box e2e** (`test/`) — vitest spawns the **real compiled binary** against
  a mock npm registry with fabricated publish dates, so the cooldown is tested
  deterministically and nothing touches registry.npmjs.org.
- **Live demo as an acceptance check** (`demo/`) — `node demo/run.mjs` runs a cast
  of realistic packages (a clean install, a build that *looks* malicious but isn't,
  real exfil attempts caught by the box, a too-fresh version blocked) through the
  real binary and **asserts each outcome**, exiting non-zero if any scenario
  doesn't behave as documented — so it doubles as a smoke test. Safe by
  construction: the "malicious" packages target unroutable doc IPs and run with
  `--network none`. ([demo/README.md](demo/README.md))

```sh
cd test
npm install          # vitest only; the harness itself adds zero other deps
npm test             # builds the binary (globalSetup), runs the e2e suite

node demo/run.mjs    # the narrated demo also self-verifies every scenario
```

What the e2e suite proves, file by file: [test/README.md](test/README.md).

## Docs

| Doc | For | Covers |
|---|---|---|
| **[docs/DESIGN.md](docs/DESIGN.md)** | the contract — the *why* | goals/non-goals, the layered threat model, each layer's guarantee, design stance |
| **[docs/SETUP.md](docs/SETUP.md)** | onboarding | step-by-step setup **& cross-compiling**, `.guardrc` tuning, waiving findings, troubleshooting |
| **[docs/CODEMAP.md](docs/CODEMAP.md)** | contributors — the *where* | file/dir layout, what calls what, where to make which kind of change |
| [demo/README.md](demo/README.md) | demo runners | demo commands, scenario cast, safety guarantees |
| [test/README.md](test/README.md) | test authors | how the black-box suite runs, the mock-registry trick |

## License

[Apache 2.0](LICENSE) © 2026 Ethan Hoff — see [NOTICE](NOTICE).
