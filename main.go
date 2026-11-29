// Command guard is depguard's CLI — a local-first supply-chain guard for npm
// dependencies. See DESIGN.md for the full model. Quick map:
//
//	guard init [--ci]      drop .guardrc + git hooks (+ CI workflow) into a repo
//	guard install [args]   protected npm install through the ephemeral proxy
//	guard check [flags]    lockfile vs OSV advisories (what the hooks/CI run; --confirm prompts on warn-tier)
//	guard approve <pkg>    record a script decision without installing
//	guard ignore <id>      waive a reviewed check finding (.guard-ignores)
//	guard version          print version
package main

import (
	"fmt"
	"io"
	"os"
)

const version = "1.4.0"

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "install", "i":
		err = cmdInstall("install", os.Args[2:])
	case "ci":
		// npm ci installs exactly what the lockfile pins; the proxy filter is
		// moot (versions are fixed) but script neutralization + approvals +
		// advisory check all still apply.
		err = cmdInstall("ci", os.Args[2:])
	case "check":
		err = cmdCheck(os.Args[2:])
	case "scan":
		err = cmdScan(os.Args[2:])
	case "unused":
		err = cmdUnused(os.Args[2:])
	case "why":
		err = cmdWhy(os.Args[2:])
	case "sbom":
		err = cmdSbom(os.Args[2:])
	case "approve":
		err = cmdApprove(os.Args[2:])
	case "ignore":
		err = cmdIgnore(os.Args[2:])
	case "allow":
		err = cmdAllow(os.Args[2:])
	case "secret-add":
		err = cmdSecretAdd(os.Args[2:])
	case "config":
		err = cmdConfig(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "clean":
		err = cmdClean(os.Args[2:])
	case "prewarm":
		err = cmdPrewarm(os.Args[2:])
	case "mcp":
		err = cmdMCP(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("guard", version)
	case "help", "-h", "--help":
		usage(os.Stdout)
	default:
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "guard:", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `guard — supply-chain protection for npm installs

  guard init [--ci]               set up this repo (.guardrc, git hooks, CI gate)
  guard status                    is this repo protected? (policy, hooks, sandbox, decisions)
  guard install [npm args...]     npm install, filtered + scripts neutralized
                                  (pip repo: pip install via the PyPI proxy, wheels only; --allow-sdist)
  guard ci                        npm ci — lockfile-exact, same protections
  guard check [--quiet] [--json] [--confirm]  re-check repo (advisories, cooldown, integrity, secret files;
                                  npm/pnpm/yarn lockfiles or pip requirements.txt)
  guard scan <dir> [--json]       static-scan one package dir (scripts, caps, injection)
  guard why <package> [--all]     show which direct dep(s) pull a package in (npm / pnpm v6, v9 / yarn)
  guard unused [--json] [dir]     list declared deps nothing imports (report only)
  guard sbom [--spdx]             write an SBOM of installed deps to stdout (CycloneDX, or SPDX)
  guard mcp                       run as an MCP server over stdio
  guard approve <name@version>    record a script approval (--uncontained | --deny)
  guard ignore <issue-id>         waive a reviewed check finding (--reason, --expires, --list, --remove)
  guard allow <pattern>...        add a name/scope to .guardrc allow (bypass cooldown)
  guard secret-add <pattern>...   add a file/dir pattern to .guardrc secret-paths (never-commit gate)
  guard config [get | set <k> <v>]  show or edit .guardrc policy
  guard prewarm                   build the sandbox image now (skip the first-run wait)
  guard clean [--image]           sweep stray containers/artifacts (--image also reclaims the image)
  guard help                      show this message
  guard version
`)
}
