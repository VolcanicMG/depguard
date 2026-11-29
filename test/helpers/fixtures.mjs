// Fixture-only harness pieces for the depguard-trio features: pnpm/yarn are
// NOT installed (and nothing gets installed for these suites), so tests copy a
// recorded lockfile + node_modules layout into a temp dir and, where guard
// shells out to a package manager, put a no-op stand-in on PATH.
import { cpSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync, spawn } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, delimiter } from 'node:path';

const FIXTURES = join(import.meta.dirname, '..', 'fixtures');

/**
 * Features whose role branch the lead has merged into integration. A suite for
 * a feature not listed here is skipped (its code isn't on this branch yet).
 * QA_FEATURES=lockgraph,unused,provenance enables them locally against a
 * scratch merge of the role branch.
 */
const MERGED = new Set(['provenance', 'unused', 'lockgraph']);

/**
 * @param {'lockgraph'|'unused'|'provenance'} feature
 * @returns {boolean} whether that feature's e2e suite should run
 */
export function merged(feature) {
  return MERGED.has(feature) || (process.env.QA_FEATURES ?? '').split(',').includes(feature);
}

/**
 * Copy test/fixtures/<rel> into a fresh temp dir.
 * @param {string} rel - fixture path under test/fixtures
 * @returns {{ dir: string, cleanup: () => void }}
 */
export function copyFixture(rel) {
  const dir = mkdtempSync(join(tmpdir(), 'depguard-fx-'));
  cpSync(join(FIXTURES, rel), dir, { recursive: true });
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

/**
 * A PATH whose first dir holds no-op stand-ins for `names` (each exits 0), so
 * `guard install` drives its real pre/post-install logic over a fixture tree
 * without a real package manager touching anything. Each call is logged, so a
 * test can prove a manager was never started.
 * @param {string[]} names - executables to stand in for (e.g. ['pnpm'])
 * @returns {{ env: { PATH: string }, calls: () => string[], cleanup: () => void }}
 */
export function shimPath(names) {
  const bin = mkdtempSync(join(tmpdir(), 'depguard-shim-'));
  const log = join(bin, 'calls.log');
  for (const n of names) writeFileSync(join(bin, n), `#!/bin/sh\necho "${n} $*" >> '${log}'\nexit 0\n`, { mode: 0o755 });
  return {
    env: { PATH: bin + delimiter + process.env.PATH },
    calls: () => (existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : []),
    cleanup: () => rmSync(bin, { recursive: true, force: true }),
  };
}

/**
 * Run guard on a real PTY (util-linux `script`) and type `input` into it — the
 * only way to reach the interactive approval prompt, which needs a terminal on
 * stdin. stdout and stderr arrive merged, as a human would see them.
 * @param {string} guardBin - path to the guard binary
 * @param {string} dir - project dir (cwd)
 * @param {string[]} args - guard CLI args (shell-quoted here)
 * @param {string} input - keystrokes, e.g. 'y\nv\ny\n'
 * @param {Record<string,string>} [env] - extra env
 * @returns {Promise<{ code: number, out: string }>}
 */
export function guardTTY(guardBin, dir, args, input, env = {}) {
  const q = (a) => `'${a.replace(/'/g, `'\\''`)}'`;
  return new Promise((resolve) => {
    const p = spawn('script', ['-qec', [guardBin, ...args].map(q).join(' '), '/dev/null'], { cwd: dir, env: { ...process.env, ...env } });
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.stderr.on('data', (d) => (out += d));
    p.on('close', (code) => resolve({ code, out: plain(out).replace(/\r/g, '') }));
    p.stdin.end(input);
  });
}

/** Does this machine have util-linux `script` (a PTY for prompt tests)? */
export function hasScript() {
  try {
    return execFileSync('script', ['--version'], { stdio: 'pipe' }).toString().includes('util-linux');
  } catch {
    return false;
  }
}

/** Write `files` ({relPath: content}) under dir, creating parent dirs. */
export function writeTree(dir, files) {
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(join(dir, rel, '..'), { recursive: true });
    writeFileSync(join(dir, rel), body);
  }
}

/** Strip ANSI color codes so assertions don't depend on terminal detection. */
export const plain = (s) => s.replace(/\x1b\[[0-9;]*m/g, '');
