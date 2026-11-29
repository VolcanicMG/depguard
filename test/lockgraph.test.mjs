// lockgraph (depguard-trio contract, Goal 1 + Amendment 1): `guard why` over
// pnpm v6/v9 and yarn classic/Berry, boxed-script approval under pnpm, and
// script-dir containment for npm lockfile keys. Fixtures only: pnpm/yarn are
// not installed, so `guard install` runs against a no-op package-manager
// stand-in over a pre-laid node_modules tree (helpers/fixtures.mjs).
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MockRegistry } from './helpers/registry.mjs';
import { makeProject, guard, GUARD } from './helpers/run.mjs';
import { copyFixture, guardTTY, hasScript, merged, plain, shimPath, writeTree } from './helpers/fixtures.mjs';

const cleanups = [];
afterAll(() => cleanups.forEach((c) => c()));
const track = (x) => (cleanups.push(x.cleanup), x);

/** Run `guard why <pkg> --all` in a copy of fixtures/lockgraph/<name>. */
async function why(name, pkg) {
  const { dir } = track(copyFixture(`lockgraph/${name}`));
  const res = await guard(dir, ['why', pkg, '--all']);
  return { ...res, out: plain(res.stdout), err: plain(res.stderr) };
}

/** The "pulled in by" paths of a `guard why` run, sorted. */
const paths = (out) =>
  out.split('\n').filter((l) => l.includes(' › ')).map((l) => l.trim()).sort();

describe.skipIf(!merged('lockgraph'))('guard why — pnpm and yarn lockfiles', () => {
  it('pnpm v9: edges come from snapshots: (peer-suffixed keys), roots from every importer', async () => {
    const r = await why('why-pnpm-v9', 'qs');
    expect(r.code).toBe(0);
    expect(r.out).toContain('qs @ 6.11.0');
    expect(paths(r.out)).toEqual(['app-a › mid › qs', 'web-dep › qs']);
  });

  it('pnpm v9: a peer reached only through a peer-suffixed snapshot is found', async () => {
    const r = await why('why-pnpm-v9', 'peer-x');
    expect(r.code).toBe(0);
    expect(paths(r.out)).toEqual(['web-dep › peer-x']);
  });

  it('pnpm v9: an entry no importer reaches is reported orphaned, not invented a path', async () => {
    const r = await why('why-pnpm-v9', 'orphan');
    expect(r.code).toBe(0);
    expect(r.out).toContain('orphaned');
    expect(paths(r.out)).toEqual([]);
  });

  it('pnpm v6: edges from /name@ver keys, dev roots included', async () => {
    const r = await why('why-pnpm-v6', 'qs');
    expect(r.code).toBe(0);
    expect(paths(r.out)).toEqual(['@scope/tool › qs', 'app-a › mid › qs']);
  });

  it('pnpm v5: refused by name — never an empty graph', async () => {
    const r = await why('why-pnpm-v5', 'qs');
    expect(r.code).not.toBe(0);
    expect(r.err).toContain('unsupported pnpm-lock.yaml lockfileVersion 5');
    expect(r.out).not.toContain('not in the lockfile');
  });

  it('yarn classic: roots from package.json, multi-spec entries, scoped names', async () => {
    const r = await why('why-yarn-classic', 'qs');
    expect(r.code).toBe(0);
    expect(r.out).toContain('qs @ 6.11.0');
    expect(paths(r.out)).toEqual(['@scope/tool › qs', 'app-a › mid › qs']);
  });

  it('yarn Berry: roots from the workspace entry, npm: protocol edges', async () => {
    const r = await why('why-yarn-berry', 'qs');
    expect(r.code).toBe(0);
    expect(paths(r.out)).toEqual(['app-a › mid › qs']);
  });

  it('a direct dependency is labelled as one', async () => {
    const r = await why('why-yarn-berry', 'app-a');
    expect(r.code).toBe(0);
    expect(r.out).toContain('direct dependency');
  });

  it('a name absent from the lockfile says so', async () => {
    const r = await why('why-pnpm-v6', 'left-pad');
    expect(r.code).toBe(0);
    expect(r.out).toContain('not in the lockfile');
  });
});

// ── script approval / containment ────────────────────────────────────────────

/** Is a container runtime available? The boxed-run tests need one. */
function hasDocker() {
  try {
    execFileSync('docker', ['version', '--format', '{{.Server.Version}}'], { stdio: 'pipe' });
    return true;
  } catch {
    return false;
  }
}

// postinstall writes marker.txt next to itself; existence = "the script ran".
const MARK = `require('fs').writeFileSync(require('path').join(__dirname, 'marker.txt'), 'ran');\n`;
// Tries to write THROUGH a hardlink into the shared store (pnpm's CAS).
const TAMPER = `require('fs').appendFileSync(require('path').join(__dirname, 'shared.js'), '// tampered\\n');\n` + MARK;

// A >4 KB command: the prompt cuts the middle; the payload sits at the tail.
const LONG = `node mark.js; true ${'x'.repeat(5000)}; echo TAIL-PAYLOAD`;

let reg;
const SCRIPTED = ['pn-build', 'pn-blocked', 'pn-evil', 'ok-pkg', 'escape', 'linked', 'ws-dep'];

beforeAll(async () => {
  if (!merged('lockgraph')) return;
  reg = await new MockRegistry().start();
  for (const n of SCRIPTED) reg.publish(n, '1.0.0', { ageDays: 100, scripts: { postinstall: 'node mark.js' } });
  reg.publish('pn-plain', '1.0.0', { ageDays: 100 });
  reg.publish('long-cmd', '1.0.0', { ageDays: 100, scripts: { postinstall: LONG } });
});
afterAll(async () => reg?.stop());

const sri = (name) => reg.packuments.get(name).versions['1.0.0'].dist.integrity;
const tgz = (name) => `${reg.url}/${name}/-/${name}-1.0.0.tgz`;
const pkgJson = (name, scripts = true) =>
  JSON.stringify({ name, version: '1.0.0', ...(scripts && { scripts: { postinstall: 'node mark.js' } }) });

/** The block of stderr listing packages nobody was there to approve. */
function unapproved(stderr) {
  const s = plain(stderr);
  const at = s.indexOf('no one was here to approve');
  return at < 0 ? '' : s.slice(at).split('\n\n')[0];
}

/**
 * A pnpm project: a v9 lockfile naming `names`, each unpacked in the virtual
 * store (node_modules/.pnpm/<n>@1.0.0/node_modules/<n>) and symlinked at the
 * top level the way pnpm lays it out.
 */
function pnpmProject(names, { only = ['pn-build'] } = {}) {
  const p = track(makeProject(reg.url));
  const dep = (n) => `      ${n}:\n        specifier: 1.0.0\n        version: 1.0.0\n`;
  writeFileSync(join(p.dir, 'package.json'), JSON.stringify({
    name: 'pnpm-fixture', version: '1.0.0', private: true,
    dependencies: Object.fromEntries(names.map((n) => [n, '1.0.0'])),
    pnpm: { onlyBuiltDependencies: only },
  }));
  writeFileSync(join(p.dir, 'pnpm-lock.yaml'), [
    "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n" + names.map(dep).join(''),
    'packages:\n\n' + names.map((n) => `  ${n}@1.0.0:\n    resolution: {integrity: ${sri(n)}}\n`).join('\n'),
    'snapshots:\n\n' + names.map((n) => `  ${n}@1.0.0: {}\n`).join('\n'),
  ].join('\n'));
  for (const n of names) {
    const real = `node_modules/.pnpm/${n}@1.0.0/node_modules/${n}`;
    writeTree(p.dir, { [`${real}/package.json`]: pkgJson(n, n !== 'pn-plain'), [`${real}/mark.js`]: MARK });
    symlinkSync(`.pnpm/${n}@1.0.0/node_modules/${n}`, join(p.dir, 'node_modules', n));
  }
  return p;
}

describe.skipIf(!merged('lockgraph'))('boxed script approval under pnpm (fixture layout)', () => {
  it('lists the allowed script package for approval, names the policy-blocked one, runs nothing', async () => {
    const { dir } = pnpmProject(['pn-build', 'pn-blocked', 'pn-plain']);
    const shim = track(shimPath(['pnpm']));
    const res = await guard(dir, ['install'], shim.env);
    const err = plain(res.stderr);
    expect(res.code).toBe(0);
    // pnpm would build pn-build (onlyBuiltDependencies) → depguard asks about it.
    expect(unapproved(res.stderr)).toContain('pn-build@1.0.0');
    // pnpm would NOT build pn-blocked → depguard only narrows, never expands.
    expect(err).toContain('onlyBuiltDependencies');
    expect(err).toContain('pn-blocked@1.0.0');
    expect(unapproved(res.stderr)).not.toContain('pn-blocked');
    // No scripts → never mentioned.
    expect(err).not.toContain('pn-plain@1.0.0');
    for (const n of ['pn-build', 'pn-blocked']) {
      expect(existsSync(join(dir, `node_modules/.pnpm/${n}@1.0.0/node_modules/${n}/marker.txt`))).toBe(false);
    }
  });

  it('a virtual-store dir that is a symlink out of the project is never offered or run', async () => {
    const { dir } = pnpmProject(['pn-build'], { only: ['pn-build', 'pn-evil'] });
    const outside = mkdtempSync(join(tmpdir(), 'depguard-outside-'));
    cleanups.push(() => rmSync(outside, { recursive: true, force: true }));
    // Lockfile names pn-evil, but its store dir points outside the project.
    writeFileSync(join(dir, 'pnpm-lock.yaml'), readFileSync(join(dir, 'pnpm-lock.yaml'), 'utf8')
      .replace("version: 1.0.0\n", `version: 1.0.0\n      pn-evil:\n        specifier: 1.0.0\n        version: 1.0.0\n`)
      .replace('\nsnapshots:', `\n  pn-evil@1.0.0:\n    resolution: {integrity: ${sri('pn-evil')}}\n\nsnapshots:`)
      .concat('\n  pn-evil@1.0.0: {}\n'));
    writeTree(outside, { 'node_modules/pn-evil/package.json': pkgJson('pn-evil'), 'node_modules/pn-evil/mark.js': MARK });
    symlinkSync(outside, join(dir, 'node_modules/.pnpm/pn-evil@1.0.0'));

    const shim = track(shimPath(['pnpm']));
    const res = await guard(dir, ['install'], shim.env);
    expect(unapproved(res.stderr)).toContain('pn-build@1.0.0');
    expect(unapproved(res.stderr)).not.toContain('pn-evil');
    expect(existsSync(join(outside, 'node_modules/pn-evil/marker.txt'))).toBe(false);
  });

  it.skipIf(!hasDocker())('an approved boxed run cannot write through a hardlink into the shared store', async () => {
    const { dir } = pnpmProject(['pn-build']);
    const pkg = join(dir, 'node_modules/.pnpm/pn-build@1.0.0/node_modules/pn-build');
    // Stand-in for pnpm's content-addressable store: one inode shared by link.
    const store = mkdtempSync(join(tmpdir(), 'depguard-store-'));
    cleanups.push(() => rmSync(store, { recursive: true, force: true }));
    writeFileSync(join(store, 'shared.js'), 'module.exports = 1;\n');
    linkSync(join(store, 'shared.js'), join(pkg, 'shared.js'));
    writeFileSync(join(pkg, 'mark.js'), TAMPER);

    expect((await guard(dir, ['approve', 'pn-build@1.0.0'])).code).toBe(0);
    const shim = track(shimPath(['pnpm']));
    const res = await guard(dir, ['install'], shim.env);
    expect(plain(res.stderr)).toContain('running boxed');
    expect(existsSync(join(pkg, 'marker.txt'))).toBe(true); // the script did run
    expect(readFileSync(join(store, 'shared.js'), 'utf8')).toBe('module.exports = 1;\n'); // store untouched
  });
});

describe.skipIf(!merged('lockgraph'))('npm script-dir containment (lockfile keys are attacker-writable)', () => {
  /** package-lock v3 with the given keys → names, plus the on-disk layout. */
  function npmProject() {
    const p = track(makeProject(reg.url));
    const outside = mkdtempSync(join(tmpdir(), 'depguard-outside-'));
    cleanups.push(() => rmSync(outside, { recursive: true, force: true }));
    const keys = {
      'node_modules/ok-pkg': 'ok-pkg',
      'node_modules/../escape': 'escape',
      'node_modules/linked': 'linked',
      'packages/ws/node_modules/ws-dep': 'ws-dep', // npm workspace key — legit (Amendment 1, S2)
    };
    const packages = { '': { name: 'fixture', version: '1.0.0', workspaces: ['packages/ws'] } };
    for (const [k, n] of Object.entries(keys)) {
      packages[k] = { name: n, version: '1.0.0', resolved: tgz(n), integrity: sri(n), hasInstallScript: true };
    }
    writeFileSync(join(p.dir, 'package-lock.json'), JSON.stringify({ name: 'fixture', version: '1.0.0', lockfileVersion: 3, requires: true, packages }, null, 2));
    // Real dirs, so the ONLY thing stopping a run is the containment check.
    writeTree(p.dir, {
      'node_modules/ok-pkg/package.json': pkgJson('ok-pkg'), 'node_modules/ok-pkg/mark.js': MARK,
      'escape/package.json': pkgJson('escape'), 'escape/mark.js': MARK,
      'packages/ws/node_modules/ws-dep/package.json': pkgJson('ws-dep'), 'packages/ws/node_modules/ws-dep/mark.js': MARK,
    });
    writeTree(outside, { 'package.json': pkgJson('linked'), 'mark.js': MARK });
    symlinkSync(outside, join(p.dir, 'node_modules/linked'));
    return { ...p, outside };
  }

  it('rejects a `..` key and a symlinked package dir; keeps plain and workspace keys', async () => {
    const { dir, outside } = npmProject();
    const shim = track(shimPath(['npm']));
    const res = await guard(dir, ['install'], shim.env);
    const err = plain(res.stderr);
    const ask = unapproved(res.stderr);

    expect(err).toMatch(/refusing script dir "node_modules\/\.\.\/escape"/);
    expect(err).toMatch(/refusing script dir "node_modules\/linked".*symlink/);
    expect(ask).not.toContain('escape@');
    expect(ask).not.toContain('linked@');
    expect(ask).toContain('ok-pkg@1.0.0');
    expect(ask).toContain('ws-dep@1.0.0');
    expect(existsSync(join(dir, 'escape/marker.txt'))).toBe(false);
    expect(existsSync(join(outside, 'marker.txt'))).toBe(false);
  });

  it.skipIf(!hasDocker())('an approved package behind a symlink still never runs', async () => {
    const { dir, outside } = npmProject();
    expect((await guard(dir, ['approve', 'linked@1.0.0'])).code).toBe(0);
    const shim = track(shimPath(['npm']));
    const res = await guard(dir, ['install'], shim.env);
    expect(plain(res.stderr)).toMatch(/refusing script dir "node_modules\/linked"/);
    expect(existsSync(join(outside, 'marker.txt'))).toBe(false);
  });
});

// Two node lockfiles in one tree: enumeration must not silently pick one (S4).
// npm-shrinkwrap.json is a node lockfile too (H-1).
describe.skipIf(!merged('lockgraph'))('ambiguous lockfiles fail closed (Amendment 1, S4)', () => {
  const EMPTY_NPM = JSON.stringify({ lockfileVersion: 3, packages: { '': {} } });
  const PAIRS = {
    'pnpm-lock.yaml + package-lock.json': ['package-lock.json', /pnpm-lock\.yaml/, /package-lock\.json/],
    'npm-shrinkwrap.json + package-lock.json': ['npm-shrinkwrap.json', /npm-shrinkwrap\.json/, /package-lock\.json/],
  };
  /** A pnpm fixture plus package-lock.json, or package-lock.json plus a shrinkwrap. */
  function twoLocks(pair) {
    const { dir } = track(copyFixture('lockgraph/why-pnpm-v9'));
    if (pair.startsWith('npm-shrinkwrap')) rmSync(join(dir, 'pnpm-lock.yaml'));
    writeFileSync(join(dir, 'package-lock.json'), EMPTY_NPM);
    if (pair.startsWith('npm-shrinkwrap')) writeFileSync(join(dir, 'npm-shrinkwrap.json'), EMPTY_NPM);
    writeFileSync(join(dir, '.guardrc'), `registry: ${reg.url}\n`);
    return dir;
  }

  for (const [pair, [, a, b]] of Object.entries(PAIRS)) {
    it(`${pair}: guard check names both and fails (text)`, async () => {
      const res = await guard(twoLocks(pair), ['check']);
      const out = plain(res.stdout + res.stderr);
      expect(res.code).not.toBe(0);
      expect(out).toContain('ambiguous lockfiles:');
      expect(out).toMatch(a);
      expect(out).toMatch(b);
    });

    it(`${pair}: guard check --json prints {ok:false, error} on stdout`, async () => {
      const res = await guard(twoLocks(pair), ['check', '--json']);
      expect(res.code).not.toBe(0);
      const doc = JSON.parse(res.stdout);
      expect(doc.ok).toBe(false);
      expect(doc.error).toContain('ambiguous lockfiles');
      expect(doc.error).toMatch(a);
    });

    it(`${pair}: guard install refuses before running any package manager`, async () => {
      const shim = track(shimPath(['pnpm', 'npm', 'yarn']));
      const res = await guard(twoLocks(pair), ['install'], shim.env);
      expect(res.code).not.toBe(0);
      expect(plain(res.stderr)).toContain('ambiguous lockfiles');
      expect(shim.calls()).toEqual([]);
    });
  }
});

describe.skipIf(!merged('lockgraph'))('npm-shrinkwrap.json alone is checked like a package-lock (H-1)', () => {
  /** A project whose only lockfile is a shrinkwrap naming ok-pkg (resolved as given). */
  function shrinkwrapOnly(resolved) {
    const p = track(makeProject(reg.url));
    writeFileSync(join(p.dir, 'npm-shrinkwrap.json'), JSON.stringify({
      name: 'fixture', lockfileVersion: 3, packages: {
        '': { name: 'fixture', version: '1.0.0' },
        'node_modules/ok-pkg': { version: '1.0.0', resolved, integrity: sri('ok-pkg') },
      },
    }));
    return p.dir;
  }

  it('a clean shrinkwrap passes and its package is counted', async () => {
    const res = await guard(shrinkwrapOnly(tgz('ok-pkg')), ['check', '--json']);
    const doc = JSON.parse(res.stdout);
    expect(res.code).toBe(0);
    expect(doc.ok).toBe(true);
    expect(res.stdout).not.toContain('ambiguous');
  });

  it('an off-registry entry in the shrinkwrap gates (it was really read)', async () => {
    const res = await guard(shrinkwrapOnly('https://evil.example.com/ok-pkg/-/ok-pkg-1.0.0.tgz'), ['check']);
    expect(res.code).not.toBe(0);
    expect(plain(res.stdout + res.stderr)).toContain('evil.example.com');
  });
});

// L-6: a cut command can't be approved unseen. Driven on a real PTY.
describe.skipIf(!merged('lockgraph') || !hasScript())('approval prompt for a cut (>4 KB) command', () => {
  function longProject() {
    const p = track(makeProject(reg.url));
    writeFileSync(join(p.dir, 'package-lock.json'), JSON.stringify({
      name: 'fixture', lockfileVersion: 3, packages: {
        '': { name: 'fixture', version: '1.0.0' },
        'node_modules/long-cmd': { version: '1.0.0', resolved: tgz('long-cmd'), integrity: sri('long-cmd'), hasInstallScript: true },
      },
    }));
    writeTree(p.dir, {
      'node_modules/long-cmd/package.json': JSON.stringify({ name: 'long-cmd', version: '1.0.0', scripts: { postinstall: LONG } }),
      'node_modules/long-cmd/mark.js': MARK,
    });
    return p.dir;
  }
  const decision = (dir) => {
    try {
      return JSON.parse(readFileSync(join(dir, '.guard-approvals'), 'utf8')).packages['long-cmd@1.0.0']?.decision;
    } catch {
      return undefined;
    }
  };

  it("refuses 'y' before 'v', and a following Enter denies", async () => {
    const dir = longProject();
    const shim = track(shimPath(['npm']));
    const r = await guardTTY(GUARD, dir, ['install'], 'y\n\n', shim.env);
    expect(r.out).toMatch(/bytes hidden/);
    expect(r.out).toContain('Part of the command is hidden — press v');
    expect(r.out).not.toContain('(full):');
    expect(decision(dir) ?? 'denied').toBe('denied');
    expect(existsSync(join(dir, 'node_modules/long-cmd/marker.txt'))).toBe(false);
  });

  it("'v' prints the whole command (tail included), then 'y' is accepted", async () => {
    const dir = longProject();
    const shim = track(shimPath(['npm']));
    const r = await guardTTY(GUARD, dir, ['install'], 'v\ny\n', shim.env);
    expect(r.out).toContain('postinstall (full):');
    expect(r.out.replace(/\s+/g, '')).toContain('x'.repeat(5000) + ';echoTAIL-PAYLOAD');
    expect(r.out).not.toContain('Part of the command is hidden');
    expect(decision(dir)).toMatch(/^approved/);
  });
});
