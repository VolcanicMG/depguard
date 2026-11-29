// unused (depguard-trio contract, Goal 2): `guard unused [--json] [dir]` lists
// declared deps nothing imports — report-only — plus the opt-in `flag: unused`
// row in `guard check`, which must never change check's exit code.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { MockRegistry } from './helpers/registry.mjs';
import { guard } from './helpers/run.mjs';
import { copyFixture, merged, plain, writeTree } from './helpers/fixtures.mjs';

const USED = ['used-esm', 'used-cjs', 'used-sub', '@scope/used-scoped'];
// Not imported by name, but used: @types/node (a builtin is imported) and a config-referenced plugin.
const EXEMPT = ['@types/node', 'eslint-plugin-foo'];
const ALL = [...USED, ...EXEMPT, 'unused-lib'];

let reg;
const cleanups = [];
beforeAll(async () => {
  if (!merged('unused')) return;
  reg = await new MockRegistry().start();
  for (const n of ALL) reg.publish(n, '1.0.0', { ageDays: 100 });
});
afterAll(async () => {
  cleanups.forEach((c) => c());
  await reg?.stop();
});

/** A copy of fixtures/unused/basic, with a lockfile + .guardrc for `guard check`. */
function project(flag) {
  const p = copyFixture('unused/basic');
  cleanups.push(p.cleanup);
  // Third-party code must not count as a use (git-ignored, so laid at runtime).
  writeTree(p.dir, { 'node_modules/stray/index.js': "require('unused-lib');\n" });
  const packages = { '': { name: 'unused-fixture', version: '1.0.0' } };
  for (const n of ALL) {
    const v = reg.packuments.get(n).versions['1.0.0'];
    packages[`node_modules/${n}`] = { version: '1.0.0', resolved: v.dist.tarball, integrity: v.dist.integrity };
  }
  writeFileSync(join(p.dir, 'package-lock.json'), JSON.stringify({ name: 'unused-fixture', lockfileVersion: 3, packages }, null, 2));
  writeFileSync(join(p.dir, '.guardrc'), `registry: ${reg.url}\n${flag ? `flag: [${flag}]\n` : ''}`);
  return p.dir;
}

/** Names an UnusedReport flags as unused, sorted. */
const reported = (rep) => rep.unused.map((u) => u.name).sort();

describe.skipIf(!merged('unused'))('guard unused', () => {
  it('text: reports the unimported dep and nothing that is used or exempt', async () => {
    const res = await guard(project(), ['unused']);
    const out = plain(res.stdout);
    expect(res.code).toBe(0); // report-only
    expect(out).toContain('unused-lib');
    for (const n of [...USED, ...EXEMPT]) expect(out).not.toContain(n);
  });

  it('--json: every non-flagged dep carries its evidence', async () => {
    const rep = JSON.parse((await guard(project(), ['unused', '--json'])).stdout);
    expect(rep.used.map((u) => u.name).sort()).toEqual([...USED, ...EXEMPT].sort());
  });

  it('--json: exactly the unused set', async () => {
    const res = await guard(project(), ['unused', '--json']);
    expect(res.code).toBe(0);
    expect(reported(JSON.parse(res.stdout))).toEqual(['unused-lib']);
  });

  it('takes the project dir as an argument', async () => {
    const dir = project();
    const res = await guard(join(dir, 'src'), ['unused', '--json', dir]);
    expect(res.code).toBe(0);
    expect(reported(JSON.parse(res.stdout))).toEqual(['unused-lib']);
  });
});

describe.skipIf(!merged('unused'))('guard check with flag: unused', () => {
  it('is off by default: no unused report in --json', async () => {
    const res = await guard(project(), ['check', '--json']);
    expect(JSON.parse(res.stdout).unused).toBeUndefined();
  });

  it('on: report appears in --json and text, and the exit code is unchanged', async () => {
    const off = await guard(project(), ['check']);
    const on = await guard(project('new-deps, unused'), ['check']);
    const onJson = await guard(project('new-deps, unused'), ['check', '--json']);
    expect(on.code).toBe(off.code);
    expect(onJson.code).toBe(off.code);
    expect(plain(on.stdout)).toContain('unused-lib');
    expect(reported(JSON.parse(onJson.stdout).unused)).toEqual(['unused-lib']);
    expect(JSON.parse(onJson.stdout).ok).toBe(JSON.parse((await guard(project(), ['check', '--json'])).stdout).ok);
  });
});
