// provenance (depguard-trio contract, Goal 3 + Amendment 1 R1): `guard check`
// with `flag: provenance` verifies Rekor transparency-log evidence offline from
// the bundle. Real npm attestation responses (recorded 2026-11-28, one per
// bundle version) are served by the mock registry; negatives are mutations of
// them. Expected statuses:
//   VERIFIED  SET (+ proof when the bundle version carries one) + binding + time
//   UNLOGGED  signature ok but no log evidence — never gates, never Degraded
//   INVALID   proven mismatch (forged SET, replayed entry, tampered time) — gates
//   DEGRADED  couldn't complete (HTTP 500) — fails open under on-check-error: warn
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { MockRegistry } from './helpers/registry.mjs';
import { makeProject, guard } from './helpers/run.mjs';
import { merged, plain } from './helpers/fixtures.mjs';

const FIX = join(import.meta.dirname, 'fixtures', 'provenance');
const load = (f) => JSON.parse(readFileSync(join(FIX, f), 'utf8'));
const BUNDLES = {
  'sigstore@1.0.0': { file: 'bundle-v0.1-sigstore-1.0.0.json', integrity: 'sha512-e+qfbn/zf1+rCza/BhIA//Awmf0v1pa5HQS8Xk8iXrn9bgytytVLqYD0P7NSqZ6IELTgq+tcDvLPkQjNHyWLNg==' },
  'sigstore@3.0.0': { file: 'bundle-v0.2-sigstore-3.0.0.json', integrity: 'sha512-PHMifhh3EN4loMcHCz6l3v/luzgT3za+9f8subGgeMNjbJjzH4Ij/YoX3Gvu+kaouJRIlVdTHHCREADYf+ZteA==' },
  'semver@7.7.2': { file: 'bundle-v0.3-semver-7.7.2.json', integrity: 'sha512-RF0Fw+rO5AMf9MAyaRXI4AV0Ulj5lMHqVxxdSgiVbixSCXoEmmX/jk0CuJw4+3SqroYO9VoUh+HcuJivvtJemA==' },
};

/** The SLSA attestation's bundle in a response doc (mutable in place). */
const slsa = (doc) => doc.attestations.find((a) => a.predicateType.includes('slsa.dev/provenance')).bundle;
const tlog = (doc) => slsa(doc).verificationMaterial.tlogEntries[0];
/** Flip one byte of a base64 field, keeping it valid base64. */
function flip(b64) {
  const b = Buffer.from(b64, 'base64');
  b[b.length >> 1] ^= 1;
  return b.toString('base64');
}

let reg;
const cleanups = [];
beforeAll(async () => {
  if (!merged('provenance')) return;
  reg = await new MockRegistry().start();
  for (const key of Object.keys(BUNDLES)) {
    const [name, version] = key.split('@');
    reg.publish(name, version, { ageDays: 400 }); // packument for cooldown; tarball unused
  }
});
afterAll(async () => {
  cleanups.forEach((c) => c());
  await reg?.stop();
});

/**
 * Run `guard check --json` with flag: provenance on a one-package lockfile,
 * the registry serving `doc` (or HTTP `status`) as that package's attestations.
 */
async function check(key, doc, { status = 200, onError = 'warn', json = true } = {}) {
  const [name, version] = key.split('@');
  reg.attest(key, doc ?? '{}', status);
  const p = makeProject(reg.url);
  cleanups.push(p.cleanup);
  writeFileSync(join(p.dir, '.guardrc'), `registry: ${reg.url}\nflag: [provenance]\non-check-error: ${onError}\n`);
  writeFileSync(join(p.dir, 'package-lock.json'), JSON.stringify({
    name: 'fixture', lockfileVersion: 3, packages: {
      '': { name: 'fixture', version: '1.0.0' },
      [`node_modules/${name}`]: { version, resolved: `${reg.url}/${name}/-/${name}-${version}.tgz`, integrity: BUNDLES[key].integrity },
    },
  }));
  const res = await guard(p.dir, ['check', ...(json ? ['--json'] : [])]);
  if (!json) return { ...res, out: plain(res.stdout + res.stderr) };
  const out = JSON.parse(res.stdout);
  return { ...res, out, prov: out.provenance?.find((r) => r.name === name) };
}

describe.skipIf(!merged('provenance'))('provenance — recorded bundles verify', () => {
  for (const key of Object.keys(BUNDLES)) {
    it(`${key} (${BUNDLES[key].file.split('-')[1]}) → VERIFIED`, async () => {
      const r = await check(key, load(BUNDLES[key].file));
      expect(r.prov?.status, r.prov?.reason).toBe('verified');
      expect(r.prov.source).toContain('github.com');
      expect(r.code).toBe(0);
    });
  }

  it('text mode names the verified package', async () => {
    const r = await check('semver@7.7.2', load(BUNDLES['semver@7.7.2'].file), { json: false });
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/provenance semver@7\.7\.2 ← .*node-semver/);
  });
});

describe.skipIf(!merged('provenance'))('provenance — tampering is INVALID and gates', () => {
  it('forged SET (one byte of signedEntryTimestamp flipped)', async () => {
    const doc = load(BUNDLES['semver@7.7.2'].file);
    const t = tlog(doc);
    t.inclusionPromise.signedEntryTimestamp = flip(t.inclusionPromise.signedEntryTimestamp);
    const r = await check('semver@7.7.2', doc);
    expect(r.prov?.status).toBe('invalid');
    expect(r.code).not.toBe(0);
  });

  it('replayed entry: a genuine, validly-signed tlog entry from another package', async () => {
    const doc = load(BUNDLES['semver@7.7.2'].file);
    slsa(doc).verificationMaterial.tlogEntries = [tlog(load(BUNDLES['sigstore@3.0.0'].file))];
    const r = await check('semver@7.7.2', doc);
    expect(r.prov?.status).toBe('invalid');
    expect(r.code).not.toBe(0);
  });

  it('integratedTime moved outside the cert window (SET no longer covers it)', async () => {
    const doc = load(BUNDLES['semver@7.7.2'].file);
    const t = tlog(doc);
    t.integratedTime = String(Number(t.integratedTime) + 365 * 86400);
    const r = await check('semver@7.7.2', doc);
    expect(r.prov?.status).toBe('invalid');
    expect(r.code).not.toBe(0);
  });

  it('tampered inclusion proof (v0.2+ bundle)', async () => {
    const doc = load(BUNDLES['sigstore@3.0.0'].file);
    const p = tlog(doc).inclusionProof;
    p.rootHash = flip(p.rootHash);
    const r = await check('sigstore@3.0.0', doc);
    expect(r.prov?.status).toBe('invalid');
    expect(r.code).not.toBe(0);
  });
});

describe.skipIf(!merged('provenance'))('provenance — no log evidence is UNLOGGED, never red (Amendment 1, R1)', () => {
  const cases = {
    'no tlog entry': (doc) => { slsa(doc).verificationMaterial.tlogEntries = []; },
    'v0.2+ bundle without inclusionProof': (doc) => { delete tlog(doc).inclusionProof; },
    'unknown bundle mediaType': (doc) => { slsa(doc).mediaType = 'application/vnd.dev.sigstore.bundle.v9.9+json'; },
  };
  for (const [label, mutate] of Object.entries(cases)) {
    it(`${label} → UNLOGGED, green under on-check-error: fail`, async () => {
      const doc = load(BUNDLES['semver@7.7.2'].file);
      mutate(doc);
      const r = await check('semver@7.7.2', doc, { onError: 'fail' });
      expect(r.prov?.status, r.prov?.reason).toBe('unlogged');
      expect(r.code).toBe(0);
      expect(JSON.stringify(r.out.degraded ?? [])).not.toContain('provenance');
    });
  }

  it('text mode warns on stderr, still green under on-check-error: fail', async () => {
    const doc = load(BUNDLES['semver@7.7.2'].file);
    slsa(doc).verificationMaterial.tlogEntries = [];
    const r = await check('semver@7.7.2', doc, { onError: 'fail', json: false });
    expect(r.code).toBe(0);
    expect(plain(r.stderr)).toMatch(/^guard: ⚠ provenance unlogged for semver@7\.7\.2 — \S/m);
    expect(plain(r.stdout)).not.toMatch(/provenance semver@7\.7\.2 ←/); // never shown as VERIFIED
  });
});

describe.skipIf(!merged('provenance'))('provenance — could-not-complete is DEGRADED', () => {
  it('HTTP 500 → DEGRADED, fails open under on-check-error: warn', async () => {
    const r = await check('semver@7.7.2', null, { status: 500 });
    expect(r.prov?.status).toBe('degraded');
    expect(r.code).toBe(0);
  });

  it('HTTP 500 → DEGRADED gates under on-check-error: fail (like every layer)', async () => {
    const r = await check('semver@7.7.2', null, { status: 500, onError: 'fail' });
    expect(r.prov?.status).toBe('degraded');
    expect(r.code).not.toBe(0);
  });

  it('a clean 404 (nothing published) is NONE, not DEGRADED', async () => {
    reg.attestations.delete('semver@7.7.2');
    const p = makeProject(reg.url);
    cleanups.push(p.cleanup);
    writeFileSync(join(p.dir, '.guardrc'), `registry: ${reg.url}\nflag: [provenance]\non-check-error: fail\n`);
    writeFileSync(join(p.dir, 'package-lock.json'), JSON.stringify({
      name: 'fixture', lockfileVersion: 3, packages: {
        '': { name: 'fixture', version: '1.0.0' },
        'node_modules/semver': { version: '7.7.2', resolved: `${reg.url}/semver/-/semver-7.7.2.tgz`, integrity: BUNDLES['semver@7.7.2'].integrity },
      },
    }));
    const res = await guard(p.dir, ['check', '--json']);
    expect(JSON.parse(res.stdout).provenance?.find((x) => x.name === 'semver')?.status).toBe('none');
    expect(res.code).toBe(0);
  });
});
