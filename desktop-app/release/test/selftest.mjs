#!/usr/bin/env node
// Self-test of the release tooling (no network, no Docker, nothing outside a temp dir is written):
//   1. OB-CJ1 against spec/test-vectors/canonical.json
//   2. dk-release-2 signing reproduces spec/test-vectors/v2-release.json byte for byte (label, canonical form, Ed25519)
//   3. end to end on a synthetic dist: build -> sign -> verify; message + attach == sign; tamper / wrong key / pretty JSON /
//      prod rules are refused; docs_v2 with the TEST MKdev rel key verify up to the TEST ROOT
//   4. Authenticode signer of the real windows/dist LAN files (when present) equals the dev certificate
// Run: node desktop-app/release/test/selftest.mjs
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync, existsSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { canonical, parseStrict, CanonError, message } from '../lib/obcj1.mjs';
import { privateFromSeed, rawPublic, b64u, generate } from '../lib/keys.mjs';
import { signReleaseV2, verifyReleaseV2, kchOf, verifyManifestBytes, allErrors } from '../lib/manifest.mjs';
import { loadPublics } from '../lib/keys.mjs';
import { authenticodeSigner } from '../lib/authenticode.mjs';
import { primaryFingerprint } from '../lib/pgp.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const REL = resolve(HERE, '..');
const APP = resolve(REL, '..');
const VEC = join(APP, 'spec', 'test-vectors');
const fails = [];
let passed = 0;
const check = (cond, what) => { if (cond) passed++; else { fails.push(what); console.error(`FAIL ${what}`); } };
const node = (args, opts = {}) => { try { return { code: 0, out: execFileSync(process.execPath, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...opts }) }; } catch (e) { return { code: e.status, out: String(e.stdout) + String(e.stderr) }; } };

// ---- 1. canonical vectors
const cv = JSON.parse(readFileSync(join(VEC, 'canonical.json'), 'utf8'));
for (const c of cv.cases) {
  let got;
  try { got = canonical(parseStrict(c.input)); } catch (e) { got = { error: e instanceof CanonError ? e.code : e.message }; }
  if (typeof c.expect === 'string') check(got === c.expect, `canonical ${c.name}`);
  else check(got && got.error === c.expect.error, `canonical ${c.name} (expect ${JSON.stringify(c.expect)}, got ${JSON.stringify(got)})`);
}

// ---- 2. dk-release-2 vector
const rv = JSON.parse(readFileSync(join(VEC, 'v2-release.json'), 'utf8'));
const kv = JSON.parse(readFileSync(join(VEC, 'v2-kcert.json'), 'utf8'));
const seedOf = (kid) => Buffer.from(kv.keys.find((k) => k.kid === kid).seed_hex_TEST_ONLY, 'hex');
const relProd = { kid: 'ShokirjonMK-rel-2026', env: 'prod', priv: privateFromSeed(seedOf('ShokirjonMK-rel-2026')), kcert: kv.kcerts.rel_prod.kcert };
relProd.kch = kchOf(relProd.kcert);
check(relProd.kch === kv.kcerts.rel_prod.kch, 'kch of the TEST rel kcert');
const { typ, kid, kch, sig, ...fields } = rv.manifest;
const re = signReleaseV2(fields, relProd);
check(re.sig === rv.manifest.sig, 'dk-release-2 signature == v2-release.json');
check(message('ShokirjonMK/ob-desktop/v2/release', (({ sig: _s, ...d }) => d)(re)).toString('hex') === rv.manifest_message_hex, 'dk-release-2 message == manifest_message_hex');
const rootsProd = new Map(kv.roots.prod.map((r) => [r.kid, r.pub]));
check(verifyReleaseV2(rv.manifest, relProd.kcert, rootsProd) === null, 'vector dk-release-2 verifies up to the TEST ROOT');
check(verifyReleaseV2({ ...rv.manifest, size: 38 }, relProd.kcert, rootsProd) === 'bad signature', 'modified dk-release-2 refused');

// ---- 3. end to end on a synthetic dist
const T = mkdtempSync(join(tmpdir(), 'ob-rel-selftest-'));
try {
  const win = join(T, 'windows'), lin = join(T, 'linux'), keys = join(T, 'keys');
  mkdirSync(win); mkdirSync(lin); mkdirSync(keys);
  const put = (p, content) => { writeFileSync(p, content); return createHash('sha256').update(content).digest('hex'); };
  const sums = [];
  sums.push(`${put(join(lin, 'ob-companion-linux-x86_64-lan'), 'ELF-test-binary-lan')}  ob-companion-linux-x86_64-lan`);
  sums.push(`${put(join(lin, 'ob-companion_1.2.0-1_amd64-lan.deb'), 'deb-test')}  ob-companion_1.2.0-1_amd64-lan.deb`);
  sums.push(`${put(join(lin, 'ob-companion-1.2.0-1.x86_64-lan.rpm'), 'rpm-test')}  ob-companion-1.2.0-1.x86_64-lan.rpm`);
  writeFileSync(join(lin, 'SHA256SUMS'), sums.join('\n') + '\n');
  const realWin = join(APP, 'windows', 'dist');
  const haveWin = ['SIZES-lan.txt', 'SHA256SUMS-lan', 'ObOvoz-lan.exe'].every((n) => existsSync(join(realWin, n)));
  let winOk = false;
  if (haveWin) {
    const ver = /version=(\S+)/.exec(readFileSync(join(realWin, 'SIZES-lan.txt'), 'utf8'))[1];
    for (const n of ['SIZES-lan.txt', 'SHA256SUMS-lan', 'ObOvoz-lan.exe', `ObOvoz-${ver}-lan.msi`]) if (existsSync(join(realWin, n))) copyFileSync(join(realWin, n), join(win, n));
    winOk = existsSync(join(win, `ObOvoz-${ver}-lan.msi`));
  }
  const { secret, pub } = generate('dk-rel-dev-selftest');
  writeFileSync(join(keys, 's.json'), JSON.stringify(secret)); writeFileSync(join(keys, 'p.json'), JSON.stringify(pub));
  const other = generate('dk-rel-dev-other');
  writeFileSync(join(keys, 'o.json'), JSON.stringify(other.pub));
  const MM = join(REL, 'make-manifest.mjs'), VM = join(REL, 'verify-manifest.mjs');
  const common = ['--env', 'dev', '--flavors', 'lan', '--seq', '7', '--release-id', 'selftest-1', '--build-id', 'selftest', '--git-commit', 'a'.repeat(40), '--git-dirty', 'false', '--windows-dir', win, '--linux-dir', lin, '--macos-dir', join(T, 'none'), '--min', 'linux=1.1.0'];
  const out1 = join(T, 'm1.json'), unsigned = join(T, 'u.json'), out2 = join(T, 'm2.json');
  let r = node([MM, 'build', ...common, '--key', join(keys, 's.json'), '--out', out1]);
  check(r.code === 0, `build+sign (${r.out.split('\n').slice(-3).join(' | ')})`);
  r = node([VM, out1, '--pub', join(keys, 'p.json'), '--dist', `windows=${win},linux=${lin}`]);
  check(r.code === 0, `verify signed manifest (${r.out.trim().split('\n').pop()})`);
  for (const py of ['python3', 'python']) {                      // the independent Python checker must agree
    let pr;
    try { pr = execFileSync(py, ['-I', join(REL, 'tools', 'check_manifest.py'), out1, '--pub', join(keys, 'p.json')], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); } catch (e) { if (e.code === 'ENOENT') continue; pr = String(e.stdout) + String(e.stderr); }
    if (/No module named/.test(pr)) { console.log('(python check skipped: cryptography missing)'); break; }
    check(/^OK \(python\)/m.test(pr), `python check_manifest agrees (${pr.trim().split('\n').pop()})`);
    break;
  }
  const m1 = JSON.parse(readFileSync(out1, 'utf8'));
  check(m1.entries.length === (winOk ? 3 : 2), `entries: ${m1.entries.length}`);
  check(m1.entries.find((e) => e.kind === 'deb').min_version === '1.1.0' && m1.entries.find((e) => e.kind === 'deb').distros.join() === 'debian,kali,ubuntu', 'deb entry: min_version and distros');
  if (winOk) {
    const w = m1.entries.find((e) => e.platform === 'windows');
    const devCrt = join(APP, 'windows', 'build', 'dev-signing', 'dev.crt');
    if (existsSync(devCrt) && w.signer.type === 'authenticode') check(w.signer.value === new X509Certificate(readFileSync(devCrt)).fingerprint256.replace(/:/g, '').toLowerCase(), 'windows LAN msi signer == dev.crt SHA-256');
  }
  // two-step: build unsigned -> message -> (offline Ed25519) -> attach == one-step sign (Ed25519 is deterministic)
  r = node([MM, 'build', ...common, '--kid', 'dk-rel-dev-selftest', '--out', unsigned]);
  check(r.code === 0, 'build unsigned');
  const u = JSON.parse(readFileSync(unsigned, 'utf8'));
  u.created_at = m1.created_at;                                  // same content as m1
  writeFileSync(unsigned, canonical(u));
  r = node([MM, 'message', '--in', unsigned, '--out', join(T, 'msg.bin')]);
  check(r.code === 0, 'message');
  const msg = readFileSync(join(T, 'msg.bin'));
  const { sign } = await import('node:crypto');
  const s64 = b64u(sign(null, msg, privateFromSeed(Buffer.from(secret.seed_b64u, 'base64url'))));
  r = node([MM, 'attach', '--in', unsigned, '--sig', s64, '--pub', join(keys, 'p.json'), '--out', out2]);
  check(r.code === 0, `attach (${r.out.trim().split('\n').pop()})`);
  check(readFileSync(out1).equals(readFileSync(out2)), 'message+attach output == sign output');
  // negatives
  const bytes = readFileSync(out1);
  const pubs = loadPublics([join(keys, 'p.json')]);
  const tam = Buffer.from(bytes.toString('utf8').replace('"seq":7', '"seq":8'));
  check(!verifyManifestBytes(tam, pubs).ok, 'tampered seq refused');
  check(verifyManifestBytes(tam, pubs).errors.includes('bad signature'), 'tampered -> bad signature');
  check(!verifyManifestBytes(bytes, loadPublics([join(keys, 'o.json')])).ok, 'unknown kid refused');
  check(!verifyManifestBytes(Buffer.from(JSON.stringify(m1, null, 1)), pubs).ok, 'pretty (non-canonical) file refused');
  check(!verifyManifestBytes(Buffer.from(bytes.toString('utf8').replace('{', '{"seq":1,')), pubs).ok, 'duplicate key refused');
  r = node([VM, out1, '--pub', join(keys, 'p.json'), '--env', 'prod']);
  check(r.code === 1, 'verify --env prod refuses a dev manifest');
  r = node([MM, 'build', ...common.map((a) => (a === 'dev' ? 'prod' : a)), '--out', join(T, 'p.json')]);
  check(r.code === 1, 'env prod build refuses lan flavor / unsigned / dev kid');
  const prodLike = { ...m1, env: 'prod', kid: 'dk-rel-2026' };
  const pe = allErrors(prodLike);
  check(pe.some((x) => x.includes('flavor prod')) && pe.some((x) => x.includes('unsigned')), 'prod rules: flavor + unsigned');
  check(allErrors({ ...m1, entries: [{ ...m1.entries[0], min_version: '9.0.0' }] }).some((x) => x.includes('min_version > version')), 'min_version > version refused');
  check(allErrors({ ...m1, extra: 1 }).some((x) => x.includes('unknown extra')), 'unknown top-level field refused');
  r = node([MM, 'build', ...common, '--linux-dir', join(T, 'empty'), '--windows-dir', join(T, 'empty'), '--out', join(T, 'e.json')]);
  check(r.code === 1, 'no release files -> error');
  writeFileSync(join(lin, 'SHA256SUMS'), sums.join('\n').replace(/^[0-9a-f]{64}/, '0'.repeat(64)) + '\n');
  r = node([MM, 'build', ...common, '--out', join(T, 'x.json')]);
  check(r.code === 1 && r.out.includes('differs from SHA256SUMS'), 'stale SHA256SUMS detected');
  writeFileSync(join(lin, 'SHA256SUMS'), sums.join('\n') + '\n');
  // docs_v2 with the TEST MKdev rel key (fixed time inside the TEST kcert window)
  const relDev = { kid: 'MKdev-rel-2026', env: 'dev', priv: privateFromSeed(seedOf('MKdev-rel-2026')), kcert: kv.kcerts.rel_dev.kcert };
  relDev.kch = kchOf(relDev.kcert);
  const m3 = JSON.parse(readFileSync(out1, 'utf8'));
  const nb = 1795700000000, na = 1811000000000;
  for (const e of m3.entries) {
    if (e.signer.type === 'none') e.signer = e.platform === 'windows' ? { type: 'authenticode', value: 'b'.repeat(64) } : { type: 'gpg', value: 'c'.repeat(40) };
    e.docs_v2 = e.distros.map((distro) => signReleaseV2({ seq: m3.seq, platform: e.platform, arch: e.arch, channel: e.channel, distro, version: e.version, min_version: e.min_version ?? '0.0.0', file: e.file, sha256: e.sha256, size: e.size, signers: [e.signer.value], nb, na, allow_downgrade: false }, relDev));
  }
  m3.kc_v2 = relDev.kcert;
  check(allErrors(m3).length === 0, `manifest with docs_v2 valid (${allErrors(m3).slice(0, 2).join('; ')})`);
  const rootsDev = new Map(kv.roots.dev.map((x) => [x.kid, x.pub]));
  check(m3.entries.every((e) => e.docs_v2.every((d) => verifyReleaseV2(d, m3.kc_v2, rootsDev) === null)), 'docs_v2 verify up to the TEST MKdev ROOT');
  check(m3.entries.every((e) => e.docs_v2.every((d) => verifyReleaseV2(d, m3.kc_v2, rootsProd) !== null)), 'docs_v2 refused against the prod ROOT set');
  const { kc_v2: _kc, ...m3noKc } = m3;
  check(allErrors(m3noKc).some((x) => x.includes('kc_v2 is required')), 'docs_v2 without kc_v2 refused');
  // GPG fingerprint: a throw-away key from gpg (when available; own GNUPGHOME + agent, killed afterwards)
  const gdir = ['C:\\Program Files\\Git\\usr\\bin', '/usr/bin', '/opt/homebrew/bin'].find((d) => existsSync(join(d, process.platform === 'win32' ? 'gpg.exe' : 'gpg')));
  if (gdir) {
    const gh = join(T, 'gnupg'); mkdirSync(gh, { mode: 0o700 });
    // Git for Windows ships MSYS gpg: it wants /c/... paths
    const env = { ...process.env, GNUPGHOME: process.platform === 'win32' ? gh.replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`).replace(/\\/g, '/') : gh };
    const run = (bin, a) => execFileSync(join(gdir, bin + (process.platform === 'win32' ? '.exe' : '')), a, { encoding: 'utf8', env, stdio: ['ignore', 'pipe', 'ignore'] });
    try {
      run('gpgconf', ['--launch', 'gpg-agent']);
      run('gpg', ['--batch', '--quiet', '--passphrase', '', '--pinentry-mode', 'loopback', '--quick-gen-key', 'OB selftest <selftest@example.invalid>', 'rsa2048', 'sign', '1d']);
      const fpr = /^fpr:+([0-9A-F]{40}):/m.exec(run('gpg', ['--with-colons', '--list-keys']))[1].toLowerCase();
      check(primaryFingerprint(run('gpg', ['--armor', '--export'])) === fpr, 'OpenPGP v4 fingerprint == gpg');
    } catch (e) { console.log(`(gpg check skipped: ${e.message.split('\n')[0]})`); }
    finally { try { run('gpgconf', ['--kill', 'gpg-agent']); } catch { /* none */ } }
  }
} finally {
  rmSync(T, { recursive: true, force: true });
}

console.log(fails.length ? `FAILED ${fails.length} (passed ${passed})` : `release selftest OK: ${passed} checks`);
process.exit(fails.length ? 1 : 0);
