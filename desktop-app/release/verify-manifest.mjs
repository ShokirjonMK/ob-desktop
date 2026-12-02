#!/usr/bin/env node
// Verify a signed release manifest (dk-release-manifest-1) exactly as the server import does (MANIFEST-FORMAT.md 5).
//   node release/verify-manifest.mjs <manifest> --pub <pub.json> [--pub ...] [--env prod|dev]
//        [--dist windows=<dir>,linux=<dir>,macos=<dir>]   re-hash the files (installer sha256/size, binary sha256)
//        [--root-pub <roots.json>]                         verify docs_v2: kc_v2 chain to a pinned v2 ROOT
//        [--json]                                          machine-readable result
// Exit code 0 = valid, 1 = invalid, 2 = usage.
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPublics } from './lib/keys.mjs';
import { verifyManifestBytes, verifyReleaseV2 } from './lib/manifest.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const opt = { pub: [] };
const files = [];
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--pub') opt.pub.push(args[++i]);
  else if (['--env', '--dist', '--root-pub'].includes(a)) opt[a.slice(2)] = args[++i];
  else if (a === '--json') opt.json = true;
  else if (a.startsWith('--')) { console.error(`unknown option ${a}`); process.exit(2); }
  else files.push(a);
}
if (files.length !== 1) { console.error('usage: verify-manifest.mjs <manifest> --pub <pub.json> [--env prod|dev] [--dist windows=DIR,linux=DIR] [--root-pub roots.json] [--json]'); process.exit(2); }
if (!opt.pub.length) {
  const kd = join(HERE, 'keys');
  if (existsSync(kd)) opt.pub = readdirSync(kd).filter((n) => n.endsWith('.pub.json')).map((n) => join(kd, n));
}
if (!opt.pub.length) { console.error('no public keys: --pub <file> (or release/keys/*.pub.json)'); process.exit(2); }

const bytes = readFileSync(files[0]);
const pubs = loadPublics(opt.pub);
const r = verifyManifestBytes(bytes, pubs, { requireEnv: opt.env });
const notes = [];

if (r.doc && Array.isArray(r.doc.entries)) {
  // docs_v2 (optional)
  const roots = opt['root-pub'] ? new Map(JSON.parse(readFileSync(opt['root-pub'], 'utf8')).map((x) => [x.kid, x.public_raw_b64u])) : null;
  r.doc.entries.forEach((e, i) => (e.docs_v2 || []).forEach((dv, j) => {
    const err = verifyReleaseV2(dv, r.doc.kc_v2, roots);
    if (err) r.errors.push(`entries[${i}].docs_v2[${j}] (${dv.distro}): ${err}`);
  }));
  if (r.doc.kc_v2 && !roots) notes.push('docs_v2 signatures checked against kc_v2.pub only; pass --root-pub to check the kcert ROOT chain');
  // re-hash
  if (opt.dist) {
    const dirs = Object.fromEntries(opt.dist.split(',').map((kv) => kv.split('=')).map(([k, v]) => [k, resolve(v)]));
    const sha = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
    for (const e of r.doc.entries) {
      const d = dirs[e.platform];
      if (!d) continue;
      const cand = [join(d, 'signed', e.file), join(d, e.file)].find(existsSync);
      if (!cand) { r.errors.push(`${e.file}: not found under ${d}`); continue; }
      const buf = readFileSync(cand);
      if (buf.length !== e.size) r.errors.push(`${e.file}: size ${buf.length} != ${e.size}`);
      if (createHash('sha256').update(buf).digest('hex') !== e.sha256) r.errors.push(`${e.file}: sha256 differs`);
      const binLocal = e.platform === 'windows' ? (e.flavor === 'prod' ? 'ObOvoz.exe' : `ObOvoz-${e.flavor}.exe`)
        : e.platform === 'linux' ? `ob-companion-linux-${e.arch === 'x64' ? 'x86_64' : 'aarch64'}${e.flavor === 'prod' ? '' : `-${e.flavor}`}` : null;
      if (binLocal && existsSync(join(d, binLocal))) { if (sha(join(d, binLocal)) !== e.bin_sha256) r.errors.push(`${binLocal}: bin_sha256 differs`); }
      else if (binLocal) notes.push(`${binLocal}: not found, bin_sha256 not re-checked`);
    }
  }
}
r.ok = r.errors.length === 0;

if (opt.json) {
  console.log(JSON.stringify({ ok: r.ok, sha256: r.sha256, kid: r.doc?.kid, env: r.doc?.env, seq: r.doc?.seq, release_id: r.doc?.release_id, entries: r.doc?.entries?.length, errors: r.errors, notes }, null, 1));
} else {
  if (r.doc?.entries) {
    console.log(`manifest ${r.doc.release_id}  env=${r.doc.env}  seq=${r.doc.seq}  kid=${r.doc.kid}  git=${r.doc.git?.commit}  sha256=${r.sha256}`);
    for (const e of r.doc.entries) console.log(`  ${e.platform}/${e.arch}/${e.channel}/${e.flavor} ${e.kind} ${e.version} ${e.file} bin=${e.bin_sha256?.slice(0, 16)}.. signer=${e.signer?.type}${e.docs_v2 ? ` v2x${e.docs_v2.length}` : ''}`);
  }
  for (const n of notes) console.log(`eslatma: ${n}`);
  console.log(r.ok ? 'OK: manifest valid' : 'FAIL:\n  ' + r.errors.join('\n  '));
}
process.exit(r.ok ? 0 : 1);
