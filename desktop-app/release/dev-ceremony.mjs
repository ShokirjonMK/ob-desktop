#!/usr/bin/env node
// DEV key ceremony for the v2 key hierarchy (CRYPTO-v2 section 3): MKdev-root / MKdev-rel / MKdev-upd keys and dk-kcert-2 certificates.
// Node >= 20, no dependencies. DEV ONLY (kids MKdev-*): prod keys are made offline by the owners (RELEASE.md 4), never with this tool.
// Secret files are written OUTSIDE the repository (default C:\Users\<user>\ob-keys); the tool refuses a directory inside the repo.
//
//   node release/dev-ceremony.mjs init   --out <dir> [--year 2026]            ROOT + REL + UPD keys (never overwrites)
//   node release/dev-ceremony.mjs kcert  --root <root.secret.json> --key <key.secret.json> --role rel|upd --out <kcert.json> [--days N] [--seq N]
//   node release/dev-ceremony.mjs bootstrap --root-pub <root.pub.json> --signer <leaf sha256 hex>   prints the PUBLIC "update" block
//
// kcert life: upd <= 30 days (default 30, nb = now - 1 h), rel <= 400 days (default 365). Re-issue the upd kcert before it expires
// (the server serves it from DESKTOP_UPD_KCERT).
import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { b64u, unb64u, privateFromSeed, rawPublic, signMsg } from './lib/keys.mjs';
import { message, withoutSig } from './lib/obcj1.mjs';
import { v2Label } from './lib/manifest.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, '..', '..');
const DAY = 86_400_000;
const KID_RE = /^MKdev-(root|rel|upd)-[0-9]{4}[a-z]?$/;

function args(argv) {
  const o = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { o._.push(a); continue; }
    o[a.slice(2)] = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : true;
  }
  return o;
}
const die = (m) => { console.error(`XATO: ${m}`); process.exit(1); };

function outsideRepo(dir) {
  const d = resolve(dir).toLowerCase().replace(/\\/g, '/');
  const r = REPO.toLowerCase().replace(/\\/g, '/');
  if (d === r || d.startsWith(r + '/')) die(`refusing to write secret keys inside the repository (${dir})`);
  return resolve(dir);
}

function loadSecretV2(p) {
  const j = JSON.parse(readFileSync(p, 'utf8'));
  if (j.typ !== 'ob-dk-ed25519-secret' || !KID_RE.test(j.kid || '') || j.env !== 'dev') die(`${p}: a DEV v2 secret key file (MKdev-*) expected`);
  const seed = unb64u(j.seed_b64u);
  const priv = privateFromSeed(seed);
  return { kid: j.kid, role: /-(root|rel|upd)-/.exec(j.kid)[1], priv, pub: rawPublic(priv), seed };
}

function writeNew(p, text) {
  if (existsSync(p)) die(`${p} exists (never overwrite a key)`);
  writeFileSync(p, text, { mode: 0o600 });
  try { chmodSync(p, 0o600); } catch { /* Windows ACLs */ }
}

function cmdInit(o) {
  if (!o.out) die('init --out <dir outside the repo>');
  const dir = outsideRepo(o.out);
  const year = String(o.year || new Date().getUTCFullYear());
  if (!/^[0-9]{4}$/.test(year)) die('--year YYYY');
  mkdirSync(dir, { recursive: true });
  for (const role of ['root', 'rel', 'upd']) {
    const kid = `MKdev-${role}-${year}`;
    const sp = join(dir, `${kid}.secret.json`);
    if (existsSync(sp)) { console.log(`${kid}: exists, kept`); continue; }
    const seed = randomBytes(32);
    const pub = rawPublic(privateFromSeed(seed));
    writeNew(sp, JSON.stringify({ typ: 'ob-dk-ed25519-secret', kid, env: 'dev', seed_b64u: b64u(seed) }, null, 1) + '\n');
    writeFileSync(join(dir, `${kid}.pub.json`), JSON.stringify({ typ: 'ob-dk-ed25519-public', kid, env: 'dev', public_raw_b64u: b64u(pub) }, null, 1) + '\n');
    // the server reads the online rollout key as DESKTOP_UPD_SEED (64 hex)
    if (role === 'upd') writeNew(join(dir, `${kid}.seed.hex`), seed.toString('hex') + '\n');
    console.log(`${kid}: secret ${sp}\n  public_raw_b64u ${b64u(pub)}`);
    seed.fill(0);
  }
}

function cmdKcert(o) {
  // --pub <43 chars b64u> --kid <MKdev-rel|upd-YYYY> instead of --key: certify a PUBLIC key held elsewhere (e.g. the server derives its dev upd key itself)
  if (!o.root || !(o.key || (o.pub && o.kid)) || !o.out || !['rel', 'upd'].includes(o.role)) die('kcert --root <root.secret.json> (--key <key.secret.json> | --pub <public_raw_b64u> --kid <MKdev-upd-YYYY>) --role rel|upd --out <file>');
  const root = loadSecretV2(o.root);
  let key;
  if (o.key) key = loadSecretV2(o.key);
  else {
    if (!/^[A-Za-z0-9_-]{43}$/.test(String(o.pub)) || unb64u(o.pub).length !== 32) die('--pub: 43-char base64url Ed25519 public key expected');
    if (!KID_RE.test(String(o.kid))) die('--kid must look like MKdev-upd-2026');
    key = { kid: o.kid, role: /-(root|rel|upd)-/.exec(o.kid)[1], pub: unb64u(o.pub) };
  }
  if (root.role !== 'root') die('--root must be an MKdev-root-* key');
  if (key.role !== o.role) die(`--key is a ${key.role} key but --role ${o.role}`);
  const maxDays = o.role === 'rel' ? 400 : 30;
  const days = Number(o.days || (o.role === 'rel' ? 365 : 30));
  if (!(days > 0 && days <= maxDays)) die(`--days 1..${maxDays} for role ${o.role}`);
  const now = Date.now();
  const nb = now - 3_600_000; // 1 h slack: the app uses the server clock offset
  const doc = { typ: 'dk-kcert-2', kid: key.kid, role: o.role, alg: 'ed25519', pub: b64u(key.pub), env: 'dev', nb, na: nb + days * DAY, iss: root.kid, seq: Number(o.seq || Math.floor(now / 1000)) };
  const kc = { ...doc, sig: b64u(signMsg(root.priv, message(v2Label('dev', 'kcert'), doc))) };
  mkdirSync(dirname(resolve(o.out)), { recursive: true });
  writeFileSync(o.out, JSON.stringify(kc) + '\n');
  console.log(`kcert ${kc.kid} (${o.role}) by ${kc.iss}: ${new Date(kc.nb).toISOString()} .. ${new Date(kc.na).toISOString()} -> ${o.out}`);
}

function cmdBootstrap(o) {
  if (!o['root-pub'] || !/^[0-9a-f]{64}$/.test(String(o.signer || ''))) die('bootstrap --root-pub <root.pub.json> --signer <64 lower-case hex>');
  const p = JSON.parse(readFileSync(o['root-pub'], 'utf8'));
  if (p.typ !== 'ob-dk-ed25519-public' || !/^MKdev-root-/.test(p.kid)) die('--root-pub: an MKdev-root-* public key file expected');
  console.log(JSON.stringify({ enabled: true, roots: [{ kid: p.kid, pub: p.public_raw_b64u }], signers: [o.signer] }, null, 2));
}

const o = args(process.argv.slice(2));
try {
  if (o._[0] === 'init') cmdInit(o);
  else if (o._[0] === 'kcert') cmdKcert(o);
  else if (o._[0] === 'bootstrap') cmdBootstrap(o);
  else { console.log(readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1, 12).map((l) => l.replace(/^\/\/ ?/, '')).join('\n')); process.exit(o._[0] ? 1 : 0); }
} catch (e) { die(e.message); }
