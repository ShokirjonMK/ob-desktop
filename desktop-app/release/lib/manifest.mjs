// dk-release-manifest-1: rules, signing and verification (release/MANIFEST-FORMAT.md is the normative text).
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { canonical, canonicalBytes, message, withoutSig, parseStrict, sha256hex } from './obcj1.mjs';
import { validate } from './schema.mjs';
import { b64u, unb64u, kidEnv, signMsg, verifyMsg, privateFromSeed, publicFromRaw, rawPublic } from './keys.mjs';

export const TYP = 'dk-release-manifest-1';
export const LABEL = 'ob.dk.release.manifest.v1';
export const SCHEMA = JSON.parse(readFileSync(fileURLToPath(new URL('../release-manifest.v1.schema.json', import.meta.url)), 'utf8'));

export function cmpSemver(a, b) {
  const x = a.split('.').map(Number), y = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}

const KID_V2_RE = /^(ShokirjonMK|MKdev)-(root|srv|rel|upd)-[0-9]{4}([0-9]{4})?[a-z]?$/;
export const v2Label = (env, name) => `${env === 'prod' ? 'ShokirjonMK' : 'MKdev'}/ob-desktop/v2/${name}`;
const v2EnvOfKid = (kid) => (kid.startsWith('ShokirjonMK-') ? 'prod' : kid.startsWith('MKdev-') ? 'dev' : null);
export const kchOf = (kcert) => sha256hex(canonicalBytes(kcert));

/** Rules beyond the schema (MANIFEST-FORMAT.md section 4). Returns a list of error strings (empty = valid). */
export function semanticErrors(m) {
  const e = [];
  const ke = kidEnv(m.kid);
  if (ke !== m.env) e.push(`kid ${m.kid} is a ${ke} key but env = ${m.env}`);
  if (m.env === 'prod' && m.git.dirty) e.push('env prod: git.dirty must be false');
  const seen = new Set(), files = new Set();
  m.entries.forEach((x, i) => {
    const p = `entries[${i}]`;
    const fam = { windows: ['windows'], macos: ['macos'], linux: ['debian', 'rhel', 'linux'] }[x.platform];
    if (!fam.includes(x.os_family)) e.push(`${p}: os_family ${x.os_family} does not fit platform ${x.platform}`);
    const kinds = { windows: ['msi'], macos: ['pkg', 'dmg'], debian: ['deb'], rhel: ['rpm'], linux: ['bin'] }[x.os_family] || [];
    if (!kinds.includes(x.kind)) e.push(`${p}: kind ${x.kind} does not fit os_family ${x.os_family}`);
    const d = x.distros;
    if (new Set(d).size !== d.length) e.push(`${p}: duplicate distros`);
    if (['windows', 'macos', 'linux'].includes(x.os_family) ? !(d.length === 1 && d[0] === '*') : (x.os_family === 'rhel' && d.includes('*'))) e.push(`${p}: distros ${JSON.stringify(d)} do not fit os_family ${x.os_family}`);
    if (x.os_family === 'debian' && d.some((v) => !['*', 'ubuntu', 'debian', 'kali'].includes(v))) e.push(`${p}: .deb distros must be */ubuntu/debian/kali`);
    if (x.os_family === 'rhel' && d.some((v) => v !== 'rhel')) e.push(`${p}: .rpm distros must be rhel`);
    if (x.min_version !== null && cmpSemver(x.min_version, x.version) > 0) e.push(`${p}: min_version > version`);
    if (cmpSemver(x.recommended_version, x.version) > 0) e.push(`${p}: recommended_version > version`);
    if (x.min_version !== null && cmpSemver(x.min_version, x.recommended_version) > 0) e.push(`${p}: min_version > recommended_version`);
    const s = x.signer;
    const okSigner = s.type === 'none' ? s.value === null
      : s.type === 'authenticode' ? /^[0-9a-f]{64}$/.test(s.value ?? '')
      : s.type === 'gpg' ? /^[0-9a-f]{40}$/.test(s.value ?? '')
      : /^[A-Z0-9]{10}$/.test(s.value ?? '');
    if (!okSigner) e.push(`${p}: signer value does not fit type ${s.type}`);
    const wantSigner = { windows: 'authenticode', macos: 'apple_team', linux: 'gpg' }[x.platform];
    if (s.type !== 'none' && s.type !== wantSigner) e.push(`${p}: signer type ${s.type} for ${x.platform} (expected ${wantSigner})`);
    if (m.env === 'prod') {
      if (x.flavor !== 'prod') e.push(`${p}: env prod allows only flavor prod (got ${x.flavor})`);
      if (s.type === 'none') e.push(`${p}: env prod: unsigned installer`);
    }
    const key = [x.platform, x.arch, x.channel, x.flavor, x.kind].join('/');
    if (seen.has(key)) e.push(`${p}: duplicate entry ${key}`);
    seen.add(key);
    if (files.has(x.file)) e.push(`${p}: duplicate file ${x.file}`);
    files.add(x.file);
    if (x.docs_v2) {
      const want = x.distros.slice().sort();
      const got = x.docs_v2.map((dv) => dv.distro).sort();
      if (JSON.stringify(want) !== JSON.stringify(got)) e.push(`${p}: docs_v2 distros ${JSON.stringify(got)} != ${JSON.stringify(want)}`);
      x.docs_v2.forEach((dv, j) => {
        const q = `${p}.docs_v2[${j}]`;
        if (dv.typ !== 'dk-release-2' || !KID_V2_RE.test(dv.kid || '')) { e.push(`${q}: not a dk-release-2 with a v2 kid`); return; }
        if (v2EnvOfKid(dv.kid) !== m.env) e.push(`${q}: kid ${dv.kid} does not fit env ${m.env}`);
        for (const f of ['platform', 'arch', 'channel', 'version', 'file', 'sha256', 'size']) if (dv[f] !== x[f]) e.push(`${q}: ${f} differs from the entry`);
        if (s.type === 'none' || !dv.signers?.includes(s.value)) e.push(`${q}: signers must contain the entry signer`);
        if (!(dv.nb < dv.na)) e.push(`${q}: nb >= na`);
      });
    }
  });
  const v2kids = new Set(m.entries.flatMap((x) => (x.docs_v2 || []).map((dv) => dv.kid)));
  if (v2kids.size) {
    const kc = m.kc_v2;
    if (!kc) e.push('kc_v2 is required when docs_v2 are present');
    else {
      if (kc.typ !== 'dk-kcert-2' || kc.role !== 'rel') e.push('kc_v2: dk-kcert-2 with role rel expected');
      if (v2kids.size !== 1 || !v2kids.has(kc.kid)) e.push('kc_v2.kid must be the kid of every docs_v2');
      if (v2EnvOfKid(kc.kid || '') !== m.env || kc.env !== m.env) e.push('kc_v2 env does not fit the manifest env');
      try { const kch = kchOf(kc); m.entries.forEach((x, i) => (x.docs_v2 || []).forEach((dv, j) => { if (dv.kch !== kch) e.push(`entries[${i}].docs_v2[${j}]: kch != kc_v2`); })); } catch (err) { e.push(`kc_v2: ${err.message}`); }
    }
  } else if (m.kc_v2) e.push('kc_v2 without docs_v2');
  for (const [i, b] of (m.blocked || []).entries()) {
    if (m.entries.some((x) => x.platform === b.platform && x.version === b.version)) e.push(`blocked[${i}]: ${b.platform} ${b.version} is also released in this manifest`);
  }
  return e;
}

export function allErrors(m) {
  const s = validate(m, SCHEMA, SCHEMA);
  return s.length ? s : semanticErrors(m);
}

/** Sign the v1 envelope; returns the canonical bytes of the signed manifest (the file content). */
export function signManifest(unsigned, key) {
  const doc = { ...withoutSig(unsigned), kid: key.kid };
  if (key.env !== doc.env) throw new Error(`key ${key.kid} (${key.env}) cannot sign an env ${doc.env} manifest`);
  const errs = allErrors({ ...doc, sig: 'A'.repeat(86) });
  if (errs.length) throw new Error('manifest invalid:\n  ' + errs.join('\n  '));
  doc.sig = b64u(signMsg(key.priv, message(LABEL, withoutSig(doc))));
  return canonicalBytes(doc);
}

export function attachSignature(unsigned, sigB64u) {
  const doc = { ...withoutSig(unsigned), sig: sigB64u };
  return canonicalBytes(doc);
}

/**
 * Verify manifest bytes: strict parse -> canonical form -> schema + rules -> kid pinned -> Ed25519.
 * pubs: Map kid -> {pub, env}. Returns {ok, errors, doc, sha256}.
 */
export function verifyManifestBytes(bytes, pubs, { requireEnv } = {}) {
  const errors = [];
  let doc;
  try { doc = parseStrict(bytes); } catch (err) { return { ok: false, errors: [`parse: ${err.message}`] }; }
  let canon;
  try { canon = canonicalBytes(doc); } catch (err) { return { ok: false, errors: [`canonical: ${err.message}`], doc }; }
  if (!canon.equals(Buffer.from(bytes))) errors.push('file is not in OB-CJ1 canonical form (re-encode before signing; no trailing newline)');
  errors.push(...allErrors(doc));
  if (requireEnv && doc.env !== requireEnv) errors.push(`env ${doc.env}, expected ${requireEnv}`);
  const k = pubs.get(doc.kid);
  if (!k) errors.push(`kid ${doc.kid} is not a pinned release key`);
  else if (k.env !== doc.env) errors.push(`pinned key ${doc.kid} is ${k.env}, manifest env ${doc.env}`);
  else {
    let sig;
    try { sig = unb64u(doc.sig); } catch { sig = Buffer.alloc(0); }
    if (!verifyMsg(k.pub, message(LABEL, withoutSig(doc)), sig)) errors.push('bad signature');
  }
  return { ok: errors.length === 0, errors, doc, sha256: sha256hex(Buffer.from(bytes)) };
}

// ---- v2: dk-release-2 per entry (CRYPTO-v2.md 12.1), offline rel key with its kcert (role rel)
export function loadRelV2(secretPath, kcertPath) {
  const j = JSON.parse(readFileSync(secretPath, 'utf8'));
  if (j.typ !== 'ob-dk-ed25519-secret' || !KID_V2_RE.test(j.kid || '') || !/-rel-/.test(j.kid)) throw new Error('v2 key file: typ ob-dk-ed25519-secret with a ShokirjonMK-rel-*/MKdev-rel-* kid expected');
  const kcert = parseStrict(readFileSync(kcertPath));
  if (kcert.typ !== 'dk-kcert-2' || kcert.role !== 'rel' || kcert.kid !== j.kid) throw new Error('kcert: dk-kcert-2, role rel and the same kid as the key file expected');
  const seed = unb64u(j.seed_b64u);
  const priv = privateFromSeed(seed);
  seed.fill(0);
  if (b64u(rawPublic(priv)) !== kcert.pub) throw new Error('kcert.pub is not the public key of the v2 key file');
  const env = v2EnvOfKid(j.kid);
  if (kcert.env !== env) throw new Error(`kcert env ${kcert.env} does not fit kid ${j.kid}`);
  return { kid: j.kid, env, priv, kcert, kch: kchOf(kcert) };
}

export function signReleaseV2(fields, rel) {
  const doc = { typ: 'dk-release-2', kid: rel.kid, kch: rel.kch, ...fields };
  if (doc.nb < rel.kcert.nb || doc.na > rel.kcert.na) throw new Error(`dk-release-2 window [${doc.nb}, ${doc.na}] is outside the kcert window [${rel.kcert.nb}, ${rel.kcert.na}]`);
  doc.sig = b64u(signMsg(rel.priv, message(v2Label(rel.env, 'release'), doc)));
  return doc;
}

/** v2 doc check: kcert chain to a pinned ROOT (rootPubs: Map kid -> raw b64u) when given, then the doc signature. */
export function verifyReleaseV2(doc, kcert, rootPubs) {
  const env = v2EnvOfKid(doc.kid);
  if (!kcert || kcert.kid !== doc.kid || kchOf(kcert) !== doc.kch) return 'kcert missing or kch mismatch';
  if (kcert.role !== 'rel' || kcert.env !== env) return 'kcert role/env';
  if (rootPubs) {
    const r = rootPubs.get(kcert.iss);
    if (!r) return `kcert issuer ${kcert.iss} is not a pinned ROOT`;
    if (!verifyMsg(publicFromRaw(unb64u(r)), message(v2Label(env, 'kcert'), withoutSig(kcert)), unb64u(kcert.sig))) return 'kcert ROOT signature';
  }
  if (!(kcert.nb <= doc.nb && doc.na <= kcert.na)) return 'doc window outside kcert window';
  if (!verifyMsg(publicFromRaw(unb64u(kcert.pub)), message(v2Label(env, 'release'), withoutSig(doc)), unb64u(doc.sig))) return 'bad signature';
  return null;
}

export { canonical, canonicalBytes, message, withoutSig, parseStrict, sha256hex };
