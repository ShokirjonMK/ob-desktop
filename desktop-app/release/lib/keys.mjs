// Ed25519 key files for the release manifest (dk-rel). Secret key files NEVER enter the repository
// (release/.gitignore); production keys live offline (air-gapped machine / HSM), see release/RELEASE.md section 4.
import { createPrivateKey, createPublicKey, sign as edSign, verify as edVerify, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export const b64u = (buf) => Buffer.from(buf).toString('base64url');
export function unb64u(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('not strict base64url (no padding)');
  return Buffer.from(s, 'base64url');
}

export const KID_PROD_RE = /^dk-rel-[0-9]{4}[a-z]?$/;          // dk-rel-2026, backup dk-rel-2026b
export const KID_DEV_RE = /^dk-rel-dev-[a-z0-9][a-z0-9-]{0,29}$/; // dk-rel-dev-1, dk-rel-dev-ci
export function kidEnv(kid) { return KID_PROD_RE.test(kid) ? 'prod' : KID_DEV_RE.test(kid) ? 'dev' : null; }

export function privateFromSeed(seed) {
  if (seed.length !== 32) throw new Error('Ed25519 seed must be 32 bytes');
  return createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' });
}
export function publicFromRaw(raw) {
  if (raw.length !== 32) throw new Error('Ed25519 public key must be 32 bytes');
  return createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: 'der', type: 'spki' });
}
export function rawPublic(keyObj) {
  const pub = keyObj.type === 'private' ? createPublicKey(keyObj) : keyObj;
  return pub.export({ format: 'der', type: 'spki' }).subarray(-32);
}
export const signMsg = (priv, msg) => edSign(null, msg, priv);
export const verifyMsg = (pub, msg, sig) => sig.length === 64 && edVerify(null, msg, pub, sig);

/** Secret key file: {"typ":"ob-dk-ed25519-secret","kid","env","seed_b64u"} or a PKCS#8 PEM (then --kid/--env are required). */
export function loadSecret(path, { kid, env } = {}) {
  const text = readFileSync(path, 'utf8').trim();
  let seed, k = kid, e = env;
  if (text.startsWith('-----BEGIN PRIVATE KEY-----')) {
    const der = createPrivateKey(text).export({ format: 'der', type: 'pkcs8' });
    if (!der.subarray(0, 16).equals(PKCS8_PREFIX)) throw new Error('PEM is not an Ed25519 PKCS#8 key');
    seed = der.subarray(16);
  } else {
    const j = JSON.parse(text);
    if (j.typ !== 'ob-dk-ed25519-secret') throw new Error('key file typ must be ob-dk-ed25519-secret');
    seed = unb64u(j.seed_b64u); k = k || j.kid; e = e || j.env;
  }
  if (!k) throw new Error('kid unknown (key file without kid: pass --kid)');
  const ke = kidEnv(k);
  if (!ke) throw new Error(`kid ${k} matches neither ${KID_PROD_RE} nor ${KID_DEV_RE}`);
  if (e && e !== ke) throw new Error(`key env ${e} does not match kid ${k} (${ke})`);
  const priv = privateFromSeed(seed);
  seed.fill(0);
  return { kid: k, env: ke, priv, publicRaw: rawPublic(priv) };
}

/** Public key file(s): {"typ":"ob-dk-ed25519-public","kid","env","public_raw_b64u"}; a file may also hold an array of them. */
export function loadPublics(paths) {
  const out = new Map();
  for (const p of paths) {
    const j = JSON.parse(readFileSync(p, 'utf8'));
    for (const e of Array.isArray(j) ? j : [j]) {
      if (e.typ !== 'ob-dk-ed25519-public') throw new Error(`${p}: typ must be ob-dk-ed25519-public`);
      const ke = kidEnv(e.kid);
      if (!ke || ke !== e.env) throw new Error(`${p}: kid/env mismatch (${e.kid}, ${e.env})`);
      out.set(e.kid, { kid: e.kid, env: e.env, pub: publicFromRaw(unb64u(e.public_raw_b64u)), raw: e.public_raw_b64u });
    }
  }
  return out;
}

export function generate(kid) {
  const env = kidEnv(kid);
  if (!env) throw new Error(`kid ${kid}: use dk-rel-dev-<name> (dev) or dk-rel-<YYYY>[b] (prod)`);
  const seed = randomBytes(32);
  const priv = privateFromSeed(seed);
  const secret = { typ: 'ob-dk-ed25519-secret', kid, env, seed_b64u: b64u(seed) };
  const pub = { typ: 'ob-dk-ed25519-public', kid, env, public_raw_b64u: b64u(rawPublic(priv)) };
  seed.fill(0);
  return { secret, pub };
}
