#!/usr/bin/env node
// OB desktop protocol v1 - REFERENCE vector generator (spec/test-vectors/*.json).
//
//   node desktop-app/spec/tools/gen_vectors.mjs           # writes the vectors
//   node desktop-app/spec/tools/gen_vectors.mjs --check   # recomputes and fails if any file would change
//
// Zero dependencies (Node >= 20: node:crypto). Fully deterministic: every key, nonce and seed below is derived from a
// PUBLIC label with SHA-256, so a re-run produces byte-identical files. The RSA/Ed25519 keys are TEST KEYS ONLY
// (anyone can recompute them from the labels); they must never be trusted by a production build.
//
// This file is the executable form of CRYPTO.md / INVENTORY.md. If prose and this file disagree, open an issue:
// the spec text wins, then this file is fixed and the vectors regenerated (new vector file version).
'use strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildV2 } from './gen_vectors_v2.mjs';   // protocol v2 vectors (2026-11-27 security audit); written and checked by this script too

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.resolve(HERE, '..', 'test-vectors');
const CHECK = process.argv.includes('--check');

// ------------------------------------------------------------------------------------------------ bytes
const utf8 = (s) => Buffer.from(s, 'utf8');
const cat = (...xs) => Buffer.concat(xs.map((x) => (Buffer.isBuffer(x) ? x : Buffer.from(x))));
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();
const hmac = (k, m) => crypto.createHmac('sha256', k).update(m).digest();
const hex = (b) => Buffer.from(b).toString('hex');
const b64u = (b) => Buffer.from(b).toString('base64url');
const u8 = (n) => Buffer.from([n & 0xff]);
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const label32 = (l) => sha256(utf8(l));
function xor(a, b) { const o = Buffer.alloc(a.length); for (let i = 0; i < a.length; i++) o[i] = a[i] ^ b[i]; return o; }
function assert(c, m) { if (!c) throw new Error('self-check failed: ' + m); }

// ------------------------------------------------------------------------------------------------ canonical JSON (CRYPTO.md section 2, "OB-CJ1")
export class CanonError extends Error { constructor(code) { super(code); this.code = code; } }
const KEY_RE = /^[a-z][a-z0-9_]{0,63}$/;
const MAX_SAFE = 9007199254740991n;
const MAX_DEPTH = 16;

function checkString(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new CanonError('bad_unicode');
      i++;
      continue;
    }
    if (c >= 0xdc00 && c <= 0xdfff) throw new CanonError('bad_unicode');
    if (c < 0x20 || c === 0x7f || c === 0x2028 || c === 0x2029) throw new CanonError('bad_char');
  }
}

export function canon(v, depth = 1) {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'bigint') {
    if (v > MAX_SAFE || v < -MAX_SAFE) throw new CanonError('int_range');
    return v.toString();
  }
  if (typeof v === 'number') {
    if (!Number.isInteger(v)) throw new CanonError('float');
    if (Object.is(v, -0)) throw new CanonError('neg_zero');
    if (!Number.isSafeInteger(v)) throw new CanonError('int_range');
    return String(v);
  }
  if (typeof v === 'string') { checkString(v); return '"' + v.replace(/[\\"]/g, (m) => '\\' + m) + '"'; }
  if (depth > MAX_DEPTH) throw new CanonError('too_deep');
  if (Array.isArray(v)) return '[' + v.map((x) => canon(x, depth + 1)).join(',') + ']';
  if (typeof v === 'object') {
    const keys = Object.keys(v);
    if (keys.length === 0) throw new CanonError('empty_object');
    for (const k of keys) if (!KEY_RE.test(k)) throw new CanonError('bad_key');
    keys.sort(); // keys are ASCII-only (KEY_RE): UTF-16 order == byte order
    return '{' + keys.map((k) => '"' + k + '":' + canon(v[k], depth + 1)).join(',') + '}';
  }
  throw new CanonError('bad_type');
}

// strict JSON text parser: keeps number token form, detects duplicate keys (JSON.parse cannot)
export function parseStrict(text) {
  let i = 0;
  const fail = (code = 'syntax') => { throw new CanonError(code); };
  const ws = () => { while (i < text.length && ' \t\n\r'.includes(text[i])) i++; };
  function str() {
    i++;
    let out = '';
    for (;;) {
      if (i >= text.length) fail();
      const c = text[i++];
      if (c === '"') return out;
      if (c === '\\') {
        const e = text[i++];
        const simple = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
        if (e in simple) out += simple[e];
        else if (e === 'u') { const h = text.slice(i, i + 4); if (!/^[0-9a-fA-F]{4}$/.test(h)) fail(); out += String.fromCharCode(parseInt(h, 16)); i += 4; }
        else fail();
      } else {
        if (c.charCodeAt(0) < 0x20) fail();
        out += c;
      }
    }
  }
  function num() {
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
    if (!m) fail();
    i += m[0].length;
    if (m[2] || m[3]) fail('float');
    if (m[0] === '-0') fail('neg_zero');
    const b = BigInt(m[0]);
    if (b > MAX_SAFE || b < -MAX_SAFE) fail('int_range');
    return b;
  }
  function value() {
    ws();
    const c = text[i];
    if (c === '{') {
      i++;
      const o = Object.create(null);
      const seen = new Set();
      ws();
      if (text[i] === '}') { i++; return o; }
      for (;;) {
        ws();
        if (text[i] !== '"') fail();
        const k = str();
        if (seen.has(k)) fail('dup_key');
        seen.add(k);
        ws();
        if (text[i] !== ':') fail();
        i++;
        o[k] = value();
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === '}') { i++; return o; }
        fail();
      }
    }
    if (c === '[') {
      i++;
      const a = [];
      ws();
      if (text[i] === ']') { i++; return a; }
      for (;;) {
        a.push(value());
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === ']') { i++; return a; }
        fail();
      }
    }
    if (c === '"') return str();
    if (text.startsWith('true', i)) { i += 4; return true; }
    if (text.startsWith('false', i)) { i += 5; return false; }
    if (text.startsWith('null', i)) { i += 4; return null; }
    if (c === '-' || (c >= '0' && c <= '9')) return num();
    return fail();
  }
  const v = value();
  ws();
  if (i !== text.length) fail();
  return v;
}

// domain-separated message: label || 0x00 || canonical(doc)  (same rule as packages/vote-kernel Domain::message)
export const M = (label, doc) => cat(utf8(label), [0], utf8(canon(doc)));
const withoutSig = (o) => { const c = { ...o }; delete c.sig; return c; };

// ------------------------------------------------------------------------------------------------ deterministic test RSA keys
function rng(label) {
  const seed = sha256(utf8(label));
  let ctr = 0;
  let buf = Buffer.alloc(0);
  return (n) => {
    while (buf.length < n) buf = cat(buf, sha256(cat(seed, u32(ctr++))));
    const out = Buffer.from(buf.subarray(0, n));
    buf = buf.subarray(n);
    return out;
  };
}
const big = (b) => BigInt('0x' + (hex(b) || '0'));
function bigBuf(x, len) {
  let h = x.toString(16);
  if (h.length % 2) h = '0' + h;
  let b = Buffer.from(h, 'hex');
  if (len !== undefined) { assert(b.length <= len, 'bigBuf length'); b = cat(Buffer.alloc(len - b.length), b); }
  return b;
}
function modPow(b, e, m) { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; e >>= 1n; b = (b * b) % m; } return r; }
function egcd(a, b) { let [r0, r1, s0, s1] = [a, b, 1n, 0n]; while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; } return [r0, s0]; }
function inv(a, m) { const [g, s] = egcd(((a % m) + m) % m, m); assert(g === 1n, 'inverse'); return ((s % m) + m) % m; }
const gcd = (a, b) => { while (b) [a, b] = [b, a % b]; return a; };
const SMALL = (() => { const p = []; for (let n = 3; p.length < 300; n += 2) if (p.every((q) => n % q)) p.push(n); return p.map(BigInt); })();
function probablePrime(n, r) {
  for (const p of SMALL) if (n % p === 0n) return n === p;
  let d = n - 1n, s = 0;
  while (!(d & 1n)) { d >>= 1n; s++; }
  for (let k = 0; k < 32; k++) {
    const a = (big(r(128)) % (n - 3n)) + 2n;
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let ok = false;
    for (let j = 1; j < s; j++) { x = (x * x) % n; if (x === n - 1n) { ok = true; break; } }
    if (!ok) return false;
  }
  return true;
}
function genPrime(r) {
  for (;;) {
    const b = r(128);
    b[0] |= 0xc0;
    b[127] |= 1;
    const p = big(b);
    if ((p - 1n) % 65537n === 0n) continue;
    if (probablePrime(p, r)) return p;
  }
}
const KEYS = {};
function rsaTestKey(label) {
  const r = rng(label);
  let p = genPrime(r), q = genPrime(r);
  if (p < q) [p, q] = [q, p];
  const n = p * q, e = 65537n;
  assert(n.toString(2).length === 2048, 'rsa 2048');
  const lam = ((p - 1n) * (q - 1n)) / gcd(p - 1n, q - 1n);
  const d = inv(e, lam);
  const jwk = { kty: 'RSA', n: b64u(bigBuf(n)), e: 'AQAB', d: b64u(bigBuf(d)), p: b64u(bigBuf(p)), q: b64u(bigBuf(q)),
    dp: b64u(bigBuf(d % (p - 1n))), dq: b64u(bigBuf(d % (q - 1n))), qi: b64u(bigBuf(inv(q, p))) };
  const priv = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
  const spki = rsaSpki(n, e);
  assert(crypto.createPublicKey(priv).export({ type: 'spki', format: 'der' }).equals(spki), 'spki encoder');
  return { label, n, e, nBuf: bigBuf(n, 256), jwk, priv, spki };
}

// ------------------------------------------------------------------------------------------------ DER (SubjectPublicKeyInfo of an RSA key)
const derLen = (n) => { if (n < 128) return u8(n); const b = []; while (n > 0) { b.unshift(n & 0xff); n >>= 8; } return Buffer.from([0x80 | b.length, ...b]); };
const der = (tag, c) => cat([tag], derLen(c.length), c);
const derInt = (x) => { let b = bigBuf(x); if (b[0] & 0x80) b = cat([0], b); return der(0x02, b); };
function rsaSpki(n, e) {
  const alg = der(0x30, cat(der(0x06, Buffer.from('2a864886f70d010101', 'hex')), Buffer.from([0x05, 0x00])));
  return der(0x30, cat(alg, der(0x03, cat([0], der(0x30, cat(derInt(n), derInt(e)))))));
}

// ------------------------------------------------------------------------------------------------ TPM 2.0 structures (CRYPTO.md section 5)
const TPM = {
  ALG_RSA: 0x0001, ALG_SHA256: 0x000b, ALG_AES: 0x0006, ALG_CFB: 0x0043, ALG_NULL: 0x0010, ALG_RSASSA: 0x0014,
  ST_ATTEST_CERTIFY: 0x8017, ST_ATTEST_QUOTE: 0x8018, GENERATED: 0xff544347,
  // TPMA_OBJECT bits
  fixedTPM: 1 << 1, stClear: 1 << 2, fixedParent: 1 << 4, sensitiveDataOrigin: 1 << 5, userWithAuth: 1 << 6, adminWithPolicy: 1 << 7,
  noDA: 1 << 10, encryptedDuplication: 1 << 11, restricted: 1 << 16, decrypt: 1 << 17, sign: 1 << 18,
};
const EK_POLICY = Buffer.from('837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa', 'hex');
const ATTR = {
  ek: TPM.fixedTPM | TPM.fixedParent | TPM.sensitiveDataOrigin | TPM.adminWithPolicy | TPM.restricted | TPM.decrypt, // 0x000300b2 (TCG EK profile, template L-1)
  ak: TPM.fixedTPM | TPM.fixedParent | TPM.sensitiveDataOrigin | TPM.userWithAuth | TPM.restricted | TPM.sign, // 0x00050072
  dsk: TPM.fixedTPM | TPM.fixedParent | TPM.sensitiveDataOrigin | TPM.userWithAuth | TPM.sign, // 0x00040072
};
// required / forbidden attribute masks the SERVER enforces (bits outside both are "don't care", e.g. noDA)
export const ATTR_RULES = {
  ek: { required: ATTR.ek, forbidden: TPM.sign | TPM.userWithAuth },
  ak: { required: ATTR.ak & ~TPM.userWithAuth, forbidden: TPM.decrypt },
  dsk: { required: ATTR.dsk & ~TPM.userWithAuth, forbidden: TPM.decrypt | TPM.restricted },
};
function tpmtRsa({ attrs, policy = Buffer.alloc(0), sym, scheme, nBuf }) {
  return cat(u16(TPM.ALG_RSA), u16(TPM.ALG_SHA256), u32(attrs), u16(policy.length), policy,
    sym === 'aes128cfb' ? cat(u16(TPM.ALG_AES), u16(128), u16(TPM.ALG_CFB)) : u16(TPM.ALG_NULL),
    scheme === 'rsassa' ? cat(u16(TPM.ALG_RSASSA), u16(TPM.ALG_SHA256)) : u16(TPM.ALG_NULL),
    u16(2048), u32(0), u16(nBuf.length), nBuf);
}
export function parseTpmtRsa(b) {
  let o = 0;
  const r16 = () => { const v = b.readUInt16BE(o); o += 2; return v; };
  const r32 = () => { const v = b.readUInt32BE(o); o += 4; return v; };
  const t = { type: r16(), nameAlg: r16(), attrs: r32() };
  const pl = r16(); t.policy = b.subarray(o, o + pl); o += pl;
  t.sym = r16(); if (t.sym !== TPM.ALG_NULL) { t.symBits = r16(); t.symMode = r16(); }
  t.scheme = r16(); if (t.scheme !== TPM.ALG_NULL) t.schemeHash = r16();
  t.keyBits = r16(); t.exponent = r32();
  const nl = r16(); t.n = b.subarray(o, o + nl); o += nl;
  if (o !== b.length) throw new Error('trailing bytes in TPMT_PUBLIC');
  return t;
}
const tpmName = (tpmt) => cat(u16(TPM.ALG_SHA256), sha256(tpmt));
const tpm2b = (b) => cat(u16(b.length), b);

// KDFa (TPM 2.0 Part 1, 11.4.10.2): counter mode, HMAC-SHA256, label NUL-terminated
export function kdfa(key, label, ctxU, ctxV, bits) {
  const lab = cat(utf8(label), [0]);
  const out = [];
  let len = 0;
  for (let i = 1; len * 8 < bits; i++) { const h = hmac(key, cat(u32(i), lab, ctxU, ctxV, u32(bits))); out.push(h); len += h.length; }
  return cat(...out).subarray(0, bits / 8);
}
function mgf1(seed, len) { const out = []; let n = 0; for (let c = 0; n < len; c++) { const h = sha256(cat(seed, u32(c))); out.push(h); n += h.length; } return cat(...out).subarray(0, len); }
function oaepEncrypt(key, msg, label, oseed) {
  const k = 256, hLen = 32;
  const db = cat(sha256(label), Buffer.alloc(k - msg.length - 2 * hLen - 2), [1], msg);
  const maskedDB = xor(db, mgf1(oseed, k - hLen - 1));
  const maskedSeed = xor(oseed, mgf1(maskedDB, hLen));
  return bigBuf(modPow(big(cat([0], maskedSeed, maskedDB)), key.e, key.n), k);
}
// TPM2_MakeCredential, done by the SERVER (TPM 2.0 Part 1 section 24; Part 3 MakeCredential)
export function makeCredential(ek, akName, secret, seed, oaepSeed) {
  const encSeed = oaepEncrypt(ek, seed, utf8('IDENTITY\0'), oaepSeed);
  const symKey = kdfa(seed, 'STORAGE', akName, Buffer.alloc(0), 128);
  const c = crypto.createCipheriv('aes-128-cfb', symKey, Buffer.alloc(16));
  const encIdentity = cat(c.update(tpm2b(secret)), c.final());
  const hmacKey = kdfa(seed, 'INTEGRITY', Buffer.alloc(0), Buffer.alloc(0), 256);
  const outerHmac = hmac(hmacKey, cat(encIdentity, akName));
  return { symKey, hmacKey, encIdentity, outerHmac, credentialBlob: tpm2b(cat(tpm2b(outerHmac), encIdentity)), encryptedSecret: tpm2b(encSeed) };
}
// TPM2_ActivateCredential, done by the TPM (reference, used as a self-check with the test EK private key)
function activateCredential(ek, akName, credentialBlob, encryptedSecret) {
  const seed = crypto.privateDecrypt({ key: ek.priv, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256', oaepLabel: utf8('IDENTITY\0') }, encryptedSecret.subarray(2));
  const id = credentialBlob.subarray(2);
  const hl = id.readUInt16BE(0);
  const outer = id.subarray(2, 2 + hl), encIdentity = id.subarray(2 + hl);
  const hmacKey = kdfa(seed, 'INTEGRITY', Buffer.alloc(0), Buffer.alloc(0), 256);
  if (!crypto.timingSafeEqual(hmac(hmacKey, cat(encIdentity, akName)), outer)) throw new Error('integrity');
  const d = crypto.createDecipheriv('aes-128-cfb', kdfa(seed, 'STORAGE', akName, Buffer.alloc(0), 128), Buffer.alloc(16));
  const plain = cat(d.update(encIdentity), d.final());
  return plain.subarray(2, 2 + plain.readUInt16BE(0));
}

const signRs256 = (key, msg) => crypto.sign('sha256', msg, { key: key.priv, padding: crypto.constants.RSA_PKCS1_PADDING });
const verifyRs256 = (nBuf, msg, sig) => {
  const pub = crypto.createPublicKey({ key: { kty: 'RSA', n: b64u(nBuf), e: 'AQAB' }, format: 'jwk' });
  return crypto.verify('sha256', msg, { key: pub, padding: crypto.constants.RSA_PKCS1_PADDING }, sig);
};

// TPMS_ATTEST
function attestBytes({ type, signerName, extra, clock, resetCount, restartCount, safe, fw, attested }) {
  return cat(u32(TPM.GENERATED), u16(type), tpm2b(signerName), tpm2b(extra), u64(clock), u32(resetCount), u32(restartCount), u8(safe), u64(fw), attested);
}
const pcrSelect = (pcrs) => { const m = Buffer.alloc(3); for (const p of pcrs) m[p >> 3] |= 1 << (p & 7); return cat(u32(1), u16(TPM.ALG_SHA256), u8(3), m); };
export function parseAttest(b) {
  let o = 0;
  const need = (n) => { if (o + n > b.length) throw new Error('short'); };
  const r8 = () => { need(1); return b[o++]; };
  const r16 = () => { need(2); const v = b.readUInt16BE(o); o += 2; return v; };
  const r32 = () => { need(4); const v = b.readUInt32BE(o); o += 4; return v; };
  const r64 = () => { need(8); const v = b.readBigUInt64BE(o); o += 8; return v; };
  const r2b = () => { const l = r16(); need(l); const v = b.subarray(o, o + l); o += l; return v; };
  const a = { magic: r32(), type: r16(), signerName: r2b(), extra: r2b(), clock: r64(), resetCount: r32(), restartCount: r32(), safe: r8(), fw: r64() };
  if (a.type === TPM.ST_ATTEST_QUOTE) {
    const count = r32(); a.selections = [];
    for (let i = 0; i < count; i++) { const hash = r16(); const sz = r8(); need(sz); const map = b.subarray(o, o + sz); o += sz; const pcrs = []; for (let p = 0; p < sz * 8; p++) if (map[p >> 3] & (1 << (p & 7))) pcrs.push(p); a.selections.push({ hash, pcrs }); }
    a.pcrDigest = r2b();
  } else if (a.type === TPM.ST_ATTEST_CERTIFY) {
    a.name = r2b(); a.qualifiedName = r2b();
  }
  if (o !== b.length) throw new Error('trailing');
  return a;
}
// the SERVER's quote check (CRYPTO.md 6.3). pcrs: {index: hex value}
export function verifyQuote({ attest, sig, akTpmt, expectedExtra, pcrs, requiredPcrs }) {
  const ak = parseTpmtRsa(akTpmt);
  if (!verifyRs256(ak.n, attest, sig)) return 'bad_signature';
  let a;
  try { a = parseAttest(attest); } catch { return 'bad_structure'; }
  if (a.magic !== TPM.GENERATED) return 'bad_magic';
  if (a.type !== TPM.ST_ATTEST_QUOTE) return 'bad_type';
  if (!a.extra.equals(expectedExtra)) return 'nonce_mismatch';
  if (a.selections.length !== 1 || a.selections[0].hash !== TPM.ALG_SHA256) return 'pcr_bank';
  const sel = a.selections[0].pcrs;
  if (sel.join(',') !== [...requiredPcrs].sort((x, y) => x - y).join(',')) return 'pcr_selection';
  const keys = Object.keys(pcrs).map(Number).sort((x, y) => x - y);
  if (keys.join(',') !== sel.join(',')) return 'pcr_values_missing';
  const digest = sha256(cat(...keys.map((k) => Buffer.from(pcrs[k], 'hex'))));
  if (!digest.equals(a.pcrDigest)) return 'pcr_digest';
  return 'ok';
}
export function verifyCertify({ attest, sig, akTpmt, expectedExtra, dskTpmt }) {
  const ak = parseTpmtRsa(akTpmt);
  if (!verifyRs256(ak.n, attest, sig)) return 'bad_signature';
  let a;
  try { a = parseAttest(attest); } catch { return 'bad_structure'; }
  if (a.magic !== TPM.GENERATED) return 'bad_magic';
  if (a.type !== TPM.ST_ATTEST_CERTIFY) return 'bad_type';
  if (!a.extra.equals(expectedExtra)) return 'nonce_mismatch';
  if (!a.name.equals(tpmName(dskTpmt))) return 'name_mismatch';
  const d = parseTpmtRsa(dskTpmt);
  if ((d.attrs & ATTR_RULES.dsk.required) !== ATTR_RULES.dsk.required || (d.attrs & ATTR_RULES.dsk.forbidden) !== 0) return 'dsk_attributes';
  return 'ok';
}

// the AK template rule (CRYPTO.md 5.3, 2026-11-27): RSA-2048 restricted signing, scheme RSASSA + SHA-256 only (no SHA-1 exception)
export function akSchemeCheck(tpmt) {
  let t;
  try { t = parseTpmtRsa(tpmt); } catch { return { expect: 'ak_invalid', reason: 'structure' }; }
  if (t.type !== TPM.ALG_RSA || t.nameAlg !== TPM.ALG_SHA256 || t.keyBits !== 2048 || t.sym !== TPM.ALG_NULL || ![0, 65537].includes(t.exponent)) return { expect: 'ak_invalid', reason: 'structure' };
  if ((t.attrs & ATTR_RULES.ak.required) !== ATTR_RULES.ak.required || (t.attrs & ATTR_RULES.ak.forbidden) !== 0) return { expect: 'ak_invalid', reason: 'attributes' };
  if (t.scheme !== TPM.ALG_RSASSA || t.schemeHash !== TPM.ALG_SHA256) return { expect: 'ak_invalid', reason: 'scheme' };
  return { expect: 'ok', reason: null };
}

// ------------------------------------------------------------------------------------------------ inventory normalisation and fingerprint (INVENTORY.md 4-6)
// "space class": C0, DEL, C1 and the Unicode spaces -> one U+0020; runs collapse; leading/trailing U+0020 removed
const SPACE_RANGES = [[0x0000, 0x0020], [0x007f, 0x00a0], [0x1680, 0x1680], [0x2000, 0x200a], [0x2028, 0x2029], [0x202f, 0x202f], [0x205f, 0x205f], [0x3000, 0x3000], [0xfeff, 0xfeff]];
export const INVALID = [
  '0', 'N/A', 'NA', 'NONE', 'NULL', 'NIL', 'UNKNOWN', 'INVALID', 'EMPTY', 'DEFAULT', 'DEFAULT STRING', 'NOT APPLICABLE', 'NOT AVAILABLE',
  'NOT SPECIFIED', 'NOT SETTABLE', 'NOT DEFINED', 'UNDEFINED', 'TBD', 'TO BE FILLED', 'TO BE FILLED BY O.E.M.', 'TO BE FILLED BY OEM',
  'FILL BY OEM', 'OEM', 'O.E.M.', 'OEM DEFAULT', 'SYSTEM SERIAL NUMBER', 'SYSTEM PRODUCT NAME', 'SYSTEM MANUFACTURER', 'SYSTEM VERSION',
  'SYSTEM NAME', 'BASE BOARD SERIAL NUMBER', 'BASEBOARD SERIAL NUMBER', 'BASE BOARD PRODUCT NAME', 'BASE BOARD MANUFACTURER',
  'CHASSIS SERIAL NUMBER', 'CHASSIS MANUFACTURE', 'CHASSIS MANUFACTURER', 'SERIAL', 'SERIAL NUMBER', 'SERIALNUMBER', 'SN', 'S/N',
  'ASSET TAG', 'NO ASSET TAG', 'ASSET-1234567890', 'PLEASE CHANGE ME', 'CHANGE ME', 'ALL SERIES', 'TYPE1PRODUCTCONFIGID',
  '0123456789', '123456789', '1234567890', '12345678', '1234567', 'ABCDEFGHIJ', 'XXXXXXXXXXXX', 'INTEL CORPORATION SERIAL NUMBER',
];
const INVALID_SET = new Set(INVALID);
export const BOGUS_UUIDS = ['03000200-0400-0500-0006-000700080009', '00020003-0004-0005-0006-000700080009', '12345678-1234-5678-90AB-CDDEEFAABBCC'];
const upper = (s) => s.replace(/[a-z]/g, (c) => c.toUpperCase());
export function nDisp(raw) {
  if (raw === null || raw === undefined) return null;
  let out = '', pendingSpace = false;
  for (const ch of String(raw)) {
    const cp = ch.codePointAt(0);
    if (SPACE_RANGES.some(([a, b]) => cp >= a && cp <= b)) { pendingSpace = true; continue; }
    if (pendingSpace && out !== '') out += ' ';
    pendingSpace = false;
    out += ch;
  }
  return out;
}
export function nText(raw) {
  const d = nDisp(raw);
  if (d === null || d === '') return null;
  const u = upper(d);
  return INVALID_SET.has(u) ? null : u;
}
export function nSerial(raw) {
  const u = nText(raw);
  if (u === null) return null;
  const core = u.replace(/[ \-._:/]/g, '');
  if ([...core].length < 3 || /^(.)\1*$/su.test(core)) return null;
  return u;
}
export function nUuid(raw) {
  const u = nText(raw);
  if (u === null) return null;
  const h = u.replace(/^\{/, '').replace(/\}$/, '').replace(/-/g, '');
  if (!/^[0-9A-F]{32}$/.test(h) || /^0+$/.test(h) || /^F+$/.test(h)) return null;
  const f = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  return BOGUS_UUIDS.includes(f) ? null : f;
}
export function nMac(raw) {
  const u = nText(raw);
  if (u === null) return null;
  const h = u.replace(/[-:. ]/g, '');
  if (!/^[0-9A-F]{12}$/.test(h) || /^0+$/.test(h) || /^F+$/.test(h)) return null;
  return h;
}
export function nHexId(raw) {
  const u = nText(raw);
  if (u === null) return null;
  return /^[0-9A-F]{32}$/.test(u) && !/^0+$/.test(u) ? u : null;
}
const NORM = { serial: nSerial, uuid: nUuid, mac: nMac, hexid: nHexId };
export function fieldHash(pathName, type, raw) {
  const n = NORM[type](raw);
  return n === null ? null : hex(sha256(utf8(`ob-dk-h1|${pathName}|${n}`)));
}

// raw -> wire (dk-inv-1). 'text' = R class (display-normalised), 'enum'/'bool'/'int'/'hex'/'list_int'/'str' = R as is,
// ['h', type, path] = H class (raw key K becomes wire key K_h)
const T = 'text', E = 'enum', B = 'bool', I = 'int', X = 'hex', S = 'str', LI = 'list_int';
const H = (type, p) => ['h', type, p];
export const INV_SPEC = {
  platform: { obj: { os: E, os_name: T, os_version: T, os_build: T, arch: E, kernel: T, distro_id: T, distro_version: T, distro_id_like: T } },
  tpm: { obj: { present: B, spec: T, manufacturer: T, vendor_string: T, fw_version: T, kind: E } },
  firmware: { obj: { vendor: T, version: T, date: T, uefi: B, secure_boot: B, smbios_uuid: H('uuid', 'firmware.smbios_uuid') } },
  system: { obj: { manufacturer: T, product: T, family: T, serial: H('serial', 'system.serial'), chassis: E } },
  board: { obj: { vendor: T, product: T, version: T, serial: H('serial', 'board.serial') } },
  cpu: { list: { vendor: T, model: T, family: I, model_id: I, stepping: I, cores: I, threads: I, id: H('serial', 'cpu.id') } },
  gpu: { list: { vendor_id: X, device_id: X, subsys_id: X, name: T, vram_mb: I, serial: H('serial', 'gpu.serial') } },
  ram: { obj: { total_mb: I, modules: { list: { slot: T, manufacturer: T, part: T, size_mb: I, speed_mts: I, serial: H('serial', 'ram.modules.serial') } } } },
  storage: { list: { system: B, type: E, bus: T, model: T, size_gb: I, serial: H('serial', 'storage.serial'), wwn: H('serial', 'storage.wwn') } },
  network: { obj: {
    adapters: { list: { kind: E, virtual: B, up: B, mac: H('mac', 'network.adapters.mac'), perm_mac: H('mac', 'network.adapters.perm_mac') } },
    lan: { list: { ip: S, prefix: I } } } },
  displays: { list: { manufacturer: T, product_code: T, size_cm: LI, resolution: S, internal: B, serial: H('serial', 'displays.serial') } },
  peripherals: { list: { bus: E, class: X, vid: X, pid: X, serial: H('serial', 'peripherals.serial') } },
  virt: { obj: { hypervisor_bit: B, hypervisor_vendor: T, vm_vendor_class: E, container: B, wsl: B, remote_session: B, emulation: E } },
  ids: { obj: { machine_guid: H('uuid', 'ids.machine_guid'), machine_id: H('hexid', 'ids.machine_id') } },
};
function wireValue(spec, v) {
  if (Array.isArray(spec)) return fieldHash(spec[2], spec[1], v);
  if (spec === T) return nText(v) === null ? null : nDisp(v);
  if (spec === X) return v === null ? null : String(v).toLowerCase();
  if (spec && spec.obj) return wireObj(spec.obj, v);
  if (spec && spec.list) return v.map((x) => wireObj(spec.list, x));
  return v;
}
function wireObj(fields, raw) {
  const out = {};
  for (const [k, spec] of Object.entries(fields)) {
    if (!(k in raw)) continue;
    out[Array.isArray(spec) ? k + '_h' : k] = wireValue(spec, raw[k]);
  }
  for (const k of Object.keys(raw)) if (!(k in fields)) throw new Error('unknown inventory field ' + k);
  return out;
}
export function toWire(raw) {
  const w = { schema: 'dk-inv-1', collected_at: raw.collected_at };
  for (const [sec, spec] of Object.entries(INV_SPEC)) if (sec in raw) w[sec] = wireValue(spec, raw[sec]);
  return w;
}

const nn = (x) => (x === undefined ? null : x);
const tx = (x) => (x === undefined || x === null ? null : nText(x));
const allNull = (a) => a.every((x) => x === null);
const sc = (a) => (allNull(a) ? null : a);
const sortc = (list) => list.map((x) => [canon(x), x]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)).map((x) => x[1]);
function lanPrefix(ip) {
  let m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (m) return `${+m[1]}.${+m[2]}.${+m[3]}.0/24`;
  if (!/^[0-9a-fA-F:]+$/.test(ip) || (ip.match(/::/g) || []).length > 1) return null;
  const [l, r] = ip.includes('::') ? ip.split('::') : [ip, null];
  const L = l ? l.split(':') : [], R = r ? r.split(':') : [];
  const groups = r === null ? L : [...L, ...Array(8 - L.length - R.length).fill('0'), ...R];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  return groups.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(':') + '::/64';
}
// component projections (INVENTORY.md 5.2). null = component absent.
export const COMPONENTS = {
  manufacturer: (w) => (w.system ? sc([tx(w.system.manufacturer)]) : null),
  model: (w) => (w.system ? sc([tx(w.system.product)]) : null),
  board: (w) => (w.board ? sc([tx(w.board.vendor), tx(w.board.product), nn(w.board.serial_h)]) : null),
  serial: (w) => sc([w.firmware ? nn(w.firmware.smbios_uuid_h) : null, w.system ? nn(w.system.serial_h) : null]),
  cpu: (w) => (w.cpu ? sortc(w.cpu.map((c) => [tx(c.vendor), tx(c.model), nn(c.family), nn(c.model_id), nn(c.stepping), nn(c.cores), nn(c.threads), nn(c.id_h)])) : null),
  os: (w) => (w.platform ? sc([nn(w.platform.os), nn(w.platform.arch)]) : null),
  tpm_mfr: (w) => (w.tpm ? sc([tx(w.tpm.manufacturer), nn(w.tpm.kind)]) : null),
  sysdisk: (w) => { if (!w.storage) return null; const s = w.storage.filter((x) => x.system === true); return s.length === 1 ? [tx(s[0].model), nn(s[0].serial_h), nn(s[0].type)] : null; },
  ram: (w) => (w.ram ? [nn(w.ram.total_mb), w.ram.modules === undefined ? null : sortc(w.ram.modules.map((m) => [tx(m.slot), tx(m.manufacturer), tx(m.part), nn(m.size_mb), nn(m.serial_h)]))] : null),
  gpu: (w) => (w.gpu ? sortc(w.gpu.map((g) => [nn(g.vendor_id), nn(g.device_id), nn(g.subsys_id), nn(g.serial_h)])) : null),
  disk: (w) => (w.storage ? sortc(w.storage.filter((x) => x.system !== true && x.type !== 'usb').map((d) => [tx(d.model), nn(d.serial_h), nn(d.type), nn(d.size_gb)])) : null),
  screen: (w) => (w.displays ? sortc(w.displays.map((d) => [tx(d.manufacturer), tx(d.product_code), nn(d.serial_h), nn(d.internal)])) : null),
  usb: (w) => (w.peripherals ? sortc(w.peripherals.map((p) => [nn(p.bus), nn(p.vid), nn(p.pid), nn(p.serial_h)])) : null),
  net: (w) => (w.network && w.network.adapters ? sortc(w.network.adapters.filter((a) => a.virtual !== true).map((a) => [nn(a.kind), nn(a.perm_mac_h) ?? nn(a.mac_h)])) : null),
  bios: (w) => (w.firmware ? sc([tx(w.firmware.vendor), tx(w.firmware.version), tx(w.firmware.date)]) : null),
  os_build: (w) => (w.platform ? sc([tx(w.platform.os_version), tx(w.platform.os_build)]) : null),
  tpm_fw: (w) => (w.tpm ? sc([tx(w.tpm.fw_version)]) : null),
  lan: (w) => (w.network && w.network.lan ? sortc(w.network.lan.map((l) => [lanPrefix(String(l.ip))])) : null),
  virt: (w) => (w.virt ? sc([nn(w.virt.hypervisor_bit), tx(w.virt.hypervisor_vendor), nn(w.virt.vm_vendor_class), nn(w.virt.container), nn(w.virt.wsl), nn(w.virt.emulation)]) : null),
  remote: (w) => (w.virt ? sc([nn(w.virt.remote_session)]) : null),
  machine_id: (w) => (w.ids ? sc([nn(w.ids.machine_guid_h), nn(w.ids.machine_id_h)]) : null),
  secure_boot: (w) => (w.firmware ? sc([nn(w.firmware.uefi), nn(w.firmware.secure_boot)]) : null),
};
export const COMPONENT_NAMES = Object.keys(COMPONENTS).sort();
export const DEFAULT_HARD = ['board', 'cpu', 'manufacturer', 'model', 'os', 'serial', 'sysdisk', 'tpm_mfr'];
export const DEFAULT_SOFT = ['bios', 'disk', 'gpu', 'net', 'os_build', 'ram', 'screen', 'tpm_fw', 'usb'];
// everything else (lan, machine_id, remote, secure_boot, virt) is SIGNAL
export function fingerprint(w) {
  const components = {}, projections = {};
  for (const n of COMPONENT_NAMES) {
    const p = COMPONENTS[n](w);
    projections[n] = p;
    components[n] = p === null ? null : hex(sha256(M('ob.dk.fp.v1', { c: n, v: p })));
  }
  const agg = (tag, names) => hex(sha256(M('ob.dk.fp.v1', { c: tag, v: [...names].sort().map((n) => [n, components[n]]) })));
  return { projections, components, fp_all: agg('_all', COMPONENT_NAMES), fp_hard: agg('_hard', DEFAULT_HARD) };
}

// drift classification (INVENTORY.md 7)
export function classifyDrift(oldC, newC, policy) {
  const hard = policy.hard ?? DEFAULT_HARD, soft = policy.soft ?? DEFAULT_SOFT;
  const r = { hard: [], soft: [], signal: [] };
  for (const n of [...new Set([...Object.keys(oldC), ...Object.keys(newC)])].sort()) {
    const o = nn(oldC[n]), w = nn(newC[n]);
    if (o === w) continue;
    if (hard.includes(n)) {
      if (o !== null && w !== null) r.hard.push(n);
      else if (o !== null && w === null) (policy.hard_missing === 'soft' ? r.soft : r.hard).push(n);
      else r.soft.push(n); // appeared
    } else if (soft.includes(n)) r.soft.push(n);
    else r.signal.push(n);
  }
  let verdict = 'none', reason = null;
  if (r.hard.length) { verdict = (policy.hard_action ?? 'quarantine') === 'quarantine' ? 'quarantine' : 'flag'; reason = 'hard_drift'; }
  else if (r.soft.length) {
    const burst = policy.soft_burst ?? 3;
    if (burst > 0 && (policy.prior_soft_24h ?? 0) + r.soft.length > burst) { verdict = 'quarantine'; reason = 'soft_burst'; }
    else { verdict = 'flag'; reason = 'soft_drift'; }
  } else if (r.signal.length) { verdict = 'note'; reason = 'signal'; }
  return { ...r, verdict, reason };
}

// ------------------------------------------------------------------------------------------------ registry number (same as DeviceRegistry::fingerprint / idOf / regNumberOf)
const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
export function regNumber(kDevice, deviceId) {
  const n = BigInt('0x' + hex(hmac(kDevice, utf8('regno|' + deviceId))).slice(0, 10));
  const sym = [];
  for (let i = 7; i >= 0; i--) sym.push(Number((n >> BigInt(5 * i)) & 31n));
  const check = B32[sym.reduce((s, v, i) => s + v * (i + 1), 0) % 32];
  const body = sym.map((v) => B32[v]).join('');
  return `OB-${body.slice(0, 4)}-${body.slice(4)}-${check}`;
}
export function regNumberValid(s) {
  const m = /^OB-([0-9A-HJKMNP-TV-Z]{4})-([0-9A-HJKMNP-TV-Z]{4})-([0-9A-HJKMNP-TV-Z])$/.exec(s);
  if (!m) return false;
  const sym = [...(m[1] + m[2])].map((c) => B32.indexOf(c));
  return B32[sym.reduce((s, v, i) => s + v * (i + 1), 0) % 32] === m[3];
}
export const deviceIdOf = (kDevice, ekHash) => hex(hmac(kDevice, utf8('reg1|desktop|' + ekHash))).slice(0, 32);

// ------------------------------------------------------------------------------------------------ misc rules
export function versionCmp(a, b) {
  const p = (v) => { const m = /^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$/.exec(v); if (!m) throw new Error('bad_version'); return m.slice(1).map(Number); };
  const [x, y] = [p(a), p(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}
// PROTOCOL.md 4.2 (version policy, panel "Versions"): the policy of a platform key and the verdict for one app version. The most specific row wins
// (os + arch + channel + distro, then the same key with distro "*"); no row = unsupported (default strictest). force_update = the latest version is the
// minimum. Verdict order: unsupported, bad_version, blocked, outdated, update_available, ok.
export function versionPolicy(policies, app) {
  const pick = (d) => policies.find((p) => p.os === app.os && p.arch === app.arch && p.channel === app.channel && p.distro === d);
  const pol = (app.os === 'linux' && app.distro ? pick(app.distro) : undefined) ?? pick('*');
  if (!pol) return { verdict: 'unsupported', error: 'os_unsupported', policy: null, min_version: null };
  const eff = pol.force_update && versionCmp(pol.latest, pol.min_version) > 0 ? pol.latest : pol.min_version;
  const key = [pol.os, pol.arch, pol.channel, pol.distro].join('/');
  let c;
  try { c = versionCmp(app.version, eff); } catch (e) { return { verdict: 'bad_version', error: 'bad_request', policy: key, min_version: eff }; }
  if (pol.blocked_versions.includes(app.version)) return { verdict: 'blocked', error: 'app_version_blocked', policy: key, min_version: eff };
  if (c < 0) return { verdict: 'outdated', error: 'app_outdated', policy: key, min_version: eff };
  if (versionCmp(app.version, pol.recommended_version) < 0) return { verdict: 'update_available', error: null, policy: key, min_version: eff };
  return { verdict: 'ok', error: null, policy: key, min_version: eff };
}
export function originAllowed(origin, allow) { return typeof origin === 'string' && allow.includes(origin); }
export function hostAllowed(host, port) { return host === `127.0.0.1:${port}` || host === `localhost:${port}` || host === `[::1]:${port}`; }
export const skewOk = (ts, now, skewS) => Math.abs(ts - now) <= skewS * 1000;

// ================================================================================================ VECTORS
const files = {};
const meta = (name, about) => ({ spec: 'ob-desktop-protocol', version: 1, file: name, about, generator: 'spec/tools/gen_vectors.mjs' });

// ---- keys
const EK = rsaTestKey('ob-dk-test-key|ek|1');
const AK = rsaTestKey('ob-dk-test-key|ak|1');
const DSK = rsaTestKey('ob-dk-test-key|dsk|1');
const ekTpmt = tpmtRsa({ attrs: ATTR.ek, policy: EK_POLICY, sym: 'aes128cfb', scheme: 'null', nBuf: EK.nBuf });
const akTpmt = tpmtRsa({ attrs: ATTR.ak, sym: 'null', scheme: 'rsassa', nBuf: AK.nBuf });
const dskTpmt = tpmtRsa({ attrs: ATTR.dsk, sym: 'null', scheme: 'rsassa', nBuf: DSK.nBuf });
const akName = tpmName(akTpmt), dskName = tpmName(dskTpmt);
const edSeed = label32('ob-dk-test-key|server-config-ed25519|1');
const edPriv = crypto.createPrivateKey({ key: cat(Buffer.from('302e020100300506032b657004220420', 'hex'), edSeed), format: 'der', type: 'pkcs8' });
const edPub = crypto.createPublicKey(edPriv).export({ type: 'spki', format: 'der' }).subarray(12);
const K_DEVICE = label32('ob-dk-test-key|k_device|1');
const keyOut = (k, tpmt, name, role) => ({ role, label: k.label, spki_der_b64u: b64u(k.spki), key_hash: hex(sha256(k.spki)), tpmt_public_b64u: b64u(tpmt),
  tpm_name_hex: name ? hex(name) : null, n_hex: hex(k.nBuf), e: 65537, private_jwk_TEST_ONLY: k.jwk });
files['keys.json'] = { ...meta('keys.json', 'Deterministic TEST keys (derived from public labels). NEVER trust them in production.'),
  tpma: { ek: '0x' + ATTR.ek.toString(16).padStart(8, '0'), ak: '0x' + ATTR.ak.toString(16).padStart(8, '0'), dsk: '0x' + ATTR.dsk.toString(16).padStart(8, '0') },
  attr_rules: Object.fromEntries(Object.entries(ATTR_RULES).map(([k, v]) => [k, { required: '0x' + v.required.toString(16).padStart(8, '0'), forbidden: '0x' + v.forbidden.toString(16).padStart(8, '0') }])),
  ek_policy_hex: hex(EK_POLICY),
  ek: keyOut(EK, ekTpmt, tpmName(ekTpmt), 'TPM endorsement key, RSA-2048, TCG EK profile template L-1'),
  ak: keyOut(AK, akTpmt, akName, 'attestation key, RSA-2048 restricted signing, RSASSA-SHA256'),
  dsk: keyOut(DSK, dskTpmt, dskName, 'device signing key, RSA-2048 non-restricted signing, certified by AK'),
  server_ed25519: { role: 'server document signing key (config/revoke/offer), Ed25519', kid: 'dk-srv-test-1', seed_hex_TEST_ONLY: hex(edSeed), public_raw_b64u: b64u(edPub) },
  k_device_hex_TEST_ONLY: hex(K_DEVICE),
  k_device_note: 'Stands for the server key Encrypter::hmac(..., "device") uses (purpose key). The real one never leaves the server.',
};

// ---- canonical JSON
const CJ = [
  ['sort_keys', '{"b":1,"a":2}', '{"a":2,"b":1}'],
  ['nested_sort_and_whitespace', ' { "z" : [ 3 , 1 , { "y" : null , "x" : true } ] , "a" : { "c" : false , "b" : "s" } } ', '{"a":{"b":"s","c":false},"z":[3,1,{"x":true,"y":null}]}'],
  ['list_order_kept', '{"v":[3,2,1,"b","a"]}', '{"v":[3,2,1,"b","a"]}'],
  ['empty_list_ok', '{"a":[]}', '{"a":[]}'],
  ['negative_and_bounds', '{"a":-9007199254740991,"b":9007199254740991,"c":0}', '{"a":-9007199254740991,"b":9007199254740991,"c":0}'],
  ['unicode_raw_utf8', '{"t":"O\\u2018zbekiston \\u00e9 \\ud83d\\ude00 Ўзбекистон"}', '{"t":"O‘zbekiston é \u{1F600} Ўзбекистон"}'],
  ['slash_not_escaped', '{"u":"https:\\/\\/openbudget.uz/app"}', '{"u":"https://openbudget.uz/app"}'],
  ['quote_and_backslash_escaped', '{"q":"a\\"b\\\\c"}', '{"q":"a\\"b\\\\c"}'],
  ['tilde_ok', '{"s":"~"}', '{"s":"~"}'],
  ['c1_control_allowed_raw', '{"s":"a\u0085b"}', '{"s":"ab"}'],
  ['key_order_is_bytewise', '{"b_1":1,"b":2,"a9":3,"a_":4,"aa":5}', '{"a9":3,"a_":4,"aa":5,"b":2,"b_1":1}'],
  ['deep_ok_16', '{"a":' + '['.repeat(15) + '1' + ']'.repeat(15) + '}', '{"a":' + '['.repeat(15) + '1' + ']'.repeat(15) + '}'],
  ['top_level_list', '[{"b":1,"a":0},null]', '[{"a":0,"b":1},null]'],
  ['err_float', '{"a":1.5}', { error: 'float' }],
  ['err_float_integral', '{"a":1.0}', { error: 'float' }],
  ['err_exponent', '{"a":1e3}', { error: 'float' }],
  ['err_neg_zero', '{"a":-0}', { error: 'neg_zero' }],
  ['err_int_range', '{"a":9007199254740992}', { error: 'int_range' }],
  ['err_empty_object', '{"a":{}}', { error: 'empty_object' }],
  ['err_dup_key', '{"a":1,"a":2}', { error: 'dup_key' }],
  ['err_key_uppercase', '{"A":1}', { error: 'bad_key' }],
  ['err_key_numeric', '{"1":1}', { error: 'bad_key' }],
  ['err_control_char', '{"a":"x\\ny"}', { error: 'bad_char' }],
  ['err_line_separator', '{"a":"x\\u2028y"}', { error: 'bad_char' }],
  ['err_del', '{"a":"\\u007f"}', { error: 'bad_char' }],
  ['err_lone_surrogate', '{"a":"\\ud800"}', { error: 'bad_unicode' }],
  ['err_too_deep_17', '{"a":' + '['.repeat(16) + '1' + ']'.repeat(16) + '}', { error: 'too_deep' }],
  ['err_trailing_comma', '{"a":1,}', { error: 'syntax' }],
];
files['canonical.json'] = { ...meta('canonical.json', 'OB-CJ1 canonical JSON. input = JSON text; expect = canonical UTF-8 text or {error}. Implementations: parse strictly, validate, encode.'),
  cases: CJ.map(([name, input, expect]) => {
    let got;
    try { got = canon(parseStrict(input)); } catch (e) { if (!(e instanceof CanonError)) throw e; got = { error: e.code }; }
    assert(JSON.stringify(got) === JSON.stringify(expect), 'canonical ' + name + ' got ' + JSON.stringify(got));
    return typeof expect === 'string' ? { name, input, expect, expect_sha256: hex(sha256(utf8(expect))) } : { name, input, expect };
  }) };

// ---- inventories and fingerprints
const TS = 1795651200000; // 2026-11-26T00:00:00Z
const RAW = {};
RAW.win11_intel_ifx = {
  collected_at: TS,
  platform: { os: 'windows', os_name: 'Windows 11 Pro', os_version: '10.0.26100', os_build: '26100.2314', arch: 'x64', kernel: '10.0.26100.2314' },
  tpm: { present: true, spec: '2.0', manufacturer: 'IFX', vendor_string: 'SLB9672', fw_version: '16.13', kind: 'discrete' },
  firmware: { vendor: 'American Megatrends International, LLC.', version: '1805', date: '2025-03-14', uefi: true, secure_boot: true, smbios_uuid: '4C4C4544-0042-3510-8053-B4C04F4E3132' },
  system: { manufacturer: 'ASUS', product: 'System Product Name', family: 'To be filled by O.E.M.', serial: 'System Serial Number', chassis: 'desktop' },
  board: { vendor: 'ASUSTeK COMPUTER INC.', product: 'PRIME B760M-A WIFI', version: 'Rev 1.xx', serial: '230912345600123' },
  cpu: [{ vendor: 'GenuineIntel', model: '13th Gen Intel(R) Core(TM) i5-13400F', family: 6, model_id: 191, stepping: 2, cores: 10, threads: 16, id: 'BFEBFBFF000B06F2' }],
  gpu: [{ vendor_id: '10DE', device_id: '2782', subsys_id: '88E21043', name: 'NVIDIA GeForce RTX 4070 Ti', vram_mb: 12282, serial: '0x1650ab12' }],
  ram: { total_mb: 32768, modules: [
    { slot: 'DIMM_A2', manufacturer: 'Kingston', part: 'KF556C40-16      ', size_mb: 16384, speed_mts: 5600, serial: '2A3F0C11' },
    { slot: 'DIMM_B2', manufacturer: 'Kingston', part: 'KF556C40-16', size_mb: 16384, speed_mts: 5600, serial: '2A3F0C12' }] },
  storage: [
    { system: true, type: 'nvme', bus: 'NVMe', model: 'Samsung SSD 980 PRO 1TB', size_gb: 932, serial: 'S5GXNX0T123456A', wwn: '0x002538b131a2b3c4' },
    { system: false, type: 'hdd', bus: 'SATA', model: 'ST2000DM008-2FR102', size_gb: 1863, serial: 'ZFL1ABCD', wwn: null },
    { system: false, type: 'usb', bus: 'USB', model: 'SanDisk Ultra', size_gb: 29, serial: '4C530001230512109443' }],
  network: {
    adapters: [
      { kind: 'ethernet', virtual: false, up: true, mac: '04-7C-16-AA-BB-01', perm_mac: '04-7C-16-AA-BB-01' },
      { kind: 'wifi', virtual: false, up: false, mac: 'f4:26:79:12:34:56', perm_mac: 'F4:26:79:12:34:56' },
      { kind: 'virtual', virtual: true, up: true, mac: '00:15:5d:01:02:03', perm_mac: null }],
    lan: [{ ip: '192.168.1.23', prefix: 24 }, { ip: 'fd12:3456:789a:1:a1b2:c3d4:e5f6:1', prefix: 64 }] },
  displays: [{ manufacturer: 'DEL', product_code: 'A1B2', size_cm: [60, 34], resolution: '2560x1440', internal: false, serial: '7N3K2F3' }],
  peripherals: [
    { bus: 'usb', class: '03', vid: '046D', pid: 'C52B', serial: null },
    { bus: 'usb', class: '03', vid: '1532', pid: '0084', serial: '' }],
  virt: { hypervisor_bit: false, hypervisor_vendor: null, vm_vendor_class: 'oem', container: false, wsl: false, remote_session: false, emulation: 'none' },
  ids: { machine_guid: '{9b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0}', machine_id: null },
};
RAW.win10_amd_ftpm_junk = {
  collected_at: TS + 1000,
  platform: { os: 'windows', os_name: 'Windows 10 Pro', os_version: '10.0.19045', os_build: '19045.6216', arch: 'x64', kernel: '10.0.19045.6216' },
  tpm: { present: true, spec: '2.0', manufacturer: 'AMD\u0000', vendor_string: 'AMD     ', fw_version: '3.87', kind: 'firmware' },
  firmware: { vendor: 'Insyde Corp.', version: 'F.21', date: '2023-08-01', uefi: true, secure_boot: false, smbios_uuid: '03000200-0400-0500-0006-000700080009' },
  system: { manufacturer: 'HP', product: 'HP Laptop 15s-eq2xxx', family: '103C_5335KV HP Laptop', serial: 'CND1234XYZ', chassis: 'laptop' },
  board: { vendor: 'HP', product: '88D0', version: '  44.38  ', serial: 'Default string' },
  cpu: [{ vendor: 'AuthenticAMD', model: 'AMD Ryzen 5 5500U with Radeon Graphics          ', family: 23, model_id: 104, stepping: 1, cores: 6, threads: 12, id: '178BFBFF00860F81' }],
  gpu: [{ vendor_id: '1002', device_id: '164C', subsys_id: '88D0103C', name: 'AMD Radeon(TM) Graphics', vram_mb: 512, serial: null }],
  ram: { total_mb: 16384, modules: [{ slot: 'Bottom-Slot 1(left)', manufacturer: 'Samsung', part: 'M471A1K43DB1-CWE', size_mb: 8192, speed_mts: 3200, serial: '00000000' },
    { slot: 'Bottom-Slot 2(right)', manufacturer: 'Unknown', part: 'Not Specified', size_mb: 8192, speed_mts: 3200, serial: 'To Be Filled By O.E.M.' }] },
  storage: [{ system: true, type: 'nvme', bus: 'NVMe', model: 'KBG40ZNS512G NVMe KIOXIA 512GB', size_gb: 477, serial: '  Y0MS1234ABCD_00000001.  ', wwn: 'FFFFFFFFFFFFFFFF' }],
  network: { adapters: [{ kind: 'wifi', virtual: false, up: true, mac: 'a8:6d:aa:00:11:22', perm_mac: 'A8-6D-AA-00-11-22' },
    { kind: 'bluetooth', virtual: false, up: false, mac: '00:00:00:00:00:00', perm_mac: '00:00:00:00:00:00' }], lan: [{ ip: '10.12.0.7', prefix: 16 }] },
  displays: [{ manufacturer: 'BOE', product_code: '0A1C', size_cm: [34, 19], resolution: '1920x1080', internal: true, serial: '0' }],
  peripherals: [],
  virt: { hypervisor_bit: true, hypervisor_vendor: 'Microsoft Hv', vm_vendor_class: 'oem', container: false, wsl: true, remote_session: false, emulation: 'none' },
  ids: { machine_guid: '00000000-0000-0000-0000-000000000000', machine_id: null },
};
RAW.ubuntu2404_nuvoton_noroot = {
  collected_at: TS + 2000,
  platform: { os: 'linux', os_name: 'Ubuntu 24.04.3 LTS', os_version: '24.04', os_build: '6.8.0-88-generic', arch: 'x64', kernel: '6.8.0-88-generic', distro_id: 'ubuntu', distro_version: '24.04' },
  tpm: { present: true, spec: '2.0', manufacturer: 'NTC', vendor_string: 'NPCT75x', fw_version: '7.2', kind: 'discrete' },
  firmware: { vendor: 'Dell Inc.', version: '1.24.0', date: '2025-06-02', uefi: true, secure_boot: true, smbios_uuid: '4c4c4544-0057-3610-8031-c7c04f383533' },
  system: { manufacturer: 'Dell Inc.', product: 'OptiPlex 7010', family: 'OptiPlex', serial: '7W61853', chassis: 'desktop' },
  board: { vendor: 'Dell Inc.', product: '0WG5TJ', version: 'A00', serial: '/7W61853/CNCMK0034A01DA/' },
  cpu: [{ vendor: 'GenuineIntel', model: '13th Gen Intel(R) Core(TM) i7-13700', family: 6, model_id: 183, stepping: 1, cores: 16, threads: 24, id: null }],
  gpu: [{ vendor_id: '8086', device_id: 'a780', subsys_id: null, name: 'Intel Corporation Raptor Lake-S GT1 [UHD Graphics 770]', vram_mb: null, serial: null }],
  ram: { total_mb: 31808 },
  storage: [{ system: true, type: 'nvme', bus: 'nvme', model: 'PC801 NVMe SK hynix 512GB', size_gb: 476, serial: 'SSB2N12345670B3N', wwn: 'eui.ace42e0035a1b2c3' }],
  network: { adapters: [{ kind: 'ethernet', virtual: false, up: true, mac: 'b0:4f:13:01:02:03', perm_mac: 'b0:4f:13:01:02:03' }, { kind: 'virtual', virtual: true, up: true, mac: '02:42:ac:11:00:01', perm_mac: null }],
    lan: [{ ip: '172.16.5.40', prefix: 22 }] },
  displays: [{ manufacturer: 'DEL', product_code: '4126', size_cm: [53, 30], resolution: '1920x1080', internal: false, serial: 'CN0ABC12' }],
  peripherals: [{ bus: 'usb', class: '03', vid: '413c', pid: '2113', serial: null }],
  virt: { hypervisor_bit: false, hypervisor_vendor: null, vm_vendor_class: 'oem', container: false, wsl: false, remote_session: false, emulation: 'none' },
  ids: { machine_guid: null, machine_id: '5f2b9d0c8e7a41c3b6d2e1f0a9b8c7d6' },
};
const clone = (o) => JSON.parse(JSON.stringify(o));
RAW.win11_intel_ifx_ram_gpu_upgrade = (() => { const r = clone(RAW.win11_intel_ifx); r.collected_at = TS + 86400000; r.ram.total_mb = 65536;
  r.ram.modules.push({ slot: 'DIMM_A1', manufacturer: 'Kingston', part: 'KF556C40-16', size_mb: 16384, speed_mts: 5600, serial: '2A3F0C13' }, { slot: 'DIMM_B1', manufacturer: 'Kingston', part: 'KF556C40-16', size_mb: 16384, speed_mts: 5600, serial: '2A3F0C14' });
  r.gpu = [{ vendor_id: '10DE', device_id: '2C02', subsys_id: '89011043', name: 'NVIDIA GeForce RTX 5080', vram_mb: 16303, serial: '0x1650cd34' }]; return r; })();
RAW.win11_intel_ifx_board_swap = (() => { const r = clone(RAW.win11_intel_ifx); r.collected_at = TS + 2 * 86400000;
  r.board = { vendor: 'Micro-Star International Co., Ltd.', product: 'PRO B760M-P DDR4 (MS-7D99)', version: '1.0', serial: '07D9911_N91E123456' };
  r.firmware.smbios_uuid = '00000000-0000-0000-0000-D8BBC1A2B3C4'; return r; })();
RAW.win11_intel_ifx_disk_gone = (() => { const r = clone(RAW.win11_intel_ifx); r.collected_at = TS + 3 * 86400000; r.storage = r.storage.filter((s) => !s.system); return r; })();
RAW.kali_vm_qemu = {
  collected_at: TS + 3000,
  platform: { os: 'linux', os_name: 'Kali GNU/Linux Rolling', os_version: '2025.4', os_build: '6.16.8+kali-amd64', arch: 'x64', kernel: '6.16.8+kali-amd64', distro_id: 'kali', distro_version: '2025.4' },
  tpm: { present: true, spec: '2.0', manufacturer: 'IBM', vendor_string: 'SW   TPM', fw_version: '8217.4131', kind: 'virtual' },
  firmware: { vendor: 'EFI Development Kit II / OVMF', version: '0.0.0', date: '2015-02-06', uefi: true, secure_boot: false, smbios_uuid: 'b1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f' },
  system: { manufacturer: 'QEMU', product: 'Standard PC (Q35 + ICH9, 2009)', family: null, serial: null, chassis: 'other' },
  board: { vendor: null, product: null, version: null, serial: null },
  cpu: [{ vendor: 'GenuineIntel', model: 'QEMU Virtual CPU version 2.5+', family: 15, model_id: 107, stepping: 1, cores: 4, threads: 4, id: null }],
  gpu: [{ vendor_id: '1234', device_id: '1111', subsys_id: null, name: 'Bochs/QEMU VGA', vram_mb: 16, serial: null }],
  ram: { total_mb: 8192 },
  storage: [{ system: true, type: 'virtual', bus: 'virtio', model: 'QEMU HARDDISK', size_gb: 80, serial: 'QM00001', wwn: null }],
  network: { adapters: [{ kind: 'ethernet', virtual: false, up: true, mac: '52:54:00:12:34:56', perm_mac: '52:54:00:12:34:56' }], lan: [{ ip: '10.0.2.15', prefix: 24 }] },
  displays: [],
  peripherals: [{ bus: 'usb', class: '03', vid: '0627', pid: '0001', serial: '28754-0000:00:04.0-1' }],
  virt: { hypervisor_bit: true, hypervisor_vendor: 'KVMKVMKVM', vm_vendor_class: 'vm', container: false, wsl: false, remote_session: false, emulation: 'none' },
  ids: { machine_guid: null, machine_id: '0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f' },
};
const FP = {};
for (const [name, raw] of Object.entries(RAW)) { const wire = toWire(raw); canon(wire); FP[name] = { raw, wire, ...fingerprint(wire) }; }
assert(FP.win11_intel_ifx.fp_hard !== FP.win11_intel_ifx_board_swap.fp_hard, 'board swap changes hard fp');
assert(FP.win11_intel_ifx.fp_hard === FP.win11_intel_ifx_ram_gpu_upgrade.fp_hard, 'upgrade keeps hard fp');

const NORM_CASES = [
  ['serial', 'system.serial', '  abc-123 x  '], ['serial', 'system.serial', 'To Be Filled By O.E.M.'], ['serial', 'system.serial', 'Default string'],
  ['serial', 'board.serial', '00000000'], ['serial', 'board.serial', '..--..'], ['serial', 'board.serial', 'AB'], ['serial', 'board.serial', 'A' + String.fromCharCode(0) + 'B' + String.fromCharCode(0xa0, 0xa0) + 'C'],
  ['serial', 'storage.serial', 'S5GXNX0T123456A'], ['serial', 'storage.serial', 's5gxnx0t123456a'], ['serial', 'storage.serial', 'серия-12'],
  ['uuid', 'firmware.smbios_uuid', '{4c4c4544-0042-3510-8053-b4c04f4e3132}'], ['uuid', 'firmware.smbios_uuid', '4C4C454400423510 8053B4C04F4E3132'],
  ['uuid', 'firmware.smbios_uuid', '03000200-0400-0500-0006-000700080009'], ['uuid', 'firmware.smbios_uuid', 'FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF'], ['uuid', 'firmware.smbios_uuid', 'not-a-uuid'],
  ['mac', 'network.adapters.mac', 'f4:26:79:12:34:56'], ['mac', 'network.adapters.mac', 'F4-26-79-12-34-56'], ['mac', 'network.adapters.mac', '00:00:00:00:00:00'], ['mac', 'network.adapters.mac', 'ff:ff:ff:ff:ff:ff'], ['mac', 'network.adapters.mac', '12:34'],
  ['hexid', 'ids.machine_id', '5f2b9d0c8e7a41c3b6d2e1f0a9b8c7d6'], ['hexid', 'ids.machine_id', '00000000000000000000000000000000'],
];
files['normalization.json'] = { ...meta('normalization.json', 'Field normalisers and client-side field hash H(path,type,raw) = hex(SHA-256("ob-dk-h1|" + path + "|" + N_type(raw))), null when N returns null.'),
  invalid_values: INVALID, bogus_uuids: BOGUS_UUIDS,
  space_class: 'U+0000..U+0020, U+007F..U+00A0, U+1680, U+2000..U+200A, U+2028, U+2029, U+202F, U+205F, U+3000, U+FEFF',
  text_cases: ['  Dell   Inc.  ', 'ASUSTeK' + String.fromCharCode(9) + 'COMPUTER' + String.fromCharCode(0xa0) + 'INC.', 'To be filled by O.E.M.', 'n/a', 'ÄÖü lower', String.fromCharCode(0, 0)].map((raw) => ({ raw, display: nText(raw) === null ? null : nDisp(raw), text: nText(raw) })),
  hash_cases: NORM_CASES.map(([type, p, raw]) => ({ type, path: p, raw, normalized: NORM[type](raw), hash: fieldHash(p, type, raw) })),
};
files['fingerprint.json'] = { ...meta('fingerprint.json', 'raw -> wire (dk-inv-1) -> component projections -> component digests -> fp_all / fp_hard (default hard list). cd = hex(SHA-256(M("ob.dk.fp.v1", {"c":name,"v":projection}))).'),
  component_names: COMPONENT_NAMES, default_hard: DEFAULT_HARD, default_soft: DEFAULT_SOFT,
  default_signal: COMPONENT_NAMES.filter((n) => !DEFAULT_HARD.includes(n) && !DEFAULT_SOFT.includes(n)),
  cases: Object.entries(FP).map(([name, f]) => ({ name, raw: f.raw, wire: f.wire, wire_canonical_sha256: hex(sha256(utf8(canon(f.wire)))), projections: f.projections, components: f.components, fp_all: f.fp_all, fp_hard: f.fp_hard })) };

// ---- drift
const C = (n) => FP[n].components;
const DRIFT = [
  ['identical', 'win11_intel_ifx', 'win11_intel_ifx', {}],
  ['ram_and_gpu_upgrade_is_soft', 'win11_intel_ifx', 'win11_intel_ifx_ram_gpu_upgrade', {}],
  ['ram_and_gpu_upgrade_soft_burst', 'win11_intel_ifx', 'win11_intel_ifx_ram_gpu_upgrade', { prior_soft_24h: 2 }],
  ['board_swap_is_hard', 'win11_intel_ifx', 'win11_intel_ifx_board_swap', {}],
  ['board_swap_flag_only_policy', 'win11_intel_ifx', 'win11_intel_ifx_board_swap', { hard_action: 'flag' }],
  ['system_disk_disappeared_strict', 'win11_intel_ifx', 'win11_intel_ifx_disk_gone', {}],
  ['system_disk_disappeared_lenient', 'win11_intel_ifx', 'win11_intel_ifx_disk_gone', { hard_missing: 'soft' }],
  ['custom_policy_ram_hard', 'win11_intel_ifx', 'win11_intel_ifx_ram_gpu_upgrade', { hard: [...DEFAULT_HARD, 'ram'], soft: DEFAULT_SOFT.filter((n) => n !== 'ram') }],
  ['other_machine_everything', 'win11_intel_ifx', 'ubuntu2404_nuvoton_noroot', {}],
];
files['drift.json'] = { ...meta('drift.json', 'Drift classification of component digests. policy defaults: hard=default_hard, soft=default_soft, hard_missing="hard", hard_action="quarantine", soft_burst=3, prior_soft_24h=0.'),
  cases: DRIFT.map(([name, a, b, policy]) => ({ name, old: a, new: b, old_components: C(a), new_components: C(b), policy, expect: classifyDrift(C(a), C(b), policy) })) };

// ---- registry number
const REG = [['test_ek_spki', hex(sha256(EK.spki))], ...[1, 2, 3, 4, 5].map((i) => [`synthetic_${i}`, hex(sha256(utf8('ob-dk-test-ek-hash|' + i)))])];
files['reg_number.json'] = { ...meta('reg_number.json', 'ek_hash = hex(SHA-256(EK SPKI DER)); fingerprint = HMAC-SHA256(K_device, "reg1|desktop|"+ek_hash); device_id = fingerprint[0:32]; reg_number = OB-XXXX-XXXX-C (DeviceRegistry::regNumberOf).'),
  k_device_hex_TEST_ONLY: hex(K_DEVICE), alphabet: B32,
  cases: REG.map(([name, ekHash]) => { const fp = hex(hmac(K_DEVICE, utf8('reg1|desktop|' + ekHash))); const id = fp.slice(0, 32); const rn = regNumber(K_DEVICE, id); assert(regNumberValid(rn), 'reg valid'); return { name, ek_hash: ekHash, fingerprint: fp, device_id: id, reg_number: rn }; }),
  validity: ['OB-JZ2C-G0DF-9', 'OB-0000-0000-0', 'OB-JZ2C-G0DF-8', 'ob-jz2c-g0df-9', 'OB-JZ2C-G0DI-9', 'OB-JZ2CG0DF-9', 'OB-ZZZZ-ZZZZ-' + B32[(31 * 36) % 32]].map((s) => ({ reg_number: s, valid: regNumberValid(s) })) };

// ---- credential activation
const secret = label32('ob-dk-test|credential-secret|1');
const seed = label32('ob-dk-test|credential-seed|1');
const oaepSeed = label32('ob-dk-test|oaep-seed|1');
const mc = makeCredential(EK, akName, secret, seed, oaepSeed);
assert(activateCredential(EK, akName, mc.credentialBlob, mc.encryptedSecret).equals(secret), 'activate credential roundtrip');
const otherName = tpmName(dskTpmt);
let wrongNameFails = false;
try { activateCredential(EK, otherName, mc.credentialBlob, mc.encryptedSecret); } catch { wrongNameFails = true; }
assert(wrongNameFails, 'activation must fail for another key name');
files['credential.json'] = { ...meta('credential.json', 'Server-side TPM2_MakeCredential with fixed seed and OAEP seed (production: both random per registration). Output wire = TPM2B (2-byte size prefix included), base64url.'),
  inputs: { ek_tpmt_public_b64u: b64u(ekTpmt), ak_tpmt_public_b64u: b64u(akTpmt), ak_name_hex: hex(akName), secret_hex: hex(secret), seed_hex: hex(seed), oaep_seed_hex: hex(oaepSeed), oaep_label_hex: hex(utf8('IDENTITY\0')) },
  intermediate: { sym_key_hex: hex(mc.symKey), hmac_key_hex: hex(mc.hmacKey), enc_identity_hex: hex(mc.encIdentity), outer_hmac_hex: hex(mc.outerHmac),
    kdfa_example: { key_hex: hex(seed), label: 'STORAGE', context_u_hex: hex(akName), context_v_hex: '', bits: 128, out_hex: hex(mc.symKey) } },
  expect: { credential_blob_b64u: b64u(mc.credentialBlob), encrypted_secret_b64u: b64u(mc.encryptedSecret), credential_blob_hex: hex(mc.credentialBlob), encrypted_secret_hex: hex(mc.encryptedSecret) },
  negative: { activation_with_other_name_hex: hex(otherName), expect: 'integrity_failure' } };

// ---- signatures (app documents: RS256 by DSK; server documents: Ed25519)
const DEV_ID = deviceIdOf(K_DEVICE, hex(sha256(EK.spki)));
const NONCE_S = b64u(label32('ob-dk-test|server-nonce|1'));
const docs = {
  ws_hello: ['ob.dk.ws.hello.v1', { t: 'hello', proto: 1, device_id: DEV_ID, app: { version: '1.0.0', platform: 'windows', arch: 'x64', build: 'b20261126' }, cfg_seq: 7, n: NONCE_S, ts: TS + 5000, local_port: 53211 }],
  heartbeat: ['ob.dk.hb.v1', { t: 'hb', device_id: DEV_ID, seq: 42, n: b64u(label32('ob-dk-test|hb-n|41')), ts: TS + 635000, state: 'idle', fp_all: FP.win11_intel_ifx.fp_all }],
  http_request: ['ob.dk.req.v1', { d: DEV_ID, m: 'POST', p: '/api/desktop/v1/pair/finish', ts: TS + 7000, n: b64u(label32('ob-dk-test|req-n|1').subarray(0, 16)), b: hex(sha256(utf8('{"pair_code":"K7Q4M2XD"}'))) }],
  link: ['ob.dk.link.v1', { device_id: DEV_ID, ch: b64u(label32('ob-dk-test|link-challenge|1')), ts: TS + 6000 }],
  vote_intent: ['ob.dk.vote.v1', { typ: 'dk-vote-intent-1', offer_id: b64u(label32('ob-dk-test|offer|1').subarray(0, 16)), device_id: DEV_ID, initiative_id: '0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b', season_id: '0192f0e1-d2c3-7b4a-9f8e-7d6c5b4a3f2e', n: b64u(label32('ob-dk-test|offer-n|1')), ts: TS + 9000, approve: true, fp_all: FP.win11_intel_ifx.fp_all, app_version: '1.0.0' }],
};
const sigCases = Object.entries(docs).map(([name, [label, doc]]) => {
  const msg = M(label, doc), sig = signRs256(DSK, msg);
  assert(verifyRs256(DSK.nBuf, msg, sig), 'rs256 ' + name);
  return { name, alg: 'rs256', key: 'dsk', label, doc, canonical: canon(doc), message_hex: hex(msg), message_sha256: hex(sha256(msg)), sig_b64u: b64u(sig), frame: { ...doc, sig: b64u(sig) } };
});
const cfg = { typ: 'dk-config-1', kid: 'dk-srv-test-1', seq: 12, issued_at: TS, expires_at: TS + 86400000, scope: 'global',
  settings: { heartbeat_s: 15, presence_ttl_s: 35, offline_grace_s: 0, clock_skew_s: 30, min_version: '1.0.0', kill_switch: false, local_origins: ['https://openbudget.uz', 'https://www.openbudget.uz'], tls_pins: ['sha256/' + b64u(label32('ob-dk-test|pin|current')), 'sha256/' + b64u(label32('ob-dk-test|pin|backup'))],
    inventory: { peripherals: true, displays: true, lan: true }, vote_offer_ttl_s: 120 } };
const BASE_PINS = (n) => ['sha256/' + b64u(label32('ob-dk-test|base-pin|' + n + '|current')), 'sha256/' + b64u(label32('ob-dk-test|base-pin|' + n + '|backup'))];
const cfgBase = { ...cfg, seq: 13, issued_at: TS + 3600000, expires_at: TS + 3600000 + 86400000,
  settings: { ...cfg.settings, consent: { mode: 'site', version: '2026-11-27' },
    base: { url: 'https://openbudget.uz', pins: BASE_PINS('a'), next: { url: 'https://vote.openbudget.uz/ob', pins: BASE_PINS('b'), not_before: TS + 7 * 86400000 } } } };
const revoke = { typ: 'dk-revoke-1', kid: 'dk-srv-test-1', device_id: DEV_ID, reason: 'staff_revoked', issued_at: TS + 10000, n: NONCE_S };
const vi = docs.vote_intent[1];
const offer = { typ: 'dk-vote-offer-1', kid: 'dk-srv-test-1', offer_id: vi.offer_id, device_id: DEV_ID, initiative_id: vi.initiative_id, season_id: vi.season_id,
  title: "Mahalla bolalar maydonchasini ta'mirlash", intent_url: '/api/desktop/v1/vote/intent/' + b64u(label32('ob-dk-test|intent-token|1').subarray(0, 24)),
  n: vi.n, issued_at: TS + 8000, expires_at: TS + 128000 };
for (const [name, label, doc] of [['server_config', 'ob.dk.config.v1', cfg], ['server_config_base', 'ob.dk.config.v1', cfgBase], ['server_revoke', 'ob.dk.revoke.v1', revoke], ['server_vote_offer', 'ob.dk.offer.v1', offer]]) {
  const msg = M(label, doc), sig = crypto.sign(null, msg, edPriv);
  assert(crypto.verify(null, msg, crypto.createPublicKey(edPriv), sig), 'ed25519');
  sigCases.push({ name, alg: 'ed25519', key: 'server_ed25519', label, doc, canonical: canon(doc), message_hex: hex(msg), message_sha256: hex(sha256(msg)), sig_b64u: b64u(sig), frame: { ...doc, sig: b64u(sig) } });
}
const tampered = { ...sigCases[0].frame, cfg_seq: 8 };
files['signatures.json'] = { ...meta('signatures.json', 'Signed documents. message = label || 0x00 || canonical(doc without "sig"). rs256 = RSASSA-PKCS1-v1_5/SHA-256 (deterministic); ed25519 = RFC 8032 (deterministic).'),
  device_id: DEV_ID, cases: sigCases,
  negative: [{ name: 'tampered_field', alg: 'rs256', key: 'dsk', label: 'ob.dk.ws.hello.v1', frame: tampered, expect: 'bad_signature' },
    { name: 'wrong_label', alg: 'rs256', key: 'dsk', label: 'ob.dk.hb.v1', frame: sigCases[0].frame, expect: 'bad_signature' },
    { name: 'signed_by_ak_not_dsk', alg: 'rs256', key: 'dsk', label: 'ob.dk.ws.hello.v1', frame: { ...withoutSig(sigCases[0].frame), sig: b64u(signRs256(AK, M('ob.dk.ws.hello.v1', withoutSig(sigCases[0].frame)))) }, expect: 'bad_signature' }] };

// ---- config seq rule (CRYPTO.md 8.2, 2026-12-02): the server re-signs GET /config with a new issued_at/expires_at and the SAME seq
// while the settings are unchanged. Decision against the held config (server_config_base, seq 13): lower seq = stale_seq;
// same seq + same canonical settings + newer issued_at = accept (only issued_at/expires_at refresh; byte-identical = accept);
// same seq + same settings + issued_at not newer = stale_seq; same seq + different settings = seq_conflict (reject + log event); higher seq = accept.
{
  const sign = (doc) => ({ ...doc, sig: b64u(crypto.sign(null, M('ob.dk.config.v1', doc), edPriv)) });
  const held = cfgBase;
  const now = held.issued_at + 1000;
  const later = { ...held, issued_at: held.issued_at + 86400000, expires_at: held.expires_at + 86400000 };
  const cases = [
    ['identical bytes', held, 'accept', held.expires_at],
    ['re-signed: same seq, same settings, newer issued_at (E-CFG-1)', later, 'accept', later.expires_at],
    ['same seq, same settings, older issued_at', { ...held, issued_at: held.issued_at - 1000, expires_at: held.expires_at + 1000 }, 'stale_seq', null],
    ['same seq, different settings', { ...later, settings: { ...held.settings, heartbeat_s: 20 } }, 'seq_conflict', null],
    ['lower seq', cfg, 'stale_seq', null],
    ['higher seq, new settings', { ...later, seq: held.seq + 1, settings: { ...held.settings, heartbeat_s: 20 } }, 'accept', later.expires_at],
  ].map(([name, doc, expect, expires_at]) => ({ name, frame: sign(doc), expect, expires_at_after: expires_at }));
  files['config-seq.json'] = { ...meta('config-seq.json', 'CRYPTO.md 8.2 config seq rule (2026-12-02): decision on a signed config against the held one. held = signatures.json server_config_base (seq 13). expect: accept | stale_seq | seq_conflict (reject, journal event). expires_at_after = the held expires_at after the decision (accept only). now = verification time.'),
    label: 'ob.dk.config.v1', held: sign(held), now, cases };
}

// ---- TPM attestation (quote + certify)
const PCRS = Object.fromEntries([0, 1, 2, 3, 4, 5, 6, 7].map((i) => [i, hex(sha256(utf8('ob-dk-test|pcr|' + i)))]));
const pcrDigest = sha256(cat(...Object.keys(PCRS).map((k) => Buffer.from(PCRS[k], 'hex'))));
const regSession = b64u(label32('ob-dk-test|reg-session|1').subarray(0, 16));
const regNonce = b64u(label32('ob-dk-test|reg-nonce|1'));
const invDigest = hex(sha256(utf8(canon(FP.win11_intel_ifx.wire))));
const bindDoc = { reg_session: regSession, nonce: regNonce, inv: invDigest, dsk_name: hex(dskName), ak_name: hex(akName) };
const regExtra = sha256(M('ob.dk.reg.v1', bindDoc));
const certDoc = { reg_session: regSession, nonce: regNonce };
const certExtra = sha256(M('ob.dk.certify.v1', certDoc));
const signer = cat(u16(TPM.ALG_SHA256), sha256(utf8('ob-dk-test|qualified-signer')));
const clockArgs = { clock: 123456789n, resetCount: 5, restartCount: 0, safe: 1, fw: 0x0001000200030004n };
const quote = attestBytes({ type: TPM.ST_ATTEST_QUOTE, signerName: signer, extra: regExtra, ...clockArgs, attested: cat(pcrSelect([0, 1, 2, 3, 4, 5, 6, 7]), tpm2b(pcrDigest)) });
const quoteSig = signRs256(AK, quote);
const certify = attestBytes({ type: TPM.ST_ATTEST_CERTIFY, signerName: signer, extra: certExtra, ...clockArgs, attested: cat(tpm2b(dskName), tpm2b(cat(u16(TPM.ALG_SHA256), sha256(utf8('ob-dk-test|qualified-dsk'))))) });
const certifySig = signRs256(AK, certify);
const voteDoc = docs.vote_intent[1];
const voteExtra = sha256(M('ob.dk.vote.v1', voteDoc));
const voteQuote = attestBytes({ type: TPM.ST_ATTEST_QUOTE, signerName: signer, extra: voteExtra, ...clockArgs, clock: 123999999n, attested: cat(pcrSelect([0, 1, 2, 3, 4, 5, 6, 7]), tpm2b(pcrDigest)) });
const voteQuoteSig = signRs256(AK, voteQuote);
const badMagic = Buffer.from(quote); badMagic[0] = 0x00;
const req = [0, 1, 2, 3, 4, 5, 6, 7];
const QV = [
  ['reg_quote_ok', quote, quoteSig, regExtra, PCRS, 'ok'],
  ['vote_quote_ok', voteQuote, voteQuoteSig, voteExtra, PCRS, 'ok'],
  ['reg_quote_wrong_nonce', quote, quoteSig, sha256(M('ob.dk.reg.v1', { ...bindDoc, nonce: b64u(label32('other')) })), PCRS, 'nonce_mismatch'],
  ['reg_quote_pcr_tampered', quote, quoteSig, regExtra, { ...PCRS, 7: hex(sha256(utf8('evil'))) }, 'pcr_digest'],
  ['reg_quote_bad_magic_resigned', badMagic, signRs256(AK, badMagic), regExtra, PCRS, 'bad_magic'],
  ['reg_quote_signed_by_dsk', quote, signRs256(DSK, quote), regExtra, PCRS, 'bad_signature'],
  ['certify_presented_as_quote', certify, certifySig, certExtra, PCRS, 'bad_type'],
];
files['attestation.json'] = { ...meta('attestation.json', 'TPMS_ATTEST (TPM2_Quote / TPM2_Certify) signed by the test AK with RSASSA-SHA256. extraData = SHA-256(M(label, doc)). PCR bank SHA-256, PCRs 0-7; pcrDigest = SHA-256(PCR0||...||PCR7).'),
  ak_tpmt_public_b64u: b64u(akTpmt), dsk_tpmt_public_b64u: b64u(dskTpmt), dsk_name_hex: hex(dskName), required_pcrs: req, pcrs: PCRS,
  reg_binding_doc: bindDoc, reg_binding_label: 'ob.dk.reg.v1', reg_extra_hex: hex(regExtra), certify_doc: certDoc, certify_label: 'ob.dk.certify.v1', certify_extra_hex: hex(certExtra),
  vote_doc_ref: 'signatures.json#vote_intent', vote_extra_hex: hex(voteExtra),
  quotes: QV.map(([name, a, s, extra, pcrs, expect]) => {
    const got = verifyQuote({ attest: a, sig: s, akTpmt, expectedExtra: extra, pcrs, requiredPcrs: req });
    assert(got === expect, `quote ${name}: ${got}`);
    return { name, attest_b64u: b64u(a), sig_b64u: b64u(s), expected_extra_hex: hex(extra), pcrs, expect };
  }),
  certify: [
    ['certify_ok', certify, certifySig, certExtra, dskTpmt, 'ok'],
    ['certify_wrong_key_name', certify, certifySig, certExtra, akTpmt, 'name_mismatch'],
    ['certify_wrong_nonce', certify, certifySig, sha256(M('ob.dk.certify.v1', { ...certDoc, nonce: NONCE_S })), dskTpmt, 'nonce_mismatch'],
  ].map(([name, a, s, extra, subj, expect]) => {
    const got = verifyCertify({ attest: a, sig: s, akTpmt, expectedExtra: extra, dskTpmt: subj });
    assert(got === expect, `certify ${name}: ${got}`);
    return { name, attest_b64u: b64u(a), sig_b64u: b64u(s), expected_extra_hex: hex(extra), subject_tpmt_public_b64u: b64u(subj), expect };
  }),
  parsed_reg_quote: (() => { const a = parseAttest(quote); return { magic: '0x' + a.magic.toString(16), type: '0x' + a.type.toString(16), extra_hex: hex(a.extra), clock: a.clock.toString(), reset_count: a.resetCount, restart_count: a.restartCount, safe: a.safe, firmware_version: '0x' + a.fw.toString(16), pcr_selection: a.selections, pcr_digest_hex: hex(a.pcrDigest) }; })() };

// ---- misc rules
files['misc.json'] = { ...meta('misc.json', 'Small deterministic rules: version compare, version policy, clock skew, local origin/host checks.'),
  version_compare: [['1.0.0', '1.0.0'], ['1.0.0', '1.0.1'], ['1.10.0', '1.9.9'], ['2.0.0', '10.0.0'], ['1.2.3', '1.2.03'], ['1.2', '1.2.0']].map(([a, b]) => { let r; try { r = versionCmp(a, b); } catch (e) { r = 'bad_version'; } return { a, b, expect: r }; }),
  clock_skew: [[TS, TS + 30000, 30], [TS, TS + 30001, 30], [TS + 29999, TS, 30], [TS, TS - 31000, 30]].map(([ts, now, s]) => ({ ts, now, skew_s: s, ok: skewOk(ts, now, s) })),
  local_origin: (() => { const allow = ['https://openbudget.uz', 'https://www.openbudget.uz']; return ['https://openbudget.uz', 'https://www.openbudget.uz', 'https://openbudget.uz/', 'http://openbudget.uz', 'https://OPENBUDGET.UZ', 'https://openbudget.uz.evil.com', 'null', null].map((o) => ({ origin: o, allow, ok: originAllowed(o, allow) })); })(),
  version_policy: (() => {
    const P = [
      { os: 'windows', arch: 'x64', channel: 'stable', distro: '*', min_version: '1.2.0', recommended_version: '1.3.0', latest: '1.3.1', force_update: false, blocked_versions: ['1.2.5'] },
      { os: 'linux', arch: 'x64', channel: 'stable', distro: '*', min_version: '1.1.0', recommended_version: '1.1.0', latest: '1.4.0', force_update: true, blocked_versions: [] },
      { os: 'linux', arch: 'x64', channel: 'stable', distro: 'kali', min_version: '1.0.0', recommended_version: '1.0.0', latest: '1.0.0', force_update: false, blocked_versions: [] },
    ];
    return [
      ['windows', 'x64', 'stable', null, '1.3.1'], ['windows', 'x64', 'stable', null, '1.2.9'], ['windows', 'x64', 'stable', null, '1.1.9'],
      ['windows', 'x64', 'stable', null, '1.2.5'], ['windows', 'arm64', 'stable', null, '9.9.9'], ['windows', 'x64', 'pilot', null, '1.3.1'],
      ['linux', 'x64', 'stable', 'ubuntu', '1.3.9'], ['linux', 'x64', 'stable', 'ubuntu', '1.4.0'], ['linux', 'x64', 'stable', 'kali', '1.0.0'],
      ['macos', 'arm64', 'stable', null, '1.0.0'], ['windows', 'x64', 'stable', null, '1.02.0'],
    ].map(([os, arch, channel, distro, version]) => ({ policies: P, app: { os, arch, channel, distro, version }, expect: versionPolicy(P, { os, arch, channel, distro, version }) }));
  })(),
  local_host: ['127.0.0.1:47831', 'localhost:47831', '[::1]:47831', '127.0.0.1:47832', 'evil.com:47831', '127.0.0.1', '0.0.0.0:47831'].map((h) => ({ host: h, port: 47831, ok: hostAllowed(h, 47831) })) };

// ---- tamper signals, verdict, anomaly rules (TAMPER.md, 2026-11-27)
const tStd = (xs) => { const m = xs.reduce((a, x) => a + x, 0) / xs.length; return Math.sqrt(xs.reduce((a, x) => a + (x - m) * (x - m), 0) / xs.length); };
const SIG_KEY_DEV = hex(sha256(utf8('ob-dk-test|authenticode-leaf|dev')));
const SIG_KEY_PROD = hex(sha256(utf8('ob-dk-test|authenticode-leaf|prod-ev')));
const BIN_WIN = hex(sha256(utf8('ob-dk-test|bin|windows|1.0.1')));
const BIN_LIN = hex(sha256(utf8('ob-dk-test|bin|linux|1.0.1')));
const tamperDoc = (over = {}) => ({ v: 1, bin_sha256: BIN_WIN, code_sig: 'valid', signer: SIG_KEY_PROD, flags: [], ...over });
const tSigned = [
  ['heartbeat_with_tamper_clean', 'ob.dk.hb.v1', { ...docs.heartbeat[1], seq: 43, ts: TS + 650000, tamper: tamperDoc() }, 'ws-frames.json#/$defs/hb'],
  ['heartbeat_with_tamper_signals', 'ob.dk.hb.v1', { ...docs.heartbeat[1], seq: 44, ts: TS + 663000,
    tamper: tamperDoc({ code_sig: 'untrusted_root', signer: SIG_KEY_DEV, flags: ['debugger', 'remote_session'], mods: ['aswhook.dll', 'inject64.dll'] }) }, 'ws-frames.json#/$defs/hb'],
  ['heartbeat_linux_tamper', 'ob.dk.hb.v1', { ...docs.heartbeat[1], seq: 45, ts: TS + 676000, tamper: { v: 1, bin_sha256: BIN_LIN, code_sig: 'unsupported', flags: ['bin_location', 'preload'] } }, 'ws-frames.json#/$defs/hb'],
  ['vote_intent_with_tamper', 'ob.dk.vote.v1', { ...docs.vote_intent[1], app_version: '1.0.1', tamper: tamperDoc({ flags: ['injected_input'] }) }, 'vote-intent.json#/$defs/intent_doc'],
].map(([name, label, doc, schema]) => {
  const msg = M(label, doc), sig = signRs256(DSK, msg);
  assert(verifyRs256(DSK.nBuf, msg, sig), 'rs256 ' + name);
  return { name, alg: 'rs256', key: 'dsk', label, schema, doc, canonical: canon(doc), message_hex: hex(msg), message_sha256: hex(sha256(msg)), sig_b64u: b64u(sig), frame: { ...doc, sig: b64u(sig) } };
});
export const TAMPER_CLIENT = ['automation_tool', 'bin_location', 'browser_debug', 'debugger', 'hook', 'injected_input', 'integrity_fail', 'preload', 'remote_control', 'remote_session'];
export const TAMPER_SERVER = ['asn_burst', 'bin_unknown', 'code_sig', 'hb_rhythm', 'injected_module', 'ip_burst', 'ip_crowd', 'report_missing', 'unknown_flag', 'vote_rhythm', 'vote_speed'];
export const TAMPER_DEFAULT = Object.fromEntries([...TAMPER_CLIENT, ...TAMPER_SERVER].sort().map((s) => [s, s === 'debugger' || s === 'hook' ? 'quarantine' : 'block_vote']));
const T_SEV = { ignore: 0, flag: 1, block_vote: 2, quarantine: 3 };
export function tamperVerdict(report, ctx) {
  const S = new Set();
  if (report === null) S.add('report_missing');
  else {
    for (const f of report.flags) S.add(TAMPER_CLIENT.includes(f) ? f : 'unknown_flag');
    if (!ctx.release_bins.some((b) => b.os === ctx.os && b.version === ctx.version && b.sha256 === report.bin_sha256)) S.add('bin_unknown');
    const sigOk = ctx.os === 'windows'
      ? typeof report.signer === 'string' && ctx.signers.includes(report.signer) && (report.code_sig === 'valid' || (report.code_sig === 'untrusted_root' && ctx.dev_signing === 'allow'))
      : report.code_sig === 'unsupported' || report.code_sig === 'valid';
    if (!sigOk) S.add('code_sig');
    if ((report.mods ?? []).some((m) => !ctx.modules_allowed.includes(m))) S.add('injected_module');
  }
  for (const s of ctx.server_signals) S.add(s);
  const out = [...S].sort().map((s) => ({ signal: s, action: ctx.actions[s] ?? TAMPER_DEFAULT[s] ?? 'block_vote' })).filter((x) => x.action !== 'ignore');
  const top = out.reduce((a, x) => (T_SEV[x.action] > T_SEV[a] ? x.action : a), 'ignore');
  return { signals: out, action: out.length ? top : 'none' };
}
export function hbRhythm(arrivals, hbS, window, minJitterMs) {
  if (minJitterMs === 0 || arrivals.length < window + 1) return false;
  const a = arrivals.slice(-(window + 1)), d = a.slice(1).map((x, i) => x - a[i]);
  const mean = d.reduce((s, x) => s + x, 0) / d.length;
  return tStd(d) < minJitterMs || mean < 0.7 * hbS * 1000;
}
export function voteSpeed(confirmMs, history, minConfirmMs, rhythmMs) {
  const out = [];
  if (confirmMs < minConfirmMs) out.push('vote_speed');
  const xs = [...history.slice(-4), confirmMs];
  if (rhythmMs > 0 && xs.length >= 3 && tStd(xs) < rhythmMs) out.push('vote_rhythm');
  return out;
}
const T_CTX = { os: 'windows', version: '1.0.1', release_bins: [{ os: 'windows', version: '1.0.1', sha256: BIN_WIN }, { os: 'linux', version: '1.0.1', sha256: BIN_LIN }],
  signers: [SIG_KEY_PROD], dev_signing: 'reject', modules_allowed: [], server_signals: [], actions: {} };
const T_CASES = [
  ['clean_windows_release', tamperDoc(), {}],
  ['report_missing', null, {}],
  ['debugger_and_rdp', tamperDoc({ flags: ['debugger', 'remote_session'] }), {}],
  ['unknown_binary', tamperDoc({ bin_sha256: hex(sha256(utf8('patched'))) }), {}],
  ['binary_of_other_version', tamperDoc(), { version: '1.0.2' }],
  ['dev_signed_rejected', tamperDoc({ code_sig: 'untrusted_root', signer: SIG_KEY_DEV }), { signers: [SIG_KEY_PROD, SIG_KEY_DEV] }],
  ['dev_signed_allowed_in_dev', tamperDoc({ code_sig: 'untrusted_root', signer: SIG_KEY_DEV }), { signers: [SIG_KEY_DEV], dev_signing: 'allow' }],
  ['signer_not_listed', tamperDoc({ signer: SIG_KEY_DEV }), {}],
  ['unsigned_windows', tamperDoc({ code_sig: 'unsigned', signer: undefined }), {}],
  ['empty_signer_list_fails_closed', tamperDoc(), { signers: [] }],
  ['linux_unsupported_is_fine', { v: 1, bin_sha256: BIN_LIN, code_sig: 'unsupported', flags: [] }, { os: 'linux' }],
  ['linux_preload_and_location', { v: 1, bin_sha256: BIN_LIN, code_sig: 'unsupported', flags: ['bin_location', 'preload'] }, { os: 'linux' }],
  ['module_allowlist', tamperDoc({ mods: ['aswhook.dll', 'inject64.dll'] }), { modules_allowed: ['aswhook.dll'] }],
  ['module_all_allowed', tamperDoc({ mods: ['aswhook.dll'] }), { modules_allowed: ['aswhook.dll'] }],
  ['unknown_future_flag', tamperDoc({ flags: ['debugger', 'zz_new_probe'] }), {}],
  ['panel_relaxed', tamperDoc({ flags: ['debugger', 'remote_session'] }), { actions: { debugger: 'ignore', remote_session: 'flag' } }],
  ['server_anomalies', tamperDoc(), { server_signals: ['hb_rhythm', 'ip_burst'] }],
  ['injected_input_on_intent', tamperDoc({ flags: ['injected_input'] }), {}],
  ['everything_ignored', null, { actions: { report_missing: 'ignore' } }],
].map(([name, report, over]) => {
  const ctx = { ...T_CTX, ...over };
  const rep = report === null ? null : JSON.parse(JSON.stringify(report));
  return { name, report: rep, ctx, expect: tamperVerdict(rep, ctx) };
});
const jitter = (n, hb, seedLabel) => { const r = rng(seedLabel); const out = [TS]; for (let i = 0; i < n; i++) out.push(out[out.length - 1] + Math.floor(hb * 1000 * (0.8 + 0.2 * (r(2).readUInt16BE(0) / 65535)))); return out; };
const fixed = (n, step) => Array.from({ length: n + 1 }, (_, i) => TS + i * step);
const R_CASES = [
  ['app_with_jitter', jitter(20, 15, 'ob-dk-test|hb-jitter|1'), 15, 20, 150],
  ['fixed_timer_bot', fixed(20, 15000), 15, 20, 150],
  ['fixed_timer_with_network_noise', fixed(20, 15000).map((x, i) => x + ((i * 7919) % 23)), 15, 20, 150],
  ['too_fast_with_jitter', jitter(20, 5, 'ob-dk-test|hb-jitter|2'), 15, 20, 150],
  ['not_enough_heartbeats', fixed(10, 15000), 15, 20, 150],
  ['rule_off', fixed(20, 15000), 15, 20, 0],
].map(([name, arrivals, hb_s, window, min_jitter_ms]) => ({ name, arrivals, hb_s, window, min_jitter_ms, expect: hbRhythm(arrivals, hb_s, window, min_jitter_ms) }));
const S_CASES = [
  ['human', 6200, [8100, 4300], 1500, 150],
  ['too_fast', 900, [], 1500, 150],
  ['same_rhythm', 3010, [3000, 3020, 2990], 1500, 150],
  ['two_samples_only', 3000, [3000], 1500, 150],
  ['rhythm_rule_off', 3000, [3000, 3000, 3000], 1500, 0],
  ['fast_and_same', 1000, [1000, 1010], 1500, 150],
].map(([name, confirm_ms, history, min_confirm_ms, confirm_rhythm_ms]) => ({ name, confirm_ms, history, min_confirm_ms, confirm_rhythm_ms, expect: voteSpeed(confirm_ms, history, min_confirm_ms, confirm_rhythm_ms) }));
files['tamper.json'] = { ...meta('tamper.json', 'TAMPER.md: dk-tamper-1 inside the signed hb / vote intent (app: build the message and the RS256 signature byte for byte), the server verdict (policy), heartbeat rhythm (hb_rhythm) and confirm speed (vote_speed, vote_rhythm). Standard deviations are population ones.'),
  client_flags: TAMPER_CLIENT, server_signals: TAMPER_SERVER, default_actions: TAMPER_DEFAULT, action_order: ['quarantine', 'block_vote', 'flag', 'ignore'],
  test_signers: { prod_ev_TEST: SIG_KEY_PROD, dev_TEST: SIG_KEY_DEV },
  signed: tSigned,
  negative: [
    { name: 'flags_not_sorted', frame_ref: 'heartbeat_with_tamper_signals', mutate: { flags: ['remote_session', 'debugger'] }, expect: 'bad_schema' },
    { name: 'flags_duplicate', frame_ref: 'heartbeat_with_tamper_signals', mutate: { flags: ['debugger', 'debugger'] }, expect: 'bad_schema' },
    { name: 'mods_empty_list', frame_ref: 'heartbeat_with_tamper_signals', mutate: { mods: [] }, expect: 'bad_schema' },
    { name: 'tamper_field_changed_after_signing', frame_ref: 'heartbeat_with_tamper_clean', mutate: { flags: ['debugger'] }, keep_sig: true, expect: 'bad_signature' },
  ],
  policy: T_CASES, hb_rhythm: R_CASES, vote_speed: S_CASES };

// ---- error catalogue (single source for PROTOCOL.md section 9)
const ERR = [
  // code, http, ws_close, retry, app_action, meaning
  ['bad_request', 400, null, false, 'fix_client', 'So\'rov tuzilishi buzuq (JSON emas, sarlavha yetishmaydi)'],
  ['bad_schema', 422, 4400, false, 'fix_client', 'JSON Schema (spec/schemas) tekshiruvidan o\'tmadi; details.path beriladi'],
  ['bad_canonical', 422, 4400, false, 'fix_client', 'OB-CJ1 qoidasi buzilgan (float, -0, bo\'sh obyekt, takror kalit, taqiqlangan belgi)'],
  ['proto_unsupported', 400, 4400, false, 'update', 'X-DK-Proto / hello.proto server qo\'llamaydi'],
  ['app_outdated', 426, 4026, false, 'update', 'Ilova versiyasi desktop.app.min_version dan past: majburiy yangilash'],
  ['app_version_blocked', 426, 4027, false, 'update', 'Ilova versiyasi panel ro\'yxatida bloklangan (zaif versiya): majburiy yangilash, ovoz yo\'q'],
  ['desktop_disabled', 503, 4050, true, 'wait', 'Kill-switch yoqilgan (desktop.kill_switch): hech qanday desktop amali yo\'q'],
  ['clock_skew', 401, 4401, true, 'resync_time', 'ts server vaqtidan desktop.clock.skew_s dan ko\'p farq qiladi; javobda server_time'],
  ['bad_signature', 401, 4401, false, 'reregister', 'Imzo kalitga mos emas (DSK/AK/Ed25519)'],
  ['nonce_replayed', 401, 4401, false, 'retry_new_nonce', 'Nonce allaqachon ishlatilgan'],
  ['nonce_unknown', 401, 4401, true, 'retry_new_nonce', 'Server bermagan yoki muddati o\'tgan challenge/nonce'],
  ['device_unknown', 401, 4404, false, 'reregister', 'device_id registrda yo\'q'],
  ['device_revoked', 403, 4003, false, 'show_revoked', 'Qurilma bekor qilingan (registry status revoked)'],
  ['device_blocked', 403, 4003, false, 'show_blocked', 'Qurilma bloklangan (registry status blocked)'],
  ['device_quarantined', 403, 4030, false, 'show_quarantine', 'Qurilma karantinda (hard drift, klon gumoni, qo\'lda)'],
  ['device_offline', 403, null, true, 'reconnect', 'Presence yo\'q: ovoz/so\'rov rad (fail-closed)'],
  ['tpm_required', 403, null, false, 'show_tpm_help', 'TPM 2.0 yo\'q yoki o\'chiq (desktop.tpm.required)'],
  ['attestation_kind_unsupported', 403, null, false, 'show_unsupported', 'attestation.kind qabul qilinmaydi (masalan apple_se, panel: reject)'],
  ['tpm_untrusted', 403, null, false, 'show_unsupported', 'EK sertifikati zanjiri desktop.ek.roots ga yetmadi / ishlab chiqaruvchi ruxsat ro\'yxatida emas / bekor qilingan'],
  ['ek_cert_missing', 403, null, true, 'retry_later', 'EK sertifikati topilmadi (NV yo\'q, ishlab chiqaruvchi URL javob bermadi)'],
  ['ek_invalid', 403, null, false, 'show_unsupported', 'EK shabloni (L-1) yoki atributlari mos emas, sertifikat kaliti EK bilan mos emas'],
  ['ak_invalid', 422, null, false, 'reregister', 'AK atributlari/algoritmi talabga mos emas'],
  ['dsk_invalid', 422, null, false, 'reregister', 'DSK atributlari yoki Certify isboti noto\'g\'ri'],
  ['credential_mismatch', 403, null, false, 'reregister', 'ActivateCredential natijasi (secret) mos emas'],
  ['quote_invalid', 403, null, false, 'reregister', 'Quote imzosi/nonce/PCR tanlovi/digest noto\'g\'ri; details.reason'],
  ['quote_replay', 403, null, false, 'reregister', 'TPM soati (resetCount, restartCount, clock) orqaga ketdi'],
  ['vm_detected', 403, null, false, 'show_unsupported', 'Virtual mashina/bulut/emulyator (desktop.vm.policy = reject)'],
  ['os_unsupported', 403, null, false, 'show_unsupported', 'OS/build desktop.os.allowed ro\'yxatida emas'],
  ['inventory_invalid', 422, null, false, 'fix_client', 'dk-inv-1 sxemasi/allowlist buzilgan yoki X-sinf maydon bor'],
  ['inventory_fp_mismatch', 422, null, false, 'fix_client', 'Mijoz yuborgan fp server hisoblagani bilan mos emas'],
  ['device_clone_suspect', 403, null, false, 'show_quarantine', 'Boshqa EK bilan bir xil fp_hard: ikkala qurilma karantin'],
  ['reg_session_gone', 410, null, false, 'restart_registration', 'reg_session topilmadi/muddati o\'tdi/ishlatilgan'],
  ['download_token_gone', 410, null, false, 'restart_download', 'Yuklash tokeni muddati o\'tgan yoki ishlatilgan'],
  ['not_linked', 403, null, false, 'relink', 'Kompyuter bu sessiyaga ulanmagan (sayt avtomatik qayta ulaydi)'],
  ['link_gone', 410, null, false, 'relink', 'Ulash challenge\'i yo\'q/muddati o\'tgan/ishlatilgan yoki manzil mos emas'],
  ['offer_gone', 410, null, false, 'none', 'Ovoz taklifi (vote offer) yo\'q/muddati o\'tgan/bekor'],
  ['offer_used', 409, null, false, 'none', 'Taklif allaqachon ishlatilgan (idempotent: oldingi natija qaytariladi)'],
  ['offer_mismatch', 403, null, false, 'none', 'Intent maydonlari taklifga mos emas (device, initiative, season, n)'],
  ['vote_not_allowed', 403, null, false, 'show_state', 'Fuqaro holati ovozga yo\'l qo\'ymaydi (VoteGate::stateRefusal); details.state'],
  ['device_limit', 403, null, false, 'show_limit', 'Qurilma mavsum limiti (DeviceGuard: 5)'],
  ['rate_limited', 429, 4029, true, 'backoff', 'Tezlik limiti; Retry-After / retry_after'],
  ['registry_unavailable', 503, 1013, true, 'backoff', 'Registr/Redis javob bermadi: fail-closed'],
  ['internal_error', 500, 1011, true, 'backoff', 'Kutilmagan xato (ichki tafsilot javobda yo\'q)'],
  ['tamper_blocked', 403, null, false, 'show_tamper', 'Buzish/avtomatlashtirish signali sababli ovoz vaqtincha bloklangan (TAMPER.md); details.signals, details.until'],
  // 2026-11-27 (5), security audit (PROTOCOL.md 9; v2 codes marked): appended, existing rows unchanged
  ['aead_failed', null, 4421, true, 'reconnect', "v2: shifrlangan freym teg/sanagich (q)/epoch tekshiruvidan o'tmadi; yangi ulanish (yangi handshake)"],
  ['rekey_required', null, 4422, true, 'reconnect', "v2: epoch limiti (2^20 freym) yoki sessiya umri tugadi, ilova rekey'ga javob bermadi; yangi ulanish"],
  ['entry_required', 403, null, false, 'none', 'Ovoz sahifasi (VoteEntry) shu sessiyada ochilmagan; sayt ovoz sahifasini qayta ochadi (v1 va v2)'],
  ['session_unbound', 403, null, false, 'reconnect', 'v2: offer boshqa WS ulanishiga tegishli yoki intent th/hc joriy sessiyaga mos emas'],
  ['update_unavailable', 404, null, false, 'none', "Yangilanish yo'q yoki tarqatish (rollout) bu qurilmani hali qamramaydi"],
  ['update_token_gone', 410, null, false, 'retry_check', "Yangilanish faylining bir martalik tokeni ishlatilgan yoki muddati o'tgan; update/check qayta"],
  // 2026-11-27 (6): panel ro'yxatni vaqtincha to'xtatdi (desktop_disabled dan alohida: faqat register/*), appended
  ['registration_paused', 503, null, true, 'wait', "Ro'yxatdan o'tish panelda vaqtincha to'xtatilgan (faqat register/*; mavjud qurilmalar ishlaydi); Retry-After bo'yicha uzoq kutish"],
  // 2026-11-27 (7): macOS App Attest (APPLE.md 8), appended; Windows / Linux never get them
  ['apple_unsupported_hw', 403, null, false, 'show_unsupported', 'Apple Silicon emas (Intel/T2) yoki Rosetta: bu Mac mos emas'],
  ['apple_vm', 403, null, false, 'show_unsupported', 'macOS virtual mashinasi'],
  ['apple_sip_off', 403, null, false, 'show_unsupported', 'SIP o\'chiq yoki xavfsizlik rejimi to\'liq emas'],
  ['apple_os_too_old', 403, null, false, 'update_os', 'macOS versiyasi past (27.0 dan)'],
  ['apple_attest_invalid', 403, null, false, 'restart_registration', 'App Attest attestatsiyasi rad etildi'],
  ['apple_assertion_invalid', 401, 4401, false, 'reregister', 'App Attest assertion rad etildi'],
  ['apple_assertion_replay', 401, 4401, false, 'reregister', 'App Attest hisoblagichi o\'smadi (takror)'],
  // 2026-11-28: egasi qarori, bir kompyuterga mavsumda turli hisoblar limiti (desktop.vote.accounts_per_device_season = vote.registry.max.desktop_attested, standart 5), appended
  ['device_account_limit', 409, null, false, 'show_limit', "Bu kompyuterdan mavsumda ovoz bera oladigan hisoblar soni to'ldi (link/finish, link_claim_ack, desktop/start)"],
  // 2026-11-30: shifrlangan diagnostika (POST /api/desktop/v1/diag), appended
  ['diag_bad_envelope', 400, null, false, 'fix_client', "Diagnostika konverti yaroqsiz (diag; v/kid/epk/nonce/ct, AES-GCM tag, AAD)"],
  ['diag_kid_unknown', 409, null, false, 'retry_later', "Diagnostika kaliti (diag_kid) serverda noma'lum: configni yangilab, keyin yuboring"],
  ['diag_unconfigured', 503, null, true, 'retry_later', "Serverda diagnostika kaliti sozlanmagan (diag_pubkey yo'q); keyinroq"],
  ['payload_too_large', 413, null, false, 'fix_client', "Diagnostika hajmi chegaradan katta (256 KiB gacha)"],
];
// ---- base URL (PROTOCOL.md 2.4) and consent (PROTOCOL.md 2.5)
const LOOPBACK = ['localhost', '127.0.0.1', '[::1]'];
function baseCheck(url, allowed, prod, allowHttp = false) {   // 'ok' or the reason; the SAME order in the app, the server (BaseUrl::check) and check_vectors.py
  if (typeof url !== 'string' || url.length > 300) return 'not_canonical';
  const http = !prod && allowHttp && url.startsWith('http://');   // HTTP only on a dev / LAN server, never in production
  if (!http && !url.startsWith('https://')) return 'not_https';
  const m = /^https?:\/\/(\[::1\]|[a-z0-9.-]+)(?::([0-9]+))?((?:\/[A-Za-z0-9._~-]+){0,4})$/.exec(url);
  if (!m) return 'not_canonical';
  const host = m[1], port = m[2] || '', prefix = m[3] || '';
  if (port !== '' && (port[0] === '0' || port.length > 5 || Number(port) > 65535 || Number(port) === (http ? 80 : 443))) return 'bad_port';
  if (prefix.split('/').some((x) => x === '.' || x === '..')) return 'bad_prefix';
  const ip4 = /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$/.test(host);
  if (!ip4 && host !== '[::1]' && (host.length > 253 || !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/.test(host))) return 'not_canonical';
  const special = ip4 || host === '[::1]' || !host.includes('.') || /\.(localhost|local|internal|home\.arpa)$/.test(host);
  if (special && !http && (prod || !LOOPBACK.includes(host))) return 'host_forbidden';
  if (allowed !== null && !allowed.includes(host) && !(!prod && allowed.length === 0 && LOOPBACK.includes(host))) return 'host_not_allowed';
  return 'ok';
}
const PINRE = /^sha256\/[A-Za-z0-9_-]{43}$/;
const authority = (u) => u.replace(/^https?:\/\/([^/]+).*$/, '$1');
function basePins(list) { return [...new Set(list.filter((x) => typeof x === 'string' && PINRE.test(x)))]; }
function acceptPins(held, url, pins, prod, allowHttp = false) {
  if (baseCheck(url, null, prod, allowHttp) !== 'ok') return 'bad_url';
  if (url.startsWith('http://')) return 'ok';   // no TLS, no pins
  if (basePins(pins).length < 2) return 'few_pins';
  if (held && authority(held.url) === authority(url) && !basePins(held.pins).some((x) => basePins(pins).includes(x))) return 'pin_no_overlap';
  return 'ok';
}
// the decision of the app on a config it holds (E-BASE-1..5); `probe` = did time + version succeed over TLS with the offered pins
function baseDecide(st, cfg) {
  if (!cfg.sig_ok) return { action: 'ignore', reason: 'bad_signature' };
  const b = cfg.base;
  if (!b) return { action: 'keep', reason: 'no_base' };
  const next = b.next && st.now >= b.next.not_before ? b.next : null;
  const target = next ? { url: next.url, pins: next.pins } : { url: b.url, pins: b.pins };
  const r = acceptPins(st.held, target.url, target.pins, st.prod, !!st.allow_http);
  if (r !== 'ok') return { action: 'ignore', reason: r };
  if (target.url === st.held.url) return { action: 'update_pins', reason: 'same_url' };
  if (!st.probe) return { action: 'keep', reason: 'probe_failed' };
  return { action: 'switch', reason: 'proven' };
}
// PROTOCOL 2.4 band 6: zaxira manzillar halqasi
const ROTATE_AFTER = 2, MAX_ALT = 4;
// S9 (2026-12-04): Retry-After'siz 502/504 ham transport xatosi (proksi backend'ga yetolmadi); 503 va Retry-After'li 502/504 emas
const isTransportFailure = (status, ra = 0) => status === 0 || (status >= 520 && status <= 530) || ((status === 502 || status === 504) && ra <= 0);
function nextInRing(ring, held) { if (!ring.length) return null; const i = ring.indexOf(held); const n = ring[(i + 1) % ring.length]; return n === held ? null : n; }
function parseAlt(boot, alts, prod, allowHttp) {   // ro'yxat yaroqsiz bo'lsa { valid:false }; aks holda takrorlarsiz tartiblangan URL ro'yxati
  if (alts.length > MAX_ALT) return { valid: false };
  const out = [];
  for (const a of alts) {
    if (baseCheck(a.base_url, null, prod, allowHttp) !== 'ok') return { valid: false };
    if (!a.base_url.startsWith('http://') && basePins(a.tls_pins || []).length < 1) return { valid: false };
    if (a.base_url === boot || out.includes(a.base_url)) continue;
    out.push(a.base_url);
  }
  return { valid: true, alternates: out };
}
function ringSequence(ring, held, lastGood, rotations) {   // held halqadan tashqarida bo'lsa (config bilan ko'chgan): birinchi o'tishda lastGood bo'ladi
  const r = [...ring]; const seq = []; let h = held;
  for (let k = 0; k < rotations; k++) {
    if (!r.includes(h) && !lastGood.includes(h)) { r.push(h); }
    const n = nextInRing(r, h); if (n === null) break; h = n; seq.push(h);
  }
  return seq;
}
const AL = ['openbudget.uz', 'vote.openbudget.uz'];
const urlCases = [
  ['https://openbudget.uz', AL, true], ['https://vote.openbudget.uz/ob', AL, true], ['https://openbudget.uz:8443', AL, true], ['https://openbudget.uz', null, true],
  ['http://openbudget.uz', AL, true], ['HTTPS://openbudget.uz', AL, true], ['https://OpenBudget.uz', AL, true], ['https://openbudget.uz/', AL, true],
  ['https://openbudget.uz:443', AL, true], ['https://openbudget.uz:0443', AL, true], ['https://openbudget.uz:70000', AL, true],
  ['https://user@openbudget.uz', AL, true], ['https://openbudget.uz?x=1', AL, true], ['https://openbudget.uz#f', AL, true], ['https://openbudget.uz/a/../b', AL, true],
  ['https://openbudget.uz/a/b/c/d/e', AL, true], ['https://evil.example', AL, true], ['https://localhost', [], false], ['https://localhost', [], true],
  ['https://localhost', null, false], ['https://127.0.0.1', [], false], ['https://127.0.0.1', [], true], ['https://10.0.0.5', [], false],
  ['https://[::1]', [], false], ['https://[fe80::1]', [], false], ['https://intranet', [], true], ['https://x.internal', [], true], ['https://openbudget.uz', [], true],
  [null, AL, true], ['', AL, true],
  ['http://172.28.83.82:8090', ['172.28.83.82'], false, true], ['http://172.28.83.82:8090', ['172.28.83.82'], false, false], ['http://172.28.83.82:8090', ['172.28.83.82'], true, true],
  ['http://172.28.83.82', ['172.28.83.82'], false, true], ['http://172.28.83.82:80', ['172.28.83.82'], false, true], ['http://172.28.83.82:8090', [], false, true], ['http://localhost', [], false, true],
  ['https://172.28.83.82', ['172.28.83.82'], false, true],
].map(([url, allowed, prod, allowHttp]) => ({ url, allowed_hosts: allowed, prod, allow_http: !!allowHttp, expect: baseCheck(url, allowed, prod, !!allowHttp) }));
const HELD = { url: 'https://openbudget.uz', pins: BASE_PINS('a') };
const BOOT = { url: 'https://openbudget.uz', pins: BASE_PINS('a') };
const NOW = TS + 8 * 86400000;
const cfgCases = [
  ['E-BASE-1 unsigned or tampered config never moves the base', { held: HELD, bootstrap: BOOT, now: NOW, prod: true, probe: true }, { sig_ok: false, base: { url: 'https://vote.openbudget.uz/ob', pins: BASE_PINS('b') } }],
  ['E-BASE-2 downgrade to http is refused', { held: HELD, bootstrap: BOOT, now: NOW, prod: true, probe: true }, { sig_ok: true, base: { url: 'http://openbudget.uz', pins: BASE_PINS('a') } }],
  ['E-BASE-2 a private address is refused', { held: HELD, bootstrap: BOOT, now: NOW, prod: true, probe: true }, { sig_ok: true, base: { url: 'https://10.0.0.5', pins: BASE_PINS('b') } }],
  ['E-BASE-3 the move waits for not_before', { held: HELD, bootstrap: BOOT, now: TS, prod: true, probe: true }, { sig_ok: true, base: { url: HELD.url, pins: HELD.pins, next: { url: 'https://vote.openbudget.uz/ob', pins: BASE_PINS('b'), not_before: TS + 7 * 86400000 } } }],
  ['E-BASE-3 the new base answers: switch', { held: HELD, bootstrap: BOOT, now: NOW, prod: true, probe: true }, { sig_ok: true, base: { url: HELD.url, pins: HELD.pins, next: { url: 'https://vote.openbudget.uz/ob', pins: BASE_PINS('b'), not_before: TS + 7 * 86400000 } } }],
  ['E-BASE-3 the new base does not answer: stay', { held: HELD, bootstrap: BOOT, now: NOW, prod: true, probe: false }, { sig_ok: true, base: { url: HELD.url, pins: HELD.pins, next: { url: 'https://vote.openbudget.uz/ob', pins: BASE_PINS('b'), not_before: TS + 7 * 86400000 } } }],
  ['E-BASE-4 same address, pins rotated with one pin kept: accepted', { held: HELD, bootstrap: BOOT, now: NOW, prod: true, probe: true }, { sig_ok: true, base: { url: HELD.url, pins: [HELD.pins[1], 'sha256/' + b64u(label32('ob-dk-test|base-pin|c|new'))] } }],
  ['E-BASE-4 same address, pins replaced with none kept: refused', { held: HELD, bootstrap: BOOT, now: NOW, prod: true, probe: true }, { sig_ok: true, base: { url: HELD.url, pins: BASE_PINS('z') } }],
  ['E-BASE-4 fewer than two pins: refused', { held: HELD, bootstrap: BOOT, now: NOW, prod: true, probe: true }, { sig_ok: true, base: { url: 'https://vote.openbudget.uz/ob', pins: [BASE_PINS('b')[0]] } }],
  ['http base on a LAN dev build (allow_http), no pins: switch when proven', { held: HELD, bootstrap: BOOT, now: NOW, prod: false, allow_http: true, probe: true }, { sig_ok: true, base: { url: 'http://172.28.83.82:8090', pins: [] } }],
  ['http base without allow_http is a downgrade: ignored', { held: HELD, bootstrap: BOOT, now: NOW, prod: false, probe: true }, { sig_ok: true, base: { url: 'http://172.28.83.82:8090', pins: [] } }],
  ['http base in a production build is ignored even with the flag', { held: HELD, bootstrap: BOOT, now: NOW, prod: true, allow_http: true, probe: true }, { sig_ok: true, base: { url: 'http://172.28.83.82:8090', pins: [] } }],
  ['a config without base keeps the base', { held: HELD, bootstrap: BOOT, now: NOW, prod: true, probe: true }, { sig_ok: true }],
].map(([name, state, cfg]) => ({ name, state, config: cfg, expect: baseDecide(state, cfg) }));
const NEWB = { url: 'https://vote.openbudget.uz/ob', pins: BASE_PINS('b') };
const U = { boot: 'http://172.28.83.82:8090', pub: 'https://pub.openbudget.uz', tun: 'https://tun.openbudget.uz' };
const PP = BASE_PINS('p');
const altCases = [
  ['two valid entries keep their order', U.boot, [{ base_url: U.pub, tls_pins: PP }, { base_url: 'https://b.openbudget.uz', tls_pins: PP }], false, true],
  ['no alt_bases is valid and empty', U.boot, [], false, true],
  ['duplicate of the bootstrap base and of an earlier entry is skipped', U.boot, [{ base_url: U.boot, tls_pins: [] }, { base_url: U.pub, tls_pins: PP }, { base_url: U.pub, tls_pins: PP }], false, true],
  ['five entries: whole bootstrap invalid', U.boot, ['a', 'b', 'c', 'd', 'e'].map((x) => ({ base_url: 'https://' + x + '.openbudget.uz', tls_pins: PP })), false, true],
  ['four entries are the maximum', U.boot, ['a', 'b', 'c', 'd'].map((x) => ({ base_url: 'https://' + x + '.openbudget.uz', tls_pins: PP })), false, true],
  ['https entry without a pin: whole bootstrap invalid', U.boot, [{ base_url: U.pub, tls_pins: [] }], false, true],
  ['https entry with only malformed pins: invalid', U.boot, [{ base_url: U.pub, tls_pins: ['sha256/short'] }], false, true],
  ['one bad entry invalidates the list', U.boot, [{ base_url: U.pub, tls_pins: PP }, { base_url: 'https://10.0.0.5', tls_pins: PP }], false, true],
  ['http entry in a production build: invalid', U.boot, [{ base_url: 'http://pub.openbudget.uz', tls_pins: [] }], true, false],
  ['http entry in a LAN build needs no pin', U.boot, [{ base_url: 'http://172.28.83.83:8090', tls_pins: [] }], false, true],
].map(([name, boot, alts, prod, allowHttp]) => ({ name, bootstrap_base: boot, alt_bases: alts, prod, allow_http: allowHttp, expect: parseAlt(boot, alts, prod, allowHttp) }));
const transportCases = [0, 520, 521, 522, 523, 524, 525, 526, 527, 530, 200, 401, 404, 429, 500, 502, 503, 504, 519, 531].map((status) => ({ status, expect: isTransportFailure(status) }))
  .concat([[502, 30], [504, 5], [503, 30], [502, 1], [520, 30]].map(([status, ra]) => ({ status, retry_after_s: ra, expect: isTransportFailure(status, ra) })));
const rotCases = [
  ['one failure: stay', [U.boot, U.pub], U.boot, 1], ['two failures on the bootstrap base: next alternate', [U.boot, U.pub], U.boot, 2],
  ['two failures on the last entry: wrap to the bootstrap base', [U.boot, U.pub], U.pub, 2], ['more failures than needed still rotate once', [U.boot, U.pub], U.boot, 5],
  ['a single-entry ring never moves', [U.boot], U.boot, 9], ['held outside the ring (config-moved): go to the bootstrap base', [U.boot, U.pub], U.tun, 2],
].map(([name, ring, held, failures]) => ({ name, ring, held, failures, expect: failures >= ROTATE_AFTER && nextInRing(ring, held) !== null ? { action: 'rotate', next: nextInRing(ring, held) } : { action: 'keep' } }));
const seqCases = [
  ['config-moved tunnel dies, LAN unreachable: the ring keeps cycling (the config seq lock does not stop it)', [U.boot, U.pub], U.tun, 5],
  ['bootstrap-only: nothing to rotate to', [U.boot], U.boot, 3],
].map(([name, ring, held, rotations]) => ({ name, ring, held, rotations, expect_held_after_each_rotation: ringSequence(ring, held, [], rotations) }));
files['base.json'] = { ...meta('base.json', 'PROTOCOL.md 2.4: the ONE base URL. url_rules: canonical https base check (allowed_hosts null = client mode: no allowlist); ws_url / api_url derivation; pin_rules; config_decisions (the app on a signed config: E-BASE-1..4); ring (PROTOCOL 2.4 band 6: alt_bases parse, transport_failure, ring_rotation, ring_sequences; supersedes the old 3-failure E-BASE-5 fallback). The signed document with base: signatures.json -> server_config_base.'),
  url_rules: urlCases,
  derive: ['https://openbudget.uz', 'https://vote.openbudget.uz/ob', 'https://openbudget.uz:8443', 'http://172.28.83.82:8090'].map((b) => ({ base: b, api_time: b + '/api/desktop/v1/time', ws: (b.startsWith('http://') ? 'ws://' + b.slice(7) : 'wss://' + b.slice(8)) + '/api/desktop/v1/ws' })),
  config_decisions: cfgCases, alt_bases: altCases, transport_failure: transportCases, ring_rotation: rotCases, ring_sequences: seqCases, rotate_after: ROTATE_AFTER, max_alt_bases: MAX_ALT };

const consentOk = (mode, cur, c) => mode === 'off' || (c !== null && c.version === cur && ['uz', 'oz', 'ru', 'en', 'kp'].includes(c.lang));
const consentCases = [];
for (const mode of ['site', 'app_short', 'app_full', 'off']) {
  for (const c of [null, { version: '2026-11-27', lang: 'uz' }, { version: '2026-01-01', lang: 'uz' }, { version: '2026-11-27', lang: 'xx' }]) {
    consentCases.push({ mode, current: '2026-11-27', consent: c,
      download_ok: mode !== 'site' || consentOk(mode, '2026-11-27', c),
      register_ok: !(mode === 'app_short' || mode === 'app_full') || consentOk(mode, '2026-11-27', c) });
  }
}
files['consent.json'] = { ...meta('consent.json', 'PROTOCOL.md 2.5: consent modes: consent modes. download_ok = POST download/token (site mode needs consent {version, lang}); register_ok = register/begin (app_short / app_full need the app consent object with the CURRENT version). Refusal: bad_schema $.consent. The link (site/link/begin) in site mode: only an account with a download row that carries consent.'), cases: consentCases };

// ---- server-mediated link over the obvote:// URL scheme (PROTOCOL.md 4.4, LOCAL-PORT.md 8; 2026-11-27 (4), backward compatible)
// b = b64u(SHA-256("ob-dk-b1" || 0x00 || canonical base_url))[0..8 bytes] (11 chars): routing only, not a secret.
export const linkBaseTag = (baseUrl) => b64u(sha256(cat(utf8('ob-dk-b1'), [0], utf8(baseUrl))).subarray(0, 8));
export const LINK_CLAIM_LABEL = 'ob.dk.link.claim.v1';
// The app's parse of an obvote:// URL (LOCAL-PORT.md 8.3). The app trusts NOTHING in it beyond "which server link to claim"; it never answers the browser.
export function linkUrlParse(url, baseUrl) {
  if (typeof url !== 'string' || url.length > 256) return { action: 'ignore', reason: 'too_long' };
  const ci = url.slice(0, 9).toLowerCase() + url.slice(9);
  if (!ci.startsWith('obvote://')) return { action: 'ignore', reason: 'bad_scheme' };
  const rest = ci.slice(9);
  const q = rest.startsWith('link?') ? rest.slice(5) : rest.startsWith('link/?') ? rest.slice(6) : null;
  if (q === null) return { action: 'ignore', reason: 'bad_host' };
  if (/[#%+\s]/.test(q)) return { action: 'ignore', reason: 'bad_param' };
  const got = {};
  for (const part of q.split('&')) {
    const i = part.indexOf('=');
    if (i <= 0) return { action: 'ignore', reason: 'bad_param' };
    const k = part.slice(0, i), v = part.slice(i + 1);
    if (!['l', 'c', 'b'].includes(k)) continue; // unknown parameter: ignored (forward compatible)
    if (k in got) return { action: 'ignore', reason: 'dup_param' };
    got[k] = v;
  }
  if (!('l' in got) || !('c' in got)) return { action: 'ignore', reason: 'missing_param' };
  if (!/^[A-Za-z0-9_-]{22}$/.test(got.l) || !/^[A-Za-z0-9_-]{43}$/.test(got.c) || ('b' in got && !/^[A-Za-z0-9_-]{11}$/.test(got.b))) return { action: 'ignore', reason: 'bad_param' };
  if ('b' in got && got.b !== linkBaseTag(baseUrl)) return { action: 'ignore', reason: 'base_mismatch' };
  return { action: 'claim', link_id: got.l, challenge: got.c };
}
// The server's verdict on a link_claim frame (PROTOCOL.md 4.4 step 3): first failure wins. consumed = the link turns `failed` (one-shot);
// rate_limited and the link_gone reasons unknown/used/expired leave the link as it is.
export function linkClaimDecide(s) {
  const fail = (code, reason, consumed) => ({ result: 'failed', code, reason, link_status: consumed ? 'failed' : (s.link ? s.link.status : null) });
  if (!s.rate_ok) return fail('rate_limited', null, false);
  if (!s.link) return fail('link_gone', 'unknown', false);
  if (s.link.status !== 'pending') return fail('link_gone', 'used', false);
  if (s.now > s.link.expires_at) return fail('link_gone', 'expired', false);
  if (s.claim.challenge !== s.link.challenge) return fail('link_gone', 'challenge_mismatch', true);
  if (s.claim.reg !== s.conn.reg) return fail('bad_signature', 'reg_mismatch', true);
  if (!skewOk(s.claim.ts, s.now, s.skew_s)) return fail('clock_skew', null, true);
  if (!s.claim.sig_ok) return fail('bad_signature', null, true);
  if (!s.conn.presence) return fail('device_offline', null, true);
  if (s.conn.status !== 'active') return fail('device_' + s.conn.status, null, true);
  if (!s.conn.version_ok) return fail('app_outdated', null, true);
  if (s.conn.vote_block) return fail('tamper_blocked', null, true);
  if (s.conn.ip !== s.link.session_ip) return fail('link_gone', 'ip_mismatch', true); // url_scheme links: always (issued only while desktop.link.require_same_ip = true)
  return { result: 'linked', code: null, reason: null, link_status: 'linked' };
}
const LINK_BASE = 'https://openbudget.uz';
const LINK_ID = b64u(label32('ob-dk-test|link-id|1').subarray(0, 16));
const LINK_CH = b64u(label32('ob-dk-test|link-url-challenge|1'));
const LINK_B = linkBaseTag(LINK_BASE);
const LINK_URL = `obvote://link?l=${LINK_ID}&c=${LINK_CH}&b=${LINK_B}`;
const DEV_REG = regNumber(K_DEVICE, DEV_ID);
const claimDoc = { link_id: LINK_ID, challenge: LINK_CH, reg: DEV_REG, ts: TS + 20000 };
const claimMsg = M(LINK_CLAIM_LABEL, claimDoc), claimSig = signRs256(DSK, claimMsg);
assert(verifyRs256(DSK.nBuf, claimMsg, claimSig), 'rs256 link_claim');
const claimFrame = { t: 'link_claim', ...claimDoc, sig: b64u(claimSig) };
const linkUrlCases = [
  ['ok_with_b', LINK_URL], ['ok_without_b', `obvote://link?l=${LINK_ID}&c=${LINK_CH}`], ['ok_trailing_slash_host', `obvote://link/?l=${LINK_ID}&c=${LINK_CH}`],
  ['ok_scheme_uppercase', `OBVOTE://link?c=${LINK_CH}&l=${LINK_ID}`], ['ok_unknown_param_ignored', `obvote://link?l=${LINK_ID}&c=${LINK_CH}&v=2`],
  ['other_scheme', `obdesk://link?l=${LINK_ID}&c=${LINK_CH}`], ['other_host_pair', `obvote://pair?code=K7Q4M2XD`],
  ['missing_c', `obvote://link?l=${LINK_ID}`], ['dup_l', `obvote://link?l=${LINK_ID}&l=${LINK_ID}&c=${LINK_CH}`],
  ['short_l', `obvote://link?l=${LINK_ID.slice(1)}&c=${LINK_CH}`], ['percent_encoded', `obvote://link?l=${LINK_ID}&c=${LINK_CH.slice(0, 40)}%2F12`],
  ['fragment', `obvote://link?l=${LINK_ID}&c=${LINK_CH}#x`], ['base_mismatch', `obvote://link?l=${LINK_ID}&c=${LINK_CH}&b=${linkBaseTag('https://vote.openbudget.uz/ob')}`],
  ['too_long', `obvote://link?l=${LINK_ID}&c=${LINK_CH}&x=${'A'.repeat(200)}`],
].map(([name, url]) => ({ name, url, base_url: LINK_BASE, expect: linkUrlParse(url, LINK_BASE) }));
const LNOW = TS + 20000;
const okLink = { status: 'pending', expires_at: TS + 60000, challenge: LINK_CH, session_ip: '203.0.113.7' };
const okConn = { reg: DEV_REG, ip: '203.0.113.7', presence: true, status: 'active', version_ok: true, vote_block: false };
const okClaim = { challenge: LINK_CH, reg: DEV_REG, ts: claimDoc.ts, sig_ok: true };
const lst = (o = {}) => ({ now: LNOW, skew_s: 30, rate_ok: true, link: okLink, conn: okConn, claim: okClaim, ...o });
const claimCases = [
  ['E-LINK-URL-1 success', lst()],
  ['E-LINK-URL-2 expired', lst({ now: TS + 61000, claim: { ...okClaim, ts: TS + 61000 } })],
  ['E-LINK-URL-3 app connected from another address', lst({ conn: { ...okConn, ip: '198.51.100.20' } })],
  ['E-LINK-URL-4 bad signature', lst({ claim: { ...okClaim, sig_ok: false } })],
  ['E-LINK-URL-5 second claim of the same link', lst({ link: { ...okLink, status: 'linked' } })],
  ['E-LINK-URL-6 presence not live (not vote-eligible)', lst({ conn: { ...okConn, presence: false } })],
  ['unknown link_id', lst({ link: null })],
  ['challenge does not match the link', lst({ claim: { ...okClaim, challenge: b64u(label32('ob-dk-test|other-challenge')) } })],
  ['reg is not the device of this connection', lst({ claim: { ...okClaim, reg: regNumber(K_DEVICE, 'f'.repeat(32)) } })],
  ['clock skew', lst({ claim: { ...okClaim, ts: LNOW - 31000 } })],
  ['device quarantined', lst({ conn: { ...okConn, status: 'quarantined' } })],
  ['app outdated', lst({ conn: { ...okConn, version_ok: false } })],
  ['vote blocked (tamper)', lst({ conn: { ...okConn, vote_block: true } })],
  ['rate limited: link untouched', lst({ rate_ok: false })],
  ['after a failed claim the link is spent', lst({ link: { ...okLink, status: 'failed' } })],
].map(([name, state]) => ({ name, state, expect: linkClaimDecide(state) }));
assert(claimCases[0].expect.result === 'linked' && claimCases[1].expect.reason === 'expired' && claimCases[2].expect.reason === 'ip_mismatch', 'link claim cases');
const linkAck = (r) => (r.result === 'linked' ? { t: 'link_claim_ack', link_id: LINK_ID, result: 'linked' } : { t: 'link_claim_ack', link_id: LINK_ID, result: 'failed', code: r.code, ...(r.reason ? { reason: r.reason } : {}) });
files['link.json'] = { ...meta('link.json', 'PROTOCOL.md 4.4 / LOCAL-PORT.md 8: server-mediated link over obvote:// (url_scheme mode, Safari and browsers that block the local port). url: what site/link/begin returns (b = b64u(SHA-256("ob-dk-b1"||0x00||base_url))[0..8 bytes]). url_parse: the app (action claim / ignore + reason). claim: the link_claim WS frame, sig = RS256(DSK) over M("ob.dk.link.claim.v1", {link_id, challenge, reg, ts}) (frame without t and sig). negative: bad_signature. decisions: the server verdict on a claim (first failure wins; link_status after). acks: the link_claim_ack frames. status: GET site/link/status responses.'),
  url: { base_url: LINK_BASE, link_id: LINK_ID, challenge: LINK_CH, b: LINK_B, url: LINK_URL,
    begin_request: { prefer: 'url_scheme' }, begin_response: { mode: 'url_scheme', link_id: LINK_ID, challenge: LINK_CH, url: LINK_URL, expires_in: 60 } },
  url_parse: linkUrlCases,
  claim: { label: LINK_CLAIM_LABEL, device_id: DEV_ID, reg: DEV_REG, doc: claimDoc, canonical: canon(claimDoc), message_hex: hex(claimMsg), message_sha256: hex(sha256(claimMsg)), sig_b64u: b64u(claimSig), frame: claimFrame },
  negative: [
    { name: 'challenge_changed_after_signing', frame: { ...claimFrame, challenge: b64u(label32('ob-dk-test|other-challenge')) }, expect: 'bad_signature' },
    { name: 'signed_with_local_port_label', frame: { ...claimFrame, sig: b64u(signRs256(DSK, M('ob.dk.link.v1', claimDoc))) }, expect: 'bad_signature' },
    { name: 't_included_in_signature', frame: { ...claimFrame, sig: b64u(signRs256(DSK, M(LINK_CLAIM_LABEL, { t: 'link_claim', ...claimDoc }))) }, expect: 'bad_signature' },
    { name: 'signed_by_ak_not_dsk', frame: { ...claimFrame, sig: b64u(signRs256(AK, claimMsg)) }, expect: 'bad_signature' },
  ],
  decisions: claimCases,
  acks: [linkAck(claimCases[0].expect), linkAck(claimCases[2].expect), linkAck(claimCases[3].expect)],
  preview: { about: 'W5 stage 2 (2026-12-01): link_preview (app -> server, unsigned, ONE per link_id) and link_preview_ack. acct_hint XOR error. valid/invalid are schema vectors (ws-frames.json); the app MUST NOT persist acct_hint (PROTOCOL.md 4.4).',
    request: { t: 'link_preview', link_id: LINK_ID },
    acks_valid: [{ t: 'link_preview_ack', link_id: LINK_ID, acct_hint: '1234', expires_in: 42 }, { t: 'link_preview_ack', link_id: LINK_ID, error: 'link_gone' }, { t: 'link_preview_ack', link_id: LINK_ID, error: 'rate_limited' }],
    invalid: [{ name: 'hint_and_error', frame: { t: 'link_preview_ack', link_id: LINK_ID, acct_hint: '1234', error: 'link_gone' } },
      { name: 'neither', frame: { t: 'link_preview_ack', link_id: LINK_ID } },
      { name: 'hint_too_long', frame: { t: 'link_preview_ack', link_id: LINK_ID, acct_hint: '1234567' } },
      { name: 'hint_not_alnum', frame: { t: 'link_preview_ack', link_id: LINK_ID, acct_hint: '12 4' } },
      { name: 'expires_too_big', frame: { t: 'link_preview_ack', link_id: LINK_ID, acct_hint: '1234', expires_in: 601 } },
      { name: 'unknown_error', frame: { t: 'link_preview_ack', link_id: LINK_ID, error: 'nope' } },
      { name: 'request_extra_field', frame: { t: 'link_preview', link_id: LINK_ID, acct: 'x' } }] },
  status: [{ state: 'pending', expires_in: 40 }, { state: 'linked', reg_number: DEV_REG }, { state: 'failed', code: 'link_gone', reason: 'ip_mismatch' }, { state: 'failed', code: 'link_gone', reason: 'expired' }] };
for (const n of files['link.json'].negative) assert(!verifyRs256(DSK.nBuf, M(LINK_CLAIM_LABEL, (({ t, sig, ...d }) => d)(n.frame)), Buffer.from(n.frame.sig, 'base64url')), 'link negative ' + n.name);

files['errors.json'] = { ...meta('errors.json', 'Error catalogue: one source for HTTP status, WebSocket close code, retryability and the app\'s action. Body: {"error":{"code","message","retry_after"?,"details"?}}.'),
  envelope_example: { error: { code: 'clock_skew', message: 'Clock skew too large', retry_after: 1, details: { server_time: TS } } },
  codes: ERR.map(([code, http, ws, retry, action, uz]) => ({ code, http, ws_close: ws, retry, app_action: action, uz })) };

// ---- protocol v2 (CRYPTO-v2.md) and the AK scheme rule (CRYPTO.md 5.3); appended 2026-11-27 (5), existing values unchanged
const V2 = buildV2({ crypto, cat, utf8, sha256, hmac, hex, b64u, u16, u32, u64, xor, assert, canon, M, withoutSig, signRs256, verifyRs256,
  DSK, AK, akTpmt, attestBytes, pcrSelect, tpm2b, TPM, PCRS, signerName: signer, clockArgs, verifyQuote, DEV_ID, FP_ALL: FP.win11_intel_ifx.fp_all, TS, versionCmp });
files['keys.json'].ak_scheme_rule = 'CRYPTO.md 5.3 (2026-11-27): AK = RSA-2048, nameAlg SHA-256, restricted signing (attr_rules.ak), symmetric NULL, scheme RSASSA + SHA-256 ONLY; anything else = ak_invalid (422). reason: structure | attributes | scheme';
files['keys.json'].ak_scheme_cases = V2.akSchemeCases.map(([name, tpmt]) => ({ name, tpmt_public_b64u: b64u(tpmt), ...akSchemeCheck(tpmt) }));
assert(files['keys.json'].ak_scheme_cases.filter((c) => c.expect === 'ok').map((c) => c.name).join() === 'test_ak,windows_raw_tpm2_ak', 'ak scheme cases');
Object.assign(files, V2.files);

// ---- client rules (2026-11-30, PROTOCOL.md 2.7, LOCAL-PORT.md 3.1): new file, no existing value touched
{
  const RA_CAP_MS = 3600000, REFUSAL_MIN_MS = 300000, JITTER = 0.2, PAUSED_MIN_MS = 900000, PAUSED_MAX_MS = 21600000;
  const CFG_AHEAD_MS = 10800000, INTENT_DELAYS_MS = [300, 1000];
  const jit = (ms, u) => (ms <= 0 ? ms : ms + Math.floor(u * JITTER * ms));
  const withRa = (backoffMs, raS) => (raS > 0 ? Math.max(backoffMs, Math.min(raS * 1000, RA_CAP_MS)) : backoffMs);
  // registration begin/finish error (default branch only): 4xx = floor + jitter + hold; other statuses = plain backoff (+Retry-After)
  const regWait = ({ status, retry_after_s, backoff_ms, u }) => {
    const d = withRa(backoff_ms, retry_after_s);
    return status >= 400 && status < 500 ? { wait_ms: jit(Math.max(d, REFUSAL_MIN_MS), u), hold: true } : { wait_ms: d, hold: false };
  };
  const regCases = [
    ['4xx quote_replay, no Retry-After: 5 minute floor', 403, 0, 1200, 0],
    ['4xx: floor + jitter 0.5', 403, 0, 1200, 0.5],
    ['4xx: jitter upper edge', 403, 0, 1200, 0.999999],
    ['429 Retry-After 600 s above the floor', 429, 600, 500, 0],
    ['429 Retry-After 7200 s clamps to 1 hour, then jitter', 429, 7200, 500, 0.25],
    ['429 Retry-After 120 s below the floor', 429, 120, 50000, 0],
    ['400 with a large backoff below the floor', 400, 0, 59000, 0],
    ['500: no floor, no hold', 500, 0, 800, 0.9],
    ['503 with Retry-After 30 s: no floor', 503, 30, 5000, 0.9],
    ['network error (status 0): no floor', 0, 0, 2000, 0.9],
  ].map(([name, status, retry_after_s, backoff_ms, u]) => ({ name, input: { status, retry_after_s, backoff_ms, u }, expect: regWait({ status, retry_after_s, backoff_ms, u }) }));
  const pausedCases = [0, 60, 900, 3599, 3600, 7200, 30000].map((ra) => ({ retry_after_s: ra, expect_ms: Math.min(PAUSED_MAX_MS, Math.max(ra * 1000, PAUSED_MIN_MS)) }));
  const raCases = [[100, 0, 0], [100, 0, 0.5], [1000, 30, 0], [1000, 30, 0.5], [1000, 3600, 0.1], [1000, 86400, 0], [60000, 5, 0.2]]
    .map(([backoff_ms, retry_after_s, u]) => ({ backoff_ms, retry_after_s, u, expect_ms: jit(withRa(backoff_ms, retry_after_s), u) }));
  const cfgCases = [[100000000, 100000000 - CFG_AHEAD_MS - 1], [100000000, 100000000 - CFG_AHEAD_MS], [100000000, 100000000 - CFG_AHEAD_MS + 1], [100000000, 100000000 - 1], [100000000, 100000000 + 5000]]
    .map(([now, expires_at]) => ({ now, expires_at, refresh: expires_at - now < CFG_AHEAD_MS }));
  const intentRetry = ({ status, retries_done, now, offer_expires, cancelled }) => {
    const retry = (status === 0 || status >= 500) && retries_done < INTENT_DELAYS_MS.length && now < offer_expires && !cancelled;
    return retry ? { retry: true, delay_ms: INTENT_DELAYS_MS[retries_done] } : { retry: false };
  };
  const intentCases = [
    ['network error, first retry', 0, 0, 1000, 120000, false], ['502, second retry', 502, 1, 1000, 120000, false], ['third failure: stop (3 sends in total)', 503, 2, 1000, 120000, false],
    ['offer expired', 500, 0, 120000, 120000, false], ['offer cancelled', 0, 0, 1000, 120000, true], ['4xx is never retried', 403, 0, 1000, 120000, false], ['429 is not retried (4xx)', 429, 0, 1000, 120000, false],
  ].map(([name, status, retries_done, now, offer_expires, cancelled]) => ({ name, input: { status, retries_done, now, offer_expires, cancelled }, expect: intentRetry({ status, retries_done, now, offer_expires, cancelled }) }));
  // WebSocket upgrade refusal: Retry-After header = non-negative integer seconds only; X-DK-Error = [a-z0-9_]{1,64}
  const raHeader = (h) => (/^[0-9]{1,18}$/.test(h.trim()) ? Number(h.trim()) : 0);
  const TERMINAL_UPDATE = ['proto_unsupported', 'app_outdated', 'app_version_blocked'];
  const DK = { ws_unavailable: 'DK-SRV-2', ws_blocked: 'DK-NET-5', rate_limited: 'DK-SRV-2', proto_unsupported: 'DK-VER-1', app_outdated: 'DK-VER-1', app_version_blocked: 'DK-VER-1', desktop_disabled: 'DK-SRV-1', device_revoked: 'DK-DEV-1', device_blocked: 'DK-DEV-1', device_quarantined: 'DK-DEV-2' };
  const wsReject = ({ status, x_dk_error, retry_after }) => {
    const code = x_dk_error !== null && /^[a-z0-9_]{1,64}$/.test(x_dk_error) ? x_dk_error : null;
    const ra = raHeader(retry_after || '');
    let fail, action;
    if (code && TERMINAL_UPDATE.includes(code)) { fail = code; action = 'update_required'; }
    else if (status >= 400 && status <= 499 && (code || status === 429)) {
      fail = code || 'rate_limited';
      action = (fail === 'device_revoked' || fail === 'device_blocked') ? 'revoked' : fail === 'device_quarantined' ? 'quarantined' : fail === 'desktop_disabled' ? 'wait_5min' : fail === 'device_unknown' ? 'reregister' : 'backoff_retry_after';
    } else if (status >= 500 && status <= 599) { fail = 'ws_unavailable'; action = 'backoff'; }
    else { fail = 'ws_blocked'; action = 'backoff'; }
    return { fail, action, dk: DK[fail] ?? null, retry_after_s: ra };
  };
  const wsCases = [
    ['502 without headers', 502, null, null], ['503 with Retry-After is still ws_unavailable', 503, null, '30'], ['500', 500, null, null],
    ['400 proto_unsupported in X-DK-Error (empty body)', 400, 'proto_unsupported', null], ['426 app_outdated', 426, 'app_outdated', '5'], ['403 device_revoked', 403, 'device_revoked', null], ['403 device_quarantined', 403, 'device_quarantined', null],
    ['503 stays ws_unavailable even with a known code', 503, 'rate_limited', null], ['429 without code', 429, null, '120'], ['429 with code', 429, 'rate_limited', '7200'], ['503 with desktop_disabled is still a 5xx', 503, 'desktop_disabled', '10'], ['403 desktop_disabled', 403, 'desktop_disabled', null],
    ['404 without code: not a server decision', 404, null, null], ['403 with an invalid code (upper case): ignored', 403, 'Device_Revoked', null], ['device_unknown', 401, 'device_unknown', null],
    ['Retry-After as an HTTP date is ignored', 429, null, 'Wed, 21 Oct 2015 07:28:00 GMT'], ['Retry-After negative is ignored', 429, null, '-5'], ['Retry-After fractional is ignored', 429, null, '1.5'],
  ].map(([name, status, x_dk_error, retry_after]) => ({ name, input: { status, x_dk_error, retry_after }, expect: wsReject({ status, x_dk_error, retry_after }) }));
  // local port caller (LOCAL-PORT.md 3.1): the Windows decision table (CallerPolicy.Decide); first failing rule wins
  const BROWSERS = { 'chrome.exe': ['Google LLC'], 'msedge.exe': ['Microsoft Corporation'], 'firefox.exe': ['Mozilla Corporation'], 'brave.exe': ['Brave Software, Inc.'], 'opera.exe': ['Opera Norway AS'], 'vivaldi.exe': ['Vivaldi Technologies AS'], 'browser.exe': ['YANDEX LLC'] };
  const baseName = (p) => { const i = Math.max(p.lastIndexOf('\\'), p.lastIndexOf('/')); return (i >= 0 ? p.slice(i + 1) : p).trim().toLowerCase(); };
  const callerDecide = (c) => {
    if (c === null) return { ok: false, reason: 'caller_unknown' };
    if (c.pid <= 4) return { ok: false, reason: 'caller_system' };
    if (!c.image_path) return { ok: false, reason: 'caller_image' };
    const orgs = BROWSERS[baseName(c.image_path)];
    if (!orgs) return { ok: false, reason: 'caller_not_browser' };
    if (c.session_id <= 0) return { ok: false, reason: 'caller_session' };
    if (!c.signature_valid) return { ok: false, reason: 'caller_unsigned' };
    if (c.signer_org === null || !orgs.includes(c.signer_org)) return { ok: false, reason: 'caller_signer' };
    return { ok: true, reason: 'ok' };
  };
  const cl = (o = {}) => ({ pid: 4242, image_path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', session_id: 1, signature_valid: true, signer_org: 'Google LLC', ...o });
  const callerCases = [
    ['Chrome, valid signature', cl()], ['Edge', cl({ image_path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', signer_org: 'Microsoft Corporation' })],
    ['Firefox', cl({ image_path: 'C:\\Program Files\\Mozilla Firefox\\firefox.exe', signer_org: 'Mozilla Corporation' })], ['Brave', cl({ image_path: 'C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe', signer_org: 'Brave Software, Inc.' })],
    ['file name is case-insensitive', cl({ image_path: 'C:\\Program Files\\Google\\Chrome\\Application\\CHROME.EXE' })],
    ['caller not identified (fail-closed)', null], ['system process', cl({ pid: 4 })], ['no image path', cl({ image_path: null })],
    ['not a browser (python.exe)', cl({ image_path: 'C:\\Python312\\python.exe', signer_org: 'Python Software Foundation' })], ['browser name, but session 0', cl({ session_id: 0 })], ['browser name, session unknown', cl({ session_id: -1 })],
    ['browser name, unsigned copy in a temp folder', cl({ image_path: 'C:\\Users\\u\\AppData\\Local\\Temp\\chrome.exe', signature_valid: false, signer_org: null })],
    ['browser name, valid signature of another company', cl({ signer_org: 'Evil Corp' })], ['signer is another browser maker', cl({ signer_org: 'Mozilla Corporation' })], ['signer organisation missing', cl({ signer_org: null })],
    ['signer organisation differs by case', cl({ signer_org: 'google llc' })],
  ].map(([name, caller]) => ({ name, caller, expect: callerDecide(caller) }));
  assert(regCases[0].expect.wait_ms === 300000 && regCases[4].expect.wait_ms === 3780000 && regCases[7].expect.hold === false, 'client rules: registration wait');
  assert(wsCases[0].expect.dk === 'DK-SRV-2' && wsCases[0].expect.fail === 'ws_unavailable', 'client rules: ws 5xx');
  files['client-rules.json'] = { ...meta('client-rules.json', 'Client rules (2026-11-30), PROTOCOL.md 2.7 and LOCAL-PORT.md 3.1. constants: numbers. registration_wait: the wait after a register/begin|finish error (default branch: terminal-state codes, desktop_disabled, registration_paused and clock_skew have their own rules); input.backoff_ms is the already drawn exponential backoff, input.u is the jitter draw in [0,1); jitter = floor(u*0.2*ms) added, never subtracting; Retry-After is clamped to 3600 s. registration_paused: min(6 h, max(Retry-After, 15 min)). retry_after_wait: generic wait with Retry-After and jitter. config_refresh: refresh when expires_at - now < 3 h. intent_retry: v1 REST intent resend (same body, max 2 retries, delays 300 and 1000 ms, offer not expired or cancelled, status 0 or 5xx only). ws_upgrade_reject: the app decision for a non-101 upgrade answer (X-DK-Error header, Retry-After seconds). caller_windows: LOCAL-PORT.md 3.1 decision on the identified peer process (Windows table; Linux and macOS decisions are not vectorised: inputs are OS facts).'),
    constants: { refusal_min_ms: REFUSAL_MIN_MS, retry_after_cap_ms: RA_CAP_MS, jitter_max: JITTER, paused_min_ms: PAUSED_MIN_MS, paused_max_ms: PAUSED_MAX_MS, config_refresh_ahead_ms: CFG_AHEAD_MS, config_refresh_check_ms: 300000, intent_retry_delays_ms: INTENT_DELAYS_MS },
    registration_wait: regCases, registration_paused: pausedCases, retry_after_wait: raCases, config_refresh: cfgCases, intent_retry: intentCases, ws_upgrade_reject: wsCases,
    caller_windows: { browsers: Object.entries(BROWSERS).map(([image, signer_orgs]) => ({ image, signer_orgs })), cases: callerCases } };
}

// ------------------------------------------------------------------------------------------------ write / check
const big2str = (k, v) => (typeof v === 'bigint' ? v.toString() : v);
let changed = 0;
fs.mkdirSync(OUT, { recursive: true });
for (const [name, data] of Object.entries(files)) {
  const text = JSON.stringify(data, big2str, 2) + '\n';
  const p = path.join(OUT, name);
  const old = fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : null;
  if (old !== text) { changed++; if (!CHECK) fs.writeFileSync(p, text); }
  console.log(`${old === text ? 'same   ' : CHECK ? 'DIFFERS' : 'written'} ${name}  sha256=${hex(sha256(utf8(text))).slice(0, 16)}`);
}
if (CHECK && changed) { console.error(`${changed} vector file(s) differ`); process.exit(1); }
