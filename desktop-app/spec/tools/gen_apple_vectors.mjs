#!/usr/bin/env node
// OB desktop protocol v1 - macOS (App Attest) REFERENCE vector generator: spec/test-vectors/apple.json (APPLE.md).
//
//   node desktop-app/spec/tools/gen_apple_vectors.mjs           # writes apple.json
//   node desktop-app/spec/tools/gen_apple_vectors.mjs --check   # recomputes and fails if apple.json would change
//
// Zero dependencies (Node >= 20: node:crypto). FULLY DETERMINISTIC: every EC key is derived from a PUBLIC label with SHA-256 and every ECDSA
// signature uses RFC 6979 deterministic k (implemented below with BigInt; each signature is re-verified with node:crypto), so a re-run gives a
// byte-identical file. The CA, the "Apple" certificates and all keys here are TEST material ONLY: the test root is NOT Apple's App Attestation
// Root CA, a production server must never trust it. The real Apple root is configured on the server (desktop.apple.root_pem) by the owner.
//
// What the file contains (APPLE.md section 9):
//   cbor            strict CBOR decoder conformance (hex input -> ok value / error code), shared by the PHP server and the Swift client (ObCore)
//   identity        serial / UUID client hashes (INVENTORY H) -> reg source (APPLE.md 5)
//   ca              test root + intermediate (PEM / DER b64)
//   registration    full macOS registration: begin block, server nonce, clientData (M("ob.dk.apple.attest.v1", ...)), clientDataHash,
//                   attestation object, finish block, DSK binding signature, expected server results
//   attestation_negative   mutated attestation objects with the expected refusal reason
//   assertions      heartbeat / intent assertions (counter 1, 2) + negative cases (replay, other key, other RP ID, other clientData)
//   apple_doc_sample   Apple's own published sample (Attestation Object Validation Guide, iOS, 2026) with the values our parser must extract
'use strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.resolve(HERE, '..', 'test-vectors', 'apple.json');
const CHECK = process.argv.includes('--check');

// ------------------------------------------------------------------------------------------------ bytes
const utf8 = (s) => Buffer.from(s, 'utf8');
const cat = (...xs) => Buffer.concat(xs.map((x) => (Buffer.isBuffer(x) ? x : Buffer.from(x))));
const H = (alg, b) => crypto.createHash(alg).update(b).digest();
const sha256 = (b) => H('sha256', b);
const hex = (b) => Buffer.from(b).toString('hex');
const b64u = (b) => Buffer.from(b).toString('base64url');
const b64 = (b) => Buffer.from(b).toString('base64');
function assert(c, m) { if (!c) throw new Error('self-check failed: ' + m); }
const bigOf = (b) => (b.length ? BigInt('0x' + hex(b)) : 0n);
const bytesOf = (v, len) => Buffer.from(v.toString(16).padStart(len * 2, '0'), 'hex');

// ------------------------------------------------------------------------------------------------ canonical JSON (CRYPTO.md 2, OB-CJ1; same as gen_vectors.mjs)
function canon(v) {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') { assert(Number.isSafeInteger(v), 'int'); return String(v); }
  if (typeof v === 'string') return '"' + v.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  const keys = Object.keys(v).sort((a, b) => (Buffer.compare(utf8(a), utf8(b))));
  assert(keys.length > 0, 'empty object');
  return '{' + keys.map((k) => canon(k) + ':' + canon(v[k])).join(',') + '}';
}
const M = (label, doc) => cat(utf8(label), [0], utf8(canon(doc)));

// ------------------------------------------------------------------------------------------------ EC (short Weierstrass, a = -3) + RFC 6979
const CURVES = {
  'P-256': {
    p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
    b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
    n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
    gx: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
    gy: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
    len: 32, oid: '1.2.840.10045.3.1.7', ecdh: 'prime256v1',
  },
  'P-384': {
    p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
    b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
    n: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
    gx: 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n,
    gy: 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn,
    len: 48, oid: '1.3.132.0.34', ecdh: 'secp384r1',
  },
};
const mod = (a, m) => ((a % m) + m) % m;
function inv(a, m) { let [x, y, r0, r1] = [1n, 0n, mod(a, m), m]; while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [x, y] = [y, x - q * y]; } return mod(x, m); }
function add(c, P, Q) {
  if (P === null) return Q;
  if (Q === null) return P;
  if (P[0] === Q[0] && mod(P[1] + Q[1], c.p) === 0n) return null;
  const l = P[0] === Q[0] ? mod((3n * P[0] * P[0] - 3n) * inv(2n * P[1], c.p), c.p) : mod((Q[1] - P[1]) * inv(Q[0] - P[0], c.p), c.p);
  const x = mod(l * l - P[0] - Q[0], c.p);
  return [x, mod(l * (P[0] - x) - P[1], c.p)];
}
function mul(c, k, P) { let R = null; let A = P; while (k > 0n) { if (k & 1n) R = add(c, R, A); A = add(c, A, A); k >>= 1n; } return R; }
const bitlen = (n) => n.toString(2).length;

/** Deterministic test key from a public label. */
function ecKey(curve, label) {
  const c = CURVES[curve];
  const d = mod(bigOf(H(c.len === 32 ? 'sha256' : 'sha384', utf8('ob-apple-test-key|' + label))), c.n - 1n) + 1n;
  const Q = mul(c, d, [c.gx, c.gy]);
  const point = cat([4], bytesOf(Q[0], c.len), bytesOf(Q[1], c.len));
  // cross-check our point math with OpenSSL
  const ecdh = crypto.createECDH(c.ecdh);
  ecdh.setPrivateKey(bytesOf(d, c.len));
  assert(Buffer.compare(ecdh.getPublicKey(), point) === 0, 'EC point ' + label);
  const spki = seq(seq(oid('1.2.840.10045.2.1'), oid(c.oid)), bitstr(point));
  return { curve, c, d, point, spki, pub: crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' }) };
}

/** RFC 6979 deterministic ECDSA; returns {r, s} BigInts. `hashAlg` hashes the message (sha256 / sha384). */
function sign6979(key, hashAlg, msg) {
  const { c, d } = key;
  const qlen = bitlen(c.n);
  const rlen = Math.ceil(qlen / 8);
  const h1 = H(hashAlg, msg);
  const bits2int = (b) => { let v = bigOf(b); const bl = b.length * 8; if (bl > qlen) v >>= BigInt(bl - qlen); return v; };
  const int2oct = (x) => bytesOf(x, rlen);
  const bits2oct = (b) => int2oct(mod(bits2int(b), c.n));
  const hm = (k, ...xs) => crypto.createHmac(hashAlg, k).update(cat(...xs)).digest();
  const hlen = h1.length;
  let V = Buffer.alloc(hlen, 1);
  let K = Buffer.alloc(hlen, 0);
  K = hm(K, V, [0], int2oct(d), bits2oct(h1)); V = hm(K, V);
  K = hm(K, V, [1], int2oct(d), bits2oct(h1)); V = hm(K, V);
  const e = bits2int(h1);
  for (;;) {
    let T = Buffer.alloc(0);
    while (T.length * 8 < qlen) { V = hm(K, V); T = cat(T, V); }
    const k = bits2int(T);
    if (k >= 1n && k < c.n) {
      const R = mul(c, k, [c.gx, c.gy]);
      const r = mod(R[0], c.n);
      const s = mod(inv(k, c.n) * (e + r * d), c.n);
      if (r !== 0n && s !== 0n) return { r, s };
    }
    K = hm(K, V, [0]); V = hm(K, V);
  }
}
const sigDer = ({ r, s }) => seq(int(r), int(s));
function signDer(key, hashAlg, msg) {
  const der = sigDer(sign6979(key, hashAlg, msg));
  assert(crypto.verify(hashAlg, msg, key.pub, der), 'ecdsa self-verify');
  return der;
}
function signRaw(key, msg) { // ES256 raw r||s (JOSE / CryptoKit rawRepresentation)
  const { r, s } = sign6979(key, 'sha256', msg);
  const raw = cat(bytesOf(r, 32), bytesOf(s, 32));
  assert(crypto.verify('sha256', msg, { key: key.pub, dsaEncoding: 'ieee-p1363' }, raw), 'es256 raw self-verify');
  return raw;
}

// ------------------------------------------------------------------------------------------------ DER
function dlen(n) { if (n < 0x80) return Buffer.from([n]); const b = []; while (n) { b.unshift(n & 0xff); n >>= 8; } return Buffer.from([0x80 | b.length, ...b]); }
const tlv = (tag, body) => cat([tag], dlen(body.length), body);
const seq = (...xs) => tlv(0x30, cat(...xs));
const set = (...xs) => tlv(0x31, cat(...xs));
function int(v) { let b = typeof v === 'bigint' ? Buffer.from(v.toString(16).padStart(2, '0').replace(/^(.(..)*)$/, '0$1'), 'hex') : Buffer.from(v); while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.subarray(1); if (b[0] & 0x80) b = cat([0], b); return tlv(0x02, b); }
function oid(s) {
  const p = s.split('.').map(Number);
  const out = [40 * p[0] + p[1]];
  for (const v of p.slice(2)) { const t = []; let x = v; do { t.unshift(x & 0x7f); x = Math.floor(x / 128); } while (x); for (let i = 0; i < t.length - 1; i++) t[i] |= 0x80; out.push(...t); }
  return tlv(0x06, Buffer.from(out));
}
const octet = (b) => tlv(0x04, b);
const bitstr = (b) => tlv(0x03, cat([0], b));
const utf8str = (s) => tlv(0x0c, utf8(s));
const bool = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0]));
const ctx = (n, body) => tlv(0xa0 | n, body);
const utc = (d) => tlv(0x17, utf8(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));
const name = (cn, o) => seq(set(seq(oid('2.5.4.3'), utf8str(cn))), set(seq(oid('2.5.4.10'), utf8str(o))));
const ext = (id, critical, value) => seq(oid(id), ...(critical ? [bool(true)] : []), octet(value));
const ECDSA = { sha256: '1.2.840.10045.4.3.2', sha384: '1.2.840.10045.4.3.3' };

function cert({ serial, subject, issuer, from, to, key, signer, hashAlg, exts }) {
  const alg = seq(oid(ECDSA[hashAlg]));
  const tbs = seq(ctx(0, int(2n)), int(BigInt(serial)), alg, issuer, seq(utc(from), utc(to)), subject, key.spki, ctx(3, seq(...exts)));
  return seq(tbs, alg, bitstr(signDer(signer, hashAlg, tbs)));
}
const pem = (der) => '-----BEGIN CERTIFICATE-----\n' + b64(der).match(/.{1,64}/g).join('\n') + '\n-----END CERTIFICATE-----\n';
const caExts = (pathlen) => [ext('2.5.29.19', true, seq(bool(true), ...(pathlen === null ? [] : [int(BigInt(pathlen))]))), ext('2.5.29.15', true, tlv(0x03, Buffer.from([1, 0x06])))];

// ------------------------------------------------------------------------------------------------ CBOR (encoder for the vectors; definite lengths, no floats)
function cbHead(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
  if (n < 0x10000) return cat([(major << 5) | 25], [n >> 8, n & 0xff]);
  const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b;
}
function cbor(v) {
  if (v === null) return Buffer.from([0xf6]);
  if (v === true) return Buffer.from([0xf5]);
  if (v === false) return Buffer.from([0xf4]);
  if (typeof v === 'number') return v >= 0 ? cbHead(0, v) : cbHead(1, -1 - v);
  if (typeof v === 'string') { const b = utf8(v); return cat(cbHead(3, b.length), b); }
  if (Buffer.isBuffer(v)) return cat(cbHead(2, v.length), v);
  if (Array.isArray(v)) return cat(cbHead(4, v.length), ...v.map(cbor));
  if (v instanceof Map) return cat(cbHead(5, v.size), ...[...v].map(([k, x]) => cat(cbor(k), cbor(x))));
  return cbor(new Map(Object.entries(v)));
}

// ------------------------------------------------------------------------------------------------ App Attest constants (Apple: "Validating apps that connect to your server")
const OID_NONCE = '1.2.840.113635.100.8.2';
const OID_ACL = '1.2.840.113635.100.8.6';
const ACL_MACOS_FULL = Buffer.from('MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB', 'base64');
// a REDUCED policy: the same blob without the `osgn` (signing / security) clause (only for the negative vector; the real reduced-security value is unknown)
const ACL_REDUCED = seq(utf8str('11'), seq(seq(utf8str('ok'), ctx(1, bool(true))), seq(utf8str('oa'), ctx(1, bool(true))), seq(utf8str('odel'), ctx(1, bool(true)))));
const AAGUID_PROD = cat(utf8('appattest'), Buffer.alloc(7));
const AAGUID_DEV = utf8('appattestdevelop');
// the App Attest SANDBOX (Apple "Preparing to use the App Attest service" -> Test your implementation: a development-signed app without the
// production appattest-environment entitlement). A development environment accepts it next to appattestdevelop; production never (2026-12-12,
// an Apple Development build of ObOvoz on macOS 27.2.1 was refused with reason aaguid)
const AAGUID_SANDBOX = utf8('appattestsandbox');
const AAGUID_UNKNOWN = utf8('appattestfuture0');

const TEAM = 'OBTEST0001';
const APP = 'uz.openbudget.desktop';
const APP_ID = `${TEAM}.${APP}`;
const NOW = Date.UTC(2026, 10, 27, 12, 0, 0);
const day = 86400000;

const root = ecKey('P-384', 'root');
const inter = ecKey('P-384', 'intermediate');
const rootDer = cert({ serial: 1, subject: name('OB TEST App Attestation Root CA', 'OB TEST - NOT APPLE'), issuer: name('OB TEST App Attestation Root CA', 'OB TEST - NOT APPLE'),
  from: new Date(Date.UTC(2025, 0, 1)), to: new Date(Date.UTC(2035, 0, 1)), key: root, signer: root, hashAlg: 'sha384', exts: caExts(null) });
const interDer = cert({ serial: 2, subject: name('OB TEST App Attestation CA 1', 'OB TEST - NOT APPLE'), issuer: name('OB TEST App Attestation Root CA', 'OB TEST - NOT APPLE'),
  from: new Date(Date.UTC(2025, 0, 1)), to: new Date(Date.UTC(2030, 0, 1)), key: inter, signer: root, hashAlg: 'sha384', exts: caExts(0) });
// an UNTRUSTED chain with the same names (signature does not verify against the trusted root)
const evilRoot = ecKey('P-384', 'evil-root');
const evilInter = ecKey('P-384', 'evil-intermediate');
const evilInterDer = cert({ serial: 2, subject: name('OB TEST App Attestation CA 1', 'OB TEST - NOT APPLE'), issuer: name('OB TEST App Attestation Root CA', 'OB TEST - NOT APPLE'),
  from: new Date(Date.UTC(2025, 0, 1)), to: new Date(Date.UTC(2030, 0, 1)), key: evilInter, signer: evilRoot, hashAlg: 'sha384', exts: caExts(0) });

function coseKey(point) { return new Map([[1, 2], [3, -7], [-1, 1], [-2, point.subarray(1, 33)], [-3, point.subarray(33, 65)]]); }

/** A test attestation object. All fields overridable for the negative vectors. */
function attestation(o) {
  const cred = o.cred;
  const keyId = sha256(cred.point);
  const extMap = new Map();
  if (o.bundleVersion !== null) extMap.set('apple_bundle_version_01', o.bundleVersion ?? '1.0.0');
  if (o.category !== null) { const b = Buffer.alloc(4); b.writeUInt32LE(o.category ?? 6); extMap.set('apple_validation_category_01', b); }
  const authData = cat(o.rpIdHash ?? sha256(utf8(APP_ID)), [o.flags ?? 0x40], Buffer.from([0, 0, 0, o.counter ?? 0]), o.aaguid ?? AAGUID_PROD,
    [0, 32], o.credId ?? keyId, cbor(coseKey(o.cosePoint ?? cred.point)), extMap.size ? cbor(extMap) : Buffer.alloc(0));
  const nonce = sha256(cat(authData, o.clientDataHash));
  const leafExts = [ext('2.5.29.19', true, o.leafCA ? seq(bool(true)) : seq()), ext('2.5.29.15', true, tlv(0x03, Buffer.from([4, 0xf0]))), ext(OID_NONCE, false, seq(ctx(1, octet(o.nonceOverride ?? nonce))))];
  if (o.acl !== null) leafExts.push(ext(OID_ACL, false, seq(ctx(3, octet(o.acl ?? ACL_MACOS_FULL)))));
  const leaf = cert({ serial: 1000 + (o.serial ?? 1), subject: seq(set(seq(oid('2.5.4.3'), utf8str(hex(keyId)))), set(seq(oid('2.5.4.11'), utf8str('AAA Certification'))), set(seq(oid('2.5.4.10'), utf8str('OB TEST - NOT APPLE')))),
    issuer: name('OB TEST App Attestation CA 1', 'OB TEST - NOT APPLE'), from: new Date(NOW - day), to: new Date(NOW + 2 * day), key: cred, signer: o.signer ?? inter, hashAlg: 'sha256', exts: leafExts });
  const obj = new Map([['fmt', o.fmt ?? 'apple-appattest'], ['attStmt', new Map([['x5c', [leaf, o.interDer ?? interDer]], ['receipt', utf8('OB TEST RECEIPT (not an Apple receipt)')]])], ['authData', authData]]);
  return { object: cat(cbor(obj), o.trailing ?? Buffer.alloc(0)), keyId, authData, nonce, leaf };
}

// ------------------------------------------------------------------------------------------------ identity (INVENTORY 4.4 H, clean ASCII inputs only)
const nSimple = (s) => s.trim().replace(/\s+/g, ' ').replace(/[a-z]/g, (ch) => ch.toUpperCase());
const fieldHash = (p, v) => hex(sha256(utf8(`ob-dk-h1|${p}|${v}`)));
const serialHash = (raw) => fieldHash('system.serial', nSimple(raw));
const uuidHash = (raw) => fieldHash('firmware.smbios_uuid', nSimple(raw).replace(/^\{|\}$/g, '').replace(/-/g, '').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5'));
const regInput = (sh, uh) => 'reg1|desktop|mac|' + hex(sha256(utf8(sh + '|' + uh)));
const regSource = (sh, uh) => hex(sha256(utf8(regInput(sh, uh))));
const identity = [
  { serial: 'C02ZK0ABMD6T', uuid: '5A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9' },
  { serial: ' fvfxk1abq6l4 ', uuid: '{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}' },
  { serial: 'H9WQ2LLX0R', uuid: '00112233445566778899AABBCCDDEEFF' },
].map((x) => { const sh = serialHash(x.serial); const uh = uuidHash(x.uuid); return { ...x, serial_hash: sh, uuid_hash: uh, reg_input: regInput(sh, uh), reg_source: regSource(sh, uh) }; });
const pepper = sha256(utf8('ob-apple-test-pepper'));
identity.forEach((x) => { x.reg_fp_hmac = hex(crypto.createHmac('sha256', pepper).update(utf8(x.reg_input)).digest()); });

// ------------------------------------------------------------------------------------------------ registration flow
const cred = ecKey('P-256', 'app-attest-credential');
const dsk = ecKey('P-256', 'secure-enclave-dsk');
const regSession = b64u(sha256(utf8('reg_session')).subarray(0, 16));
const nonce32 = b64u(sha256(utf8('apple-register-nonce')));
const id0 = identity[0];
const keyIdB64 = b64u(sha256(cred.point));
const beginBlock = { dsk_spki: b64u(dsk.spki), hw_model: 'Mac15,12', os: '27.1', arch: 'arm64', posture: { sip: true, security: 'full', vmm: false, translated: false } };
const invHash = hex(sha256(utf8('inventory-canonical-bytes-placeholder')));
const clientDoc = { dsk: hex(sha256(dsk.spki)), hw_model: beginBlock.hw_model, inv: invHash, key_id: keyIdB64, nonce: nonce32, os: beginBlock.os, reg_session: regSession,
  serial_hash: id0.serial_hash, uuid_hash: id0.uuid_hash };
const clientData = M('ob.dk.apple.attest.v1', clientDoc);
const clientDataHash = sha256(clientData);
const good = attestation({ cred, clientDataHash });
const dskDoc = { key_id: keyIdB64, nonce: nonce32, reg_session: regSession };
const dskMsg = M('ob.dk.apple.dsk.v1', dskDoc);
const dskSig = signRaw(dsk, dskMsg);
const finishBlock = { attestation_b64: b64u(good.object), key_id_b64: keyIdB64, serial_hash: id0.serial_hash, uuid_hash: id0.uuid_hash, hw_model: beginBlock.hw_model, os: beginBlock.os, dsk_sig: b64u(dskSig) };

const config = { team_id: TEAM, app_id: APP, environment: 'production', validation_categories: [6], acl_policy: 'strict', now_ms: NOW, root_pem: pem(rootDer) };
const credPem = '-----BEGIN PUBLIC KEY-----\n' + b64(cred.spki).match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----\n';

// negative attestations: [name, overrides, verify-time overrides, expected reason]
const other = ecKey('P-256', 'other-credential');
const neg = [];
const addNeg = (nm, o, v, reason) => { const a = attestation({ cred, clientDataHash, ...o }); neg.push({ name: nm, attestation_b64: b64u(a.object), key_id_b64: v.keyId ?? keyIdB64, client_data_hash_hex: hex(v.cdh ?? clientDataHash), config: v.config ?? {}, now_ms: v.now ?? NOW, error: 'apple_attest_invalid', reason }); };
addNeg('wrong_challenge', {}, { cdh: sha256(utf8('another challenge')) }, 'nonce');
addNeg('nonce_ext_tampered', { nonceOverride: sha256(utf8('x')) }, {}, 'nonce');
addNeg('acl_reduced_security', { acl: ACL_REDUCED }, {}, 'acl');
addNeg('acl_missing', { acl: null }, {}, 'acl');
addNeg('aaguid_development_in_production', { aaguid: AAGUID_DEV }, {}, 'aaguid');
addNeg('aaguid_production_in_development', {}, { config: { environment: 'development', validation_categories: [3, 6] } }, 'aaguid');
addNeg('counter_not_zero', { counter: 1 }, {}, 'counter');
addNeg('other_team_rp_id', { rpIdHash: sha256(utf8('ZZTEST9999.' + APP)) }, {}, 'rp_id');
addNeg('key_id_mismatch', {}, { keyId: b64u(sha256(other.point)) }, 'key_id');
addNeg('credential_id_mismatch', { credId: sha256(other.point) }, {}, 'credential_id');
addNeg('cose_key_mismatch', { cosePoint: other.point }, {}, 'cose_key');
addNeg('category_development', { category: 3 }, {}, 'category');
addNeg('category_missing', { category: null }, {}, 'category');
addNeg('untrusted_chain', { signer: evilInter, interDer: evilInterDer }, {}, 'chain');
addNeg('leaf_expired', {}, { now: NOW + 5 * day }, 'expired');
addNeg('fmt_not_apple', { fmt: 'packed' }, {}, 'fmt');
addNeg('cbor_trailing_bytes', { trailing: Buffer.from([0x00]) }, {}, 'cbor');
addNeg('bundle_version_below_min', { bundleVersion: '0.9.0' }, { config: { min_bundle_version: '1.0.0' } }, 'bundle_version');
// 2026-11-28 (macOS audit): an issuer must be a CA with keyUsage keyCertSign, the leaf must not be a CA (RFC 5280 4.2.1.3 / 4.2.1.9)
const noKcsInter = ecKey('P-384', 'intermediate-without-keycertsign');
const noKcsInterDer = cert({ serial: 3, subject: name('OB TEST App Attestation CA 1', 'OB TEST - NOT APPLE'), issuer: name('OB TEST App Attestation Root CA', 'OB TEST - NOT APPLE'),
  from: new Date(Date.UTC(2025, 0, 1)), to: new Date(Date.UTC(2030, 0, 1)), key: noKcsInter, signer: root, hashAlg: 'sha384',
  exts: [ext('2.5.29.19', true, seq(bool(true), int(0n))), ext('2.5.29.15', true, tlv(0x03, Buffer.from([7, 0x80])))] });
addNeg('issuer_without_keycertsign', { signer: noKcsInter, interDer: noKcsInterDer }, {}, 'chain');
addNeg('leaf_is_ca', { leafCA: true }, {}, 'chain');
// 2026-12-12: the sandbox AAGUID passes only in development; an unknown 16-byte value never passes
addNeg('aaguid_sandbox_in_production', { aaguid: AAGUID_SANDBOX, category: 6 }, {}, 'aaguid');
addNeg('aaguid_unknown_in_development', { aaguid: AAGUID_UNKNOWN, category: 3 }, { config: { environment: 'development', validation_categories: [3, 6] } }, 'aaguid');
// development environment: accepted with the development config
const devAtt = attestation({ cred, clientDataHash, aaguid: AAGUID_DEV, category: 3, serial: 2 });
const sandboxAtt = attestation({ cred, clientDataHash, aaguid: AAGUID_SANDBOX, category: 3, serial: 2 });

// Mac App Store registration (APPLE.md 4.7): no serial / UUID; identity = the attested key; the DeviceCheck token hash is in the clientData;
// launch validation category 4 (App Store). Its own credential so its key id / reg source differ from the Developer ID flow.
const credStore = ecKey('P-256', 'app-attest-credential-store');
const keyIdStoreB64 = b64u(sha256(credStore.point));
const dcToken = sha256(utf8('devicecheck-token-1')).toString('hex') + sha256(utf8('devicecheck-token-2')).toString('hex');   // stands for the opaque DCDevice blob
const dcTokenBytes = utf8(dcToken);
const beginStore = { ...beginBlock, channel: 'store' };
const clientDocStore = { dc: hex(sha256(dcTokenBytes)), dsk: hex(sha256(dsk.spki)), hw_model: beginBlock.hw_model, inv: invHash, key_id: keyIdStoreB64, nonce: nonce32, os: beginBlock.os, reg_session: regSession };
const clientDataStore = M('ob.dk.apple.attest.store.v1', clientDocStore);
const clientDataStoreHash = sha256(clientDataStore);
const goodStore = attestation({ cred: credStore, clientDataHash: clientDataStoreHash, category: 4, serial: 3 });
const dskDocStore = { key_id: keyIdStoreB64, nonce: nonce32, reg_session: regSession };
const dskSigStore = signRaw(dsk, M('ob.dk.apple.dsk.v1', dskDocStore));
const finishStore = { channel: 'store', attestation_b64: b64u(goodStore.object), key_id_b64: keyIdStoreB64, hw_model: beginBlock.hw_model, os: beginBlock.os, dsk_sig: b64u(dskSigStore), devicecheck_token: b64u(dcTokenBytes) };
const storeRegSource = hex(sha256(utf8('reg1|desktop|mac-store|' + hex(goodStore.keyId))));
const storeDevIdCat = attestation({ cred: credStore, clientDataHash: clientDataStoreHash, category: 6, serial: 4 });

// assertions (heartbeat, intent)
function assertion(key, counter, cdh, rp) {
  const authData = cat(rp ?? sha256(utf8(APP_ID)), [0x00], Buffer.from([0, 0, 0, counter]));
  const n = sha256(cat(authData, cdh));
  return { object: cbor(new Map([['signature', signDer(key, 'sha256', n)], ['authenticatorData', authData]])), authData, nonce: n };
}
const hbDoc = { device_id: '0123456789abcdef0123456789abcdef', fp_all: hex(sha256(utf8('fp'))), n: b64u(sha256(utf8('hb-chain-n'))), seq: 1, state: 'online', ts: NOW };
const hbMsg = M('ob.dk.hb.v1', hbDoc);
const hbCdh = sha256(hbMsg);
const as1 = assertion(cred, 1, hbCdh);
const intentDoc = { device_id: hbDoc.device_id, n: b64u(sha256(utf8('offer-n'))), offer_id: b64u(sha256(utf8('offer')).subarray(0, 16)), ts: NOW + 1000 };
const intentMsg = M('ob.dk.vote.v1', intentDoc);
const intentCdh = sha256(intentMsg);
const as2 = assertion(cred, 2, intentCdh);
const assertions = {
  public_key_pem: credPem,
  positive: [
    { name: 'heartbeat_counter_1', label: 'ob.dk.hb.v1', doc: hbDoc, message_hex: hex(hbMsg), client_data_hash_hex: hex(hbCdh), assertion_b64: b64u(as1.object), previous_counter: 0, counter: 1,
      dsk_sig: b64u(signRaw(dsk, hbMsg)) },
    { name: 'intent_counter_2', label: 'ob.dk.vote.v1', doc: intentDoc, message_hex: hex(intentMsg), client_data_hash_hex: hex(intentCdh), assertion_b64: b64u(as2.object), previous_counter: 1, counter: 2,
      dsk_sig: b64u(signRaw(dsk, intentMsg)) },
  ],
  negative: [
    { name: 'replay_same_counter', assertion_b64: b64u(as1.object), client_data_hash_hex: hex(hbCdh), previous_counter: 1, error: 'apple_assertion_replay', reason: 'counter' },
    { name: 'counter_went_back', assertion_b64: b64u(as1.object), client_data_hash_hex: hex(hbCdh), previous_counter: 2, error: 'apple_assertion_replay', reason: 'counter' },
    { name: 'other_client_data', assertion_b64: b64u(as1.object), client_data_hash_hex: hex(intentCdh), previous_counter: 0, error: 'apple_assertion_invalid', reason: 'signature' },
    { name: 'other_key', assertion_b64: b64u(assertion(other, 1, hbCdh).object), client_data_hash_hex: hex(hbCdh), previous_counter: 0, error: 'apple_assertion_invalid', reason: 'signature' },
    { name: 'other_rp_id', assertion_b64: b64u(assertion(cred, 1, hbCdh, sha256(utf8('ZZTEST9999.' + APP))).object), client_data_hash_hex: hex(hbCdh), previous_counter: 0, error: 'apple_assertion_invalid', reason: 'rp_id' },
    { name: 'not_a_map', assertion_b64: b64u(cbor([1, 2])), client_data_hash_hex: hex(hbCdh), previous_counter: 0, error: 'apple_assertion_invalid', reason: 'cbor' },
  ],
};

// ------------------------------------------------------------------------------------------------ CBOR decoder conformance
const cb = (h) => h.replace(/\s+/g, '');
const deep = (n) => '81'.repeat(n) + '00';
const cborCases = [
  { name: 'uint_small', hex: '17', ok: 23 },
  { name: 'uint_1byte', hex: '1818', ok: 24 },
  { name: 'uint_8byte', hex: '1b000000000000ffff', ok: 65535 },
  { name: 'negint', hex: '3863', ok: -100 },
  { name: 'bytes', hex: '43010203', ok: { bytes_hex: '010203' } },
  { name: 'text_utf8', hex: '69' + hex(utf8("O'zbekist")), ok: "O'zbekist" },
  { name: 'array', hex: '83010203', ok: [1, 2, 3] },
  { name: 'map_text_and_int_keys', hex: cb('a2 01 02 61 61 f5'), ok: { map: [[1, 2], ['a', true]] } },
  { name: 'null_true_false', hex: '83f6f5f4', ok: [null, true, false] },
  { name: 'depth_8_ok', hex: deep(7), ok: 'depth 8' },
  { name: 'depth_9_refused', hex: deep(8), error: 'too_deep' },
  { name: 'indefinite_bytes_refused', hex: '5f42010243030405ff', error: 'indefinite' },
  { name: 'indefinite_array_refused', hex: '9f0102ff', error: 'indefinite' },
  { name: 'float_refused', hex: 'f93c00', error: 'float' },
  { name: 'double_refused', hex: 'fb3ff0000000000000', error: 'float' },
  { name: 'undefined_refused', hex: 'f7', error: 'simple' },
  { name: 'tag_refused', hex: 'c11a514b67b0', error: 'tag' },
  { name: 'duplicate_key_refused', hex: cb('a2 6161 01 6161 02'), error: 'dup_key' },
  { name: 'non_scalar_key_refused', hex: cb('a1 41 00 01'), error: 'bad_key' },
  { name: 'truncated_refused', hex: '43 0102'.replace(/\s/g, ''), error: 'truncated' },
  { name: 'huge_length_refused', hex: '5affffffff00', error: 'truncated' },
  { name: 'uint_beyond_int64_refused', hex: '1bffffffffffffffff', error: 'int_range' },
  { name: 'bad_utf8_refused', hex: '62c328', error: 'bad_utf8' },
  { name: 'reserved_ai_refused', hex: '1c', error: 'reserved' },
  { name: 'trailing_bytes_refused', hex: '0000', error: 'trailing' },
  { name: 'empty_refused', hex: '', error: 'truncated' },
];

// ------------------------------------------------------------------------------------------------ Apple's published sample (iOS) - parse-level conformance
const APPLE_SAMPLE_URL = 'https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide';
// the attestation object exactly as published on that page (base64)
const APPLE_SAMPLE_B64 = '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';
let appleSample = null;
{
  const att = Buffer.from(APPLE_SAMPLE_B64, 'base64');
  appleSample = {
    source: APPLE_SAMPLE_URL,
    note: 'Apple sample (iOS app, 2026). Known inconsistencies with Apple prose (developer.apple.com/forums/thread/842509): the sample clientDataHash is the RAW challenge (not its SHA-256); apple_bundle_version_01 = "1" (prose "1.0"); apple_validation_category_01 is a 4-byte little-endian byte string (prose "UInt32"); flags = 0x40 although extensions follow (ED bit not set); its aclBlob is the iOS policy, NOT the macOS constant. The chain ends at the real Apple root, which this repo does not ship: only the leaf -> intermediate signature is checked.',
    attestation_b64: b64(att), team_id: '1234567890', app_id: 'com.example.myapp', client_data_hash_utf8: 'example_server_challenge',
    key_id_b64: 'zgSY9YSD+7TaDXssY6WlOPVS1K3Lmk+pFhlcSWE+ZV0=',
    expect: { nonce_b64: 'h7fQbZOkKU5G8BHma2zEAPC6sgcpl2xhlYC0KuYL/24=', rp_id_hash_b64: '9EZtaPketsEGIMt+Y8coMkRoXuHWRntUFg51MXIFfwM=', counter: 0, aaguid: 'production', validation_category: 1, bundle_version: '1', acl_is_macos_full: false, flags: 64 },
  };
}

// ------------------------------------------------------------------------------------------------ assemble
const file = {
  file: 'apple.json', version: 1, spec: 'desktop-app/spec/APPLE.md',
  description: 'macOS App Attest (apple_se) vectors: strict CBOR, serial/UUID identity, test CA, full registration (attestation + Secure Enclave DSK binding), negative attestations, assertions, Apple sample. TEST MATERIAL ONLY: the root below is NOT Apple\'s.',
  generated_by: 'desktop-app/spec/tools/gen_apple_vectors.mjs (deterministic, RFC 6979)',
  constants: {
    oid_nonce: OID_NONCE, oid_acl_blob: OID_ACL, acl_macos_full_b64: b64(ACL_MACOS_FULL), aaguid_production_hex: hex(AAGUID_PROD), aaguid_development_hex: hex(AAGUID_DEV), aaguid_sandbox_hex: hex(AAGUID_SANDBOX),
    labels: { attest: 'ob.dk.apple.attest.v1', dsk: 'ob.dk.apple.dsk.v1' }, validation_categories: { platform: 1, testflight: 2, development: 3, app_store: 4, enterprise: 5, developer_id: 6, local_signing: 7, rosetta: 8, oopjit: 9, none: 10 },
  },
  cbor: { limits: { max_depth: 8, max_items: 256, max_total_items: 4096, max_bytes: 65536 }, cases: cborCases },
  identity: { pepper_hex: hex(pepper), formula: 'serial_hash = H("system.serial","serial",IOPlatformSerialNumber); uuid_hash = H("firmware.smbios_uuid","uuid",IOPlatformUUID); reg_input = "reg1|desktop|mac|" + hex(SHA-256(serial_hash + "|" + uuid_hash)); reg_source = hex(SHA-256(reg_input)); reg_fp_hmac = hex(HMAC-SHA256(pepper, reg_input))', cases: identity },
  ca: { root_pem: pem(rootDer), root_sha256: hex(sha256(rootDer)), intermediate_b64: b64(interDer) },
  config,
  registration: {
    begin_apple_se: beginBlock,
    begin_response: { reg_session: regSession, nonce: nonce32, kind: 'apple_se' },
    client_data_doc: clientDoc, client_data_hex: hex(clientData), client_data_hash_hex: hex(clientDataHash),
    attestation_nonce_hex: hex(good.nonce), auth_data_hex: hex(good.authData), leaf_b64: b64(good.leaf),
    dsk_doc: dskDoc, dsk_message_hex: hex(dskMsg),
    finish_apple_se: finishBlock,
    expect: { key_id_hex: hex(good.keyId), public_key_pem: credPem, counter: 0, environment: 'production', validation_category: 6, bundle_version: '1.0.0', acl_ok: true, reg_source: id0.reg_source,
      dsk_spki_sha256: hex(sha256(dsk.spki)) },
    development: { attestation_b64: b64u(devAtt.object), config: { environment: 'development', validation_categories: [3, 6] }, expect: { environment: 'development', validation_category: 3 } },
    sandbox: { attestation_b64: b64u(sandboxAtt.object), config: { environment: 'development', validation_categories: [3, 6] }, expect: { environment: 'development', validation_category: 3 } },
  },
  registration_store: {
    description: 'Mac App Store build (APPLE.md 4.7): begin apple_se.channel = store, finish without serial/uuid hashes, clientData label ob.dk.apple.attest.store.v1 with dc = hex SHA-256(DeviceCheck token bytes); reg_source = hex(SHA-256("reg1|desktop|mac-store|" + hex(key_id))); validation category 4 (desktop.apple.store_categories)',
    begin_apple_se: beginStore,
    client_data_doc: clientDocStore, client_data_hex: hex(clientDataStore), client_data_hash_hex: hex(clientDataStoreHash),
    dsk_doc: dskDocStore,
    finish_apple_se: finishStore,
    config: { validation_categories: [4] },
    expect: { key_id_hex: hex(goodStore.keyId), validation_category: 4, reg_source: storeRegSource, devicecheck_token_sha256: hex(sha256(dcTokenBytes)) },
    negative: [
      { name: 'developer_id_category_on_store_path', attestation_b64: b64u(storeDevIdCat.object), error: 'apple_attest_invalid', reason: 'category' },
    ],
  },
  attestation_negative: neg,
  assertions,
  apple_doc_sample: appleSample,
};

const text = JSON.stringify(file, null, 2) + '\n';
const old = fs.existsSync(OUT) ? fs.readFileSync(OUT, 'utf8') : null;
if (CHECK) {
  if (old !== text) { console.error('apple.json DIFFERS'); process.exit(1); }
  console.log('same    apple.json');
} else {
  fs.writeFileSync(OUT, text);
  console.log(`${old === text ? 'same   ' : 'written'} apple.json  sha256=${hex(sha256(utf8(text))).slice(0, 16)}`);
}
