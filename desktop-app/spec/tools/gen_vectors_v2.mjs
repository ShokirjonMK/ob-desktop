// OB desktop protocol v2 - REFERENCE vector generator (spec/test-vectors/v2-*.json). CRYPTO-v2.md is the prose.
//
// Not run on its own: gen_vectors.mjs imports buildV2() and writes / checks these files together with the v1 files, so
//   node desktop-app/spec/tools/gen_vectors.mjs [--check]
// covers v1 and v2 (one command in CI). The v1 helpers (canonical JSON, test RSA keys, TPMS_ATTEST) are passed in, so
// the v2 vectors use exactly the same DSK / AK test keys as keys.json.
//
// Deterministic: every v2 key, nonce and ephemeral seed is SHA-256("ob-dk-v2-test|" + name) (CRYPTO-v2.md 13).
// TEST KEYS ONLY: anyone can recompute them; a production build pins only the real ShokirjonMK-root-* keys.
'use strict';

const DAY = 86400000;
const ED_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const X_PKCS8 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const X_SPKI = Buffer.from('302a300506032b656e032100', 'hex');
export const KID_V2 = /^(ShokirjonMK|MKdev)-(root|srv|rel|upd)-[0-9]{4}([0-9]{4})?[a-z]?$/;
export const LABEL_PREFIX = { prod: 'ShokirjonMK/ob-desktop/v2', dev: 'MKdev/ob-desktop/v2' };
export const L = (env, s) => LABEL_PREFIX[env] + '/' + s;
export const MAX_LIFE = { srv: 30 * DAY, upd: 30 * DAY, rel: 400 * DAY };

export function buildV2(x) {
  const { crypto, cat, utf8, sha256, hmac, hex, b64u, u32, u64, xor, assert, canon, M, withoutSig, signRs256, verifyRs256,
    DSK, AK, akTpmt, attestBytes, pcrSelect, tpm2b, TPM, PCRS, signerName, clockArgs, verifyQuote, DEV_ID, FP_ALL, TS, versionCmp } = x;
  const b64d = (s) => Buffer.from(s, 'base64url');
  const seed = (name) => sha256(utf8('ob-dk-v2-test|' + name));
  const meta = (file, about) => ({ spec: 'ob-desktop-protocol', version: 2, file, about, generator: 'spec/tools/gen_vectors_v2.mjs (run by gen_vectors.mjs)' });
  const files = {};

  // ---------------------------------------------------------------------------------------------- primitives
  const edKey = (kid) => {
    const s = seed(kid);
    const priv = crypto.createPrivateKey({ key: cat(ED_PKCS8, s), format: 'der', type: 'pkcs8' });
    const pub = crypto.createPublicKey(priv).export({ type: 'spki', format: 'der' }).subarray(12);
    return { kid, seed: s, priv, pub };
  };
  const edSign = (k, msg) => crypto.sign(null, msg, k.priv);
  const edVerify = (pubRaw, msg, sig) => {
    try { return crypto.verify(null, msg, crypto.createPublicKey({ key: cat(ED_SPKI, pubRaw), format: 'der', type: 'spki' }), sig); } catch { return false; }
  };
  const xKey = (name) => {
    const s = seed(name);
    const priv = crypto.createPrivateKey({ key: cat(X_PKCS8, s), format: 'der', type: 'pkcs8' });
    return { name, seed: s, priv, pub: crypto.createPublicKey(priv).export({ type: 'spki', format: 'der' }).subarray(12) };
  };
  // X25519; null = the result would be 0^32 (low-order point): the caller closes with 4401 (CRYPTO-v2.md 7.3)
  const x25519 = (priv, peerRaw) => {
    let out;
    try { out = crypto.diffieHellman({ privateKey: priv, publicKey: crypto.createPublicKey({ key: cat(X_SPKI, peerRaw), format: 'der', type: 'spki' }) }); } catch { return null; }
    return out.equals(Buffer.alloc(32)) ? null : out;
  };
  const hkdfExtract = (salt, ikm) => hmac(salt, ikm);
  const hkdfExpand = (prk, info, len) => { const out = []; let t = Buffer.alloc(0); for (let i = 1, n = 0; n < len; i++) { t = hmac(prk, cat(t, info, [i])); out.push(t); n += t.length; } return cat(...out).subarray(0, len); };
  const info = (env, name, e) => (e === undefined ? cat(utf8(L(env, name)), [0]) : cat(utf8(L(env, name)), [0], u32(e)));
  const gcmSeal = (key, nonce, pt, aad) => { const c = crypto.createCipheriv('aes-256-gcm', key, nonce); c.setAAD(aad); const ct = cat(c.update(pt), c.final()); return cat(ct, c.getAuthTag()); };
  const gcmOpen = (key, nonce, ctTag, aad) => {
    if (ctTag.length < 16) return null;
    try { const d = crypto.createDecipheriv('aes-256-gcm', key, nonce); d.setAAD(aad); d.setAuthTag(ctTag.subarray(ctTag.length - 16)); return cat(d.update(ctTag.subarray(0, ctTag.length - 16)), d.final()); } catch { return null; }
  };
  const kch = (kc) => hex(sha256(utf8(canon(kc))));
  const envOfKid = (kid) => (kid.startsWith('ShokirjonMK-') ? 'prod' : kid.startsWith('MKdev-') ? 'dev' : null);
  const roleOfKid = (kid) => (KID_V2.exec(kid) || [])[2] || null;

  // ---------------------------------------------------------------------------------------------- keys and certificates (CRYPTO-v2.md 3)
  const NOW = TS + 6 * DAY;                     // 2026-12-02T00:00:00Z: "now" of every v2 vector
  const SRV_NB = TS + 5 * DAY;                  // 2026-12-01
  const K = {};
  for (const kid of ['ShokirjonMK-root-2026', 'ShokirjonMK-root-2026b', 'ShokirjonMK-root-2027', 'MKdev-root-2026', 'ShokirjonMK-srv-20261201', 'ShokirjonMK-srv-20261117',
    'MKdev-srv-20261201', 'ShokirjonMK-rel-2026', 'MKdev-rel-2026', 'ShokirjonMK-upd-20261201']) K[kid] = edKey(kid);
  const ROOTS = {
    prod: [{ kid: 'ShokirjonMK-root-2026', pub: b64u(K['ShokirjonMK-root-2026'].pub) }, { kid: 'ShokirjonMK-root-2026b', pub: b64u(K['ShokirjonMK-root-2026b'].pub) }],
    dev: [{ kid: 'MKdev-root-2026', pub: b64u(K['MKdev-root-2026'].pub) }],
  };
  function mkKcert(kid, role, env, iss, seq, nb, na, over = {}) {
    const doc = { typ: 'dk-kcert-2', kid, role, alg: 'ed25519', pub: b64u(K[kid].pub), env, nb, na, iss, seq, ...over };
    return { ...doc, sig: b64u(edSign(K[iss], M(L(envOfKid(iss) || 'prod', 'kcert'), doc))) };
  }
  const KC = {
    srv_prod: mkKcert('ShokirjonMK-srv-20261201', 'srv', 'prod', 'ShokirjonMK-root-2026', 41, SRV_NB, SRV_NB + 14 * DAY),
    srv_prod_old: mkKcert('ShokirjonMK-srv-20261117', 'srv', 'prod', 'ShokirjonMK-root-2026', 40, SRV_NB - 14 * DAY, SRV_NB + 3 * DAY),
    srv_dev: mkKcert('MKdev-srv-20261201', 'srv', 'dev', 'MKdev-root-2026', 3, SRV_NB, SRV_NB + 14 * DAY),
    rel_prod: mkKcert('ShokirjonMK-rel-2026', 'rel', 'prod', 'ShokirjonMK-root-2026', 39, TS, TS + 365 * DAY),
    rel_dev: mkKcert('MKdev-rel-2026', 'rel', 'dev', 'MKdev-root-2026', 2, TS, TS + 365 * DAY),
    upd_prod: mkKcert('ShokirjonMK-upd-20261201', 'upd', 'prod', 'ShokirjonMK-root-2026', 42, SRV_NB, SRV_NB + 14 * DAY),
  };
  function mkKrl(iss, seq, revoked, signer = iss) {
    const doc = { typ: 'dk-krl-2', iss, seq, iat: NOW - 3600000, revoked };
    return { ...doc, sig: b64u(edSign(K[signer], M(L(envOfKid(iss), 'krl'), doc))) };
  }
  const KRL = mkKrl('ShokirjonMK-root-2026', 7, ['ShokirjonMK-srv-20261117']);

  // the app's checks (normative order: CRYPTO-v2.md 3.4); 'ok' or the app diagnostic code
  function kcertCheck(kc, c) { // c: {channel, roots, now, role, revoked}
    if (kc.typ !== 'dk-kcert-2' || kc.alg !== 'ed25519' || !KID_V2.test(kc.kid) || !KID_V2.test(kc.iss)) return 'bad_schema';
    if (envOfKid(kc.kid) !== c.channel || kc.env !== c.channel || envOfKid(kc.iss) !== c.channel) return 'E-KC-2';
    const root = c.roots.find((r) => r.kid === kc.iss);
    if (!root || !edVerify(b64d(root.pub), M(L(c.channel, 'kcert'), withoutSig(kc)), b64d(kc.sig))) return 'E-KC-1';
    if (roleOfKid(kc.kid) !== kc.role || !c.role.includes(kc.role)) return 'E-KC-5';
    if (kc.na <= kc.nb || kc.na - kc.nb > MAX_LIFE[kc.role]) return 'E-KC-3';
    if (c.now < kc.nb || c.now >= kc.na) return 'E-KC-3';
    if (c.revoked.includes(kc.kid)) return 'E-KC-4';
    return 'ok';
  }
  function krlCheck(krl, c) { // c: {channel, roots, held_seq}
    if (krl.typ !== 'dk-krl-2' || !KID_V2.test(krl.iss)) return 'bad_schema';
    if (envOfKid(krl.iss) !== c.channel) return 'E-KC-2';
    const root = c.roots.find((r) => r.kid === krl.iss);
    if (!root || !edVerify(b64d(root.pub), M(L(c.channel, 'krl'), withoutSig(krl)), b64d(krl.sig))) return 'E-KC-1';
    if (krl.seq < c.held_seq) return 'E-KC-6';
    return 'ok';
  }
  // a document signed by an ONLINE / RELEASE key: kcert first, then kid + kch + signature
  function docCheck(doc, labelName, kc, c) {
    const r = kcertCheck(kc, c);
    if (r !== 'ok') return r;
    if (doc.kid !== kc.kid || doc.kch !== kch(kc)) return 'kid_mismatch';
    const body = withoutSig(doc);
    return edVerify(b64d(kc.pub), M(L(c.channel, labelName), body), b64d(doc.sig)) ? 'ok' : 'bad_signature';
  }
  const ctxProd = (role, over = {}) => ({ channel: 'prod', roots: ROOTS.prod, now: NOW, role, revoked: KRL.revoked, ...over });
  const ctxDev = (role, over = {}) => ({ channel: 'dev', roots: ROOTS.dev, now: NOW, role, revoked: [], ...over });

  const reSign = (kc, iss) => ({ ...kc, sig: b64u(edSign(K[iss], M(L(envOfKid(iss) || 'prod', 'kcert'), withoutSig(kc)))) });
  const kcCases = [
    ['srv_prod_ok', KC.srv_prod, ctxProd(['srv']), 'ok'],
    ['srv_dev_ok_in_dev_build', KC.srv_dev, ctxDev(['srv']), 'ok'],
    ['rel_prod_ok', KC.rel_prod, ctxProd(['rel']), 'ok'],
    ['upd_prod_ok', KC.upd_prod, ctxProd(['upd', 'srv']), 'ok'],
    ['signed_by_backup_root_ok', reSign({ ...KC.srv_prod, iss: 'ShokirjonMK-root-2026b' }, 'ShokirjonMK-root-2026b'), ctxProd(['srv']), 'ok'],
    ['mkdev_kcert_in_prod_build', KC.srv_dev, ctxProd(['srv']), 'E-KC-2'],
    ['prod_kcert_in_dev_build', KC.srv_prod, ctxDev(['srv']), 'E-KC-2'],
    ['env_field_mismatch', reSign({ ...KC.srv_prod, env: 'dev' }, 'ShokirjonMK-root-2026'), ctxProd(['srv']), 'E-KC-2'],
    ['unpinned_root', reSign({ ...KC.srv_prod, iss: 'ShokirjonMK-root-2027' }, 'ShokirjonMK-root-2027'), ctxProd(['srv']), 'E-KC-1'],
    ['pub_changed_after_signing', { ...KC.srv_prod, pub: b64u(K['ShokirjonMK-srv-20261117'].pub) }, ctxProd(['srv']), 'E-KC-1'],
    ['signed_by_srv_not_root', { ...KC.srv_prod, sig: b64u(edSign(K['ShokirjonMK-srv-20261201'], M(L('prod', 'kcert'), withoutSig(KC.srv_prod)))) }, ctxProd(['srv']), 'E-KC-1'],
    ['signed_with_dev_label', { ...KC.srv_prod, sig: b64u(edSign(K['ShokirjonMK-root-2026'], M(L('dev', 'kcert'), withoutSig(KC.srv_prod)))) }, ctxProd(['srv']), 'E-KC-1'],
    ['rel_key_used_for_srv_document', KC.rel_prod, ctxProd(['srv']), 'E-KC-5'],
    ['role_field_not_kid_role', reSign({ ...KC.srv_prod, role: 'rel' }, 'ShokirjonMK-root-2026'), ctxProd(['rel']), 'E-KC-5'],
    ['lifetime_31_days', reSign({ ...KC.srv_prod, na: SRV_NB + 31 * DAY }, 'ShokirjonMK-root-2026'), ctxProd(['srv']), 'E-KC-3'],
    ['expired', KC.srv_prod, ctxProd(['srv'], { now: SRV_NB + 14 * DAY }), 'E-KC-3'],
    ['not_yet_valid', KC.srv_prod, ctxProd(['srv'], { now: SRV_NB - 1 }), 'E-KC-3'],
    ['revoked_in_krl', KC.srv_prod_old, ctxProd(['srv']), 'E-KC-4'],
  ].map(([name, kc, c, expect]) => {
    const got = kcertCheck(kc, c);
    assert(got === expect, `kcert ${name}: ${got}`);
    return { name, kcert: kc, ctx: { channel: c.channel, now: c.now, role: c.role, revoked: c.revoked }, expect };
  });
  const krlCases = [
    ['krl_ok', KRL, { channel: 'prod', held_seq: 6 }, 'ok'],
    ['krl_same_seq_ok', KRL, { channel: 'prod', held_seq: 7 }, 'ok'],
    ['krl_older_seq', KRL, { channel: 'prod', held_seq: 8 }, 'E-KC-6'],
    ['krl_signed_by_online_key', mkKrl('ShokirjonMK-root-2026', 8, [], 'ShokirjonMK-srv-20261201'), { channel: 'prod', held_seq: 7 }, 'E-KC-1'],
    ['dev_krl_in_prod_build', mkKrl('MKdev-root-2026', 9, []), { channel: 'prod', held_seq: 0 }, 'E-KC-2'],
  ].map(([name, krl, c, expect]) => {
    const got = krlCheck(krl, { ...c, roots: ROOTS[c.channel] });
    assert(got === expect, `krl ${name}: ${got}`);
    return { name, krl, ctx: c, expect };
  });
  files['v2-kcert.json'] = { ...meta('v2-kcert.json', 'CRYPTO-v2.md 3: server key hierarchy. ROOT (offline) signs dk-kcert-2 for ONLINE (srv, upd) and RELEASE (rel) keys and the dk-krl-2 revocation list; sig = Ed25519(ROOT) over M(L + "/kcert" | "/krl", doc without sig), L = "ShokirjonMK/ob-desktop/v2" (prod) or "MKdev/ob-desktop/v2" (dev). kch = hex(SHA-256(OB-CJ1(kcert with sig))). cases: the app check (first failure wins), expect = ok or the app diagnostic code. Keys are TEST keys: seed = SHA-256("ob-dk-v2-test|" + kid).'),
    now: NOW, labels: { prod: LABEL_PREFIX.prod, dev: LABEL_PREFIX.dev }, kid_pattern: KID_V2.source, max_life_ms: MAX_LIFE,
    keys: Object.values(K).map((k) => ({ kid: k.kid, seed_hex_TEST_ONLY: hex(k.seed), public_raw_b64u: b64u(k.pub) })),
    roots: ROOTS,
    kcerts: Object.fromEntries(Object.entries(KC).map(([n, kc]) => [n, { kcert: kc, kch: kch(kc) }])),
    krl: KRL, krl_message_hex: hex(M(L('prod', 'krl'), withoutSig(KRL))),
    srv_prod_kcert_message_hex: hex(M(L('prod', 'kcert'), withoutSig(KC.srv_prod))),
    cases: kcCases, krl_cases: krlCases };

  // ---------------------------------------------------------------------------------------------- signed time and REST v2 (CRYPTO-v2.md 5, 11)
  const SRV = { prod: K['ShokirjonMK-srv-20261201'], dev: K['MKdev-srv-20261201'] };
  const SRVKC = { prod: KC.srv_prod, dev: KC.srv_dev };
  const srvDoc = (env, labelName, body) => { const d = { ...body, kid: SRVKC[env].kid, kch: kch(SRVKC[env]) }; return { ...d, sig: b64u(edSign(SRV[env], M(L(env, labelName), d))) }; };
  const TIME_N = b64u(seed('time-n').subarray(0, 16));
  const timeDoc = srvDoc('prod', 'time', { server_time: NOW + 123, n: TIME_N });
  function timeAccept(c) { // app: {response, sent_n, t_send, t_recv, kcert}; -> {ok, offset} | {ok:false, code}
    if (c.response.n !== c.sent_n) return { ok: false, code: 'E-TM-1', reason: 'n_mismatch' };
    const r = docCheck(c.response, 'time', c.kcert, ctxProd(['srv'], { now: c.response.server_time }));
    if (r !== 'ok') return { ok: false, code: 'E-TM-1', reason: r };
    if (c.t_recv - c.t_send > 5000) return { ok: false, code: 'E-TM-1', reason: 'rtt' };
    return { ok: true, offset: c.response.server_time - Math.floor((c.t_send + c.t_recv) / 2) };
  }
  const T_LOCAL = NOW - 600000; // the app clock is 10 minutes behind
  const timeCases = [
    ['ok_offset', { response: timeDoc, sent_n: TIME_N, t_send: T_LOCAL, t_recv: T_LOCAL + 240 }],
    ['other_nonce', { response: timeDoc, sent_n: b64u(seed('time-n-other').subarray(0, 16)), t_send: T_LOCAL, t_recv: T_LOCAL + 240 }],
    ['server_time_changed', { response: { ...timeDoc, server_time: timeDoc.server_time - 3 * DAY }, sent_n: TIME_N, t_send: T_LOCAL, t_recv: T_LOCAL + 240 }],
    ['rtt_over_5s', { response: timeDoc, sent_n: TIME_N, t_send: T_LOCAL, t_recv: T_LOCAL + 5001 }],
  ].map(([name, c]) => ({ name, input: { response: c.response, sent_n: c.sent_n, t_send: c.t_send, t_recv: c.t_recv }, expect: timeAccept({ ...c, kcert: KC.srv_prod }) }));
  assert(timeCases[0].expect.ok && !timeCases[1].expect.ok && !timeCases[2].expect.ok && !timeCases[3].expect.ok, 'time cases');

  const REQ_BODY = '{"platform":"windows","arch":"x64","channel":"stable","current_version":"1.3.0"}';
  const reqDoc = { v: 2, d: DEV_ID, m: 'POST', p: '/api/desktop/v1/update/check', ts: NOW + 1000, n: b64u(seed('req-n').subarray(0, 16)),
    b: hex(sha256(utf8(REQ_BODY))), a: 'windows/x64/1.3.0/stable', s: b64u(seed('conn').subarray(0, 16)), k: SRVKC.prod.kid };
  const reqMsg = M(L('prod', 'req'), reqDoc), reqSig = signRs256(DSK, reqMsg);
  assert(verifyRs256(DSK.nBuf, reqMsg, reqSig), 'rest v2 request');
  const RESP_BODY = '{"data":{"server_time":1796169600123}}';
  const respDoc = { n: reqDoc.n, st: 200, b: hex(sha256(utf8(RESP_BODY))), t: NOW + 1100 };
  const respMsg = M(L('prod', 'resp'), respDoc), respSig = edSign(SRV.prod, respMsg);
  files['v2-time-resp.json'] = { ...meta('v2-time-resp.json', 'CRYPTO-v2.md 5 and 11. time: GET /api/desktop/v2/time?n=<16 B> answer, sig = Ed25519(srv) over M(L/time, {kch, kid, n, server_time}); time_cases: the app accepts the offset only with a valid signature, its own n and RTT <= 5 s (else E-TM-1, offset not applied). rest_request: REST v2 request signature, sig = RS256(DSK) over M(L/req, {v:2, d, m, p, ts, n, b, a, s, k}). rest_response: X-DK-Resp-Sig = Ed25519(srv) over M(L/resp, {n, st, b, t}).'),
    kcert_ref: 'v2-kcert.json#kcerts.srv_prod', kch: kch(KC.srv_prod),
    time: { request_n: TIME_N, response: timeDoc, message_hex: hex(M(L('prod', 'time'), withoutSig(timeDoc))) },
    time_cases: timeCases,
    rest_request: { headers: { 'X-DK-Proto': '2', 'X-DK-App': reqDoc.a, 'X-DK-Device': DEV_ID, 'X-DK-Ts': String(reqDoc.ts), 'X-DK-Nonce': reqDoc.n, 'X-DK-Sid': reqDoc.s, 'X-DK-Kid': reqDoc.k, 'X-DK-Sig': b64u(reqSig) },
      body: REQ_BODY, doc: reqDoc, canonical: canon(reqDoc), message_hex: hex(reqMsg), sig_b64u: b64u(reqSig) },
    rest_request_negative: [
      { name: 'app_header_changed_after_signing', doc: { ...reqDoc, a: 'windows/x64/9.9.9/stable' }, sig_b64u: b64u(reqSig), expect: 'bad_signature' },
      { name: 'signed_with_v1_label', doc: reqDoc, sig_b64u: b64u(signRs256(DSK, M('ob.dk.req.v1', reqDoc))), expect: 'bad_signature' },
    ],
    rest_response: { headers: { 'X-DK-Server-Time': String(respDoc.t), 'X-DK-Kid': SRVKC.prod.kid, 'X-DK-Resp-Sig': b64u(respSig) }, status: 200, body: RESP_BODY, doc: respDoc, message_hex: hex(respMsg), sig_b64u: b64u(respSig) },
    rest_response_negative: [
      { name: 'body_replaced', doc: { ...respDoc, b: hex(sha256(utf8('{"data":{}}'))) }, sig_b64u: b64u(respSig), expect: 'ignore' },
      { name: 'answer_to_another_request', doc: { ...respDoc, n: b64u(seed('req-n-other').subarray(0, 16)) }, sig_b64u: b64u(respSig), expect: 'ignore' },
      { name: 'status_changed', doc: { ...respDoc, st: 403 }, sig_b64u: b64u(respSig), expect: 'ignore' },
    ] };
  for (const n of files['v2-time-resp.json'].rest_request_negative) assert(!verifyRs256(DSK.nBuf, M(L('prod', 'req'), n.doc), b64d(n.sig_b64u)), 'rest neg ' + n.name);
  for (const n of files['v2-time-resp.json'].rest_response_negative) assert(!edVerify(SRV.prod.pub, M(L('prod', 'resp'), n.doc), b64d(n.sig_b64u)), 'resp neg ' + n.name);

  // ---------------------------------------------------------------------------------------------- negotiation (CRYPTO-v2.md 2, PROTOCOL.md 11)
  const minEff = (s) => Math.max(s.min_version, s.v1_sunset > 0 && s.now >= s.v1_sunset ? 2 : 1);
  function negotiate(s, offers) { const m = minEff(s); const ok = offers.filter((v) => v >= m && v <= s.max_version); return ok.length ? { proto: Math.max(...ok) } : { error: 'proto_unsupported' }; }
  function helloCheck(s, offers, hello) { // server, on the v2 hello: versions signed by the DSK must be the client's offer and proto the best common one
    const want = negotiate(s, offers);
    if (want.error) return 'proto_unsupported';
    if (!hello.versions.includes(2) || hello.versions.join() !== [...offers].sort((a, b) => a - b).join() || hello.proto !== want.proto) return 'proto_unsupported';
    return 'ok';
  }
  function appAccept(a, selected) { // the app, after the server picked `selected`
    if (selected === 2) return 'ok';
    if (a.signed && a.signed.max === 1) return 'ok';            // the server switched v2 off on purpose (signed config)
    if (a.v2_seen || (a.signed && (a.signed.min >= 2 || a.signed.max >= 2))) return 'E-DG-1';
    return 'ok';
  }
  const configProtocol = (s) => ({ min: minEff(s), max: s.max_version, ...(s.v1_sunset > 0 ? { sunset: s.v1_sunset } : {}) });
  const sunsetWarn = (s) => s.v1_sunset > 0 && s.now < s.v1_sunset && s.v1_sunset - s.now <= s.sunset_warn_days * DAY;
  const SV = (o = {}) => ({ min_version: 1, max_version: 2, v1_sunset: 0, sunset_warn_days: 14, now: NOW, ...o });
  const negCases = [
    ['default_v2_app', SV(), [1, 2]], ['default_v1_app', SV(), [1]], ['v2_only_offer', SV(), [2]],
    ['v2_kill_switch_max_1', SV({ max_version: 1 }), [1, 2]], ['min_2_v1_app', SV({ min_version: 2 }), [1]], ['min_2_v2_app', SV({ min_version: 2 }), [1, 2]],
    ['sunset_passed_v1_app', SV({ v1_sunset: NOW - 1 }), [1]], ['sunset_passed_v2_app', SV({ v1_sunset: NOW - 1 }), [1, 2]],
    ['sunset_in_10_days', SV({ v1_sunset: NOW + 10 * DAY }), [1]], ['sunset_in_30_days', SV({ v1_sunset: NOW + 30 * DAY }), [1, 2]],
    ['unknown_v3_only', SV(), [3]],
  ].map(([name, s, offers]) => ({ name, server: s, offers, min_eff: minEff(s), expect: negotiate(s, offers), config_protocol: configProtocol(s), sunset_warn: sunsetWarn(s), rest: Object.fromEntries([1, 2].map((p) => [p, negotiate(s, [p]).error ? 'proto_unsupported' : 'ok'])) }));
  const helloCases = [
    ['ok', SV(), [1, 2], { proto: 2, versions: [1, 2] }],
    ['mitm_stripped_v2_from_header', SV(), [1, 2], { proto: 1, versions: [1, 2] }],
    ['versions_not_the_offer', SV(), [1, 2], { proto: 2, versions: [2] }],
    ['versions_without_2', SV(), [1], { proto: 1, versions: [1] }],
  ].map(([name, s, offers, hello]) => ({ name, server: s, offers, hello, expect: helloCheck(s, offers, hello) }));
  const appCases = [
    ['first_run_v1_server', { v2_seen: false, signed: null }, 1], ['seen_v2_then_v1', { v2_seen: true, signed: { min: 1, max: 2 } }, 1],
    ['signed_max_2_never_connected_v2', { v2_seen: false, signed: { min: 1, max: 2 } }, 1], ['server_switched_v2_off', { v2_seen: true, signed: { min: 1, max: 1 } }, 1],
    ['v2_selected', { v2_seen: true, signed: { min: 1, max: 2 } }, 2],
  ].map(([name, app, selected]) => ({ name, app, selected, expect: appAccept(app, selected) }));
  files['v2-negotiation.json'] = { ...meta('v2-negotiation.json', 'PROTOCOL.md 11 / CRYPTO-v2.md 2: min_eff = max(desktop.protocol.min_version, now >= v1_sunset > 0 ? 2 : 1); the server picks the highest common version in [min_eff, max_version], none = proto_unsupported (WS: HTTP 400; REST X-DK-Proto: 400). hello: the DSK-signed versions list must be the client offer and proto the best common one (downgrade by a MITM that strips ob-dk.v2 from the header). app: the app refuses v1 once it has seen v2 or a signed config with max >= 2 (E-DG-1), unless the signed config says max = 1.'),
    cases: negCases, hello: helloCases, app: appCases };

  // ---------------------------------------------------------------------------------------------- WS v2 session (CRYPTO-v2.md 7, 8)
  const CONN = b64u(seed('conn').subarray(0, 16));
  const NS = seed('n_s'), NC = seed('n_c').subarray(0, 16);
  const ES = xKey('eph_s'), EC = xKey('eph_c');
  const APP = { version: '2.0.0', platform: 'windows', arch: 'x64', channel: 'stable', build: 'b20261201' };
  function session(env) {
    const chBody = { conn: CONN, eph: b64u(ES.pub), kch: kch(SRVKC[env]), kid: SRVKC[env].kid, n: b64u(NS), proto: 2, server_time: NOW };
    const challenge = { t: 'challenge', ...chBody, kc: SRVKC[env], sig: b64u(edSign(SRV[env], M(L(env, 'ws/challenge'), chBody))) };
    const chh = hex(sha256(utf8(canon(challenge))));
    const helloBody = { t: 'hello', proto: 2, versions: [1, 2], device_id: DEV_ID, app: APP, cfg_seq: 12, local_port: 53211, n: b64u(NS), nc: b64u(NC), eph: b64u(EC.pub), chh, ts: NOW + 400 };
    const hello = { ...helloBody, sig: b64u(signRs256(DSK, M(L(env, 'ws/hello'), helloBody))) };
    const he = hex(sha256(utf8(canon(hello))));
    const th = sha256(M(L(env, 'ws/transcript'), { ch: chh, he }));
    const shared = x25519(ES.priv, EC.pub);
    assert(shared && shared.equals(x25519(EC.priv, ES.pub)), 'x25519 both sides');
    const salt = cat(NS, NC);
    const prk = hkdfExtract(salt, shared);
    const S = [hkdfExpand(prk, cat(info(env, 'session'), th), 32)];
    S.push(hkdfExpand(S[0], info(env, 'rekey', 1), 32));
    const epochs = S.map((s, e) => ({ e, s_hex: hex(s), k_c2s: hkdfExpand(s, info(env, 'key/c2s', e), 32), k_s2c: hkdfExpand(s, info(env, 'key/s2c', e), 32), iv_c2s: hkdfExpand(s, info(env, 'iv/c2s', e), 12), iv_s2c: hkdfExpand(s, info(env, 'iv/s2c', e), 12) }));
    return { env, challenge, challenge_message_hex: hex(M(L(env, 'ws/challenge'), chBody)), chh, hello, hello_message_hex: hex(M(L(env, 'ws/hello'), helloBody)), he, th, shared, salt, prk, epochs };
  }
  const SES = { prod: session('prod'), dev: session('dev') };
  assert(!SES.prod.th.equals(SES.dev.th) && !SES.prod.epochs[0].k_c2s.equals(SES.dev.epochs[0].k_c2s), 'prod and dev keys differ');
  const keyHex = (ep) => ({ e: ep.e, s_hex: ep.s_hex, k_c2s_hex: hex(ep.k_c2s), k_s2c_hex: hex(ep.k_s2c), iv_c2s_hex: hex(ep.iv_c2s), iv_s2c_hex: hex(ep.iv_s2c) });
  const sesOut = (s) => ({ challenge: s.challenge, challenge_message_hex: s.challenge_message_hex, chh: s.chh, hello: s.hello, hello_message_hex: s.hello_message_hex, he: s.he, th_hex: hex(s.th),
    shared_hex: hex(s.shared), salt_hex: hex(s.salt), prk_hex: hex(s.prk), epochs: s.epochs.map(keyHex) });
  const LOW_ORDER = [['zero', Buffer.alloc(32)], ['one', cat([1], Buffer.alloc(31))]].map(([name, u]) => ({ name, eph_b64u: b64u(u), expect: x25519(ES.priv, u) === null ? 'low_order' : 'ok' }));
  assert(LOW_ORDER.every((c) => c.expect === 'low_order'), 'low order points');
  // the v2 link signature on the local port (LOCAL-PORT.md 5): conn and origin inside the signed doc
  const linkDoc = { device_id: DEV_ID, ch: b64u(seed('link-challenge')), ts: NOW + 2000, conn: CONN, origin: 'https://openbudget.uz' };
  const linkMsg = M(L('prod', 'link'), linkDoc), linkSig = signRs256(DSK, linkMsg);
  files['v2-session.json'] = { ...meta('v2-session.json', 'CRYPTO-v2.md 7: WS v2 handshake and key schedule, the same inputs for prod and dev labels (different outputs). challenge sig = Ed25519(srv) over M(L/ws/challenge, {conn, eph, kch, kid, n, proto, server_time}); chh = hex(SHA-256(OB-CJ1(challenge frame as received, with kc and sig))); hello sig = RS256(DSK) over M(L/ws/hello, hello without sig); TH = SHA-256(M(L/ws/transcript, {ch: chh, he: hex(SHA-256(OB-CJ1(hello with sig)))})); shared = X25519; salt = n_s(32) || n_c(16); PRK = HKDF-Extract(salt, shared); S_0 = HKDF-Expand(PRK, L/session || 0x00 || TH, 32); per epoch e: k/iv = HKDF-Expand(S_e, L/key|iv/c2s|s2c || 0x00 || u32be(e), 32|12); S_{e+1} = HKDF-Expand(S_e, L/rekey || 0x00 || u32be(e+1), 32). low_order: peer eph whose X25519 result is 0^32 -> close 4401. link_v2: LOCAL-PORT.md 5 v2 signature.'),
    inputs: { conn: CONN, n_s_b64u: b64u(NS), n_c_b64u: b64u(NC), now: NOW, eph_s: { seed_name: 'eph_s', private_hex_TEST_ONLY: hex(ES.seed), public_b64u: b64u(ES.pub) },
      eph_c: { seed_name: 'eph_c', private_hex_TEST_ONLY: hex(EC.seed), public_b64u: b64u(EC.pub) }, dsk_ref: 'keys.json#dsk', device_id: DEV_ID },
    prod: sesOut(SES.prod), dev: sesOut(SES.dev), low_order: LOW_ORDER,
    link_v2: { label: L('prod', 'link'), doc: linkDoc, canonical: canon(linkDoc), message_hex: hex(linkMsg), sig_b64u: b64u(linkSig),
      link_result: { t: 'link_result', v: 2, device_id: DEV_ID, ts: linkDoc.ts, sig: b64u(linkSig) },
      negative: [{ name: 'other_conn', doc: { ...linkDoc, conn: b64u(seed('conn-other').subarray(0, 16)) }, expect: 'bad_signature' }, { name: 'other_origin', doc: { ...linkDoc, origin: 'https://www.openbudget.uz' }, expect: 'bad_signature' }, { name: 'v1_label', doc: { device_id: DEV_ID, ch: linkDoc.ch, ts: linkDoc.ts }, expect: 'bad_signature' }] } };

  // ---------------------------------------------------------------------------------------------- heartbeat hash chain and AEAD frames (CRYPTO-v2.md 8, 9)
  const P = SES.prod;
  const hbChain = [];
  let hcPrev = hex(P.th);
  for (const seq of [1, 2, 3]) {
    const base = { t: 'hb', device_id: DEV_ID, seq, ts: NOW + 1000 + (seq - 1) * 300000, state: 'idle', fp_all: FP_ALL };
    const inner = sha256(M(L('prod', 'hb'), base));
    const hc = hex(sha256(cat(Buffer.from(hcPrev, 'hex'), u64(seq), inner)));
    const doc = { ...base, hc };
    const sig = signRs256(DSK, M(L('prod', 'hb'), doc));
    hbChain.push({ seq, hc_prev: hcPrev, hb_without_hc_sha256: hex(inner), hc, frame: { ...doc, sig: b64u(sig) }, message_hex: hex(M(L('prod', 'hb'), doc)) });
    hcPrev = hc;
  }
  const nonceOf = (iv, q) => xor(iv, cat(u32(0), u64(q)));
  const aadOf = (env, dir, e, q) => M(L(env, 'frame'), { conn: CONN, dir, e, q });
  function seal(env, ses, dir, e, q, innerFrame) {
    const ep = ses.epochs[e];
    const key = dir === 'c2s' ? ep.k_c2s : ep.k_s2c, iv = dir === 'c2s' ? ep.iv_c2s : ep.iv_s2c;
    const pt = utf8(canon(innerFrame)), nonce = nonceOf(iv, q), aad = aadOf(env, dir, e, q);
    const c = gcmSeal(key, nonce, pt, aad);
    return { dir, e, q, inner: innerFrame, plaintext: canon(innerFrame), nonce_hex: hex(nonce), aad_hex: hex(aad), frame: { t: 'x', e, q, c: b64u(c) } };
  }
  // receiver: the next expected q per (dir, e); accepted epochs; -> 'ok' or the close reason
  function recv(env, ses, st, f) {
    if (f.t !== 'x') return 'bad_schema';
    if (!st.epochs.includes(f.e) || f.q !== st.q_next[f.e]) return 'aead_failed';
    const ep = ses.epochs[f.e];
    const key = st.dir === 'c2s' ? ep.k_c2s : ep.k_s2c, iv = st.dir === 'c2s' ? ep.iv_c2s : ep.iv_s2c;
    return gcmOpen(key, nonceOf(iv, f.q), b64d(f.c), aadOf(env, st.dir, f.e, f.q)) === null ? 'aead_failed' : 'ok';
  }
  const readyInner = { t: 'ready', conn_id: CONN, hb_s: 15, presence_ttl_s: 35, rekey_s: 600, server_time: NOW + 500, status: 'active' };
  const frames = [
    seal('prod', P, 's2c', 0, 0, readyInner),
    seal('prod', P, 'c2s', 0, 0, hbChain[0].frame),
    seal('prod', P, 's2c', 0, 1, { t: 'hb_ack', seq: 1, server_time: NOW + 1100 }),
    seal('prod', P, 'c2s', 0, 1, hbChain[1].frame),
    seal('prod', P, 's2c', 0, 2, { t: 'hb_ack', seq: 2, server_time: NOW + 301100 }),
    seal('prod', P, 's2c', 0, 3, { t: 'rekey', e: 1, server_time: NOW + 600500 }),
    seal('prod', P, 'c2s', 1, 0, hbChain[2].frame),
    seal('prod', P, 's2c', 1, 0, { t: 'hb_ack', seq: 3, server_time: NOW + 601100 }),
  ];
  for (const f of frames) assert(recv('prod', P, { dir: f.dir, epochs: [f.e], q_next: { [f.e]: f.q } }, f.frame) === 'ok', 'frame roundtrip');
  const flip = (fr) => { const b = b64d(fr.c); b[b.length - 1] ^= 1; return { ...fr, c: b64u(b) }; };
  const negFrames = [
    ['tag_flipped', 's2c', { 0: 1 }, [0], flip(frames[2].frame)],
    ['q_replayed', 'c2s', { 0: 2 }, [0], frames[3].frame],
    ['q_skipped', 'c2s', { 0: 1 }, [0], seal('prod', P, 'c2s', 0, 2, hbChain[2].frame).frame],
    ['old_epoch_after_rekey', 's2c', { 1: 1 }, [1], seal('prod', P, 's2c', 0, 4, { t: 'hb_ack', seq: 4, server_time: NOW + 900100 }).frame],
    ['dir_swapped', 'c2s', { 0: 1 }, [0], frames[2].frame],
    ['dev_keys_on_prod_session', 'c2s', { 0: 0 }, [0], seal('dev', SES.dev, 'c2s', 0, 0, hbChain[0].frame).frame],
    ['plaintext_after_handshake', 'c2s', { 0: 0 }, [0], hbChain[0].frame],
  ].map(([name, dir, qn, eps, frame]) => ({ name, receiver: { dir, epochs: eps, q_next: qn }, frame, expect: recv('prod', P, { dir, epochs: eps, q_next: qn }, frame) }));
  assert(negFrames.every((n) => n.expect !== 'ok'), 'negative frames');
  files['v2-frames.json'] = { ...meta('v2-frames.json', 'CRYPTO-v2.md 8: AEAD frames of the prod session (v2-session.json). frame = {t:"x", e, q, c: b64u(ciphertext || tag16)}; nonce = iv_dir XOR (0x00000000 || u64be(q)); aad = M(L/frame, {conn, dir, e, q}); plaintext = OB-CJ1(inner frame). q starts at 0 per direction and epoch, strictly +1. After rekey {e:1} (sent in epoch 0) both sides use epoch 1. negative: receiver state + frame -> aead_failed (close 4421) or bad_schema (close 4400). hb_chain: heartbeat hash chain, hc_0 = hex(TH), hc_k = hex(SHA-256(raw(hc_{k-1}) || u64be(seq_k) || SHA-256(M(L/hb, hb_k without sig and hc)))), hb_k.sig = RS256(DSK) over M(L/hb, hb_k without sig, with hc).'),
    session_ref: 'v2-session.json#prod', conn: CONN, hb_chain: hbChain, frames, negative: negFrames };

  // ---------------------------------------------------------------------------------------------- vote offer v2, intent over the session (CRYPTO-v2.md 10)
  const SESSION_HASH = hex(seed('session-hash'));
  const INITIATIVE = '0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b', SEASON = '0192f0e1-d2c3-7b4a-9f8e-7d6c5b4a3f2e';
  const ENTRY_AT = NOW + 590000;
  const eb = hex(sha256(utf8(`ve|${SESSION_HASH}|${INITIATIVE}|${ENTRY_AT}`)));
  const offerBody = { typ: 'dk-vote-offer-2', offer_id: b64u(seed('offer').subarray(0, 16)), device_id: DEV_ID, initiative_id: INITIATIVE, season_id: SEASON,
    title: "Mahalla bolalar maydonchasini ta'mirlash", n: b64u(seed('offer-n')), conn: CONN, eb, iat: NOW + 602000, exp: NOW + 662000 };
  const offer = srvDoc('prod', 'offer', offerBody);
  assert(docCheck(offer, 'offer', KC.srv_prod, ctxProd(['srv'])) === 'ok', 'offer v2');
  const intent = { typ: 'dk-vote-intent-2', offer_id: offer.offer_id, device_id: DEV_ID, initiative_id: INITIATIVE, season_id: SEASON, n: offer.n, eb, approve: true,
    ts: NOW + 603500, app_version: APP.version, fp_all: FP_ALL, th: hex(P.th), hc: hbChain[2].hc };
  const intentMsg = M(L('prod', 'vote'), intent), intentSig = signRs256(DSK, intentMsg);
  const voteExtra = sha256(intentMsg);
  const pcrDigest = sha256(cat(...Object.keys(PCRS).map((k) => Buffer.from(PCRS[k], 'hex'))));
  const vq = attestBytes({ type: TPM.ST_ATTEST_QUOTE, signerName, extra: voteExtra, ...clockArgs, clock: 124999999n, attested: cat(pcrSelect([0, 1, 2, 3, 4, 5, 6, 7]), tpm2b(pcrDigest)) });
  const vqSig = signRs256(AK, vq);
  assert(verifyQuote({ attest: vq, sig: vqSig, akTpmt, expectedExtra: voteExtra, pcrs: PCRS, requiredPcrs: [0, 1, 2, 3, 4, 5, 6, 7] }) === 'ok', 'v2 vote quote');
  const intentFrame = { t: 'intent', intent, sig: b64u(intentSig), quote: { attest: b64u(vq), sig: b64u(vqSig), pcr_values: Object.keys(PCRS).map((k) => PCRS[k]) } };
  const intentEnc = seal('prod', P, 'c2s', 1, 1, intentFrame);
  const resultInner = { t: 'intent_result', offer_id: offer.offer_id, status: 'accepted', next: 'site_confirm', expires_in: 180 };
  // the server verdict (CRYPTO-v2.md 10.3, first failure wins)
  function intentDecide(s) {
    const o = s.offer, i = s.intent;
    const checks = [
      [!o || o.state !== 'offered', 'offer_gone', null],
      [o && o.conn !== s.conn, 'session_unbound', 'conn'],
      [o && (o.device_id !== s.session_device || i.device_id !== o.device_id), 'offer_mismatch', 'device'],
      [o && (i.offer_id !== o.offer_id || i.initiative_id !== o.initiative_id || i.season_id !== o.season_id || i.n !== o.n), 'offer_mismatch', 'fields'],
      [o && i.eb !== o.eb, 'offer_mismatch', 'entry'],
      [o && s.now >= o.exp, 'offer_gone', 'expired'],
      [Math.abs(i.ts - s.now) > s.skew_s * 1000, 'clock_skew', null],
      [!s.sig_ok, 'bad_signature', null],
      [i.th !== s.th, 'session_unbound', 'th'],
      [i.hc !== s.hc_last, 'session_unbound', 'hc'],
      [!s.quote_ok, 'quote_invalid', null],
      [!s.version_ok, 'app_outdated', null],
      [i.fp_all !== s.fp_all_last, 'offer_mismatch', 'inventory_stale'],
      [s.vote_block, 'tamper_blocked', null],
      [s.state_refusal, 'vote_not_allowed', null],
      [s.rows_updated !== 1, 'offer_used', null],
    ];
    for (const [bad, code, reason] of checks) if (bad) return { status: 'rejected', code, reason };
    return { status: i.approve ? 'accepted' : 'declined', code: null, reason: null };
  }
  const offerState = { state: 'offered', offer_id: offer.offer_id, device_id: DEV_ID, initiative_id: INITIATIVE, season_id: SEASON, n: offer.n, eb, conn: CONN, exp: offer.exp };
  const ist = (o = {}) => ({ now: NOW + 604000, skew_s: 30, conn: CONN, session_device: DEV_ID, offer: offerState, intent, sig_ok: true, th: hex(P.th), hc_last: hbChain[2].hc,
    quote_ok: true, version_ok: true, fp_all_last: FP_ALL, vote_block: false, state_refusal: false, rows_updated: 1, ...o });
  const intentCases = [
    ['accepted', ist()],
    ['offer_of_another_connection', ist({ conn: b64u(seed('conn-other').subarray(0, 16)) })],
    ['th_of_another_session', ist({ th: hex(SES.dev.th) })],
    ['hc_not_the_last_heartbeat', ist({ hc_last: hbChain[1].hc })],
    ['eb_other_vote_entry', ist({ intent: { ...intent, eb: hex(sha256(utf8('ve|other'))) } })],
    ['expired_60s', ist({ now: offer.exp })],
    ['no_offer', ist({ offer: null })],
    ['bad_dsk_signature', ist({ sig_ok: false })],
    ['quote_invalid', ist({ quote_ok: false })],
    ['inventory_stale', ist({ fp_all_last: hex(sha256(utf8('other inventory'))) })],
    ['parallel_second_intent', ist({ rows_updated: 0 })],
    ['declined', ist({ intent: { ...intent, approve: false } })],
  ].map(([name, s]) => ({ name, state: s, expect: intentDecide(s) }));
  assert(intentCases[0].expect.status === 'accepted' && intentCases[1].expect.code === 'session_unbound' && intentCases[4].expect.code === 'offer_mismatch', 'intent cases');
  files['v2-intent.json'] = { ...meta('v2-intent.json', 'CRYPTO-v2.md 10: dk-vote-offer-2 (Ed25519 srv over M(L/offer, offer without sig); bound to the WS conn and to the VoteEntry: eb = hex(SHA-256("ve|" + session_hash + "|" + initiative_id + "|" + entry_opened_at))); exp - iat = desktop.v2.offer_ttl (60 s). intent (dk-vote-intent-2) carries th = hex(TH) and hc = the last accepted heartbeat hc; sig = RS256(DSK) over M(L/vote, intent); AK quote extraData = SHA-256(M(L/vote, intent)). Sent as the inner frame intent {intent, sig, quote} on the encrypted session; answer intent_result. decisions: the server verdict, first failure wins.'),
    session_ref: 'v2-session.json#prod', hb_chain_ref: 'v2-frames.json#hb_chain', kcert_ref: 'v2-kcert.json#kcerts.srv_prod',
    eb_input: { session_hash: SESSION_HASH, initiative_id: INITIATIVE, entry_opened_at: ENTRY_AT, eb },
    offer, offer_message_hex: hex(M(L('prod', 'offer'), withoutSig(offer))), vote_offer_inner: { t: 'vote_offer', offer },
    intent, intent_canonical: canon(intent), intent_message_hex: hex(intentMsg), intent_sig_b64u: b64u(intentSig), quote_extra_hex: hex(voteExtra),
    quote: { attest_b64u: b64u(vq), sig_b64u: b64u(vqSig), pcrs: PCRS, required_pcrs: [0, 1, 2, 3, 4, 5, 6, 7], ak_ref: 'keys.json#ak' },
    intent_frame: intentFrame, intent_encrypted: intentEnc, intent_result: resultInner, decisions: intentCases };

  // ---------------------------------------------------------------------------------------------- release manifest v2, rollout, update decisions (CRYPTO-v2.md 12)
  const REL = K['ShokirjonMK-rel-2026'], UPD = K['ShokirjonMK-upd-20261201'];
  const FILE = utf8('ob-dk-v2-test|installer|windows|2.1.0');
  const SIGNER = hex(sha256(utf8('ob-dk-test|authenticode-leaf|prod-ev')));
  const relBody = { typ: 'dk-release-2', kid: KC.rel_prod.kid, kch: kch(KC.rel_prod), seq: 12, platform: 'windows', arch: 'x64', channel: 'stable', distro: '*', version: '2.1.0', min_version: '2.0.0',
    file: 'ObOvoz-2.1.0-x64.msi', sha256: hex(sha256(FILE)), size: FILE.length, signers: [SIGNER], nb: TS, na: TS + 180 * DAY, allow_downgrade: false };
  const release = { ...relBody, sig: b64u(edSign(REL, M(L('prod', 'release'), relBody))) };
  const rollBody = { typ: 'dk-rollout-2', kid: KC.upd_prod.kid, kch: kch(KC.upd_prod), version: '2.1.0', force: false, deadline: NOW + 14 * DAY, percent: 25, halted: false, device_id: DEV_ID, iat: NOW, exp: NOW + 3600000 };
  const rollout = { ...rollBody, sig: b64u(edSign(UPD, M(L('prod', 'rollout'), rollBody))) };
  const K_ROLLOUT = seed('k_rollout');
  const bucket = (deviceId, version) => hmac(K_ROLLOUT, utf8(deviceId + '|' + version)).readUInt16BE(0) % 100;
  const bucketCases = [DEV_ID, ...[1, 2, 3, 4, 5].map((i) => hex(seed('device-' + i)).slice(0, 32))].map((d) => ({ device_id: d, version: '2.1.0', bucket: bucket(d, '2.1.0') }));
  function updateDecide(c) {
    const m = c.manifest;
    if (docCheck(m, 'release', c.rel_kcert, ctxProd(['rel'], { now: c.now })) !== 'ok' || c.now < m.nb || c.now > m.na || m.platform !== c.platform || m.arch !== c.arch) return { action: 'reject', code: 'E-UP-1' };
    const r = c.rollout;
    if (docCheck(r, 'rollout', c.rollout_kcert, ctxProd(['upd', 'srv'], { now: c.now })) !== 'ok' || r.device_id !== c.device_id || c.now < r.iat || c.now >= r.exp || r.version !== m.version) return { action: 'wait', code: 'rollout_invalid' };
    if (r.halted) return { action: 'wait', code: 'halted' };
    if (versionCmp(m.version, c.installed) <= 0 && !m.allow_downgrade) return { action: 'reject', code: 'E-UP-5' };
    if (c.file_sha256 !== m.sha256 || c.file_size !== m.size) return { action: 'reject', code: 'E-UP-2' };
    if (!c.os_sig_valid) return { action: 'reject', code: 'E-UP-3' };
    if (!m.signers.includes(c.os_signer) || !c.build_pins.includes(c.os_signer)) return { action: 'reject', code: 'E-UP-4' };
    return { action: 'install', code: null };
  }
  const uc = (o = {}) => ({ now: NOW, platform: 'windows', arch: 'x64', device_id: DEV_ID, installed: '2.0.0', manifest: release, rollout, file_sha256: release.sha256, file_size: release.size,
    os_sig_valid: true, os_signer: SIGNER, build_pins: [SIGNER], ...o });
  const otherRel = { ...relBody, version: '2.2.0' };
  const updCases = [
    ['install', uc()],
    ['manifest_signature_broken', uc({ manifest: { ...release, version: '2.2.0' } })],
    ['manifest_signed_by_online_key', uc({ manifest: { ...otherRel, kid: KC.srv_prod.kid, kch: kch(KC.srv_prod), sig: b64u(edSign(SRV.prod, M(L('prod', 'release'), { ...otherRel, kid: KC.srv_prod.kid, kch: kch(KC.srv_prod) }))) } })],
    ['manifest_window_over', uc({ now: TS + 181 * DAY })],
    ['rollout_halted', uc({ rollout: (() => { const b = { ...rollBody, halted: true }; return { ...b, sig: b64u(edSign(UPD, M(L('prod', 'rollout'), b))) }; })() })],
    ['rollout_of_another_device', uc({ device_id: hex(seed('device-1')).slice(0, 32) })],
    ['downgrade', uc({ installed: '2.1.0' })],
    ['hash_mismatch', uc({ file_sha256: hex(sha256(utf8('evil'))) })],
    ['os_signature_invalid', uc({ os_sig_valid: false })],
    ['other_signer', uc({ os_signer: hex(sha256(utf8('ob-dk-test|authenticode-leaf|other'))), build_pins: [SIGNER] })],
    ['signer_in_manifest_not_in_build_pins', uc({ build_pins: [hex(sha256(utf8('ob-dk-test|authenticode-leaf|next')))] })],
  ].map(([name, c]) => ({ name, input: { ...c, rel_kcert_ref: 'v2-kcert.json#kcerts.rel_prod', rollout_kcert_ref: 'v2-kcert.json#kcerts.upd_prod' }, expect: updateDecide({ ...c, rel_kcert: KC.rel_prod, rollout_kcert: KC.upd_prod }) }));
  assert(updCases[0].expect.action === 'install' && updCases.slice(1).every((c) => c.expect.action !== 'install'), 'update cases');
  // the server on update/check (CRYPTO-v2.md 12.2)
  function checkDecide(s) {
    if (!s.row || s.row.halted) return { result: 'update_unavailable' };
    const need = versionCmp(s.current, s.row.version) < 0;
    if (!need) return { result: 'update_unavailable' };
    const forced = versionCmp(s.current, s.row.min_version) < 0;
    if (!forced && bucket(s.device_id, s.row.version) >= s.row.rollout_percent) return { result: 'update_unavailable' };
    return { result: 'offer', force: forced || s.row.force };
  }
  const row = { version: '2.1.0', min_version: '2.0.0', rollout_percent: 25, halted: false, force: false };
  const chkCases = [
    ['in_bucket', { device_id: DEV_ID, current: '2.0.0', row }], ['up_to_date', { device_id: DEV_ID, current: '2.1.0', row }],
    ['halted', { device_id: DEV_ID, current: '2.0.0', row: { ...row, halted: true } }], ['rollout_0', { device_id: DEV_ID, current: '2.0.0', row: { ...row, rollout_percent: 0 } }],
    ['below_min_ignores_rollout', { device_id: DEV_ID, current: '1.9.0', row: { ...row, rollout_percent: 0 } }], ['no_row', { device_id: DEV_ID, current: '2.0.0', row: null }],
  ].map(([name, s]) => ({ name, state: s, expect: checkDecide(s) }));
  files['v2-release.json'] = { ...meta('v2-release.json', 'CRYPTO-v2.md 12: dk-release-2 is signed OFFLINE by the RELEASE key (Ed25519 over M(L/release, doc without sig)); online values live in dk-rollout-2 (upd/srv key, M(L/rollout, ...)). update: the app decision, in this order: manifest chain + window (E-UP-1) -> rollout (wait) -> no downgrade (E-UP-5) -> SHA-256 + size (E-UP-2) -> OS signature (E-UP-3) -> signer in manifest signers AND in the build pins (E-UP-4) -> install. bucket = uint16be(HMAC-SHA256(K_rollout, device_id + "|" + version)[0..2]) mod 100; the device gets the update when bucket < rollout_percent (always when below min_version). check: the server answer to update/check.'),
    manifest: release, manifest_message_hex: hex(M(L('prod', 'release'), relBody)), rollout, rollout_message_hex: hex(M(L('prod', 'rollout'), rollBody)),
    file: { name: release.file, content_utf8_TEST: FILE.toString('utf8'), sha256: release.sha256, size: release.size },
    update_check_request: { platform: 'windows', arch: 'x64', channel: 'stable', current_version: '2.0.0' },
    update_check_response: { manifest: release, rollout, download: { url: '/api/desktop/v1/update/file/' + b64u(seed('update-token').subarray(0, 24)), expires_in: 300 } },
    update_report_request: { version: '2.1.0', result: 'failed', code: 'E-UP-4' },
    k_rollout_hex_TEST_ONLY: hex(K_ROLLOUT), buckets: bucketCases, update: updCases, check: chkCases };

  // ---------------------------------------------------------------------------------------------- the AK scheme rule (CRYPTO.md 5.3, 2026-11-27: AK only RSASSA + SHA-256)
  const ALG_SHA1 = 0x0004, ALG_RSAPSS = 0x0016;
  const akT = ({ attrs = 0x00050072, policy = Buffer.alloc(0), scheme = TPM.ALG_RSASSA, hash = TPM.ALG_SHA256 }) => cat(Buffer.from([0, 1]), Buffer.from([0, 0x0b]), u32(attrs), x.u16(policy.length), policy,
    x.u16(TPM.ALG_NULL), scheme === TPM.ALG_NULL ? x.u16(TPM.ALG_NULL) : cat(x.u16(scheme), x.u16(hash)), x.u16(2048), u32(0), x.u16(256), AK.nBuf);
  return { files, akSchemeCases: [
    ['test_ak', akTpmt],
    ['windows_raw_tpm2_ak', akT({ attrs: 0x00050472 })],
    ['windows_pcp_aik_sha1', akT({ attrs: 0x00050472, policy: sha256(utf8('ob-dk-test|pcp-aik-policy')), hash: ALG_SHA1 })],
    ['scheme_null', akT({ scheme: TPM.ALG_NULL })],
    ['scheme_rsapss', akT({ scheme: ALG_RSAPSS })],
    ['decrypt_bit', akT({ attrs: 0x00050072 | 0x00020000 })],
    ['not_restricted', akT({ attrs: 0x00040072 })],
  ] };
}
