import zlib from 'node:zlib';
// Open Budget Ovoz: SOXTA gateway (faqat E2E test uchun, tashqi bog'liqliksiz, Node >= 18).
// spec/PROTOCOL.md, CRYPTO.md bo'yicha server tomonini minimal bajaradi va har bir tekshiruvni /__report da qaytaradi:
// OB-CJ1 kanonik JSON, Ed25519 server hujjatlari (test kaliti), MakeCredential, Certify/Quote tekshiruvi,
// imzolangan HTTP so'rovlar (X-DK-*), WebSocket challenge/hello{local_port}/ready/hb zanjiri, sayt ulash (site/link/begin|finish:
// ilova mahalliy portda challenge'ni DSK bilan imzolaydi), vote offer -> OYNASIZ intent (next = site_confirm), revoke.
// HTTPS (PORT) va LAN uchun oddiy HTTP (PORT+1, ws://) bir xil ishlov bilan.
// HAQIQIY SERVER EMAS. Test kalitlari productionda ishonilmasin.
import https from 'node:https';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

const [, , certFile, keyFile, keysJson, portArg] = process.argv;
const PORT = Number(portArg || 8443);
const KEYS = JSON.parse(fs.readFileSync(keysJson, 'utf8'));
const SRV = KEYS.server_ed25519;
const srvPriv = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(SRV.seed_hex_TEST_ONLY, 'hex')]), format: 'der', type: 'pkcs8' });
const report = [];
const check = (name, ok, extra) => { report.push({ name, ok: !!ok, extra: extra ?? null }); if (!ok) console.log('CHECK FAIL', name, extra ?? ''); };

// ---------------------------------------------------------------- OB-CJ1
const KEY_RE = /^[a-z][a-z0-9_]{0,63}$/;
function canon(v, depth = 1) {
  if (v === null || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'number') { if (!Number.isSafeInteger(v) || Object.is(v, -0)) throw new Error('canon:number'); return String(v); }
  if (typeof v === 'string') {
    for (const ch of v) { const c = ch.codePointAt(0); if (c < 0x20 || c === 0x7f || c === 0x2028 || c === 0x2029) throw new Error('canon:bad_char'); }
    return '"' + v.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  }
  if (depth > 16) throw new Error('canon:too_deep');
  if (Array.isArray(v)) return '[' + v.map((x) => canon(x, depth + 1)).join(',') + ']';
  const keys = Object.keys(v).sort();
  if (keys.length === 0) throw new Error('canon:empty_object');
  for (const k of keys) if (!KEY_RE.test(k)) throw new Error('canon:bad_key ' + k);
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canon(v[k], depth + 1)).join(',') + '}';
}
const M = (label, doc) => { const d = { ...doc }; delete d.sig; return Buffer.concat([Buffer.from(label, 'utf8'), Buffer.from([0]), Buffer.from(canon(d), 'utf8')]); };
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();
const b64u = (b) => Buffer.from(b).toString('base64url');
const unb64u = (s) => { if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('b64u'); return Buffer.from(s, 'base64url'); };
const signSrv = (label, doc) => ({ ...doc, sig: b64u(crypto.sign(null, M(label, doc), srvPriv)) });
const rand = (n) => b64u(crypto.randomBytes(n));
const now = () => Date.now();

// ---------------------------------------------------------------- avtomatik yangilanish (PROTOCOL 4.5, CRYPTO-v2 12): dev ROOT -> kcert(rel, srv)
const V2 = JSON.parse(fs.readFileSync(path.join(path.dirname(keysJson), 'v2-kcert.json'), 'utf8'));
const edPriv = (kid) => crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(V2.keys.find((k) => k.kid === kid).seed_hex_TEST_ONLY, 'hex')]), format: 'der', type: 'pkcs8' });
const edPubB64u = (kid) => crypto.createPublicKey(edPriv(kid)).export({ format: 'jwk' }).x;
const L2 = (name) => 'MKdev/ob-desktop/v2/' + name;
const sign2 = (kid, name, doc) => ({ ...doc, sig: b64u(crypto.sign(null, M(L2(name), doc), edPriv(kid))) });
const DAY = 86400000;
const mkKc = (kid, role, life) => sign2('MKdev-root-2026', 'kcert', { typ: 'dk-kcert-2', kid, role, alg: 'ed25519', pub: edPubB64u(kid), env: 'dev', nb: now() - DAY, na: now() - DAY + life, iss: 'MKdev-root-2026', seq: 1 });
const REL_KC = mkKc('MKdev-rel-2026', 'rel', 300 * DAY);
const SRV_KC = mkKc('MKdev-srv-20261201', 'srv', 14 * DAY);
const kchOf = (kc) => sha256(Buffer.from(canon(kc))).toString('hex');
const UPD_SIGNER = 'c'.repeat(64);       // E2E soxta Authenticode imzolovchisi (build pini bilan bir xil)
const UPD_FILE = Buffer.from('OBTEST-MSI|1.0.1|' + 'x'.repeat(200));
const upd = { mode: 'none', tokens: new Map() };

// ---------------------------------------------------------------- TPM yordamchilari
function tpmtRsa(buf) {
  let p = 0; const u16 = () => { const v = buf.readUInt16BE(p); p += 2; return v; }; const u32 = () => { const v = buf.readUInt32BE(p); p += 4; return v; };
  const b2 = () => { const n = u16(); const r = buf.subarray(p, p + n); p += n; return r; };
  const type = u16(), nameAlg = u16(), attrs = u32(); b2(); const sym = u16(); if (sym !== 0x10) { u16(); u16(); }
  const scheme = u16(); const schemeHash = scheme !== 0x10 ? u16() : 0; const bits = u16(); const exp = u32(); const n = b2();
  return { type, nameAlg, attrs, scheme, schemeHash, bits, exp, n };
}
const tpmName = (tpmt) => Buffer.concat([Buffer.from([0, 0x0b]), sha256(tpmt)]);
const rsaPub = (n) => crypto.createPublicKey({ key: { kty: 'RSA', n: b64u(n), e: 'AQAB' }, format: 'jwk' });
const verifyRs256 = (n, msg, sig, hash = 'sha256') => crypto.verify(hash, msg, { key: rsaPub(n), padding: crypto.constants.RSA_PKCS1_PADDING }, sig);
// AK imzosi/pcrDigest xeshi = AK shablonidagi sxema xeshi (CRYPTO.md 5.1: SHA-256; Windows PCP AIK haqiqiy TPM'da SHA-1: 0x0004)
const akHash = (ak) => (ak.schemeHash === 0x0004 ? 'sha1' : 'sha256');
function parseAttest(b) {
  let p = 0; const u16 = () => { const v = b.readUInt16BE(p); p += 2; return v; }; const u32 = () => { const v = b.readUInt32BE(p); p += 4; return v; };
  const b2 = () => { const n = u16(); const r = b.subarray(p, p + n); p += n; return r; };
  const magic = u32(), type = u16(); b2(); const extra = b2(); p += 8 + 4 + 4 + 1 + 8;
  const a = { magic, type, extra };
  if (type === 0x8018) { u32(); u16(); const sz = b[p++]; const sel = b.subarray(p, p + sz); p += sz; a.sel = sel; a.digest = b2(); }
  else if (type === 0x8017) { a.name = b2(); a.qname = b2(); }
  return a;
}
function kdfa(key, label, u, v, bits) {
  const out = []; let len = 0;
  for (let i = 1; len * 8 < bits; i++) { const c = Buffer.alloc(4); c.writeUInt32BE(i); const bb = Buffer.alloc(4); bb.writeUInt32BE(bits);
    const h = crypto.createHmac('sha256', key).update(Buffer.concat([c, Buffer.from(label), Buffer.from([0]), u, v, bb])).digest(); out.push(h); len += h.length; }
  return Buffer.concat(out).subarray(0, bits / 8);
}
const tpm2b = (b) => { const l = Buffer.alloc(2); l.writeUInt16BE(b.length); return Buffer.concat([l, b]); };
function makeCredential(ekN, akName, secret) {
  const seed = crypto.randomBytes(32);
  const encSeed = crypto.publicEncrypt({ key: rsaPub(ekN), padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256', oaepLabel: Buffer.from('IDENTITY\0') }, seed);
  const c = crypto.createCipheriv('aes-128-cfb', kdfa(seed, 'STORAGE', akName, Buffer.alloc(0), 128), Buffer.alloc(16));
  const encIdentity = Buffer.concat([c.update(tpm2b(secret)), c.final()]);
  const outer = crypto.createHmac('sha256', kdfa(seed, 'INTEGRITY', Buffer.alloc(0), Buffer.alloc(0), 256)).update(Buffer.concat([encIdentity, akName])).digest();
  return { credentialBlob: tpm2b(Buffer.concat([tpm2b(outer), encIdentity])), encryptedSecret: tpm2b(encSeed) };
}
function checkQuote(ak, q, extra, pcrs) {
  const att = unb64u(q.attest), sig = unb64u(q.sig);
  if (!verifyRs256(ak.n, att, sig, akHash(ak))) return 'sig';
  const a = parseAttest(att);
  if (a.magic !== 0xff544347 || a.type !== 0x8018) return 'type';
  if (!a.extra.equals(extra)) return 'extra';
  const sel = []; for (let i = 0; i < a.sel.length * 8; i++) if (a.sel[i >> 3] & (1 << (i & 7))) sel.push(i);
  if (sel.join() !== pcrs.join()) return 'pcrs';
  if (!a.digest.equals(crypto.createHash(akHash(ak)).update(Buffer.concat(q.pcr_values.map((h) => Buffer.from(h, 'hex')))).digest())) return 'digest';
  return 'ok';
}
const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
function regNumber(deviceId) {
  const x = BigInt('0x' + crypto.createHmac('sha256', 'mock-k-device').update('regno|' + deviceId).digest('hex').slice(0, 10));
  const sym = []; for (let i = 7; i >= 0; i--) sym.push(Number((x >> BigInt(5 * i)) & 31n));
  const body = sym.map((s) => B32[s]).join(''); let sum = 0; sym.forEach((s, i) => { sum += s * (i + 1); });
  return `OB-${body.slice(0, 4)}-${body.slice(4, 8)}-${B32[sum % 32]}`;
}

// ---------------------------------------------------------------- TAMPER.md: dk-tamper-1 shakli (common.json#/$defs/tamper + tartib/takror)
const HEX64 = /^[0-9a-f]{64}$/, TNAME = /^[a-z][a-z0-9_]{1,31}$/, MODNAME = /^[a-z0-9][a-z0-9._+-]{0,63}$/;
const CODE_SIG = ['valid', 'untrusted_root', 'invalid', 'unsigned', 'unsupported', 'error'];
const CLIENT_FLAGS = ['automation_tool', 'bin_location', 'debugger', 'hook', 'injected_input', 'preload', 'remote_control', 'remote_session'];
function tamperCheck(t) {
  if (!t || typeof t !== 'object' || Array.isArray(t)) return 'missing';
  for (const k of Object.keys(t)) if (!['v', 'bin_sha256', 'code_sig', 'signer', 'flags', 'mods'].includes(k)) return 'extra:' + k;
  if (t.v !== 1) return 'v';
  if (typeof t.bin_sha256 !== 'string' || !HEX64.test(t.bin_sha256)) return 'bin_sha256';
  if (!CODE_SIG.includes(t.code_sig)) return 'code_sig';
  if ('signer' in t && (typeof t.signer !== 'string' || !HEX64.test(t.signer))) return 'signer';
  const sortedUnique = (a, re) => Array.isArray(a) && a.length <= 16 && a.every((x, i) => typeof x === 'string' && re.test(x) && (i === 0 || Buffer.compare(Buffer.from(a[i - 1]), Buffer.from(x)) < 0));
  if (!sortedUnique(t.flags, TNAME)) return 'flags';
  if ('mods' in t && (!sortedUnique(t.mods, MODNAME) || t.mods.length === 0)) return 'mods';
  if (t.flags.some((f) => !CLIENT_FLAGS.includes(f))) return 'unknown_flag';
  return 'ok';
}
const tamperSeen = { hb: null, intent: null };

// ---------------------------------------------------------------- holat
const sessions = new Map(); // reg_session -> {...}
const devices = new Map(); // device_id -> {akN, dskN, dskTpmt, invSeq, fpAll, paired}
let cfgSeq = 1;
const control = { ws: null, voteBlock: null, links: new Map(), urlLinks: new Map() };
function configDoc(deviceId) {
  return signSrv('ob.dk.config.v1', {
    typ: 'dk-config-1', kid: SRV.kid, seq: cfgSeq, issued_at: now(), expires_at: now() + 3600_000, scope: 'global',
    settings: { heartbeat_s: 5, presence_ttl_s: 15, offline_grace_s: 0, clock_skew_s: 30, min_version: '1.0.0', kill_switch: false,
      local_origins: ['https://openbudget.test'], consent: { mode: 'site', version: '2026-11-27' }, link_url_scheme: true, tls_pins: (process.env.MOCK_PINS || '').split(',').filter(Boolean), inventory: { gpu: true, ram: true, network: true, lan: true }, vote_offer_ttl_s: 120, inventory_interval_s: 86400 },
  });
}

function verifySignedRequest(req, body) {
  const dev = devices.get(req.headers['x-dk-device']);
  if (!dev) return { err: 'device_unknown', status: 401 };
  const ts = Number(req.headers['x-dk-ts']);
  if (Math.abs(ts - now()) > 30000) return { err: 'clock_skew', status: 401 };
  const doc = { d: req.headers['x-dk-device'], m: req.method, p: req.url, ts, n: req.headers['x-dk-nonce'], b: sha256(body).toString('hex') };
  const ok = verifyRs256(dev.dskN, M('ob.dk.req.v1', doc), unb64u(req.headers['x-dk-sig'] || ''));
  check('http_sig ' + req.method + ' ' + req.url.split('?')[0], ok);
  return ok ? { dev } : { err: 'bad_signature', status: 401 };
}

const send = (res, status, obj) => {
  const b = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-DK-Server-Time': String(now()), 'Content-Length': b.length });
  res.end(b);
};
const ok = (res, data, status = 200) => send(res, status, { data });
const fail = (res, status, code) => send(res, status, { error: { code, message: code } });

// ---------------------------------------------------------------- HTTP
const handler = (req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    const path = req.url.split('?')[0];
    try {
      if (!path.startsWith('/__')) {
        if (!path.includes('/site/')) check('hdr_proto ' + path, req.headers['x-dk-proto'] === '1'); // sayt endpointlari (brauzer) X-DK sarlavhasiz
        if (body.length) check('body_canonical ' + path, canon(JSON.parse(body.toString('utf8'))) === body.toString('utf8'));
      }
      if (path === '/__report') return send(res, 200, { report, tamper: tamperSeen });
      if (path === '/__control/link_begin') {
        // sayt: POST /api/desktop/v1/site/link/begin (OneID sessiya) o'rniga: challenge + shu manzildan ulangan kompyuterlar portlari
        const challenge = rand(32); control.links.set(challenge, { at: now(), used: false });
        const ports = []; for (const d of devices.values()) if (d.localPort) ports.push(d.localPort);
        return ok(res, { challenge, ports, expires_in: 60 });
      }
      if (path === '/__control/link_begin_url') {
        // sayt: site/link/begin {prefer: url_scheme} -> obvote://link?l=&c=&b= (PROTOCOL 4.4)
        const linkId = rand(16), challenge = rand(32);
        const base = 'https://localhost:' + PORT;
        const b = b64u(sha256(Buffer.concat([Buffer.from('ob-dk-b1'), Buffer.from([0]), Buffer.from(base)])).subarray(0, 8));
        control.urlLinks.set(linkId, { challenge, at: now(), state: 'pending' });
        return ok(res, { mode: 'url_scheme', link_id: linkId, challenge, url: `obvote://link?l=${linkId}&c=${challenge}&b=${b}`, expires_in: 60 });
      }
      if (path === '/__control/link_status') {
        const l = control.urlLinks.get(new URL(req.url, 'https://x').searchParams.get('link_id'));
        return l ? ok(res, { state: l.state }) : fail(res, 410, 'link_gone');
      }
      if (path === '/api/desktop/v1/site/link/finish') {
        const j = JSON.parse(body.toString('utf8'));
        const l = control.links.get(j.challenge); const dev = devices.get(j.device_id);
        if (!l || l.used || now() - l.at > 60000) return fail(res, 410, 'link_gone');
        l.used = true;
        if (!dev) return fail(res, 401, 'device_unknown');
        const okSig = verifyRs256(dev.dskN, M('ob.dk.link.v1', { device_id: j.device_id, ch: j.challenge, ts: j.ts }), unb64u(j.sig));
        check('link_sig', okSig && Math.abs(j.ts - now()) <= 30000);
        if (!okSig) return fail(res, 401, 'bad_signature');
        dev.linked = true;
        return ok(res, { state: 'linked' });
      }
      if (path === '/__control/start') {
        // sayt: desktop/start -> server ilovaga vote_offer yuboradi (ulash bo'lgan qurilmaga)
        const ws = control.ws; const dev = ws && devices.get(ws.deviceId);
        if (!ws || !dev) return send(res, 409, { error: 'no ws' });
        check('start_requires_link', dev.linked === true);
        const offerId = rand(16); const n = rand(32); const token = rand(24);
        dev.offer = { offer_id: offerId, n, token, initiative_id: '0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b', season_id: '0192f0e1-d2c3-7b4a-9f8e-7d6c5b4a3f2e', at: now() };
        wsSend(ws, { t: 'vote_offer', offer: signSrv('ob.dk.offer.v1', { typ: 'dk-vote-offer-1', kid: SRV.kid, offer_id: offerId, device_id: ws.deviceId,
          initiative_id: dev.offer.initiative_id, season_id: dev.offer.season_id, title: 'Mahallada sport maydonchasi', intent_url: '/api/desktop/v1/vote/intent/' + token, n, issued_at: now(), expires_at: now() + 120_000 }) });
        return send(res, 200, { ok: true });
      }
      if (path === '/__control/vote_block') {
        const on = new URL(req.url, 'https://x').searchParams.get('on') === '1';
        control.voteBlock = on ? { signals: ['remote_control', 'remote_session'], until: now() + 3600_000 } : null;
        return send(res, 200, { ok: true, vote_block: control.voteBlock });
      }
      if (path === '/__control/revoke') {
        const ws = control.ws; if (!ws) return send(res, 409, { error: 'no ws' });
        wsSend(ws, { t: 'revoke', revoke: signSrv('ob.dk.revoke.v1', { typ: 'dk-revoke-1', kid: SRV.kid, device_id: ws.deviceId, reason: 'staff_revoked', issued_at: now(), n: ws.challenge }) });
        setTimeout(() => wsClose(ws, 4003), 200);
        return send(res, 200, { ok: true });
      }
      if (path === '/__control/update') { upd.mode = new URL(req.url, 'https://x').searchParams.get('mode'); return send(res, 200, { ok: true, mode: upd.mode }); }
      if (path === '/__control/close') {
        const ws = control.ws; if (!ws) return send(res, 409, { error: 'no ws' });
        const q = new URL(req.url, 'https://x').searchParams;
        wsClose(ws, Number(q.get('code')), q.get('reason') || ''); return send(res, 200, { ok: true });
      }
      if (path === '/__control/proto_reject') {
        const q = new URL(req.url, 'https://x').searchParams;
        if (q.has('on')) { control.protoReject = q.get('on') === '1'; control.protoRejects = 0; }
        return send(res, 200, { ok: true, rejects: control.protoRejects || 0 });
      }
      if (path === '/__control/reg_paused') { control.regPaused = new URL(req.url, 'https://x').searchParams.get('on') === '1'; return send(res, 200, { ok: true }); }
      if (path === '/api/desktop/v2/krl') return ok(res, sign2('MKdev-root-2026', 'krl', { typ: 'dk-krl-2', iss: 'MKdev-root-2026', seq: 1, iat: now(), revoked: ['MKdev-srv-20261117'] }));
      if (path === '/api/desktop/v1/time') return ok(res, { server_time: now() });
      if (path === '/api/desktop/v1/version') {
        const q = new URL(req.url, 'https://x').searchParams;
        check('version_query', q.get('platform') === 'windows' && q.get('v') && q.has('os_build'), req.url);
        return ok(res, signSrv('ob.dk.release.v1', { typ: 'dk-release-1', kid: SRV.kid, seq: 1, platform: 'windows', arch: q.get('arch'), channel: 'stable', latest: '1.0.0', min_version: '1.0.0', force: false,
          url: 'https://download.example.invalid/ObOvoz-1.0.0.msi', sha256: '0'.repeat(64), size: 1, published_at: now(), expires_at: now() + 3600_000 }));
      }
      const j = body.length ? JSON.parse(body.toString('utf8')) : null;
      if (path === '/api/desktop/v1/register/begin' && control.regPaused) {
        res.setHeader('Retry-After', '900'); report.push({ name: 'registration_paused_sent', ok: true, extra: null });
        return send(res, 503, { error: { code: 'registration_paused', message: 'registration_paused', retry_after: 900 } });
      }
      if (path === '/api/desktop/v1/register/begin') {
        const t = j.attestation.tpm2;
        const ek = tpmtRsa(unb64u(t.ek_pub)), akT = unb64u(t.ak_pub), ak = tpmtRsa(akT);
        check('ek_template', ek.attrs === 0x000300b2 && ek.bits === 2048 && ek.n.length === 256);
        check('ak_attrs', (ak.attrs & 0x00050032) === 0x00050032 && (ak.attrs & 0x00020000) === 0 && ak.scheme === 0x0014 && (ak.schemeHash === 0x000b || ak.schemeHash === 0x0004), { attrs: ak.attrs.toString(16), scheme_hash: ak.schemeHash });
        if (process.env.MOCK_EK_DEV_ISSUER) {
          // DEV rejimi (PROD tekshiruvi YUMSHATILMAGAN: haqiqiy server ildiz xeshlari + zanjirni tekshiradi, CRYPTO.md 4.3):
          // leaf EK sertifikat emitenti ko'rsatilgan nomni o'z ichiga olsa va leaf modul = ek_pub modul bo'lsa ishonamiz.
          let okCert = false, why = 'no_cert';
          try {
            const der = unb64u((t.ek_certs || [])[0] || '');
            const x = new crypto.X509Certificate(der);
            const jwk = x.publicKey.export({ format: 'jwk' });
            const issuerOk = x.issuer.includes(process.env.MOCK_EK_DEV_ISSUER);
            const modOk = Buffer.from(jwk.n, 'base64url').equals(ek.n);
            okCert = issuerOk && modOk; why = okCert ? 'ok' : (issuerOk ? 'modulus_mismatch' : 'issuer');
            report.push({ name: 'ek_cert_info', ok: true, extra: { issuer_cn: x.issuer.split(String.fromCharCode(10)).join(', '), san_has_intc: /494E5443/i.test(x.subjectAltName || x.subject || ''), len: der.length } });
          } catch (e) { why = 'parse:' + e.message; }
          check('ek_cert_dev_trust', okCert, why);
        }
        check('inventory_schema', j.inventory.schema === 'dk-inv-1' && j.fp.v === 1 && Object.keys(j.fp.components).length === 22);
        check('consent_absent_site_mode', !('consent' in j)); // rozilik rejimi site: ilovada oyna yo'q, register/begin.consent yuborilmaydi
        const secret = crypto.randomBytes(32), regSession = rand(16), nonce = rand(32);
        const mc = makeCredential(ek.n, tpmName(akT), secret);
        sessions.set(regSession, { secret, nonce, akT, ak, ek, inv: j.inventory, fpAll: j.fp.all, pcrs: [0, 1, 2, 3, 4, 5, 6, 7] });
        return ok(res, { reg_session: regSession, nonce, expires_in: 120, credential_blob: b64u(mc.credentialBlob), encrypted_secret: b64u(mc.encryptedSecret), pcrs: [0, 1, 2, 3, 4, 5, 6, 7], server_time: now() });
      }
      if (path === '/api/desktop/v1/register/finish') {
        const s = sessions.get(j.reg_session); sessions.delete(j.reg_session);
        if (!s) return fail(res, 410, 'reg_session_gone');
        { const sOk = crypto.timingSafeEqual(unb64u(j.secret), s.secret);
          if (!sOk && process.env.MOCK_ACCEPT_BAD_SECRET === '1') report.push({ name: 'activate_credential_secret_SKIPPED_DEV', ok: true, extra: 'PCP ActivateCredential real TPM da ishlamadi (dev rejimi)' });
          else check('activate_credential_secret', sOk); }
        const dskT = unb64u(j.dsk.pub), dsk = tpmtRsa(dskT);
        check('dsk_attrs', (dsk.attrs & 0x00040032) === 0x00040032 && (dsk.attrs & 0x00030000) === 0);
        const certExtra = sha256(M('ob.dk.certify.v1', { reg_session: j.reg_session, nonce: s.nonce }));
        const ca = unb64u(j.dsk.certify.attest);
        const cp = parseAttest(ca);
        check('certify', verifyRs256(s.ak.n, ca, unb64u(j.dsk.certify.sig), akHash(s.ak)) && cp.type === 0x8017 && cp.extra.equals(certExtra) && cp.name.equals(tpmName(dskT)));
        const inv = sha256(Buffer.from(canon(s.inv))).toString('hex');
        const regExtra = sha256(M('ob.dk.reg.v1', { reg_session: j.reg_session, nonce: s.nonce, inv, dsk_name: tpmName(dskT).toString('hex'), ak_name: tpmName(s.akT).toString('hex') }));
        check('reg_quote', checkQuote(s.ak, j.quote, regExtra, s.pcrs) === 'ok', checkQuote(s.ak, j.quote, regExtra, s.pcrs));
        if (j.tcg_log !== undefined) { // W4: schema + gunzip uzunligi (server replay'ni o'zi qiladi; bu yerda faqat shakl)
          let tl = false; try { const t = j.tcg_log, raw = zlib.gunzipSync(unb64u(t.gz)); tl = Object.keys(t).sort().join() === 'alg,fmt,gz,size' && t.fmt === 'wbcl' && t.alg === 'sha256' && t.size === raw.length && raw.length > 0 && raw.length <= 262144 && t.gz.length <= 131072; } catch (e) { tl = false; }
          check('tcg_log_shape', tl);
        }
        report.push({ name: 'ak_sig_hash', ok: true, extra: akHash(s.ak) });
        const ekSpki = crypto.createPublicKey({ key: { kty: 'RSA', n: b64u(s.ek.n), e: 'AQAB' }, format: 'jwk' }).export({ type: 'spki', format: 'der' });
        const deviceId = crypto.createHmac('sha256', 'mock-k-device').update('reg1|desktop|' + sha256(ekSpki).toString('hex')).digest('hex').slice(0, 32);
        const created = !devices.has(deviceId);
        devices.set(deviceId, { ak: s.ak, akN: s.ak.n, dskN: dsk.n, invSeq: 0, fpAll: s.fpAll, paired: 0 });
        return ok(res, { device_id: deviceId, reg_number: regNumber(deviceId), trust_level: 'desktop_attested', status: 'active', created, drift: { hard: [], soft: [], signal: [] }, config: configDoc(deviceId), server_time: now() }, created ? 201 : 200);
      }
      // ---- imzolangan so'rovlar
      const v = verifySignedRequest(req, body);
      if (v.err) return fail(res, v.status, v.err);
      const dev = v.dev;
      if (path === '/api/desktop/v1/config') return ok(res, configDoc(req.headers['x-dk-device']));
      if (path === '/api/desktop/v1/update/check') {
        check('update_check_body', j.platform === 'windows' && j.arch && j.channel && j.current_version && Object.keys(j).length === 4, j);
        if (upd.mode === 'none') return fail(res, 404, 'update_unavailable');
        const devId = req.headers['x-dk-device'];
        const manifest = sign2('MKdev-rel-2026', 'release', { typ: 'dk-release-2', kid: REL_KC.kid, kch: kchOf(REL_KC), seq: 2, platform: 'windows', arch: j.arch, channel: 'stable', distro: '*',
          version: '1.0.1', min_version: '1.0.0', file: 'ObOvoz-1.0.1-x64.msi', sha256: upd.mode === 'badhash' ? '0'.repeat(64) : sha256(UPD_FILE).toString('hex'), size: UPD_FILE.length,
          signers: [UPD_SIGNER], nb: now() - DAY, na: now() + 30 * DAY, allow_downgrade: false });
        const rollout = sign2('MKdev-srv-20261201', 'rollout', { typ: 'dk-rollout-2', kid: SRV_KC.kid, kch: kchOf(SRV_KC), version: '1.0.1', force: false, percent: 100, halted: false,
          device_id: devId, iat: now() - 1000, exp: now() + 3600000 });
        const token = rand(24); upd.tokens.set(token, { devId, used: false, at: now() });
        return ok(res, { manifest, rollout, rel_kc: REL_KC, upd_kc: SRV_KC, download: { url: '/api/desktop/v1/update/file/' + token, expires_in: 300 } });
      }
      if (path.startsWith('/api/desktop/v1/update/file/')) {
        const t = upd.tokens.get(path.split('/').pop());
        if (!t || t.used || t.devId !== req.headers['x-dk-device'] || now() - t.at > 300000) return fail(res, 410, 'update_token_gone');
        t.used = true; report.push({ name: 'update_file_served', ok: true, extra: null });
        res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': UPD_FILE.length, 'Cache-Control': 'no-store', 'X-DK-Server-Time': String(now()) });
        return res.end(UPD_FILE);
      }
      if (path === '/api/desktop/v1/update/report') {
        check('update_report_body', /^[0-9]+\.[0-9]+\.[0-9]+$/.test(j.version) && ['installed', 'failed', 'rejected', 'postponed'].includes(j.result) && (!('code' in j) || /^[A-Za-z0-9_-]{1,40}$/.test(j.code)), j);
        report.push({ name: 'update_report_' + j.result, ok: true, extra: j });
        return ok(res, { ok: true });
      }
      if (path === '/api/desktop/v1/inventory') {
        check('inventory_seq', j.seq > dev.invSeq); dev.invSeq = j.seq; dev.fpAll = j.fp.all;
        check('inventory_optional_sections', !!j.inventory.gpu && !!j.inventory.network);
        return ok(res, { status: 'active', drift: { hard: [], soft: [], signal: [] } });
      }
      if (path.startsWith('/api/desktop/v1/vote/intent/')) {
        const o = dev.offer; const token = path.split('/').pop();
        if (!o || o.token !== token) return fail(res, 410, 'offer_gone');
        const it = j.intent;
        check('intent_fields', it.typ === 'dk-vote-intent-1' && it.offer_id === o.offer_id && it.n === o.n && it.initiative_id === o.initiative_id && it.season_id === o.season_id && it.fp_all === dev.fpAll);
        check('intent_sig', verifyRs256(dev.dskN, M('ob.dk.vote.v1', it), unb64u(it.sig)));
        check('intent_quote', checkQuote(dev.ak, j.quote, sha256(M('ob.dk.vote.v1', it)), [0, 1, 2, 3, 4, 5, 6, 7]) === 'ok');
        const tc = tamperCheck(it.tamper);
        check('intent_tamper', tc === 'ok', { result: tc, flags: it.tamper && it.tamper.flags });
        tamperSeen.intent = it.tamper ?? null;
        check('intent_headless', it.approve === true && !(it.tamper && it.tamper.flags.includes('injected_input')), { approve: it.approve, ms: now() - o.at });
        dev.offer = null;
        return ok(res, it.approve ? { status: 'accepted', next: 'site_confirm', expires_in: 180 } : { status: 'declined', next: 'none' });
      }
      return fail(res, 404, 'bad_request');
    } catch (e) {
      console.log('xato', path, e.message);
      check('exception ' + path, false, e.message);
      return fail(res, 500, 'internal_error');
    }
  });
};
// ---------------------------------------------------------------- HTTP CONNECT proksi (K9 E2E): PORT+2, faqat localhost maqsad
const proxy = net.createServer((c) => {
  let head = Buffer.alloc(0);
  const onData = (d) => {
    head = Buffer.concat([head, d]);
    const end = head.indexOf('\r\n\r\n'); if (end < 0) { if (head.length > 8192) c.destroy(); return; }
    c.removeListener('data', onData);
    const m = /^CONNECT ([^ :]+):(\d+) HTTP\/1\.1\r\n/.exec(head.subarray(0, end + 4).toString('latin1'));
    if (!m || !['localhost', '127.0.0.1'].includes(m[1])) { c.end('HTTP/1.1 403 Forbidden\r\n\r\n'); report.push({ name: 'proxy_refused', ok: true, extra: m && m[1] }); return; }
    const up = net.connect(Number(m[2]), '127.0.0.1', () => {
      report.push({ name: 'proxy_connect', ok: true, extra: { port: Number(m[2]) } });
      c.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      const rest = head.subarray(end + 4); if (rest.length) up.write(rest);
      c.pipe(up); up.pipe(c);
    });
    up.on('error', () => c.destroy()); c.on('error', () => up.destroy());
  };
  c.on('data', onData);
});
const server = https.createServer({ cert: fs.readFileSync(certFile), key: fs.readFileSync(keyFile), minVersion: 'TLSv1.2' }, handler);
const plain = http.createServer(handler); // LAN/dev flavor: http:// base, ws://

// ---------------------------------------------------------------- WebSocket (minimal RFC 6455, server tomoni)
function wsSend(sock, obj) {
  const p = Buffer.from(canon(obj));
  const h = p.length < 126 ? Buffer.from([0x81, p.length]) : Buffer.from([0x81, 126, p.length >> 8, p.length & 255]);
  sock.write(Buffer.concat([h, p]));
}
function wsClose(sock, code, reason = '') {
  const r = Buffer.from(reason, 'utf8').subarray(0, 123);
  try { sock.write(Buffer.concat([Buffer.from([0x88, 2 + r.length, code >> 8, code & 255]), r])); sock.end(); } catch { /* */ }
}
const onUpgrade = (req, sock) => {
  const tls = !!sock.encrypted;
  if (req.url !== '/api/desktop/v1/ws' || req.headers['sec-websocket-protocol'] !== 'ob-dk.v1') { sock.end('HTTP/1.1 400 Bad Request\r\n\r\n'); return; }
  if (control.protoReject) { // O-6: server bu protokolni qo'llamaydi (HTTP 400 + error.code)
    control.protoRejects = (control.protoRejects || 0) + 1;
    const body = JSON.stringify({ error: { code: 'proto_unsupported', message: 'proto' } });
    sock.end(`HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`); return;
  }
  check('ws_headers', req.headers['x-dk-proto'] === '1' && !req.headers['sec-websocket-extensions']);
  const accept = crypto.createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  sock.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: ob-dk.v1\r\n\r\n`);
  sock.challenge = rand(32);
  wsSend(sock, { t: 'challenge', proto: 1, n: sock.challenge, server_time: now() });
  let buf = Buffer.alloc(0), authed = false, nNext = null, seq = 0, dev = null, hbTimes = [], jitterChecked = false;
  sock.on('data', (d) => {
    buf = Buffer.concat([buf, d]);
    while (buf.length >= 2) {
      const op = buf[0] & 15, masked = buf[1] & 128; let len = buf[1] & 127, p = 2;
      if (!masked) { check('client_frames_masked', false); wsClose(sock, 1002); return; }
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); p = 4; }
      if (buf.length < p + 4 + len) return;
      const mask = buf.subarray(p, p + 4); const pl = Buffer.from(buf.subarray(p + 4, p + 4 + len)); for (let i = 0; i < pl.length; i++) pl[i] ^= mask[i & 3];
      buf = buf.subarray(p + 4 + len);
      if (op === 8) { sock.end(); return; }
      if (op !== 1) continue;
      const text = pl.toString('utf8'); const f = JSON.parse(text);
      check('ws_frame_canonical ' + f.t, canon(f) === text);
      if (!authed) {
        dev = devices.get(f.device_id);
        const okHello = f.t === 'hello' && dev && f.n === sock.challenge && verifyRs256(dev.dskN, M('ob.dk.ws.hello.v1', f), unb64u(f.sig));
        check('ws_hello', okHello);
        if (!okHello) { wsClose(sock, 4401); return; }
        authed = true; sock.deviceId = f.device_id; control.ws = sock; nNext = rand(32);
        check('ws_hello_local_port', Number.isInteger(f.local_port) && f.local_port >= 1024 && f.local_port <= 65535, { local_port: f.local_port });
        dev.localPort = f.local_port;
        report.push({ name: 'ws_transport_' + (tls ? 'wss' : 'ws'), ok: true, extra: { local_port: f.local_port } });
        wsSend(sock, { t: 'ready', conn_id: rand(16), hb_s: 5, presence_ttl_s: 15, n_next: nNext, server_time: now(), status: 'active' });
        continue;
      }
      if (f.t === 'hb') {
        const okHb = f.seq === seq + 1 && f.n === nNext && verifyRs256(dev.dskN, M('ob.dk.hb.v1', f), unb64u(f.sig)) && f.fp_all === dev.fpAll;
        check('ws_hb_chain', okHb, { seq: f.seq });
        if (!okHb) { wsClose(sock, 4401); return; }
        const tc = tamperCheck(f.tamper);
        check('hb_tamper', tc === 'ok', { result: tc, bin_sha256: f.tamper && f.tamper.bin_sha256 });
        tamperSeen.hb = f.tamper ?? null;
        // TAMPER §6.1: oraliqlar hb_s*[0.80,1.00] (+tarmoq) va bir xil emas (qat'iy taymer = hb_rhythm)
        hbTimes.push(now());
        if (!jitterChecked && hbTimes.length >= 4) {
          jitterChecked = true;
          const iv = hbTimes.slice(1).map((t, i) => t - hbTimes[i]);
          const okRange = iv.every((x) => x >= 5000 * 0.8 - 300 && x <= 5000 + 400);
          check('hb_jitter', okRange && Math.max(...iv) - Math.min(...iv) > 30, { intervals: iv });
        }
        seq = f.seq; nNext = rand(32);
        const ack = { t: 'hb_ack', seq, n_next: nNext, server_time: now() };
        if (control.voteBlock) ack.vote_block = control.voteBlock;
        wsSend(sock, ack);
      } else if (f.t === 'link_preview') {
        const l = control.urlLinks.get(f.link_id);
        check('link_preview_shape', Object.keys(f).sort().join() === 'link_id,t');
        control.previews = (control.previews || 0) + 1;
        wsSend(sock, l && l.state === 'pending' ? { t: 'link_preview_ack', link_id: f.link_id, acct_hint: '4321', expires_in: 50 } : { t: 'link_preview_ack', link_id: f.link_id, error: 'link_gone' });
      } else if (f.t === 'link_claim') {
        const l = control.urlLinks.get(f.link_id);
        let code = null, reason;
        if (!l) { code = 'link_gone'; reason = 'unknown'; }
        else if (l.state !== 'pending') { code = 'link_gone'; reason = 'used'; }
        else if (l.challenge !== f.challenge) { code = 'link_gone'; reason = 'challenge_mismatch'; }
        else if (!verifyRs256(dev.dskN, M('ob.dk.link.claim.v1', { link_id: f.link_id, challenge: f.challenge, reg: f.reg, ts: f.ts }), unb64u(f.sig))) code = 'bad_signature';
        if (reason === 'used') report.push({ name: 'link_claim_dup_refused', ok: true, extra: null }); else check('link_claim', code === null, { code, reason });
        if (l && l.state === 'pending') l.state = code === null ? 'linked' : 'failed';
        if (code === null) dev.linked = true;
        const ack = { t: 'link_claim_ack', link_id: f.link_id, result: code === null ? 'linked' : 'failed' };
        if (code) { ack.code = code; if (reason) ack.reason = reason; }
        wsSend(sock, ack);
      } else if (f.t === 'bye') { check('ws_bye', f.reason === 'client_exit'); }
      else { check('ws_unknown_frame', false, f.t); }
    }
  });
  sock.on('error', () => {});
  sock.on('close', () => { if (control.ws === sock) control.ws = null; });
};
server.on('upgrade', onUpgrade);
plain.on('upgrade', onUpgrade);
proxy.listen(PORT + 2, '127.0.0.1', () => plain.listen(PORT + 1, '127.0.0.1', () => server.listen(PORT, '127.0.0.1', () => console.log('MOCK READY ' + PORT + ' (+http ' + (PORT + 1) + ', +proxy ' + (PORT + 2) + ')'))));
