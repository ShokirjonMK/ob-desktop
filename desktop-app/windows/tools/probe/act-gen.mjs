import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
const inp = JSON.parse(fs.readFileSync(process.argv[2], 'utf8').replace(/^﻿/, ''));
const n = Buffer.from(inp.ek_n, 'hex'); const name = Buffer.from(inp.name, 'hex');
const tpm2b = (b) => { const l = Buffer.alloc(2); l.writeUInt16BE(b.length); return Buffer.concat([l, b]); };
function kdfa(key, label, u, v, bits) {
  const out = []; let len = 0;
  for (let i = 1; len * 8 < bits; i++) { const c = Buffer.alloc(4); c.writeUInt32BE(i); const bb = Buffer.alloc(4); bb.writeUInt32BE(bits);
    const h = crypto.createHmac('sha256', key).update(Buffer.concat([c, Buffer.from(label), Buffer.from([0]), u, v, bb])).digest(); out.push(h); len += h.length; }
  return Buffer.concat(out).subarray(0, bits / 8);
}
const rsaPub = crypto.createPublicKey({ key: { kty: 'RSA', n: n.toString('base64url'), e: 'AQAB' }, format: 'jwk' });
const secret = crypto.randomBytes(32);
fs.writeFileSync(path.join(path.dirname(process.argv[2]), 'act-secret.txt'), secret.toString('hex'));
const seed = crypto.randomBytes(32);
function build(opts) {
  const sec = secret.subarray(0, 32);
  const o = { key: rsaPub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256', oaepLabel: Buffer.from([0x49,0x44,0x45,0x4e,0x54,0x49,0x54,0x59,0]) };
  const encSeed = crypto.publicEncrypt(o, seed);
  const nm = opts.badName ? Buffer.concat([name.subarray(0, 33), Buffer.from([name[33] ^ 1])]) : name;
  const c = crypto.createCipheriv('aes-128-cfb', kdfa(seed, 'STORAGE', nm, Buffer.alloc(0), 128), Buffer.alloc(16));
  const encId = Buffer.concat([c.update(tpm2b(sec)), c.final()]);
  let outer = crypto.createHmac('sha256', kdfa(seed, 'INTEGRITY', Buffer.alloc(0), Buffer.alloc(0), 256)).update(Buffer.concat([encId, nm])).digest();
  if (opts.badHmac) outer[0] ^= 1;
  return Buffer.concat([tpm2b(Buffer.concat([tpm2b(outer), encId])), tpm2b(opts.garbageSeed ? crypto.randomBytes(256) : encSeed)]).toString('hex');
}
console.log(JSON.stringify({ good: build({}), badHmac: build({ badHmac: true }), badName: build({ badName: true }), garbageSeed: build({ garbageSeed: true }) }));
