// OpenPGP v4 fingerprint of the primary key in an armored public key (linux/dist/signed/ob-companion-release.asc,
// written by linux/scripts/sign-release.sh). Fingerprint = SHA-1(0x99 || u16be(len) || public key packet body), RFC 4880 12.2.
import { createHash } from 'node:crypto';

function dearmor(text) {
  const m = /-----BEGIN PGP PUBLIC KEY BLOCK-----([\s\S]*?)-----END PGP PUBLIC KEY BLOCK-----/.exec(text);
  if (!m) throw new Error('no armored public key block');
  const body = m[1].split(/\r?\n/).filter((l) => l && !/^[A-Za-z-]+: /.test(l) && !l.startsWith('='));
  return Buffer.from(body.join(''), 'base64');
}

export function primaryFingerprint(armored) {
  const b = Buffer.isBuffer(armored) && armored[0] & 0x80 ? armored : dearmor(String(armored));
  let o = 0;
  const h = b[o++];
  if (!(h & 0x80)) throw new Error('not an OpenPGP packet');
  let tag, len;
  if (h & 0x40) { // new format
    tag = h & 0x3f;
    const o1 = b[o++];
    if (o1 < 192) len = o1;
    else if (o1 < 224) len = ((o1 - 192) << 8) + b[o++] + 192;
    else if (o1 === 255) { len = b.readUInt32BE(o); o += 4; }
    else throw new Error('partial body length not supported for a key packet');
  } else {
    tag = (h >> 2) & 0x0f;
    const lt = h & 3;
    if (lt === 0) len = b[o++];
    else if (lt === 1) { len = b.readUInt16BE(o); o += 2; }
    else if (lt === 2) { len = b.readUInt32BE(o); o += 4; }
    else throw new Error('indeterminate length not supported');
  }
  if (tag !== 6) throw new Error(`first packet is tag ${tag}, expected 6 (public key)`);
  const body = b.subarray(o, o + len);
  if (body[0] !== 4) throw new Error(`key version ${body[0]} (only v4 -> 40 hex fingerprint, CRYPTO-v2.md 12.1)`);
  const hdr = Buffer.from([0x99, (len >> 8) & 0xff, len & 0xff]);
  return createHash('sha1').update(hdr).update(body).digest('hex');
}
