// Read-only Authenticode signer extraction: the SHA-256 of the signing (leaf) certificate DER, the value the panel key
// desktop.tamper.signers and dk-release-2 `signers` use (spec/PANEL-SETTINGS.md 14, CRYPTO-v2.md 12.1).
// It does NOT verify the signature (that is WinVerifyTrust / osslsigncode verify on the build machine, RELEASE.md);
// it only tells WHICH certificate signed the file. PE (.exe/.dll) and MSI (OLE compound file, \x05DigitalSignature).
import { X509Certificate, createHash } from 'node:crypto';

const sha256 = (b) => createHash('sha256').update(b).digest('hex');

// ---- minimal DER reader
function tlv(buf, off) {
  const tag = buf[off];
  let len = buf[off + 1], hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4) throw new Error('DER: unsupported length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[off + 2 + i];
    hdr = 2 + n;
  }
  const end = off + hdr + len;
  if (end > buf.length) throw new Error('DER: truncated');
  return { tag, start: off + hdr, end, full: buf.subarray(off, end) };
}
function children(buf, node) {
  const out = [];
  for (let o = node.start; o < node.end;) { const c = tlv(buf, o); out.push(c); o = c.end; }
  return out;
}

/** PKCS#7 SignedData (DER ContentInfo) -> leaf certificate info. */
export function signerFromPkcs7(der) {
  const ci = tlv(der, 0);
  const [oid, ctx] = children(der, ci);
  if (!oid || oid.tag !== 0x06 || !ctx || ctx.tag !== 0xa0) throw new Error('PKCS#7: not ContentInfo');
  const sd = children(der, ctx)[0];
  const parts = children(der, sd);
  const certsNode = parts.find((p) => p.tag === 0xa0);
  if (!certsNode) throw new Error('PKCS#7: no certificates');
  const certs = children(der, certsNode).filter((c) => c.tag === 0x30).map((c) => ({ der: Buffer.from(c.full), x: new X509Certificate(c.full) }));
  const signerInfos = parts[parts.length - 1];
  let leaf = null;
  if (signerInfos && signerInfos.tag === 0x31) {
    const si = children(der, signerInfos)[0];
    const sid = children(der, si)[1];
    if (sid && sid.tag === 0x30) { // IssuerAndSerialNumber
      const serial = children(der, sid)[1];
      let hex = Buffer.from(der.subarray(serial.start, serial.end)).toString('hex').replace(/^(00)+(?=.)/, '').toUpperCase();
      leaf = certs.find((c) => c.x.serialNumber.replace(/^(00)+(?=.)/, '').toUpperCase() === hex) || null;
    }
  }
  if (!leaf) leaf = certs.find((c) => !certs.some((o) => o !== c && o.x.checkIssued(c.x))) || certs[0]; // not an issuer of any other
  return {
    leaf_sha256: sha256(leaf.der),
    subject: leaf.x.subject.replace(/\n/g, ', '),
    issuer: leaf.x.issuer.replace(/\n/g, ', '),
    valid_to: leaf.x.validTo,
    self_signed: leaf.x.subject === leaf.x.issuer,
    chain_certs: certs.length,
  };
}

/** PE file -> PKCS#7 blob of the first WIN_CERTIFICATE, or null when unsigned. */
export function pkcs7FromPe(buf) {
  if (buf.length < 0x40 || buf.readUInt16LE(0) !== 0x5a4d) throw new Error('not a PE file (MZ)');
  const pe = buf.readUInt32LE(0x3c);
  if (buf.readUInt32LE(pe) !== 0x00004550) throw new Error('not a PE file (PE\\0\\0)');
  const opt = pe + 24;
  const magic = buf.readUInt16LE(opt);
  const dd = opt + (magic === 0x20b ? 112 : magic === 0x10b ? 96 : NaN);
  if (Number.isNaN(dd)) throw new Error('PE: unknown optional header');
  const off = buf.readUInt32LE(dd + 4 * 8), size = buf.readUInt32LE(dd + 4 * 8 + 4);
  if (!off || !size) return null;
  const len = buf.readUInt32LE(off), type = buf.readUInt16LE(off + 6);
  if (type !== 0x0002) throw new Error(`PE: WIN_CERTIFICATE type ${type} is not PKCS_SIGNED_DATA`);
  return buf.subarray(off + 8, off + len);
}

/** OLE compound file (MSI) -> content of a named stream, or null. */
export function cfbStream(buf, wanted) {
  if (buf.readUInt32LE(0) !== 0xe011cfd0 || buf.readUInt32LE(4) !== 0xe11ab1a1) throw new Error('not an OLE compound file');
  const ss = 1 << buf.readUInt16LE(0x1e), mss = 1 << buf.readUInt16LE(0x20);
  const firstDir = buf.readUInt32LE(0x30), cutoff = buf.readUInt32LE(0x38);
  const firstMiniFat = buf.readUInt32LE(0x3c), firstDifat = buf.readUInt32LE(0x44);
  const sec = (n) => buf.subarray((n + 1) * ss, (n + 2) * ss);
  const END = 0xfffffffe, FREE = 0xffffffff;
  const difat = [];
  for (let i = 0; i < 109; i++) { const v = buf.readUInt32LE(0x4c + 4 * i); if (v !== FREE) difat.push(v); }
  for (let d = firstDifat, guard = 0; d !== END && d !== FREE && guard < 10000; guard++) {
    const s = sec(d);
    for (let i = 0; i < ss / 4 - 1; i++) { const v = s.readUInt32LE(4 * i); if (v !== FREE) difat.push(v); }
    d = s.readUInt32LE(ss - 4);
  }
  const fat = [];
  for (const f of difat) { const s = sec(f); for (let i = 0; i < ss / 4; i++) fat.push(s.readUInt32LE(4 * i)); }
  const chain = (start, table) => { const out = []; for (let n = start, g = 0; n !== END && n !== FREE && g < 1e6; g++) { out.push(n); n = table[n]; } return out; };
  const readChain = (start) => Buffer.concat(chain(start, fat).map(sec));
  const dir = readChain(firstDir);
  const entries = [];
  for (let o = 0; o + 128 <= dir.length; o += 128) {
    const nl = dir.readUInt16LE(o + 0x40);
    entries.push({ name: dir.subarray(o, o + Math.max(0, nl - 2)).toString('utf16le'), type: dir[o + 0x42], start: dir.readUInt32LE(o + 0x74), size: dir.readUInt32LE(o + 0x78) });
  }
  const e = entries.find((x) => x.type === 2 && x.name === wanted);
  if (!e) return null;
  if (e.size >= cutoff) return readChain(e.start).subarray(0, e.size);
  const miniStream = readChain(entries[0].start);
  const miniFat = [];
  for (const n of chain(firstMiniFat, fat)) { const s = sec(n); for (let i = 0; i < ss / 4; i++) miniFat.push(s.readUInt32LE(4 * i)); }
  return Buffer.concat(chain(e.start, miniFat).map((n) => miniStream.subarray(n * mss, (n + 1) * mss))).subarray(0, e.size);
}

/** File bytes -> {type: 'authenticode', value, ...} | {type: 'none'} (unsigned). */
export function authenticodeSigner(buf, kind) {
  const p7 = kind === 'msi' ? cfbStream(buf, '\u0005DigitalSignature') : pkcs7FromPe(buf);
  if (!p7 || !p7.length) return { type: 'none' };
  const s = signerFromPkcs7(p7);
  return { type: 'authenticode', value: s.leaf_sha256, info: s };
}
