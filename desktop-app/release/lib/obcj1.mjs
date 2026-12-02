// OB-CJ1 canonical JSON (spec/CRYPTO.md 2.1) and the domain-separated message M(label, doc) (CRYPTO.md 2.4).
// Self-contained (no dependencies). Checked against spec/test-vectors/canonical.json by release/test/selftest.mjs.
import { createHash } from 'node:crypto';

const KEY_RE = /^[a-z][a-z0-9_]{0,63}$/;
const MAX_INT = 2 ** 53 - 1;
const MAX_DEPTH = 16;

export class CanonError extends Error {
  constructor(code, msg) { super(`${code}: ${msg}`); this.code = code; }
}

function checkString(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new CanonError('bad_unicode', 'lone surrogate');
      i++; continue;
    }
    if (c >= 0xdc00 && c <= 0xdfff) throw new CanonError('bad_unicode', 'lone surrogate');
    if (c <= 0x1f || c === 0x7f || c === 0x2028 || c === 0x2029) throw new CanonError('bad_char', `forbidden U+${c.toString(16).padStart(4, '0')}`);
  }
}

function enc(v, depth) {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') {
    if (!Number.isInteger(v)) throw new CanonError('float', String(v));
    if (Object.is(v, -0)) throw new CanonError('neg_zero', '-0');
    if (Math.abs(v) > MAX_INT) throw new CanonError('int_range', String(v));
    return String(v);
  }
  if (typeof v === 'bigint') throw new CanonError('int_range', 'bigint');
  if (typeof v === 'string') { checkString(v); return '"' + v.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"'; }
  if (depth + 1 > MAX_DEPTH) throw new CanonError('too_deep', `depth > ${MAX_DEPTH}`);
  if (Array.isArray(v)) return '[' + v.map((x) => enc(x, depth + 1)).join(',') + ']';
  if (typeof v === 'object') {
    const keys = Object.keys(v);
    if (keys.length === 0) throw new CanonError('empty_object', '{}');
    for (const k of keys) if (!KEY_RE.test(k)) throw new CanonError('bad_key', k);
    // keys are ASCII: UTF-16 order == byte order
    keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return '{' + keys.map((k) => '"' + k + '":' + enc(v[k], depth + 1)).join(',') + '}';
  }
  throw new CanonError('bad_type', typeof v);
}

/** OB-CJ1 text of a JS value (throws CanonError). */
export function canonical(v) { return enc(v, 0); }
export function canonicalBytes(v) { return Buffer.from(canonical(v), 'utf8'); }

/** M(label, doc) = UTF8(label) || 0x00 || UTF8(OB-CJ1(doc)) */
export function message(label, doc) {
  return Buffer.concat([Buffer.from(label, 'utf8'), Buffer.from([0]), canonicalBytes(doc)]);
}

export function withoutSig(doc) { const { sig, ...rest } = doc; return rest; }
export const sha256hex = (buf) => createHash('sha256').update(buf).digest('hex');

// ---- strict parser: duplicate keys, floats, -0, int range, bad escapes are refused (CRYPTO.md 2.1: parse first, then check)
export function parseStrict(text) {
  if (Buffer.isBuffer(text)) {
    const s = text.toString('utf8');
    if (!Buffer.from(s, 'utf8').equals(text)) throw new CanonError('bad_unicode', 'invalid UTF-8');
    text = s;
  }
  let i = 0;
  const ws = () => { while (i < text.length && ' \t\n\r'.includes(text[i])) i++; };
  const fail = (code, m) => { throw new CanonError(code, `${m} at ${i}`); };
  function value(depth) {
    ws();
    const ch = text[i];
    if (ch === '{' || ch === '[') {
      if (depth + 1 > MAX_DEPTH) fail('too_deep', 'nesting');
      return ch === '{' ? object(depth + 1) : array(depth + 1);
    }
    if (ch === '"') return string();
    if (ch === 't' && text.startsWith('true', i)) { i += 4; return true; }
    if (ch === 'f' && text.startsWith('false', i)) { i += 5; return false; }
    if (ch === 'n' && text.startsWith('null', i)) { i += 4; return null; }
    return number();
  }
  function object(depth) {
    i++; const o = {}; const seen = new Set(); ws();
    if (text[i] === '}') { i++; fail('empty_object', '{}'); }
    for (;;) {
      ws(); if (text[i] !== '"') fail('syntax', 'key expected');
      const k = string();
      if (!KEY_RE.test(k)) fail('bad_key', k);
      if (seen.has(k)) fail('dup_key', k);
      seen.add(k); ws();
      if (text[i] !== ':') fail('syntax', ': expected'); i++;
      o[k] = value(depth); ws();
      if (text[i] === ',') { i++; continue; }
      if (text[i] === '}') { i++; return o; }
      fail('syntax', ', or } expected');
    }
  }
  function array(depth) {
    i++; const a = []; ws();
    if (text[i] === ']') { i++; return a; }
    for (;;) {
      a.push(value(depth)); ws();
      if (text[i] === ',') { i++; continue; }
      if (text[i] === ']') { i++; return a; }
      fail('syntax', ', or ] expected');
    }
  }
  function string() {
    i++; let out = '';
    for (;;) {
      if (i >= text.length) fail('syntax', 'unterminated string');
      const ch = text[i];
      if (ch === '"') { i++; break; }
      if (ch === '\\') {
        const e = text[i + 1];
        const map = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
        if (e in map) { out += map[e]; i += 2; continue; }
        if (e === 'u') {
          const h = text.slice(i + 2, i + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(h)) fail('syntax', 'bad \\u escape');
          out += String.fromCharCode(parseInt(h, 16)); i += 6; continue;
        }
        fail('syntax', 'bad escape');
      }
      if (ch.charCodeAt(0) < 0x20) fail('bad_char', 'raw control character in string');
      out += ch; i++;
    }
    checkString(out);
    return out;
  }
  function number() {
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
    if (!m) fail('syntax', 'value expected');
    i += m[0].length;
    if (m[2] || m[3]) fail('float', m[0]);
    if (m[0] === '-0') fail('neg_zero', '-0');
    const n = Number(m[0]);
    if (!Number.isSafeInteger(n)) fail('int_range', m[0]);
    return n;
  }
  const v = value(0); ws();
  if (i !== text.length) fail('syntax', 'trailing data');
  return v;
}
