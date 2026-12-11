//! Auto-update decisions (PROTOCOL 4.5, CRYPTO-v2 12; spec vectors `v2-kcert.json`, `v2-release.json`).
//!
//! Pure Rust, no OS calls: the key hierarchy check (ROOT -> kcert -> document), the app's update decision in the NORMATIVE
//! order (manifest chain + window + platform `E-UP-1` -> rollout (wait) -> halted (wait) -> downgrade `E-UP-5` -> SHA-256 and
//! size `E-UP-2` -> OS signature `E-UP-3` -> signer in the manifest AND in the build pins `E-UP-4` -> install), and the Linux
//! "OS signature": an OpenPGP (RSA, SHA-256) signature embedded in the package (deb: ar member `_gpgobv`; rpm: the `RSAHEADER`
//! signature of the rpm header), checked against the public keys compiled into the build (no `gpg` / `rpm` binary needed).
use crate::crypto::{b64d, ed25519_verify, rs256_verify, sha256_hex};
use crate::{cj, version};
use serde_json::Value;

// ------------------------------------------------------------------------------------------------ key hierarchy

/// ROOT public key compiled into the build (CRYPTO-v2 3.1).
#[derive(Debug, Clone)]
pub struct RootKey {
    pub kid: String,
    pub public_raw: Vec<u8>,
}

const DAY_MS: i64 = 86_400_000;

/// `^(ShokirjonMK|MKdev)-(root|srv|rel|upd)-[0-9]{4}([0-9]{4})?[a-z]?$`
pub fn kid_valid(kid: &str) -> bool {
    role_of_kid(kid).is_some()
}

pub fn role_of_kid(kid: &str) -> Option<&'static str> {
    let rest = kid
        .strip_prefix("ShokirjonMK-")
        .or_else(|| kid.strip_prefix("MKdev-"))?;
    let (role, tail) = rest.split_once('-')?;
    let role = match role {
        "root" => "root",
        "srv" => "srv",
        "rel" => "rel",
        "upd" => "upd",
        _ => return None,
    };
    let b = tail.as_bytes();
    let digits = b.iter().take_while(|c| c.is_ascii_digit()).count();
    if digits != 4 && digits != 8 {
        return None;
    }
    match &b[digits..] {
        [] => Some(role),
        [c] if c.is_ascii_lowercase() => Some(role),
        _ => None,
    }
}

/// "prod" (ShokirjonMK) or "dev" (MKdev).
pub fn env_of_kid(kid: &str) -> Option<&'static str> {
    if kid.starts_with("ShokirjonMK-") {
        Some("prod")
    } else if kid.starts_with("MKdev-") {
        Some("dev")
    } else {
        None
    }
}

fn label(channel: &str, name: &str) -> String {
    format!(
        "{}/ob-desktop/v2/{name}",
        if channel == "prod" {
            "ShokirjonMK"
        } else {
            "MKdev"
        }
    )
}

fn max_life(role: &str) -> i64 {
    if role == "rel" {
        400 * DAY_MS
    } else {
        30 * DAY_MS
    }
}

fn st<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// `kch = hex(SHA-256(OB-CJ1(kcert with sig)))`
pub fn kch(kc: &Value) -> Option<String> {
    cj::canon(kc).ok().map(|c| sha256_hex(c.as_bytes()))
}

fn root_verify(label_name: &str, doc: &Value, iss: &str, channel: &str, roots: &[RootKey]) -> bool {
    let Some(root) = roots.iter().find(|r| r.kid == iss) else {
        return false;
    };
    let Some(sig) = st(doc, "sig").and_then(|s| b64d(s).ok()) else {
        return false;
    };
    let Ok(msg) = cj::message(&label(channel, label_name), &cj::without_sig(doc)) else {
        return false;
    };
    sig.len() == 64 && ed25519_verify(&root.public_raw, &msg, &sig).is_ok()
}

/// Key certificate check (CRYPTO-v2 3.4, first failure wins): schema -> channel `E-KC-2` -> ROOT signature `E-KC-1` -> role
/// `E-KC-5` -> life and window `E-KC-3` -> KRL `E-KC-4`. Returns `"ok"` or the code (`bad_schema` for a malformed document).
pub fn check_kcert(
    kc: &Value,
    channel: &str,
    roots: &[RootKey],
    now_ms: i64,
    roles: &[&str],
    revoked: &[String],
) -> &'static str {
    let (Some(kid), Some(iss), Some(role)) = (st(kc, "kid"), st(kc, "iss"), st(kc, "role")) else {
        return "bad_schema";
    };
    if st(kc, "typ") != Some("dk-kcert-2")
        || st(kc, "alg") != Some("ed25519")
        || !kid_valid(kid)
        || !kid_valid(iss)
    {
        return "bad_schema";
    }
    if env_of_kid(kid) != Some(channel)
        || st(kc, "env") != Some(channel)
        || env_of_kid(iss) != Some(channel)
    {
        return "E-KC-2";
    }
    if !root_verify("kcert", kc, iss, channel, roots) {
        return "E-KC-1";
    }
    if role_of_kid(kid) != Some(role) || !roles.contains(&role) {
        return "E-KC-5";
    }
    let (Some(nb), Some(na)) = (
        kc.get("nb").and_then(Value::as_i64),
        kc.get("na").and_then(Value::as_i64),
    ) else {
        return "bad_schema";
    };
    if na <= nb || na - nb > max_life(role) || now_ms < nb || now_ms >= na {
        return "E-KC-3";
    }
    if revoked.iter().any(|r| r == kid) {
        return "E-KC-4";
    }
    if st(kc, "pub")
        .and_then(|p| b64d(p).ok())
        .is_none_or(|p| p.len() != 32)
    {
        return "bad_schema";
    }
    "ok"
}

/// KRL check: `bad_schema` | `E-KC-2` | `E-KC-1` | `E-KC-6` (seq older than held) | `ok`.
pub fn check_krl(krl: &Value, channel: &str, roots: &[RootKey], held_seq: i64) -> &'static str {
    let Some(iss) = st(krl, "iss") else {
        return "bad_schema";
    };
    if st(krl, "typ") != Some("dk-krl-2") || !kid_valid(iss) {
        return "bad_schema";
    }
    if env_of_kid(iss) != Some(channel) {
        return "E-KC-2";
    }
    if !root_verify("krl", krl, iss, channel, roots) {
        return "E-KC-1";
    }
    match krl.get("seq").and_then(Value::as_i64) {
        Some(s) if s >= held_seq => "ok",
        Some(_) => "E-KC-6",
        None => "bad_schema",
    }
}

/// Document signed by an ONLINE / RELEASE key: kcert first, then `kid` + `kch` + signature (document label).
#[allow(clippy::too_many_arguments)]
pub fn check_doc(
    doc: &Value,
    label_name: &str,
    kc: Option<&Value>,
    channel: &str,
    roots: &[RootKey],
    now_ms: i64,
    roles: &[&str],
    revoked: &[String],
) -> &'static str {
    let Some(kc) = kc else {
        return "kcert_missing";
    };
    let r = check_kcert(kc, channel, roots, now_ms, roles, revoked);
    if r != "ok" {
        return r;
    }
    if st(doc, "kid") != st(kc, "kid") || st(doc, "kch").map(String::from) != kch(kc) {
        return "kid_mismatch";
    }
    let (Some(sig), Some(pubk)) = (
        st(doc, "sig").and_then(|s| b64d(s).ok()),
        st(kc, "pub").and_then(|s| b64d(s).ok()),
    ) else {
        return "bad_schema";
    };
    let Ok(msg) = cj::message(&label(channel, label_name), &cj::without_sig(doc)) else {
        return "bad_schema";
    };
    if sig.len() == 64 && ed25519_verify(&pubk, &msg, &sig).is_ok() {
        "ok"
    } else {
        "bad_signature"
    }
}

// ------------------------------------------------------------------------------------------------ update decision

/// Inputs of the decision (`v2-release.json -> update.input`).
pub struct UpdateInput<'a> {
    pub now_ms: i64,
    pub platform: &'a str,
    pub arch: &'a str,
    pub device_id: &'a str,
    pub installed: &'a str,
    pub manifest: &'a Value,
    pub rollout: &'a Value,
    pub rel_kcert: Option<&'a Value>,
    pub rollout_kcert: Option<&'a Value>,
    pub channel: &'a str,
    pub roots: &'a [RootKey],
    pub revoked: &'a [String],
    /// None = the file is not downloaded yet (decision before the download: `download`).
    pub file: Option<(&'a str, u64)>,
    pub os_sig_valid: bool,
    pub os_signer: Option<&'a str>,
    pub build_pins: &'a [String],
}

/// `(action, code)`: `reject` + `E-UP-*` | `wait` + reason | `download` | `install`.
pub fn decide(c: &UpdateInput) -> (&'static str, Option<&'static str>) {
    let (m, r) = (c.manifest, c.rollout);
    let window_ok = match (
        m.get("nb").and_then(Value::as_i64),
        m.get("na").and_then(Value::as_i64),
    ) {
        (Some(nb), Some(na)) => c.now_ms >= nb && c.now_ms <= na,
        _ => false,
    };
    if check_doc(
        m,
        "release",
        c.rel_kcert,
        c.channel,
        c.roots,
        c.now_ms,
        &["rel"],
        c.revoked,
    ) != "ok"
        || st(m, "typ") != Some("dk-release-2")
        || !window_ok
        || st(m, "platform") != Some(c.platform)
        || st(m, "arch") != Some(c.arch)
    {
        return ("reject", Some("E-UP-1"));
    }
    let rollout_window = match (
        r.get("iat").and_then(Value::as_i64),
        r.get("exp").and_then(Value::as_i64),
    ) {
        (Some(iat), Some(exp)) => c.now_ms >= iat && c.now_ms < exp,
        _ => false,
    };
    if check_doc(
        r,
        "rollout",
        c.rollout_kcert,
        c.channel,
        c.roots,
        c.now_ms,
        &["upd", "srv"],
        c.revoked,
    ) != "ok"
        || st(r, "typ") != Some("dk-rollout-2")
        || st(r, "device_id") != Some(c.device_id)
        || !rollout_window
        || st(r, "version") != st(m, "version")
    {
        return ("wait", Some("rollout_invalid"));
    }
    if r.get("halted").and_then(Value::as_bool) == Some(true) {
        return ("wait", Some("halted"));
    }
    let downgrade_ok = m.get("allow_downgrade").and_then(Value::as_bool) == Some(true);
    let Some(mv) = st(m, "version") else {
        return ("reject", Some("E-UP-1"));
    };
    match version::cmp(mv, c.installed) {
        Ok(o) if o.is_le() && !downgrade_ok => return ("reject", Some("E-UP-5")),
        Ok(_) => {}
        Err(_) => return ("reject", Some("E-UP-1")),
    }
    let Some((sha, size)) = c.file else {
        return ("download", None);
    };
    if st(m, "sha256") != Some(sha) || m.get("size").and_then(Value::as_u64) != Some(size) {
        return ("reject", Some("E-UP-2"));
    }
    if !c.os_sig_valid {
        return ("reject", Some("E-UP-3"));
    }
    let in_manifest = m
        .get("signers")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|s| s.as_str() == c.os_signer));
    match c.os_signer {
        Some(s) if in_manifest && c.build_pins.iter().any(|p| p == s) => ("install", None),
        _ => ("reject", Some("E-UP-4")),
    }
}

/// Server file name -> safe local name: `[A-Za-z0-9._-]`, no leading dot, no `..`, ends with `ext`.
pub fn safe_file_name(name: Option<&str>, exts: &[&str]) -> bool {
    let Some(n) = name else {
        return false;
    };
    n.len() <= 120
        && !n.starts_with('.')
        && !n.contains("..")
        && exts.iter().any(|e| n.len() > e.len() && n.ends_with(e))
        && n.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

// ------------------------------------------------------------------------------------------------ OpenPGP (RSA, SHA-256)

/// An OpenPGP RSA public key (v4) compiled into the build.
#[derive(Debug, Clone)]
pub struct PgpKey {
    /// 40 lower-case hex (SHA-1 over the key packet, RFC 4880 12.2): what the manifest `signers[]` and the build pins name.
    pub fingerprint: String,
    n: Vec<u8>,
    e: u32,
}

struct Packet<'a> {
    tag: u8,
    body: &'a [u8],
}

/// Next packet of a binary OpenPGP stream (old and new header formats; no partial lengths).
fn next_packet<'a>(buf: &mut &'a [u8]) -> Option<Packet<'a>> {
    let b = *buf;
    let h = *b.first()?;
    if h & 0x80 == 0 {
        return None;
    }
    let (tag, hdr, len): (u8, usize, usize) = if h & 0x40 != 0 {
        let l0 = *b.get(1)? as usize;
        match l0 {
            0..=191 => (h & 0x3f, 2, l0),
            192..=223 => (h & 0x3f, 3, ((l0 - 192) << 8) + *b.get(2)? as usize + 192),
            255 => (
                h & 0x3f,
                6,
                u32::from_be_bytes(b.get(2..6)?.try_into().ok()?) as usize,
            ),
            _ => return None,
        }
    } else {
        match h & 3 {
            0 => ((h >> 2) & 15, 2, *b.get(1)? as usize),
            1 => (
                (h >> 2) & 15,
                3,
                u16::from_be_bytes(b.get(1..3)?.try_into().ok()?) as usize,
            ),
            2 => (
                (h >> 2) & 15,
                5,
                u32::from_be_bytes(b.get(1..5)?.try_into().ok()?) as usize,
            ),
            _ => return None,
        }
    };
    let body = b.get(hdr..hdr.checked_add(len)?)?;
    *buf = &b[hdr + len..];
    Some(Packet { tag, body })
}

/// One OpenPGP MPI: 2-byte bit length + big-endian bytes.
fn mpi<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let bits = u16::from_be_bytes(b.get(..2)?.try_into().ok()?) as usize;
    let n = bits.div_ceil(8);
    let v = b.get(2..2 + n)?;
    *b = &b[2 + n..];
    Some(v)
}

impl PgpKey {
    /// The first public-key packet (tag 6, v4, RSA) of a binary `gpg --export`.
    pub fn parse(mut bin: &[u8]) -> Option<PgpKey> {
        while !bin.is_empty() {
            let p = next_packet(&mut bin)?;
            if p.tag != 6 {
                continue;
            }
            let body = p.body;
            if body.len() < 6 || body[0] != 4 || body[5] != 1 {
                return None;
            }
            let mut rest = &body[6..];
            let n = mpi(&mut rest)?;
            let e = mpi(&mut rest)?;
            if n.len() < 256 || e.is_empty() || e.len() > 4 {
                return None;
            }
            let mut eb = [0u8; 4];
            eb[4 - e.len()..].copy_from_slice(e);
            let mut hashed = vec![0x99u8];
            hashed.extend_from_slice(&(body.len() as u16).to_be_bytes());
            hashed.extend_from_slice(body);
            let fp = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &hashed);
            return Some(PgpKey {
                fingerprint: hex::encode(fp.as_ref()),
                n: n.to_vec(),
                e: u32::from_be_bytes(eb),
            });
        }
        None
    }
}

/// Verify a detached binary v4 signature (type 0x00, RSA, SHA-256) over the concatenation of `data`; returns the
/// fingerprint of the key that made it (one of `keys`).
pub fn pgp_verify(
    sig_packets: &[u8],
    data: &[&[u8]],
    keys: &[PgpKey],
) -> Result<String, &'static str> {
    let mut buf = sig_packets;
    let p = next_packet(&mut buf).ok_or("sig_packet")?;
    if p.tag != 2 {
        return Err("sig_packet");
    }
    let b = p.body;
    if b.len() < 10 || b[0] != 4 || b[1] != 0x00 || b[2] != 1 || b[3] != 8 {
        return Err("sig_unsupported");
    }
    let hl = u16::from_be_bytes([b[4], b[5]]) as usize;
    let hashed_end = 6 + hl;
    let hashed = b.get(6..hashed_end).ok_or("sig_packet")?;
    let ul = u16::from_be_bytes(
        b.get(hashed_end..hashed_end + 2)
            .ok_or("sig_packet")?
            .try_into()
            .unwrap(),
    ) as usize;
    let unhashed = b
        .get(hashed_end + 2..hashed_end + 2 + ul)
        .ok_or("sig_packet")?;
    let mut rest = b.get(hashed_end + 2 + ul + 2..).ok_or("sig_packet")?;
    let s = mpi(&mut rest).ok_or("sig_packet")?;
    // issuer: fingerprint subpacket (33) or key id (16), hashed or not
    let (mut issuer_fp, mut issuer_id): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);
    for area in [hashed, unhashed] {
        let mut a = area;
        while !a.is_empty() {
            let l0 = a[0] as usize;
            let (len, off) = match l0 {
                0..=191 => (l0, 1),
                192..=254 => {
                    if a.len() < 2 {
                        return Err("sig_packet");
                    }
                    (((l0 - 192) << 8) + a[1] as usize + 192, 2)
                }
                _ => return Err("sig_packet"),
            };
            let sp = a.get(off..off + len).ok_or("sig_packet")?;
            a = &a[off + len..];
            match sp.first().map(|t| t & 0x7f) {
                Some(33) if sp.len() == 22 && sp[1] == 4 => issuer_fp = Some(sp[2..].to_vec()),
                Some(16) if sp.len() == 9 => issuer_id = Some(sp[1..].to_vec()),
                _ => {}
            }
        }
    }
    let key = keys
        .iter()
        .find(|k| {
            let fp = hex::decode(&k.fingerprint).unwrap_or_default();
            match (&issuer_fp, &issuer_id) {
                (Some(f), _) => *f == fp,
                (None, Some(i)) => fp.len() == 20 && fp[12..] == i[..],
                _ => false,
            }
        })
        .ok_or("signer_unknown")?;
    let mut msg: Vec<u8> =
        Vec::with_capacity(data.iter().map(|d| d.len()).sum::<usize>() + hashed_end + 8);
    for d in data {
        msg.extend_from_slice(d);
    }
    msg.extend_from_slice(&b[..hashed_end]);
    msg.extend_from_slice(&[0x04, 0xff]);
    msg.extend_from_slice(&(hashed_end as u32).to_be_bytes());
    if s.len() > key.n.len() {
        return Err("sig_bad");
    }
    let mut sig = vec![0u8; key.n.len() - s.len()];
    sig.extend_from_slice(s);
    rs256_verify(&key.n, key.e, &msg, &sig).map_err(|_| "sig_bad")?;
    Ok(key.fingerprint.clone())
}

// ------------------------------------------------------------------------------------------------ package signatures

/// deb: ar members whose names do not start with `_` (debian-binary, control.tar.*, data.tar.*) are signed in file order; the
/// signature is the body of the member `_gpgobv`. (dpkg ignores members starting with `_`.)
pub fn deb_parts(b: &[u8]) -> Option<(Vec<&[u8]>, &[u8])> {
    if b.get(..8)? != b"!<arch>\n" {
        return None;
    }
    let (mut o, mut parts, mut sig) = (8usize, Vec::new(), None);
    while o < b.len() {
        let h = b.get(o..o + 60)?;
        if &h[58..60] != b"`\n" {
            return None;
        }
        let name = std::str::from_utf8(&h[..16]).ok()?.trim_end();
        let size: usize = std::str::from_utf8(&h[48..58]).ok()?.trim().parse().ok()?;
        let body = b.get(o + 60..o + 60 + size)?;
        if name.trim_end_matches('/') == "_gpgobv" {
            sig = Some(body);
        } else if !name.starts_with('_') {
            parts.push(body);
        }
        o += 60 + size + (size & 1);
    }
    Some((parts, sig?))
}

fn be32(b: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize)
}

/// One rpm header structure at `o` (magic 8E AD E8 01): `(total length, index entries (tag, type, offset, count), data start)`.
/// rpm index entry: (tag, type, offset, count)
type RpmEntry = (u32, u32, usize, usize);

fn rpm_header(b: &[u8], o: usize) -> Option<(usize, Vec<RpmEntry>, usize)> {
    if b.get(o..o + 4)? != [0x8e, 0xad, 0xe8, 0x01] {
        return None;
    }
    let (n, hsize) = (be32(b, o + 8)?, be32(b, o + 12)?);
    if n > 4096 || hsize > 64 << 20 {
        return None;
    }
    let mut ix = Vec::with_capacity(n);
    for i in 0..n {
        let e = o + 16 + 16 * i;
        ix.push((
            be32(b, e)? as u32,
            be32(b, e + 4)? as u32,
            be32(b, e + 8)?,
            be32(b, e + 12)?,
        ));
    }
    let data = o + 16 + 16 * n;
    b.get(data..data + hsize)?;
    Some((16 + 16 * n + hsize, ix, data))
}

/// rpm: the `RSAHEADER` (tag 268) OpenPGP signature of the main header; returns `(header bytes, signature packet)`.
pub fn rpm_parts(b: &[u8]) -> Option<(&[u8], &[u8])> {
    if b.get(..4)? != [0xed, 0xab, 0xee, 0xdb] {
        return None;
    }
    let (slen, sidx, sdata) = rpm_header(b, 96)?;
    let main = (96 + slen).div_ceil(8) * 8;
    let (mlen, _, _) = rpm_header(b, main)?;
    let &(_, _, off, cnt) = sidx.iter().find(|e| e.0 == 268 && e.1 == 7)?;
    let sig = b.get(sdata + off..sdata + off + cnt)?;
    Some((b.get(main..main + mlen)?, sig))
}

/// What the app asks of an OS signature: the fingerprint of a pinned key that signed the package, or the reason it did not.
pub fn package_signer(pkg: &[u8], keys: &[PgpKey]) -> Result<String, &'static str> {
    if let Some((parts, sig)) = deb_parts(pkg) {
        return pgp_verify(sig, &parts, keys);
    }
    if let Some((header, sig)) = rpm_parts(pkg) {
        return pgp_verify(sig, &[header], keys);
    }
    Err("not_a_package")
}

/// `deb` | `rpm` by the magic bytes.
pub fn package_kind(pkg: &[u8]) -> Option<&'static str> {
    if pkg.starts_with(b"!<arch>\n") {
        Some("deb")
    } else if pkg.starts_with(&[0xed, 0xab, 0xee, 0xdb]) {
        Some("rpm")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{b64, SoftRsa};
    use serde_json::json;

    fn mpi_enc(v: &[u8]) -> Vec<u8> {
        let v: Vec<u8> = v.iter().copied().skip_while(|b| *b == 0).collect();
        let bits = (v.len() - 1) * 8 + (8 - v[0].leading_zeros() as usize);
        let mut o = (bits as u16).to_be_bytes().to_vec();
        o.extend(v);
        o
    }

    fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0x80 | 0x40 | tag];
        match body.len() {
            0..=191 => p.push(body.len() as u8),
            n if n <= 8383 => {
                p.push(((n - 192) >> 8) as u8 + 192);
                p.push(((n - 192) & 255) as u8);
            }
            n => {
                p.push(255);
                p.extend((n as u32).to_be_bytes());
            }
        }
        p.extend_from_slice(body);
        p
    }

    fn test_key() -> (SoftRsa, Vec<u8>) {
        let keys: Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../spec-vectors/test-vectors/keys.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let k = SoftRsa::from_jwk(&keys["dsk"]["private_jwk_TEST_ONLY"]).unwrap();
        let mut body = vec![4u8, 0x5f, 0x00, 0x00, 0x00, 1];
        body.extend(mpi_enc(&k.modulus()));
        body.extend(mpi_enc(&[1, 0, 1]));
        (k, packet(6, &body))
    }

    /// Detached v4 signature (RSA, SHA-256) over the concatenation of `data`, with an issuer-fingerprint subpacket.
    fn sign(k: &SoftRsa, fpr: &str, data: &[&[u8]]) -> Vec<u8> {
        let mut sp = vec![22u8, 33, 4];
        sp.extend(hex::decode(fpr).unwrap());
        let mut hashed = vec![4u8, 0, 1, 8];
        hashed.extend((sp.len() as u16).to_be_bytes());
        hashed.extend(&sp);
        let mut msg: Vec<u8> = data.concat();
        msg.extend(&hashed);
        msg.extend([4, 0xff]);
        msg.extend((hashed.len() as u32).to_be_bytes());
        let s = k.sign(&msg).unwrap();
        let mut body = hashed;
        body.extend([0, 0, 0, 0]);
        body.extend(mpi_enc(&s));
        packet(2, &body)
    }

    fn deb(parts: &[(&str, &[u8])]) -> Vec<u8> {
        let mut o = b"!<arch>\n".to_vec();
        for (n, b) in parts {
            o.extend(
                format!(
                    "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    n,
                    0,
                    0,
                    0,
                    "100644",
                    b.len()
                )
                .bytes(),
            );
            o.extend(*b);
            if b.len() % 2 == 1 {
                o.push(b'\n');
            }
        }
        o
    }

    fn rpm_hdr(entries: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let mut data: Vec<u8> = Vec::new();
        let mut ix: Vec<u8> = Vec::new();
        for (tag, ty, d) in entries {
            ix.extend(tag.to_be_bytes());
            ix.extend(ty.to_be_bytes());
            ix.extend((data.len() as u32).to_be_bytes());
            ix.extend((d.len() as u32).to_be_bytes());
            data.extend(*d);
        }
        let mut h = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
        h.extend((entries.len() as u32).to_be_bytes());
        h.extend((data.len() as u32).to_be_bytes());
        h.extend(ix);
        h.extend(data);
        h
    }

    #[test]
    fn pgp_key_fingerprint_and_deb_signature() {
        let (k, kp) = test_key();
        let key = PgpKey::parse(&kp).unwrap();
        assert_eq!(key.fingerprint.len(), 40);
        let (a, b, c) = (&b"2.0\n"[..], &b"control-bytes"[..], &b"data-bytes!"[..]);
        let sig = sign(&k, &key.fingerprint, &[a, b, c]);
        let pkg = deb(&[
            ("debian-binary", a),
            ("control.tar.xz", b),
            ("data.tar.xz", c),
            ("_gpgobv", &sig),
        ]);
        assert_eq!(package_kind(&pkg), Some("deb"));
        assert_eq!(
            package_signer(&pkg, std::slice::from_ref(&key)).unwrap(),
            key.fingerprint
        );
        // a changed data member, a missing signature member, an unknown key
        let bad = deb(&[
            ("debian-binary", a),
            ("control.tar.xz", b),
            ("data.tar.xz", b"data-byteX!"),
            ("_gpgobv", &sig),
        ]);
        assert_eq!(
            package_signer(&bad, std::slice::from_ref(&key)),
            Err("sig_bad")
        );
        let none = deb(&[
            ("debian-binary", a),
            ("control.tar.xz", b),
            ("data.tar.xz", c),
        ]);
        assert_eq!(
            package_signer(&none, std::slice::from_ref(&key)),
            Err("not_a_package")
        );
        assert_eq!(package_signer(&pkg, &[]), Err("signer_unknown"));
        // the signature member is not part of what is signed: another unsigned `_x` member does not matter
        let extra = deb(&[
            ("debian-binary", a),
            ("control.tar.xz", b),
            ("data.tar.xz", c),
            ("_other", b"zz"),
            ("_gpgobv", &sig),
        ]);
        assert!(package_signer(&extra, std::slice::from_ref(&key)).is_ok());
    }

    #[test]
    fn rpm_header_signature() {
        let (k, kp) = test_key();
        let key = PgpKey::parse(&kp).unwrap();
        let main = rpm_hdr(&[(1000, 6, b"ob-companion\0"), (1001, 6, b"1.0.10\0")]);
        let sig = sign(&k, &key.fingerprint, &[&main]);
        let sh = rpm_hdr(&[(268, 7, &sig), (1000, 4, &[0, 0, 0, 7])]);
        let mut pkg = vec![0xed, 0xab, 0xee, 0xdb];
        pkg.resize(96, 0);
        pkg.extend(&sh);
        while pkg.len() % 8 != 0 {
            pkg.push(0);
        }
        pkg.extend(&main);
        pkg.extend(b"payload");
        assert_eq!(package_kind(&pkg), Some("rpm"));
        assert_eq!(
            package_signer(&pkg, std::slice::from_ref(&key)).unwrap(),
            key.fingerprint
        );
        // flip one byte of the signed header (the version string)
        let mut bad = pkg.clone();
        let at = bad.len() - b"payload".len() - 8;
        bad[at] ^= 1;
        assert_eq!(
            package_signer(&bad, std::slice::from_ref(&key)),
            Err("sig_bad")
        );
        // the payload is outside the header signature (its digest is in the header)
        let mut p2 = pkg.clone();
        *p2.last_mut().unwrap() ^= 1;
        assert!(package_signer(&p2, std::slice::from_ref(&key)).is_ok());
        assert_eq!(package_signer(b"junk", &[key]), Err("not_a_package"));
    }

    #[test]
    fn kids_and_names() {
        for ok in [
            "ShokirjonMK-root-2026",
            "MKdev-srv-20261201",
            "ShokirjonMK-root-2026b",
        ] {
            assert!(kid_valid(ok), "{ok}");
        }
        for bad in [
            "MKdev-evil-2026",
            "dk-rel-1-dev",
            "MKdev-root-26",
            "MKdev-root-2026bb",
            "Xdev-root-2026",
            "MKdev-root-20261",
        ] {
            assert!(!kid_valid(bad), "{bad}");
        }
        assert!(safe_file_name(
            Some("ob-companion_1.0.10-1_amd64-demo.deb"),
            &[".deb", ".rpm"]
        ));
        assert!(!safe_file_name(Some("../x.deb"), &[".deb"]));
        assert!(!safe_file_name(Some(".deb"), &[".deb"]));
        assert!(!safe_file_name(Some("a b.deb"), &[".deb"]));
        assert!(!safe_file_name(Some("x.msi"), &[".deb", ".rpm"]));
        let _ = (json!(1), b64(b""));
    }
}
