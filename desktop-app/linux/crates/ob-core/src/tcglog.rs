//! TCG measured-boot log for `register/finish.tcg_log` (W4; 1.0.11, review H2; `register.json#/$defs/tcg_log`, PROTOCOL W4).
//!
//! Linux exposes the firmware's log at `/sys/kernel/security/tpm0/binary_bios_measurements`: the TCG PC Client crypto-agile
//! format (the first event a TCG_PCR_EVENT with the "Spec ID Event03" header, then TCG_PCR_EVENT2), the same bytes Windows
//! gets from `Tbsi_Get_TCG_Log` (WBCL), so the wire block is the Windows one: `{fmt: "wbcl", alg: "sha256",
//! gz: base64url(gzip(raw)), size: raw length}`, raw <= 256 KiB, gzip <= 96 KiB, else the field is OMITTED (never null).
//! The log is not signed: the server replays its SHA-256 digests into the PCRs of the verified quote (`desktop.quote.pcrs`)
//! and requires equality (`TcgLog.php`). [`parse`] / [`replay`] mirror that parser (limits included) for tests, the mock and
//! diagnostics; the app sends the kernel's bytes as they are.
use crate::crypto::{b64, b64d, sha256};
use serde_json::{json, Value};

/// Largest raw log sent (`size` maximum of the schema; the server's `MAX_RAW`).
pub const RAW_MAX: usize = 262_144;
/// Largest gzip sent (96 KiB before base64url: `gz` maxLength 131072).
pub const GZ_MAX: usize = 96 * 1024;
const MAX_EVENTS: usize = 4096;
const MAX_EVENT_DATA: usize = 65_536;
pub const EV_NO_ACTION: u32 = 0x3;
const ALG_SHA256: u16 = 0x000B;

/// One event of the log (the SHA-256 digest when the event carries one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub pcr: u32,
    pub typ: u32,
    pub sha256: Option<[u8; 32]>,
    pub data: Vec<u8>,
}

/// The `tcg_log` object of register/finish, or why it is left out (`empty`, `too_large`, `gz_too_large`).
pub fn wire_block(raw: &[u8]) -> std::result::Result<Value, &'static str> {
    if raw.is_empty() {
        return Err("empty");
    }
    if raw.len() > RAW_MAX {
        return Err("too_large");
    }
    let gz = gzip(raw);
    if gz.len() > GZ_MAX {
        return Err("gz_too_large");
    }
    Ok(json!({"fmt": "wbcl", "alg": "sha256", "gz": b64(&gz), "size": raw.len()}))
}

/// The raw log of a `tcg_log` object (the server's `TcgLog::decode`): fmt / alg, base64url, bounded gunzip, `size` equal.
pub fn decode_block(b: &Value) -> Option<Vec<u8>> {
    if b["fmt"] != "wbcl" || b["alg"] != "sha256" {
        return None;
    }
    let size = usize::try_from(b["size"].as_u64()?).ok()?;
    if !(1..=RAW_MAX).contains(&size) {
        return None;
    }
    let gz = b64d(b["gz"].as_str()?).ok()?;
    let raw = gunzip(&gz, size)?;
    (raw.len() == size).then_some(raw)
}

// ------------------------------------------------------------------------------------------------ gzip (RFC 1952)

fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// One gzip member: no name, mtime 0, OS = Unix; deflate by miniz_oxide (level 9).
pub fn gzip(raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 3];
    out.extend(miniz_oxide::deflate::compress_to_vec(raw, 9));
    out.extend(crc32(raw).to_le_bytes());
    out.extend((raw.len() as u32).to_le_bytes());
    out
}

/// Inflate one gzip member, never more than `max` bytes (a gzip bomb stops here); CRC-32 and ISIZE are checked.
pub fn gunzip(gz: &[u8], max: usize) -> Option<Vec<u8>> {
    if gz.len() < 18 || gz[0] != 0x1f || gz[1] != 0x8b || gz[2] != 8 {
        return None;
    }
    let flg = gz[3];
    let mut p = 10usize;
    if flg & 4 != 0 {
        let xlen = u16::from_le_bytes([*gz.get(p)?, *gz.get(p + 1)?]) as usize;
        p += 2 + xlen;
    }
    for bit in [8u8, 16] {
        if flg & bit != 0 {
            p += gz.get(p..)?.iter().position(|&c| c == 0)? + 1;
        }
    }
    if flg & 2 != 0 {
        p += 2;
    }
    let body = gz.get(p..gz.len().checked_sub(8)?)?;
    let raw = miniz_oxide::inflate::decompress_to_vec_with_limit(body, max).ok()?;
    let t = &gz[gz.len() - 8..];
    let crc = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
    let isize = u32::from_le_bytes([t[4], t[5], t[6], t[7]]);
    (crc == crc32(&raw) && isize == raw.len() as u32).then_some(raw)
}

// ------------------------------------------------------------------------------------------------ log structure

/// The events of a crypto-agile log with a SHA-256 bank, or None (the server's `TcgLog::parse`, same limits).
pub fn parse(raw: &[u8]) -> Option<Vec<Event>> {
    let mut p = 0usize;
    let u32_at = |p: &mut usize| -> Option<u32> {
        let v = u32::from_le_bytes(raw.get(*p..*p + 4)?.try_into().ok()?);
        *p += 4;
        Some(v)
    };
    let bytes = |p: &mut usize, n: usize| -> Option<&[u8]> {
        let v = raw.get(*p..p.checked_add(n)?)?;
        *p += n;
        Some(v)
    };
    // the header event (TCG_PCR_EVENT, SHA-1 layout)
    let _pcr = u32_at(&mut p)?;
    if u32_at(&mut p)? != EV_NO_ACTION {
        return None;
    }
    bytes(&mut p, 20)?;
    let hsize = u32_at(&mut p)? as usize;
    if hsize > 4096 {
        return None;
    }
    let hdr = bytes(&mut p, hsize)?;
    if hdr.len() < 28 || &hdr[..16] != b"Spec ID Event03\0" {
        return None;
    }
    let n = u32::from_le_bytes(hdr[24..28].try_into().ok()?) as usize;
    if !(1..=8).contains(&n) || hdr.len() < 28 + 4 * n {
        return None;
    }
    let sizes: Vec<(u16, usize)> = (0..n)
        .map(|i| {
            let o = 28 + 4 * i;
            (
                u16::from_le_bytes([hdr[o], hdr[o + 1]]),
                u16::from_le_bytes([hdr[o + 2], hdr[o + 3]]) as usize,
            )
        })
        .collect();
    let size_of = |alg: u16| sizes.iter().rev().find(|(a, _)| *a == alg).map(|x| x.1);
    if size_of(ALG_SHA256) != Some(32) {
        return None;
    }
    let mut events = vec![];
    while p < raw.len() {
        if events.len() >= MAX_EVENTS {
            return None;
        }
        let pcr = u32_at(&mut p)?;
        let typ = u32_at(&mut p)?;
        let count = u32_at(&mut p)?;
        if count > 8 {
            return None;
        }
        let mut sha = None;
        for _ in 0..count {
            let alg = u16::from_le_bytes(bytes(&mut p, 2)?.try_into().ok()?);
            // an algorithm the header did not announce: the layout is unknown from here
            let d = bytes(&mut p, size_of(alg)?)?;
            if alg == ALG_SHA256 {
                sha = Some(d.try_into().ok()?);
            }
        }
        let esize = u32_at(&mut p)? as usize;
        if esize > MAX_EVENT_DATA {
            return None;
        }
        let data = bytes(&mut p, esize)?.to_vec();
        events.push(Event {
            pcr,
            typ,
            sha256: sha,
            data,
        });
    }
    Some(events)
}

/// The SHA-256 PCR values the log yields for `pcrs` (in that order), or None when an extended event of one of them has no
/// SHA-256 digest (the server's `TcgLog::replay`: EV_NO_ACTION is never extended; "StartupLocality" sets PCR 0's start).
pub fn replay(events: &[Event], pcrs: &[u8]) -> Option<Vec<[u8; 32]>> {
    let mut val: Vec<(u32, [u8; 32])> = pcrs.iter().map(|p| (*p as u32, [0u8; 32])).collect();
    for e in events {
        if e.typ == EV_NO_ACTION {
            if e.pcr == 0 && e.data.len() >= 17 && e.data.starts_with(b"StartupLocality\0") {
                if let Some(v) = val.iter_mut().find(|(p, _)| *p == 0) {
                    v.1 = [0u8; 32];
                    v.1[31] = e.data[16];
                }
            }
            continue;
        }
        for v in val.iter_mut().filter(|(p, _)| *p == e.pcr) {
            let d = e.sha256?;
            let mut m = v.1.to_vec();
            m.extend_from_slice(&d);
            v.1 = sha256(&m);
        }
    }
    Some(val.into_iter().map(|v| v.1).collect())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A synthetic crypto-agile log: header (SHA-1 + SHA-256 banks) + `events` (pcr, type, data); digests = H(data).
    pub(crate) fn log(events: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let mut hdr = b"Spec ID Event03\0".to_vec();
        hdr.extend(0u32.to_le_bytes()); // platformClass
        hdr.extend([0, 2, 0, 2]); // spec minor, major, errata, uintnSize
        hdr.extend(2u32.to_le_bytes());
        hdr.extend([0x04, 0, 20, 0, 0x0B, 0, 32, 0]); // SHA-1 / 20, SHA-256 / 32
        hdr.push(0); // vendorInfoSize
        let mut o = vec![];
        o.extend(0u32.to_le_bytes());
        o.extend(EV_NO_ACTION.to_le_bytes());
        o.extend([0u8; 20]);
        o.extend((hdr.len() as u32).to_le_bytes());
        o.extend(&hdr);
        for (pcr, typ, data) in events {
            o.extend(pcr.to_le_bytes());
            o.extend(typ.to_le_bytes());
            o.extend(2u32.to_le_bytes());
            o.extend([0x04, 0]);
            o.extend(
                &ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref()[..20],
            );
            o.extend([0x0B, 0]);
            o.extend(sha256(data));
            o.extend((data.len() as u32).to_le_bytes());
            o.extend(*data);
        }
        o
    }

    fn ext(v: [u8; 32], d: &[u8]) -> [u8; 32] {
        let mut m = v.to_vec();
        m.extend(sha256(d));
        sha256(&m)
    }

    #[test]
    fn parse_and_replay_like_the_server() {
        let raw = log(&[
            (0, EV_NO_ACTION, b"StartupLocality\0\x03"),
            (0, 0x8, b"CRTM version"),
            (0, 0x80000008, b"firmware blob"),
            (7, 0x800000E0, b"SecureBoot"),
            (14, 0xD, b"MokList"), // not replayed (outside 0..7)
            (4, 0x80000003, b"boot app"),
        ]);
        let ev = parse(&raw).unwrap();
        assert_eq!(ev.len(), 6, "every event after the Spec ID header");
        assert_eq!((ev[2].pcr, ev[2].typ), (0, 0x80000008));
        assert_eq!(ev[2].sha256, Some(sha256(b"firmware blob")));
        let pcrs: Vec<u8> = (0..8).collect();
        let got = replay(&ev, &pcrs).unwrap();
        let mut p0 = [0u8; 32];
        p0[31] = 3; // H-CRTM / locality 3 start
        let p0 = ext(ext(p0, b"CRTM version"), b"firmware blob");
        assert_eq!(got[0], p0);
        assert_eq!(got[4], ext([0; 32], b"boot app"));
        assert_eq!(got[7], ext([0; 32], b"SecureBoot"));
        assert_eq!(got[1], [0u8; 32]);
        // only the asked PCRs, in the asked order
        assert_eq!(replay(&ev, &[7, 0]).unwrap(), vec![got[7], got[0]]);
        // header only (a TPM that measured nothing, e.g. swtpm): all zero
        assert_eq!(
            replay(&parse(&log(&[])).unwrap(), &pcrs).unwrap(),
            vec![[0u8; 32]; 8]
        );
    }

    #[test]
    fn malformed_logs_are_refused() {
        let good = log(&[(0, 1, b"x")]);
        assert!(parse(&good).is_some());
        // truncated anywhere
        for cut in [3, 30, 60, good.len() - 1] {
            assert!(parse(&good[..cut]).is_none(), "cut {cut}");
        }
        // not the Spec ID header
        let mut bad = good.clone();
        bad[32] = b'X';
        assert!(parse(&bad).is_none());
        // first event not EV_NO_ACTION
        let mut bad = good.clone();
        bad[4] = 1;
        assert!(parse(&bad).is_none());
        // an event with a digest algorithm the header did not announce
        let mut bad = good.clone();
        let at = good.len() - (4 + 1) - 32 - 2 - 20 - 2;
        bad[at] = 0x0C;
        assert!(parse(&bad).is_none());
        // no SHA-256 bank in the header
        let mut bad = good.clone();
        let hdr_algs = 4 + 4 + 20 + 4 + 28;
        bad[hdr_algs + 4] = 0x0C;
        assert!(parse(&bad).is_none());
        // an extended event without a SHA-256 digest makes the replay impossible
        let ev = vec![Event {
            pcr: 0,
            typ: 1,
            sha256: None,
            data: vec![],
        }];
        assert!(replay(&ev, &[0]).is_none());
        assert!(
            replay(&ev, &[1]).is_some(),
            "an event outside the asked PCRs does not matter"
        );
        // event count limit
        let many: Vec<(u32, u32, &[u8])> = (0..4097).map(|_| (9u32, 1u32, &b""[..])).collect();
        assert!(parse(&log(&many)).is_none());
        assert!(parse(&log(&many[..4096])).is_some());
        // event data limit
        let big = vec![0u8; MAX_EVENT_DATA + 1];
        assert!(parse(&log(&[(9, 1, &big)])).is_none());
    }

    #[test]
    fn wire_block_roundtrip_and_limits() {
        let raw = log(&[(0, 1, b"x"), (7, 2, &[7u8; 3000])]);
        let b = wire_block(&raw).unwrap();
        assert_eq!(
            (b["fmt"].as_str(), b["alg"].as_str()),
            (Some("wbcl"), Some("sha256"))
        );
        assert_eq!(b["size"], raw.len());
        assert!(b["gz"]
            .as_str()
            .unwrap()
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        assert_eq!(decode_block(&b).unwrap(), raw);
        // the server refuses a size that does not match / a bomb bigger than declared
        let mut wrong = b.clone();
        wrong["size"] = json!(raw.len() - 1);
        assert!(decode_block(&wrong).is_none());
        wrong["size"] = json!(RAW_MAX + 1);
        assert!(decode_block(&wrong).is_none());
        let mut fmt = b.clone();
        fmt["fmt"] = json!("tcg1");
        assert!(decode_block(&fmt).is_none());
        // limits: nothing to send / too big raw / too big after gzip (incompressible)
        assert_eq!(wire_block(&[]), Err("empty"));
        assert_eq!(wire_block(&vec![0u8; RAW_MAX + 1]), Err("too_large"));
        assert!(
            wire_block(&vec![0u8; RAW_MAX]).is_ok(),
            "zeros compress well"
        );
        let mut noise = vec![0u8; 120 * 1024];
        let mut x = 0x1234_5678u32;
        for b in noise.iter_mut() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x as u8;
        }
        assert_eq!(wire_block(&noise), Err("gz_too_large"));
        // CRC / ISIZE are checked
        let mut gz = gzip(&raw);
        let n = gz.len();
        gz[n - 5] ^= 1;
        assert!(gunzip(&gz, RAW_MAX).is_none());
        assert!(
            gunzip(&gzip(&raw), raw.len() - 1).is_none(),
            "bounded inflate"
        );
    }

    /// Our gzip is a standard gzip member: the system `gzip -dc` (zlib family, like PHP gzdecode) reads it back.
    #[test]
    fn gzip_is_readable_by_the_system_gzip() {
        use std::io::Write;
        let Ok(mut child) = std::process::Command::new("gzip")
            .arg("-dc")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
        else {
            eprintln!("(no gzip binary: skipped)");
            return;
        };
        let raw = log(&[(0, 1, b"abc"), (5, 2, &[1u8; 5000])]);
        child.stdin.take().unwrap().write_all(&gzip(&raw)).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, raw);
    }
}
