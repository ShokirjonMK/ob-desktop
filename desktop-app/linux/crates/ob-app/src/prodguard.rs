//! Release guard of the compiled-in bootstrap `packaging/config.json` (1.0.11, review H1; CRYPTO-v2 3.5 item 7, 2026-12-11).
//!
//! `build.rs` runs [`problems`] on every non-`lan` build of `ob-app`:
//! * `OB_PROD_FINAL=1` (the real production package, `scripts/package.sh`): any problem STOPS the build (fail-closed; also when
//!   the spec test vectors cannot be read, so the key-byte check cannot be skipped by deleting them);
//! * otherwise (the demo package of today, built with the development key set): the build goes on with a `cargo:warning`.
//!
//! Problems (no key value is ever printed, only kid names / public fingerprints):
//! 1. a pinned kid that names a development / test key (`-dev`, `MKdev-`, `test`, `local`), server, release or ROOT;
//! 2. a pinned key whose BYTES equal any 32-byte value of `spec-vectors/test-vectors/*.json` (public keys and seeds of the spec's
//!    TEST hierarchy), whatever its kid is called (CRYPTO-v2 3.5.7: by key bytes, not by name);
//! 3. the DEV OpenPGP package signing key (its user id says DEV / "not for production", or its fingerprint is the known dev one);
//! 4. a bootstrap that is not production-shaped (http base, `allow_http`, no server / release keys, update on without a ROOT).
//!
//! Self-contained (std + serde_json only): build.rs includes this file with `#[path]`; the unit tests live here.
use serde_json::Value;

/// Fingerprints of the DEVELOPMENT package signing keys (public; `packaging/config.json` of the demo build).
const DEV_SIGNERS: [&str; 1] = ["9d10d1a561dd38d86c5b777ebfabe8ad4c73dc68"];

/// Everything that makes `config` (the bootstrap JSON) unfit for a production build. `vectors` = the text of every
/// `spec-vectors/test-vectors/*.json` (None = the directory could not be read: itself a problem, fail-closed).
pub fn problems(config: &str, vectors: Option<&[String]>) -> Vec<String> {
    let mut out = vec![];
    let cfg: Value = match serde_json::from_str(config) {
        Ok(v) => v,
        Err(_) => return vec!["packaging/config.json is not valid JSON".into()],
    };
    let test_keys = match vectors {
        Some(files) if !files.is_empty() => {
            let mut keys = vec![];
            for f in files {
                match serde_json::from_str::<Value>(f) {
                    Ok(v) => collect_keys(&v, &mut keys),
                    Err(_) => out.push("a spec test-vector file is not valid JSON".into()),
                }
            }
            keys
        }
        _ => {
            out.push(
                "spec-vectors/test-vectors not readable: the test-key check cannot run".into(),
            );
            vec![]
        }
    };
    if !cfg["base_url"]
        .as_str()
        .is_some_and(|u| u.starts_with("https://"))
    {
        out.push("base_url is not https".into());
    }
    if cfg["allow_http"] == true {
        out.push("allow_http is set".into());
    }
    // (section, kid field, key field)
    let mut pinned: Vec<(String, String, Option<String>)> = vec![];
    for (sec, key_field) in [
        ("server_keys", "public_raw"),
        ("release_keys", "public_raw"),
    ] {
        let list = cfg[sec].as_array().cloned().unwrap_or_default();
        if list.is_empty() {
            out.push(format!("{sec} is empty"));
        }
        for k in list {
            pinned.push((
                sec.into(),
                k["kid"].as_str().unwrap_or("").into(),
                k[key_field].as_str().map(String::from),
            ));
        }
    }
    let upd = &cfg["update"];
    let roots = upd["roots"].as_array().cloned().unwrap_or_default();
    if upd["enabled"] == true && roots.is_empty() {
        out.push("update.enabled without update.roots".into());
    }
    for r in roots {
        pinned.push((
            "update.roots".into(),
            r["kid"].as_str().unwrap_or("").into(),
            r["pub"].as_str().map(String::from),
        ));
    }
    for (sec, kid, key) in &pinned {
        if dev_kid(kid) {
            out.push(format!("{sec}: development / test kid {kid}"));
        }
        match key.as_deref().and_then(key32) {
            None => out.push(format!("{sec}: {kid} has no 32-byte key")),
            Some(b) if test_keys.contains(&b) => {
                out.push(format!("{sec}: {kid} pins a key of the spec test vectors"))
            }
            Some(_) => {}
        }
    }
    for f in upd["signers"].as_array().into_iter().flatten() {
        let f = f.as_str().unwrap_or("").to_ascii_lowercase();
        if DEV_SIGNERS.contains(&f.as_str()) {
            out.push(format!("update.signers: development package key {f}"));
        }
    }
    for (i, k) in upd["pgp_keys"].as_array().into_iter().flatten().enumerate() {
        let bytes = k.as_str().and_then(b64_any).unwrap_or_default();
        if user_ids(&bytes).iter().any(|u| dev_user_id(u)) {
            out.push(format!("update.pgp_keys[{i}]: DEV OpenPGP key (user id)"));
        }
    }
    out
}

/// `-dev` / `MKdev-` (CRYPTO-v2 3.1 dev channel) and the Windows guard's `dev|test|local` words.
fn dev_kid(kid: &str) -> bool {
    let k = kid.to_ascii_lowercase();
    kid.starts_with("MKdev-") || k.contains("dev") || k.contains("test") || k.contains("local")
}

fn dev_user_id(uid: &str) -> bool {
    let u = uid.to_ascii_lowercase();
    u.contains("not for production")
        || u.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| w == "dev" || w == "test")
}

/// base64 / base64url, padded or not.
fn b64_any(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// A 32-byte value written as 64 hex digits or as (url-safe) base64 of 43/44 characters.
fn key32(s: &str) -> Option<[u8; 32]> {
    let b = if s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()) {
        (0..32)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
            .collect::<Option<Vec<u8>>>()?
    } else if (43..=44).contains(&s.len()) {
        b64_any(s)?
    } else {
        return None;
    };
    b.try_into().ok()
}

/// Every 32-byte value (hex or base64) anywhere in a test-vector document: public keys and seeds alike (stricter).
fn collect_keys(v: &Value, out: &mut Vec<[u8; 32]>) {
    match v {
        Value::String(s) => {
            if let Some(k) = key32(s) {
                out.push(k);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_keys(x, out)),
        Value::Object(m) => m.values().for_each(|x| collect_keys(x, out)),
        _ => {}
    }
}

/// The User ID packets (tag 13) of a binary OpenPGP key.
fn user_ids(b: &[u8]) -> Vec<String> {
    let mut out = vec![];
    let mut p = 0usize;
    while p < b.len() {
        let h = b[p];
        if h & 0x80 == 0 {
            break;
        }
        let (tag, len, hl) = if h & 0x40 != 0 {
            let tag = h & 0x3f;
            match b.get(p + 1).copied() {
                Some(l @ 0..=191) => (tag, l as usize, 2),
                Some(l @ 192..=223) => match b.get(p + 2) {
                    Some(&l2) => (tag, ((l as usize - 192) << 8) + l2 as usize + 192, 3),
                    None => break,
                },
                Some(255) if p + 6 <= b.len() => (
                    tag,
                    u32::from_be_bytes([b[p + 2], b[p + 3], b[p + 4], b[p + 5]]) as usize,
                    6,
                ),
                _ => break,
            }
        } else {
            let tag = (h >> 2) & 0x0f;
            match h & 3 {
                0 if p + 2 <= b.len() => (tag, b[p + 1] as usize, 2),
                1 if p + 3 <= b.len() => {
                    (tag, u16::from_be_bytes([b[p + 1], b[p + 2]]) as usize, 3)
                }
                2 if p + 5 <= b.len() => (
                    tag,
                    u32::from_be_bytes([b[p + 1], b[p + 2], b[p + 3], b[p + 4]]) as usize,
                    5,
                ),
                _ => break,
            }
        };
        let (s, e) = (p + hl, p + hl + len);
        if e > b.len() {
            break;
        }
        if tag == 13 {
            out.push(String::from_utf8_lossy(&b[s..e]).into_owned());
        }
        p = e;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> Vec<String> {
        let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec-vectors/test-vectors");
        let mut names: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        names.sort();
        names
            .iter()
            .map(|p| std::fs::read_to_string(p).unwrap())
            .collect()
    }

    /// The demo bootstrap of today pins the development trust anchors: a prod-final build must refuse it on every count.
    #[test]
    fn the_packaged_demo_config_is_not_production() {
        let p = problems(
            include_str!("../../../packaging/config.json"),
            Some(&vectors()),
        );
        let has = |s: &str| p.iter().any(|x| x.contains(s));
        assert!(
            has("server_keys: development / test kid dk-srv-1-dev"),
            "{p:?}"
        );
        assert!(
            has("release_keys: development / test kid dk-rel-1-dev"),
            "{p:?}"
        );
        assert!(
            has("update.roots: development / test kid MKdev-root-2026"),
            "{p:?}"
        );
        assert!(
            has("update.signers: development package key 9d10d1a5"),
            "{p:?}"
        );
        assert!(has("update.pgp_keys[0]: DEV OpenPGP key"), "{p:?}");
        // the LAN bootstrap: http as well
        let l = problems(
            include_str!("../../../packaging/config-lan.json"),
            Some(&vectors()),
        );
        assert!(l
            .iter()
            .any(|x| x == "base_url is not https" || x == "allow_http is set"));
    }

    fn cfg(srv: &str, rel: &str, root: &str) -> String {
        serde_json::json!({
            "base_url": "https://openbudget.uz",
            "tls_pins": [],
            "server_keys": [{"kid": "dk-srv-1", "public_raw": srv}],
            "release_keys": [{"kid": "dk-rel-1", "public_raw": rel}],
            "update": {"enabled": true, "roots": [{"kid": "ShokirjonMK-root-2026", "pub": root}], "signers": [], "pgp_keys": []}
        })
        .to_string()
    }

    /// CRYPTO-v2 3.5.7: the check is by KEY BYTES: a test-vector key under a production-looking kid is refused.
    #[test]
    fn test_vector_key_bytes_are_refused_whatever_the_kid() {
        let v = vectors();
        // a key that is in no vector: clean
        let clean = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
        assert_eq!(
            problems(&cfg(clean, clean, clean), Some(&v)),
            Vec::<String>::new()
        );
        // every 32-byte value of keys.json / v2-kcert.json, renamed to a production kid, in every pinned slot
        let mut found = vec![];
        for f in &v {
            collect_keys(&serde_json::from_str(f).unwrap(), &mut found);
        }
        assert!(found.len() > 10, "the vectors carry keys");
        let k = found[0];
        let b64u = |b: &[u8]| {
            const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut s = String::new();
            for c in b.chunks(3) {
                let n = c.iter().fold(0u32, |a, x| (a << 8) | *x as u32) << (8 * (3 - c.len()));
                for i in 0..=c.len() {
                    s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
                }
            }
            s
        };
        let tk = b64u(&k);
        assert_eq!(key32(&tk), Some(k));
        for (srv, rel, root, sec) in [
            (tk.as_str(), clean, clean, "server_keys"),
            (clean, tk.as_str(), clean, "release_keys"),
            (clean, clean, tk.as_str(), "update.roots"),
        ] {
            let p = problems(&cfg(srv, rel, root), Some(&v));
            assert_eq!(p.len(), 1, "{p:?}");
            assert!(p[0].starts_with(sec) && p[0].ends_with("pins a key of the spec test vectors"));
        }
        // the hex form of the same bytes too
        let hex: String = k.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(key32(&hex), Some(k));
        // fail-closed: no vectors = a problem, never a silent pass
        assert!(problems(&cfg(clean, clean, clean), None)
            .iter()
            .any(|x| x.contains("test-vectors not readable")));
        assert!(!problems(&cfg(clean, clean, clean), Some(&[])).is_empty());
    }

    #[test]
    fn dev_names_and_pgp_user_ids() {
        assert!(dev_kid("dk-srv-1-dev") && dev_kid("MKdev-rel-2026") && dev_kid("k-test-1"));
        assert!(!dev_kid("ShokirjonMK-root-2026") && !dev_kid("dk-srv-1"));
        assert!(dev_user_id(
            "Open Budget DEV update signing (not for production) <noreply@example.invalid>"
        ));
        assert!(dev_user_id("ob e2e update key A (test)"));
        assert!(!dev_user_id(
            "Open Budget update signing <release@openbudget.uz>"
        ));
        // an OpenPGP key: public key packet (old format, tag 6) + user id (new format, tag 13)
        let mut key = vec![0x99, 0x00, 0x03, 1, 2, 3];
        let uid = b"Open Budget DEV update signing (not for production)";
        key.extend([0xcd, uid.len() as u8]);
        key.extend_from_slice(uid);
        assert_eq!(
            user_ids(&key),
            vec![String::from_utf8_lossy(uid).into_owned()]
        );
        assert_eq!(
            user_ids(&key[..5]),
            Vec::<String>::new(),
            "truncated: nothing, no panic"
        );
        assert_eq!(b64_any("AQID"), Some(vec![1, 2, 3]));
        assert_eq!(b64_any("A-_="), b64_any("A+/"));
        assert_eq!(b64_any("@@"), None);
    }
}
