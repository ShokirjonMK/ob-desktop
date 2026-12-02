//! `obvote://link?l=<link_id>&c=<challenge>[&b=<base tag>]` (LOCAL-PORT.md 8.3, vectors `link.json -> url_parse`).
//! The URL is UNTRUSTED (any site can open it): the app only forwards the claim to its own server over WSS (signed with the
//! DSK); nothing goes back to the browser, no window opens.

/// `b64u(SHA-256("ob-dk-b1" || 0x00 || base_url))[0..8 bytes]` (11 chars).
pub fn base_tag(base_url: &str) -> String {
    let mut m = b"ob-dk-b1\0".to_vec();
    m.extend_from_slice(base_url.as_bytes());
    crate::crypto::b64(&crate::crypto::sha256(&m)[..8])
}

fn b64u_len(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Ok((link_id, challenge)) or the ignore reason (`too_long`, `bad_scheme`, `bad_host`, `bad_param`, `dup_param`,
/// `missing_param`, `base_mismatch`).
pub fn parse(url: &str, base_url: &str) -> Result<(String, String), &'static str> {
    if url.len() > 256 {
        return Err("too_long");
    }
    let scheme = "obvote://";
    if url.len() < scheme.len()
        || !url.is_char_boundary(scheme.len())
        || !url[..scheme.len()].eq_ignore_ascii_case(scheme)
    {
        return Err("bad_scheme");
    }
    let rest = &url[scheme.len()..];
    let q = rest
        .strip_prefix("link?")
        .or_else(|| rest.strip_prefix("link/?"))
        .ok_or("bad_host")?;
    if q.bytes().any(|b| matches!(b, b'#' | b'%' | b'+' | b' ')) {
        return Err("bad_param");
    }
    let (mut l, mut c, mut b) = (None, None, None);
    for kv in q.split('&') {
        let (k, v) = kv.split_once('=').ok_or("bad_param")?;
        if k.is_empty() {
            return Err("bad_param");
        }
        let slot = match k {
            "l" => &mut l,
            "c" => &mut c,
            "b" => &mut b,
            _ => continue,
        };
        if slot.is_some() {
            return Err("dup_param");
        }
        *slot = Some(v);
    }
    let (Some(l), Some(c)) = (l, c) else {
        return Err("missing_param");
    };
    if !b64u_len(l, 22) || !b64u_len(c, 43) || b.is_some_and(|b| !b64u_len(b, 11)) {
        return Err("bad_param");
    }
    if b.is_some_and(|b| b != base_tag(base_url)) {
        return Err("base_mismatch");
    }
    Ok((l.to_string(), c.to_string()))
}
