//! The ONE base URL (spec PROTOCOL.md 2.4, vectors `base.json`): canonical check, REST/WS derivation, pin rules and the
//! app's decision on a signed config (`settings.base`, E-BASE-1..5). Same rule order as the server and the generator.
use serde_json::Value;

const LOOPBACK: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

fn is_ip4(h: &str) -> bool {
    let p: Vec<&str> = h.split('.').collect();
    p.len() == 4
        && p.iter().all(|x| {
            !x.is_empty()
                && x.len() <= 3
                && x.bytes().all(|b| b.is_ascii_digit())
                && (x.len() == 1 || !x.starts_with('0'))
                && x.parse::<u16>().map(|n| n <= 255).unwrap_or(false)
        })
}

fn host_ok(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    h.split('.').all(|l| {
        let b = l.as_bytes();
        !b.is_empty()
            && b.len() <= 63
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
    })
}

/// `Ok(())` or the spec reason (`not_canonical`, `not_https`, `bad_port`, `bad_prefix`, `host_forbidden`, `host_not_allowed`).
/// `allowed = None` = client mode (no allowlist). `prod` = production build; `allow_http` = LAN/dev build flag.
pub fn check(
    url: &str,
    allowed: Option<&[String]>,
    prod: bool,
    allow_http: bool,
) -> Result<(), &'static str> {
    if url.len() > 300 {
        return Err("not_canonical");
    }
    let http = !prod && allow_http && url.starts_with("http://");
    if !http && !url.starts_with("https://") {
        return Err("not_https");
    }
    let rest = if http { &url[7..] } else { &url[8..] };
    // authority = [::1] | [a-z0-9.-]+ , optional :digits, then up to 4 /segments of [A-Za-z0-9._~-]+
    let (host, after) = if let Some(r) = rest.strip_prefix("[::1]") {
        ("[::1]", r)
    } else {
        let end = rest
            .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'))
            .unwrap_or(rest.len());
        (&rest[..end], &rest[end..])
    };
    if host.is_empty() {
        return Err("not_canonical");
    }
    let (port, prefix) = if let Some(r) = after.strip_prefix(':') {
        let end = r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len());
        if end == 0 {
            return Err("not_canonical");
        }
        (&r[..end], &r[end..])
    } else {
        ("", after)
    };
    if !prefix.is_empty() {
        let segs: Vec<&str> = prefix[1..].split('/').collect();
        if !prefix.starts_with('/')
            || segs.len() > 4
            || segs.iter().any(|s| {
                s.is_empty()
                    || !s.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-')
                    })
            })
        {
            return Err("not_canonical");
        }
    }
    if !port.is_empty() {
        let n: u64 = port.parse().unwrap_or(u64::MAX);
        if port.starts_with('0') || port.len() > 5 || n > 65535 || n == if http { 80 } else { 443 }
        {
            return Err("bad_port");
        }
    }
    if prefix.split('/').any(|x| x == "." || x == "..") {
        return Err("bad_prefix");
    }
    let ip4 = is_ip4(host);
    if !ip4 && host != "[::1]" && !host_ok(host) {
        return Err("not_canonical");
    }
    let special = ip4
        || host == "[::1]"
        || !host.contains('.')
        || [".localhost", ".local", ".internal", ".home.arpa"]
            .iter()
            .any(|s| host.ends_with(s));
    if special && !http && (prod || !LOOPBACK.contains(&host)) {
        return Err("host_forbidden");
    }
    if let Some(a) = allowed {
        if !a.iter().any(|x| x == host) && !(!prod && a.is_empty() && LOOPBACK.contains(&host)) {
            return Err("host_not_allowed");
        }
    }
    Ok(())
}

/// `{base}/api/desktop/v1/time` style REST URL.
pub fn api_url(base: &str, path: &str) -> String {
    format!("{base}{path}")
}

/// `wss://host[:port][/prefix]/api/desktop/v1/ws` (`ws://` for an http LAN base).
pub fn ws_url(base: &str) -> String {
    if let Some(r) = base.strip_prefix("http://") {
        format!("ws://{r}/api/desktop/v1/ws")
    } else {
        format!(
            "wss://{}/api/desktop/v1/ws",
            base.trim_start_matches("https://")
        )
    }
}

fn pin_ok(p: &str) -> bool {
    p.strip_prefix("sha256/").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    })
}

/// Valid unique pins, input order kept.
pub fn pins(list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in list {
        if pin_ok(p) && !out.contains(p) {
            out.push(p.clone());
        }
    }
    out
}

fn authority(u: &str) -> &str {
    let r = u.split_once("://").map(|x| x.1).unwrap_or(u);
    r.split('/').next().unwrap_or(r)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    pub url: String,
    pub pins: Vec<String>,
}

/// `ok` | `bad_url` | `few_pins` | `pin_no_overlap`
pub fn accept_pins(
    held: Option<&Base>,
    url: &str,
    p: &[String],
    prod: bool,
    allow_http: bool,
) -> &'static str {
    if check(url, None, prod, allow_http).is_err() {
        return "bad_url";
    }
    if url.starts_with("http://") {
        return "ok";
    }
    let np = pins(p);
    if np.len() < 2 {
        return "few_pins";
    }
    if let Some(h) = held {
        if authority(&h.url) == authority(url) && !pins(&h.pins).iter().any(|x| np.contains(x)) {
            return "pin_no_overlap";
        }
    }
    "ok"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// signature bad / target refused (reason)
    Ignore(&'static str),
    /// nothing to change (`no_base`, `probe_failed`)
    Keep(&'static str),
    /// same URL, new pins
    UpdatePins(Base),
    /// target answered time + version: switch to it
    Switch(Base),
}

impl Decision {
    pub fn action(&self) -> (&'static str, &'static str) {
        match self {
            Decision::Ignore(r) => ("ignore", r),
            Decision::Keep(r) => ("keep", r),
            Decision::UpdatePins(_) => ("update_pins", "same_url"),
            Decision::Switch(_) => ("switch", "proven"),
        }
    }
}

/// The target a verified `settings.base` block points to at `now` (`next` once `not_before` passed).
pub fn target(base_block: &Value, now_ms: u64) -> Option<Base> {
    let b = base_block.as_object()?;
    let strs = |v: &Value| {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    let next = b
        .get("next")
        .filter(|n| n["not_before"].as_u64().is_some_and(|t| now_ms >= t));
    let t = next.unwrap_or(base_block);
    Some(Base {
        url: t["url"].as_str()?.to_string(),
        pins: strs(&t["pins"]),
    })
}

/// E-BASE-1..4 (E-BASE-5 3-failure fallback: replaced by the ring, `rotate`). `probe` = time + version answered over the target (only asked when a switch is on the table).
pub fn decide(
    held: &Base,
    sig_ok: bool,
    base_block: Option<&Value>,
    now_ms: u64,
    prod: bool,
    allow_http: bool,
    probe: impl FnOnce(&Base) -> bool,
) -> Decision {
    if !sig_ok {
        return Decision::Ignore("bad_signature");
    }
    let Some(t) = base_block.and_then(|b| target(b, now_ms)) else {
        return Decision::Keep("no_base");
    };
    match accept_pins(Some(held), &t.url, &t.pins, prod, allow_http) {
        "ok" => {}
        r => return Decision::Ignore(r),
    }
    if t.url == held.url {
        return Decision::UpdatePins(t);
    }
    if !probe(&t) {
        return Decision::Keep("probe_failed");
    }
    Decision::Switch(t)
}

/// PROTOCOL 2.4 band 6: consecutive transport failures on the held base before the ring moves on.
pub const ROTATE_AFTER: u32 = 2;
/// PROTOCOL 2.4 band 6: at most this many bootstrap `alt_bases`.
pub const MAX_ALT_BASES: usize = 4;

/// Transport failure (band 6): no HTTP answer at all (status 0: network / TLS / pin), a Cloudflare 520..530 edge
/// answer (the tunnel has no origin) or, since S9 (2026-12-04, Linux 1.0.8), a 502/504 WITHOUT `Retry-After` (the proxy /
/// perimeter in front could not reach the backend, e.g. nginx while the backend is down). `retry_after_s` = the answer's
/// `Retry-After` in seconds, 0 = none / invalid (PROTOCOL 2.7.1). 503, a 502/504 WITH `Retry-After` (the server
/// deliberately says "later": the app waits on the same base), 500, 519, 531 and every 4xx: not counted.
pub fn transport_failure(status: u16, retry_after_s: u64) -> bool {
    status == 0
        || (520..=530).contains(&status)
        || (matches!(status, 502 | 504) && retry_after_s == 0)
}

/// The bootstrap `alt_bases` (band 6) as ring entries, duplicates (of the bootstrap base or an earlier entry) skipped.
/// `Err` = the WHOLE bootstrap is invalid: more than 4 entries, a bad / forbidden URL for this build, or an https entry
/// without one well-formed pin. An http entry (LAN build only) needs no pin.
pub fn alternates(
    bootstrap: &str,
    alt: &[(String, Vec<String>)],
    prod: bool,
    allow_http: bool,
) -> Result<Vec<Base>, &'static str> {
    if alt.len() > MAX_ALT_BASES {
        return Err("too_many_alt_bases");
    }
    let mut out: Vec<Base> = Vec::new();
    for (url, p) in alt {
        if check(url, None, prod, allow_http).is_err() {
            return Err("alt_base_url");
        }
        let np = pins(p);
        if !url.starts_with("http://") && np.is_empty() {
            return Err("alt_base_pins");
        }
        if url == bootstrap || out.iter().any(|b| &b.url == url) {
            continue;
        }
        out.push(Base {
            url: url.clone(),
            pins: np,
        });
    }
    Ok(out)
}

/// The next ring entry after `held` (after the last one: the first = bootstrap; `held` outside the ring: the first).
/// `None` = nothing to move to (a single-entry ring).
pub fn next_in_ring<'a>(ring: &'a [String], held: &str) -> Option<&'a str> {
    let i = ring.iter().position(|u| u == held);
    let next = ring.get(i.map_or(0, |i| (i + 1) % ring.len()))?;
    (next != held).then_some(next.as_str())
}

/// One rotation of the full ring = `ring` (bootstrap + alternates) + the remembered last config-moved base. A held base
/// outside that ring (moved there by a signed config) is remembered first, so the ring comes back to it later
/// (vectors `ring_sequences`: the config seq lock never stops the cycle). `None` = nothing to move to.
pub fn ring_step(ring: &[String], last_good: &mut Option<String>, held: &str) -> Option<String> {
    let mut r = ring.to_vec();
    if let Some(l) = last_good.as_ref() {
        if !r.contains(l) {
            r.push(l.clone());
        }
    }
    if !r.iter().any(|u| u == held) {
        *last_good = Some(held.to_string());
    }
    next_in_ring(&r, held).map(String::from)
}

/// Band 6 decision after `failures` consecutive transport failures on `held`: `Some(next)` = rotate, `None` = keep.
pub fn rotate<'a>(ring: &'a [String], held: &str, failures: u32) -> Option<&'a str> {
    if failures < ROTATE_AFTER {
        return None;
    }
    next_in_ring(ring, held)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// S9 (2026-12-04): 502/504 without Retry-After rotate the ring, with Retry-After (and 503 always) they do not
    #[test]
    fn transport_failure_s9() {
        assert!(transport_failure(0, 0));
        for s in 520..=530 {
            assert!(transport_failure(s, 0), "{s}");
            assert!(transport_failure(s, 30), "{s} + Retry-After");
        }
        for s in [502, 504] {
            assert!(transport_failure(s, 0), "{s} without Retry-After");
            assert!(!transport_failure(s, 1), "{s} Retry-After 1");
            assert!(!transport_failure(s, 30), "{s} Retry-After 30");
        }
        for s in [200, 401, 404, 429, 500, 503, 519, 531] {
            assert!(!transport_failure(s, 0), "{s}");
            assert!(!transport_failure(s, 30), "{s} + Retry-After");
        }
    }

    #[test]
    fn derive() {
        assert_eq!(
            ws_url("https://vote.openbudget.uz/ob"),
            "wss://vote.openbudget.uz/ob/api/desktop/v1/ws"
        );
        assert_eq!(
            ws_url("http://172.28.83.82:8090"),
            "ws://172.28.83.82:8090/api/desktop/v1/ws"
        );
    }
}
