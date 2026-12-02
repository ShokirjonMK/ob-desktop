//! Local channel site <-> app (spec LOCAL-PORT.md, simplified 2026-11-27; schemas/local-port.json).
//!
//! The ONLY thing it does: the site hands over the server's one-time `challenge`, the app signs it with the TPM DSK
//! (`M("ob.dk.link.v1", {device_id, ch, ts})`) and returns `link_result`; the site sends that to the server. No window, no
//! confirmation, nothing else crosses the channel. Random port (`127.0.0.1:0`), announced to the server in WS `hello`.
//! Origin must equal an allowlisted origin BYTE FOR BYTE, Host must be the loopback name with our port (DNS rebinding),
//! subprotocol `ob-local.v1`, <= 2 connections, <= 10 messages / 10 s, <= 2 KiB, `hello` first within 5 s.
pub mod caller;
pub mod server;
pub mod url;

use crate::replay::RateLimiter;
use serde_json::{json, Value};

pub const LOCAL_PATH: &str = "/ob-local/v1";
pub const SUBPROTOCOL: &str = "ob-local.v1";
pub const PROTO: u64 = 1;
pub const MAX_MESSAGE_BYTES: usize = 2048;
pub const MAX_CONNS: usize = 2;
pub const RATE_PER_10S: usize = 10;
pub const HELLO_TIMEOUT_S: u64 = 5;

/// Result of signing a link challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkResult {
    pub device_id: String,
    pub ts: u64,
    pub sig: String,
}

/// `status` answer (LOCAL-PORT 5, schemas/local-port.json `status`): the app state (PROTOCOL 7.1 name), the stable reason code
/// (`DK-...`, docs/14) and the version. Nothing identifying: no device id, registration number, port or account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusInfo {
    pub state: &'static str,
    pub dk: &'static str,
    pub version: String,
}

#[async_trait::async_trait]
pub trait LocalBackend: Send + Sync {
    /// Sign the server challenge with the DSK if the app is registered and online; Err = `not_ready`.
    async fn link(&self, challenge: &str) -> Result<LinkResult, ()>;
    /// State for the site's "check" page and error texts.
    async fn status(&self) -> StatusInfo;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalRequest {
    Hello,
    Status,
    Link { challenge: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    BadMessage,
    RateLimited,
    ProtoUnsupported,
}

impl Reject {
    pub fn code(&self) -> &'static str {
        match self {
            Reject::BadMessage => "bad_message",
            Reject::RateLimited => "rate_limited",
            Reject::ProtoUnsupported => "proto_unsupported",
        }
    }
}

/// Server challenge: 32 bytes base64url (43 chars).
pub fn challenge_valid(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Per-connection validation state.
pub struct Session {
    limiter: RateLimiter,
    greeted: bool,
}

impl Default for Session {
    fn default() -> Self {
        Session {
            limiter: RateLimiter::new(RATE_PER_10S, 10_000),
            greeted: false,
        }
    }
}

fn exact_keys(m: &serde_json::Map<String, Value>, allowed: &[&str]) -> bool {
    m.keys().all(|k| allowed.contains(&k.as_str())) && allowed.iter().all(|k| m.contains_key(*k))
}

impl Session {
    pub fn parse(&mut self, text: &str, now_ms: u64) -> Result<LocalRequest, Reject> {
        if !self.limiter.allow(now_ms) {
            return Err(Reject::RateLimited);
        }
        if text.len() > MAX_MESSAGE_BYTES {
            return Err(Reject::BadMessage);
        }
        let v: Value = serde_json::from_str(text).map_err(|_| Reject::BadMessage)?;
        let m = v.as_object().ok_or(Reject::BadMessage)?;
        match m.get("t").and_then(Value::as_str) {
            Some("hello") => {
                if !m.keys().all(|k| k == "t" || k == "proto") {
                    return Err(Reject::BadMessage);
                }
                if m.get("proto").and_then(Value::as_u64) != Some(PROTO) {
                    return Err(Reject::ProtoUnsupported);
                }
                self.greeted = true;
                Ok(LocalRequest::Hello)
            }
            Some("status") if self.greeted && exact_keys(m, &["t"]) => Ok(LocalRequest::Status),
            Some("link") if self.greeted && exact_keys(m, &["t", "challenge"]) => {
                let c = m
                    .get("challenge")
                    .and_then(Value::as_str)
                    .filter(|c| challenge_valid(c))
                    .ok_or(Reject::BadMessage)?;
                Ok(LocalRequest::Link {
                    challenge: c.to_string(),
                })
            }
            _ => Err(Reject::BadMessage),
        }
    }
}

/// Exact byte-for-byte origin check (vector misc.json `local_origin`). Missing Origin = rejected.
pub fn origin_allowed(origin: Option<&str>, allowed: &[String]) -> bool {
    matches!(origin, Some(o) if allowed.iter().any(|a| a == o))
}

/// Host must be `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>` (vector misc.json `local_host`).
pub fn host_allowed(host: Option<&str>, port: u16) -> bool {
    let Some(h) = host else { return false };
    h == format!("127.0.0.1:{port}")
        || h == format!("localhost:{port}")
        || h == format!("[::1]:{port}")
}

pub fn hello_json() -> String {
    json!({"t": "hello", "app": "ob-desktop", "proto": PROTO, "version": crate::APP_VERSION})
        .to_string()
}

pub fn status_json(s: &StatusInfo) -> String {
    json!({"t": "status", "state": s.state, "dk": s.dk, "version": s.version}).to_string()
}

pub fn link_result_json(r: &LinkResult) -> String {
    json!({"t": "link_result", "device_id": r.device_id, "ts": r.ts, "sig": r.sig}).to_string()
}

/// `bad_origin`, `bad_host`, `bad_message`, `rate_limited`, `proto_unsupported`, `not_ready`
pub fn error_json(code: &str) -> String {
    json!({"t": "error", "code": code}).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CH: &str = "Gus2WNtD-p8eQwPLXySwLgMmfrcuDa3ujh0LsYOY3IE";

    #[test]
    fn hello_then_link_only() {
        let mut s = Session::default();
        assert_eq!(
            s.parse(&format!(r#"{{"t":"link","challenge":"{CH}"}}"#), 1)
                .unwrap_err(),
            Reject::BadMessage,
            "hello must come first"
        );
        assert_eq!(
            s.parse(r#"{"t":"hello","proto":2}"#, 1).unwrap_err(),
            Reject::ProtoUnsupported
        );
        assert_eq!(
            s.parse(r#"{"t":"hello","proto":1}"#, 1).unwrap(),
            LocalRequest::Hello
        );
        assert_eq!(
            s.parse(&format!(r#"{{"t":"link","challenge":"{CH}"}}"#), 1)
                .unwrap(),
            LocalRequest::Link {
                challenge: CH.into()
            }
        );
        assert_eq!(
            s.parse(r#"{"t":"link","challenge":"short"}"#, 1)
                .unwrap_err(),
            Reject::BadMessage
        );
        assert_eq!(
            s.parse(&format!(r#"{{"t":"link","challenge":"{CH}","x":1}}"#), 1)
                .unwrap_err(),
            Reject::BadMessage,
            "unknown fields refused"
        );
        for t in ["pair", "vote", "status?", "focus"] {
            assert_eq!(
                s.parse(&format!(r#"{{"t":"{t}"}}"#), 1).unwrap_err(),
                Reject::BadMessage,
                "{t} does not exist"
            );
        }
    }

    #[test]
    fn status_after_hello_only_and_without_extra_fields() {
        let mut s = Session::default();
        assert_eq!(
            s.parse(r#"{"t":"status"}"#, 1).unwrap_err(),
            Reject::BadMessage,
            "hello first"
        );
        s.parse(r#"{"t":"hello","proto":1}"#, 1).unwrap();
        assert_eq!(
            s.parse(r#"{"t":"status"}"#, 1).unwrap(),
            LocalRequest::Status
        );
        assert_eq!(
            s.parse(r#"{"t":"status","x":1}"#, 1).unwrap_err(),
            Reject::BadMessage,
            "unknown fields refused"
        );
        let j: Value = serde_json::from_str(&status_json(&StatusInfo {
            state: "offline",
            dk: "DK-NET-2",
            version: "1.0.4".into(),
        }))
        .unwrap();
        let keys: std::collections::BTreeSet<_> = j.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys,
            ["dk", "state", "t", "version"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            "exactly t, state, dk, version: nothing identifying"
        );
        assert_eq!(j["dk"], "DK-NET-2");
    }

    #[test]
    fn limits() {
        let mut s = Session::default();
        assert_eq!(
            s.parse(&"x".repeat(MAX_MESSAGE_BYTES + 1), 1).unwrap_err(),
            Reject::BadMessage
        );
        let mut s = Session::default();
        for _ in 0..RATE_PER_10S {
            s.parse(r#"{"t":"hello","proto":1}"#, 5).unwrap();
        }
        assert_eq!(
            s.parse(r#"{"t":"hello","proto":1}"#, 5).unwrap_err(),
            Reject::RateLimited
        );
    }

    #[test]
    fn responses() {
        let v: Value = serde_json::from_str(&hello_json()).unwrap();
        assert_eq!(v["app"], "ob-desktop");
        let r = LinkResult {
            device_id: "a".repeat(32),
            ts: 5,
            sig: "s".into(),
        };
        let v: Value = serde_json::from_str(&link_result_json(&r)).unwrap();
        let keys: std::collections::BTreeSet<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys,
            ["device_id", "sig", "t", "ts"]
                .iter()
                .map(|s| s.to_string())
                .collect()
        );
    }
}
