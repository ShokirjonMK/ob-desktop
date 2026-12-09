//! Local configuration file (`/etc/ob-companion/config.json`, root-owned conffile of the package). No secrets: the BOOTSTRAP
//! base URL (PROTOCOL.md 2.4) and the BUILD pins (TLS SPKI pins, Ed25519 server + release keys). Everything the panel
//! controls arrives as a signed config document (docs.rs); until one is verified the app runs with the strictest defaults.
//!
//! Production build: `base_url` must be `https://` (canonical, public host) and needs >= 2 TLS pins.
//! LAN / dev build (cargo feature `lan` of ob-app): `allow_http` may permit an `http://` base (no TLS, no pins).
use crate::base;
use crate::docs::{KeyRing, PinnedKey};
use crate::net;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

/// Placeholder host: the real address is written into the package by ops, never hard-coded in the source.
pub const PLACEHOLDER_HOST: &str = "gw.example.invalid";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KeyPin {
    pub kid: String,
    /// raw 32-byte Ed25519 public key, base64url
    pub public_raw: String,
}

/// One spare base of the bootstrap (PROTOCOL.md 2.4 band 6): tried when the held base fails twice in a row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AltBase {
    pub base_url: String,
    /// `sha256/<base64url SPKI hash>`; >= 1 for an https entry, none for an http (LAN build) entry
    #[serde(default)]
    pub tls_pins: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    /// bootstrap base URL: REST `{base_url}/api/desktop/v1/...`, WS `wss://{host..}/api/desktop/v1/ws`
    #[serde(alias = "server_base")]
    pub base_url: String,
    /// build pins of the dk-srv family (config / revoke / offer)
    pub server_keys: Vec<KeyPin>,
    /// build pins of the offline dk-rel family (release manifest)
    pub release_keys: Vec<KeyPin>,
    /// `sha256/<base64url SHA-256 of SPKI>` of the bootstrap base: current + backup
    pub tls_pins: Vec<String>,
    /// PROTOCOL.md 2.4 band 6: up to 4 spare bases (each with its own pins), ring = [bootstrap, alt_bases.., last moved]
    pub alt_bases: Vec<AltBase>,
    pub channel: String,
    /// override of the UI language (uz | oz | ru | en | kp)
    pub lang: Option<String>,
    pub request_timeout_s: u64,
    pub backoff_base_ms: u64,
    pub backoff_cap_ms: u64,
    /// LAN / dev build only: an `http://` base is accepted (ignored by production builds)
    pub allow_http: bool,
    /// P-02: HTTP CONNECT proxy for the server connection: `host:port` | `http://host:port` | `direct` (default). Only this
    /// root-owned file decides: the user's environment / desktop proxy settings are never read. No credential is ever sent.
    pub proxy: Option<String>,
    /// hosts that bypass the proxy (`*` wildcard, `<local>`); loopback is always direct
    pub proxy_bypass: Vec<String>,
    /// LAN / dev build only (ignored by production builds): shrinks the 5-minute wait after a 4xx registration refusal (E2E)
    pub reg_refusal_min_ms: Option<u64>,
    /// LAN / dev build only: `off` disables the local-port caller check (default `enforce`; production always enforces)
    pub caller_check: Option<String>,
    /// set by the binary (not the file): true = production build
    #[serde(skip, default = "yes")]
    pub prod: bool,
}

fn yes() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Config {
            base_url: format!("https://{PLACEHOLDER_HOST}"),
            server_keys: vec![],
            release_keys: vec![],
            tls_pins: vec![],
            alt_bases: vec![],
            channel: "stable".into(),
            lang: None,
            request_timeout_s: 15,
            backoff_base_ms: 1_000,
            backoff_cap_ms: 60_000,
            allow_http: false,
            proxy: None,
            proxy_bypass: vec![],
            reg_refusal_min_ms: None,
            caller_check: None,
            prod: true,
        }
    }
}

pub fn host_of(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let auth = rest.split(['/', '?', '#']).next()?;
    let auth = auth.rsplit('@').next()?;
    if let Some(stripped) = auth.strip_prefix('[') {
        return stripped.split(']').next();
    }
    auth.split(':').next()
}

fn pin_ok(p: &str) -> bool {
    p.strip_prefix("sha256/").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    })
}

impl Config {
    /// Parse + validate. `prod` = this binary is a production build.
    pub fn from_json(s: &str, prod: bool) -> Result<Config> {
        let mut c: Config =
            serde_json::from_str(s).map_err(|e| Error::Config(format!("bad config json: {e}")))?;
        c.prod = prod;
        c.validate()?;
        Ok(c)
    }

    pub fn load(path: &std::path::Path, prod: bool) -> Result<Config> {
        let s = std::fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("cannot read {}: {}", path.display(), e.kind())))?;
        Config::from_json(&s, prod)
    }

    /// Plain HTTP base (LAN / dev build with `allow_http`).
    pub fn is_http(&self) -> bool {
        self.http_allowed() && self.base_url.starts_with("http://")
    }

    pub fn http_allowed(&self) -> bool {
        !self.prod && self.allow_http
    }

    pub fn validate(&self) -> Result<()> {
        let bad = |m: &str| Err(Error::Config(m.to_string()));
        if let Err(r) = base::check(&self.base_url, None, self.prod, self.allow_http) {
            return bad(&format!("base_url: {r}"));
        }
        if !self.tls_pins.iter().all(|p| pin_ok(p)) {
            return bad("tls_pins entries must be sha256/<43 base64url chars>");
        }
        if let Err(r) = self.alternates() {
            return bad(&format!("alt_bases: {r}"));
        }
        for k in self.server_keys.iter().chain(&self.release_keys) {
            if PinnedKey::from_b64u(&k.kid, &k.public_raw, 0).is_none() {
                return bad("server_keys/release_keys: public_raw must be 32 bytes base64url");
            }
        }
        net::proxy::ProxyCfg::parse(self.proxy.as_deref(), &self.proxy_bypass)?;
        if self.backoff_base_ms == 0 || self.backoff_cap_ms < self.backoff_base_ms {
            return bad("backoff_base_ms/backoff_cap_ms inconsistent");
        }
        Ok(())
    }

    pub fn proxy_cfg(&self) -> net::proxy::ProxyCfg {
        net::proxy::ProxyCfg::parse(self.proxy.as_deref(), &self.proxy_bypass).unwrap_or_default()
    }

    /// 5 minutes (Windows `RegistrationRefusalMinMs`); LAN / dev builds may shrink it for tests.
    pub fn registration_refusal_min_ms(&self) -> u64 {
        match (self.prod, self.reg_refusal_min_ms) {
            (false, Some(v)) => v,
            _ => crate::backoff::REGISTRATION_REFUSAL_MIN_MS,
        }
    }

    /// The local-port caller check is switched off only by a LAN / dev build config (never in production).
    pub fn caller_check_enforced(&self) -> bool {
        self.prod || self.caller_check.as_deref() != Some("off")
    }

    pub fn is_placeholder(&self) -> bool {
        host_of(&self.base_url) == Some(PLACEHOLDER_HOST)
    }

    /// Production needs pins and server keys; a LAN http base runs without TLS pins.
    pub fn ready(&self) -> std::result::Result<(), &'static str> {
        if self.is_placeholder() {
            return Err("placeholder_server");
        }
        if self.server_keys.is_empty() {
            return Err("no_server_keys");
        }
        if !self.is_http() && base::pins(&self.tls_pins).len() < 2 {
            return Err("tls_pins_missing");
        }
        Ok(())
    }

    /// The bootstrap `alt_bases` as ring entries (validated, duplicates skipped).
    pub fn alternates(&self) -> std::result::Result<Vec<base::Base>, &'static str> {
        let alt: Vec<(String, Vec<String>)> = self
            .alt_bases
            .iter()
            .map(|a| (a.base_url.clone(), a.tls_pins.clone()))
            .collect();
        base::alternates(&self.base_url, &alt, self.prod, self.allow_http)
    }

    /// PROTOCOL.md 2.4 band 6 ring without the remembered (config-moved) base: bootstrap first, then the alternates.
    pub fn ring(&self) -> Vec<base::Base> {
        let mut r = vec![self.bootstrap()];
        r.extend(self.alternates().unwrap_or_default());
        r
    }

    pub fn bootstrap(&self) -> base::Base {
        base::Base {
            url: self.base_url.clone(),
            pins: self.tls_pins.clone(),
        }
    }

    pub fn ws_url(&self) -> String {
        base::ws_url(&self.base_url)
    }

    /// The same config pointed at another (verified) base.
    pub fn with_base(&self, b: &base::Base) -> Config {
        let mut c = self.clone();
        c.base_url = b.url.clone();
        c.tls_pins = b.pins.clone();
        c
    }

    pub fn server_ring(&self) -> KeyRing {
        KeyRing {
            keys: self
                .server_keys
                .iter()
                .filter_map(|k| PinnedKey::from_b64u(&k.kid, &k.public_raw, 0))
                .collect(),
        }
    }

    pub fn release_ring(&self) -> KeyRing {
        KeyRing {
            keys: self
                .release_keys
                .iter()
                .filter_map(|k| PinnedKey::from_b64u(&k.kid, &k.public_raw, 0))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_valid_placeholder_and_not_ready() {
        let c = Config::default();
        c.validate().unwrap();
        assert!(c.is_placeholder());
        assert_eq!(c.ready(), Err("placeholder_server"));
        assert_eq!(c.ws_url(), "wss://gw.example.invalid/api/desktop/v1/ws");
    }

    #[test]
    fn http_only_in_lan_builds_with_the_flag() {
        let lan = r#"{"base_url":"http://172.28.83.82:8090","allow_http":true}"#;
        assert!(
            Config::from_json(lan, true).is_err(),
            "production build refuses http even with the flag"
        );
        assert!(
            Config::from_json(r#"{"base_url":"http://172.28.83.82:8090"}"#, false).is_err(),
            "LAN build without the flag"
        );
        let c = Config::from_json(lan, false).unwrap();
        assert!(c.is_http());
        assert_eq!(c.ws_url(), "ws://172.28.83.82:8090/api/desktop/v1/ws");
        assert!(
            Config::from_json(r#"{"server_base":"https://openbudget.uz/ob"}"#, true).is_ok(),
            "old key name + prefix"
        );
        assert!(
            Config::from_json(r#"{"base_url":"https://10.0.0.5"}"#, true).is_err(),
            "private address"
        );
    }

    #[test]
    fn pins_and_keys_format() {
        assert!(Config::from_json(r#"{"tls_pins":["sha256/abc"]}"#, true).is_err());
        assert!(Config::from_json(
            r#"{"server_keys":[{"kid":"k1","public_raw":"short"}]}"#,
            true
        )
        .is_err());
    }

    #[test]
    fn production_ignores_the_test_knobs_and_checks_the_proxy() {
        let c =
            Config::from_json(r#"{"reg_refusal_min_ms":1000,"caller_check":"off"}"#, true).unwrap();
        assert_eq!(
            c.registration_refusal_min_ms(),
            300_000,
            "5 minutes in production"
        );
        assert!(c.caller_check_enforced(), "never off in production");
        let d = Config::from_json(
            r#"{"base_url":"http://172.28.83.82:8090","allow_http":true,"reg_refusal_min_ms":1000,"caller_check":"off"}"#,
            false,
        )
        .unwrap();
        assert_eq!(d.registration_refusal_min_ms(), 1000);
        assert!(!d.caller_check_enforced());
        assert_eq!(Config::default().registration_refusal_min_ms(), 300_000);
        // proxy: host:port | http://host:port | direct; a typo is an error the admin sees, credentials are not accepted
        let p = Config::from_json(
            r#"{"proxy":"proxy.corp:3128","proxy_bypass":["*.lan"]}"#,
            true,
        )
        .unwrap();
        assert_eq!(p.proxy_cfg().spec.unwrap().port, 3128);
        assert!(Config::from_json(r#"{"proxy":"direct"}"#, true)
            .unwrap()
            .proxy_cfg()
            .spec
            .is_none());
        assert!(Config::from_json(r#"{"proxy":"user:pw@proxy:3128"}"#, true).is_err());
        assert!(Config::from_json(r#"{"proxy":"socks5://p:1"}"#, true).is_err());
    }

    /// The packaged production bootstrap (packaging/config.json) must be strict: https, no http flag, >= 2 well-formed TLS
    /// pins, server + release keys, spare bases each https with pins; parsed exactly as the production binary does.
    #[test]
    fn packaged_production_config_is_strict_and_ready() {
        let raw = include_str!("../../../packaging/config.json");
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert!(
            v.get("allow_http").is_none() || v["allow_http"] == false,
            "no http flag in the production bootstrap"
        );
        let c = Config::from_json(raw, true).unwrap();
        assert!(c.base_url.starts_with("https://"));
        assert!(!c.is_http() && !c.http_allowed());
        assert_eq!(c.ready(), Ok(()));
        assert!(base::pins(&c.tls_pins).len() >= 2);
        assert_eq!(
            base::pins(&c.tls_pins).len(),
            c.tls_pins.len(),
            "every pin well-formed"
        );
        assert!(!c.release_keys.is_empty());
        let alts = c.alternates().unwrap();
        assert_eq!(alts.len(), c.alt_bases.len());
        for a in &alts {
            assert!(a.url.starts_with("https://") && !a.pins.is_empty());
        }
        assert_eq!(c.ring().len(), 1 + alts.len());
    }

    #[test]
    fn packaged_lan_config_stays_lan_only() {
        let raw = include_str!("../../../packaging/config-lan.json");
        assert!(
            Config::from_json(raw, true).is_err(),
            "production build refuses the LAN bootstrap"
        );
        let c = Config::from_json(raw, false).unwrap();
        assert!(c.is_http());
        assert_eq!(c.ready(), Ok(()));
    }

    #[test]
    fn alt_bases_are_validated() {
        let ok = format!(
            r#"{{"base_url":"https://a.openbudget.uz","tls_pins":["sha256/{a}","sha256/{b}"],
                "alt_bases":[{{"base_url":"https://b.openbudget.uz","tls_pins":["sha256/{a}"]}}]}}"#,
            a = "A".repeat(43),
            b = "B".repeat(43)
        );
        let c = Config::from_json(&ok, true).unwrap();
        assert_eq!(c.ring().len(), 2);
        assert!(Config::from_json(
            r#"{"alt_bases":[{"base_url":"https://b.openbudget.uz","tls_pins":[]}]}"#,
            true
        )
        .is_err());
        assert!(Config::from_json(
            r#"{"alt_bases":[{"base_url":"http://b.openbudget.uz"}]}"#,
            true
        )
        .is_err());
    }
}
