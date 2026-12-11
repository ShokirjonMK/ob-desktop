//! Configuration. No secrets: the BOOTSTRAP base URL (PROTOCOL.md 2.4) and the BUILD pins (TLS SPKI pins, Ed25519 server +
//! release keys). Everything the panel controls arrives as a signed config document (docs.rs); until one is verified the app
//! runs with the strictest defaults.
//!
//! Audit L1 (1.0.9): in a PRODUCTION build the bootstrap (base_url, alt_bases, tls_pins, server_keys, release_keys, channel)
//! is compiled into the binary (`layered`); the editable conffile `/etc/ob-companion/config.json` may only set the settings
//! of [`ETC_PROD_FIELDS`] (language, timeout, backoff, proxy), anything else in it is ignored. A LAN / dev build keeps
//! reading the whole file (the E2E and the LAN package depend on it).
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

/// ROOT public key of the update key hierarchy (CRYPTO-v2 3.1), compiled into the build.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RootPin {
    pub kid: String,
    /// raw 32-byte Ed25519 public key, base64url
    #[serde(rename = "pub")]
    pub public: String,
}

/// Automatic update (CRYPTO-v2 12; 1.0.10). Compiled into a production build; never read from the conffile there.
/// `signers` = GPG fingerprints (40 lower-case hex) the build trusts for package signatures; `pgp_keys` = their public keys
/// (binary OpenPGP, base64), so the check needs no `gpg` / `rpm` tool.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct UpdateCfg {
    pub enabled: bool,
    pub roots: Vec<RootPin>,
    pub signers: Vec<String>,
    pub pgp_keys: Vec<String>,
}

impl UpdateCfg {
    pub fn root_keys(&self) -> Vec<crate::update::RootKey> {
        self.roots
            .iter()
            .filter_map(|r| {
                Some(crate::update::RootKey {
                    kid: r.kid.clone(),
                    public_raw: crate::crypto::b64d(&r.public).ok()?,
                })
            })
            .collect()
    }
    pub fn keys(&self) -> Vec<crate::update::PgpKey> {
        self.pgp_keys
            .iter()
            .filter_map(|k| crate::crypto::b64d(k).ok())
            .filter_map(|b| crate::update::PgpKey::parse(&b))
            .collect()
    }
    /// "prod" | "dev": the key channel of the build (from the ROOT kid prefix).
    pub fn key_channel(&self) -> &'static str {
        self.roots
            .first()
            .and_then(|r| crate::update::env_of_kid(&r.kid))
            .unwrap_or("prod")
    }
    fn check(&self) -> std::result::Result<(), &'static str> {
        if !self.enabled {
            return Ok(());
        }
        let roots = self.root_keys();
        if roots.is_empty()
            || roots.len() != self.roots.len()
            || roots.iter().any(|r| r.public_raw.len() != 32)
        {
            return Err("update.roots: >= 1 Ed25519 key (32 bytes, base64url)");
        }
        let env = crate::update::env_of_kid(&roots[0].kid);
        if roots.iter().any(|r| {
            crate::update::role_of_kid(&r.kid) != Some("root")
                || crate::update::env_of_kid(&r.kid) != env
        }) {
            return Err("update.roots: kid must be <env>-root-<year> of one channel");
        }
        let keys = self.keys();
        if self.signers.is_empty() || keys.len() != self.pgp_keys.len() {
            return Err("update.signers / pgp_keys: >= 1 valid OpenPGP RSA key");
        }
        let hex40 = |s: &String| {
            s.len() == 40
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        };
        if !self.signers.iter().all(hex40)
            || !self
                .signers
                .iter()
                .all(|f| keys.iter().any(|k| &k.fingerprint == f))
        {
            return Err("update.signers: 40 hex fingerprints, each with its key in pgp_keys");
        }
        Ok(())
    }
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
    /// automatic update (ROOT keys, package signer pins); absent = off
    pub update: UpdateCfg,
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
            update: UpdateCfg::default(),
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

/// The only keys of the root-owned `/etc/ob-companion/config.json` a PRODUCTION build honours: none of them can change which
/// server the app talks to, which keys it trusts or which certificates it accepts.
pub const ETC_PROD_FIELDS: [&str; 6] = [
    "lang",
    "request_timeout_s",
    "backoff_base_ms",
    "backoff_cap_ms",
    "proxy",
    "proxy_bypass",
];

impl Config {
    /// The compiled-in bootstrap (`builtin` JSON) with the conffile text on top: a production build takes only
    /// [`ETC_PROD_FIELDS`] from `etc` (an unreadable or invalid `etc` is ignored: the built-in settings stay); a LAN / dev
    /// build overlays every key (an invalid `etc` is an error, as before).
    pub fn layered(builtin: &str, etc: Option<&str>, prod: bool) -> Result<Config> {
        let mut base: serde_json::Value = serde_json::from_str(builtin)
            .map_err(|e| Error::Config(format!("bad built-in config: {e}")))?;
        let parsed = etc.map(serde_json::from_str::<serde_json::Value>);
        if let (Some(Ok(serde_json::Value::Object(over))), Some(m)) =
            (&parsed, base.as_object_mut())
        {
            for (k, v) in over {
                if !prod || ETC_PROD_FIELDS.contains(&k.as_str()) {
                    m.insert(k.clone(), v.clone());
                }
            }
        } else if !prod && parsed.is_some() {
            return Err(Error::Config("bad config json".into()));
        }
        let candidate = Config::from_json(&base.to_string(), prod);
        match (candidate, prod) {
            (Ok(c), _) => Ok(c),
            // a bad non-security setting in the conffile must not take the app down: fall back to the built-in settings
            (Err(_), true) => Config::from_json(builtin, true),
            (Err(e), false) => Err(e),
        }
    }

    /// [`Config::layered`] with the conffile read from `path` (missing file = built-in settings only).
    pub fn load_layered(path: &std::path::Path, builtin: &str, prod: bool) -> Result<Config> {
        let etc = std::fs::read_to_string(path).ok();
        Config::layered(builtin, etc.as_deref(), prod)
    }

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
        if let Err(m) = self.update.check() {
            return bad(m);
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

    /// Audit L1: a production build ignores base_url / pins / keys / alt_bases / test knobs written to the editable conffile.
    #[test]
    fn production_takes_only_safe_settings_from_the_conffile() {
        let builtin = r#"{"base_url":"https://gw.openbudget.uz","tls_pins":["sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"],
            "server_keys":[{"kid":"k1","public_raw":"j7i0PPl1lkQON134-L6Bv9LUre6VSzFkRWgwpErUNnw"}],"channel":"stable"}"#;
        let etc = r#"{"base_url":"https://evil.example","tls_pins":[],"server_keys":[],"release_keys":[],"alt_bases":[{"base_url":"https://evil2.example","tls_pins":["sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]}],
            "channel":"beta","allow_http":true,"caller_check":"off","reg_refusal_min_ms":1,"lang":"ru","request_timeout_s":30,"backoff_base_ms":2000,"proxy":"proxy.corp:3128"}"#;
        let c = Config::layered(builtin, Some(etc), true).unwrap();
        assert_eq!(c.base_url, "https://gw.openbudget.uz");
        assert_eq!(c.tls_pins.len(), 2);
        assert_eq!(c.server_keys.len(), 1);
        assert!(c.release_keys.is_empty() && c.alt_bases.is_empty());
        assert_eq!(c.channel, "stable");
        assert!(!c.allow_http && c.caller_check.is_none() && c.reg_refusal_min_ms.is_none());
        // the safe settings do apply
        assert_eq!(c.lang.as_deref(), Some("ru"));
        assert_eq!(c.request_timeout_s, 30);
        assert_eq!(c.backoff_base_ms, 2000);
        assert_eq!(c.proxy_cfg().spec.unwrap().port, 3128);
        // no / broken conffile: built-in settings
        assert_eq!(
            Config::layered(builtin, None, true).unwrap().base_url,
            "https://gw.openbudget.uz"
        );
        assert_eq!(
            Config::layered(builtin, Some("not json"), true)
                .unwrap()
                .base_url,
            "https://gw.openbudget.uz"
        );
        // an invalid safe setting falls back to the built-in settings instead of taking the app down
        let bad = r#"{"proxy":"user:pw@proxy:3128"}"#;
        assert_eq!(
            Config::layered(builtin, Some(bad), true).unwrap().proxy,
            None
        );
        // a LAN / dev build overlays everything
        let lan = r#"{"base_url":"http://172.28.83.82:8090","allow_http":true}"#;
        let l = Config::layered(builtin, Some(lan), false).unwrap();
        assert!(l.is_http() && l.base_url == "http://172.28.83.82:8090");
        assert!(Config::layered(builtin, Some("not json"), false).is_err());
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

    /// 1.0.10: the update block is validated; a production conffile can never change it.
    #[test]
    fn update_block_validation_and_conffile_cannot_touch_it() {
        let root = crate::crypto::b64(&[7u8; 32]);
        let good = |signers: &str| {
            format!(
                r#"{{"base_url":"http://127.0.0.1:9","allow_http":true,"update":{{"enabled":true,"roots":[{{"kid":"MKdev-root-2026","pub":"{root}"}}],"signers":[{signers}],"pgp_keys":[]}}}}"#
            )
        };
        // enabled without a key / signer is refused
        assert!(Config::from_json(&good(""), false).is_err());
        assert!(Config::from_json(&good(r#""zz""#), false).is_err());
        // roots must be <env>-root-<year>
        let bad_kid = good("").replace("MKdev-root-2026", "MKdev-srv-2026");
        assert!(Config::from_json(&bad_kid, false).is_err());
        // off by default
        let c = Config::from_json(
            r#"{"base_url":"http://127.0.0.1:9","allow_http":true}"#,
            false,
        )
        .unwrap();
        assert!(!c.update.enabled && c.update.root_keys().is_empty());
        // a PRODUCTION build ignores `update` in the conffile (only ETC_PROD_FIELDS are taken)
        let builtin = r#"{"base_url":"https://demo.example.org","tls_pins":["sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"],"server_keys":[{"kid":"k","public_raw":"j7i0PPl1lkQON134-L6Bv9LUre6VSzFkRWgwpErUNnw"}],"release_keys":[{"kid":"r","public_raw":"avzHdu72GEpPboU6Y83CnnI9ah5P6_M9IkJMLkJQOeY"}]}"#;
        let etc = good(r#""9d10d1a561dd38d86c5b777ebfabe8ad4c73dc68""#);
        let c = Config::layered(builtin, Some(&etc), true).unwrap();
        assert!(
            !c.update.enabled,
            "the conffile must not switch the update (or its keys) on in a production build"
        );
    }
}
