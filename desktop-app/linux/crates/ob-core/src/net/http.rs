//! REST client (spec PROTOCOL.md 2.3, 4; CRYPTO.md 8.3, 9). Blocking `ureq` inside `spawn_blocking`.
//! * every request: `X-DK-Proto: 1`, `X-DK-App: linux/<arch>/<version>`
//! * signed requests (`device` auth): `X-DK-Device`, `X-DK-Ts`, `X-DK-Nonce`, `X-DK-Sig` = RS256_DSK(M("ob.dk.req.v1", doc))
//! * success = `{"data": ...}`, error = `{"error": {code, message, retry_after?, details?}}`
//! * `X-DK-Server-Time` keeps the clock offset; all `ts` are `local_now + offset`
use crate::config::Config;
use crate::proto::{nonce16, req_doc, sign_doc, DskSigner, API, L_REQ, PROTO};
use crate::{cj, Error, Result};
use serde_json::{json, Value};
use std::io::Read;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

const MAX_RESPONSE: u64 = 1024 * 1024;

pub fn local_now_ms() -> i64 {
    crate::replay::now_ms() as i64
}

#[derive(Clone)]
pub struct ServerApi {
    inner: Arc<Inner>,
}

struct Inner {
    base: RwLock<String>,
    http: bool,
    agent: RwLock<ureq::Agent>,
    proxy: super::proxy::ProxyCfg,
    timeout: Duration,
    app: String,
    device: RwLock<Option<String>>,
    signer: RwLock<Option<Arc<dyn DskSigner>>>,
    offset_ms: AtomicI64,
}

fn agent(
    pins: &[String],
    timeout: Duration,
    plain_http: bool,
    proxy: Option<&super::proxy::ProxySpec>,
) -> Result<ureq::Agent> {
    let mut b = ureq::AgentBuilder::new()
        .timeout(timeout)
        .redirects(0)
        .user_agent(&format!("ob-companion/{}", crate::APP_VERSION));
    if let Some(p) = proxy {
        // CONNECT only, never a credential (no user:pw in the proxy URL, no Proxy-Authorization)
        b = b.proxy(ureq::Proxy::new(p.authority()).map_err(|_| Error::Config("proxy".into()))?);
    }
    if !plain_http {
        b = b.tls_config(super::tls::client_config(pins)?);
    }
    Ok(b.build())
}

/// ureq transport error -> cause code (`dns`, `timeout`, `refused`, `unreachable`, `connect`, `pin_mismatch`, `tls_untrusted`,
/// `tls`, `proxy_auth`, `proxy_connect`, `network`): what the tray's `DK-NET-*` code is derived from. No secrets.
pub fn transport_code(t: &ureq::Transport) -> String {
    use super::proxy::{classify_io, classify_tls};
    use ureq::ErrorKind::*;
    let msg = t.to_string();
    let m = msg.to_ascii_lowercase();
    match t.kind() {
        Dns => "dns".into(),
        ProxyUnauthorized => "proxy_auth".into(),
        ProxyConnect if m.contains("407") => "proxy_auth".into(),
        ProxyConnect => "proxy_connect".into(),
        ConnectionFailed | Io => {
            if m.contains("tls")
                || m.contains("certificate")
                || m.contains("handshake")
                || m.contains("peer")
            {
                classify_tls(&m).into()
            } else if m.contains("timed out") || m.contains("timeout") {
                "timeout".into()
            } else if m.contains("refused")
                || m.contains("unreachable")
                || m.contains("lookup")
                || m.contains("name or service")
            {
                classify_io(&std::io::Error::other(msg)).into()
            } else if t.kind() == ConnectionFailed {
                "connect".into()
            } else {
                "network".into()
            }
        }
        _ => "network".into(),
    }
}

impl ServerApi {
    pub fn new(cfg: &Config, arch: &str) -> Result<Self> {
        let timeout = Duration::from_secs(cfg.request_timeout_s.max(1));
        let proxy = cfg.proxy_cfg();
        let host = crate::config::host_of(&cfg.base_url).unwrap_or_default();
        let a = agent(&cfg.tls_pins, timeout, cfg.is_http(), proxy.for_host(host))?;
        Ok(ServerApi {
            inner: Arc::new(Inner {
                base: RwLock::new(cfg.base_url.clone()),
                http: cfg.http_allowed(),
                agent: RwLock::new(a),
                proxy,
                timeout,
                app: format!("linux/{arch}/{}", crate::APP_VERSION),
                device: RwLock::new(None),
                signer: RwLock::new(None),
                offset_ms: AtomicI64::new(0),
            }),
        })
    }

    /// Replace the TLS pin set (build pins + pins a verified config ADDED; the caller never drops build pins).
    /// Point the client at a (verified) base URL with its pins (PROTOCOL.md 2.4). An http base only in LAN builds.
    pub fn set_base(&self, base: &str, pins: &[String]) -> Result<()> {
        let plain = base.starts_with("http://");
        if plain && !self.inner.http {
            return Err(Error::Config("http base refused".into()));
        }
        let host = crate::config::host_of(base).unwrap_or_default();
        let a = agent(
            pins,
            self.inner.timeout,
            plain,
            self.inner.proxy.for_host(host),
        )?;
        if let Ok(mut g) = self.inner.agent.write() {
            *g = a;
        }
        if let Ok(mut g) = self.inner.base.write() {
            *g = base.to_string();
        }
        Ok(())
    }

    pub fn base(&self) -> String {
        self.inner
            .base
            .read()
            .map(|b| b.clone())
            .unwrap_or_default()
    }

    pub fn set_identity(&self, device_id: Option<String>, signer: Option<Arc<dyn DskSigner>>) {
        if let Ok(mut g) = self.inner.device.write() {
            *g = device_id;
        }
        if let Ok(mut g) = self.inner.signer.write() {
            *g = signer;
        }
    }

    pub fn offset_ms(&self) -> i64 {
        self.inner.offset_ms.load(Ordering::Relaxed)
    }

    pub fn set_offset_ms(&self, o: i64) {
        self.inner.offset_ms.store(o, Ordering::Relaxed);
    }

    /// Server-adjusted time (ms).
    pub fn now_ms(&self) -> u64 {
        (local_now_ms() + self.offset_ms()).max(0) as u64
    }

    /// The four `X-DK-*` request headers of a DSK-signed request (CRYPTO 8.1): device, timestamp, nonce, signature.
    fn signed_headers(
        &self,
        method: &str,
        path_q: &str,
        body: &[u8],
    ) -> Result<Vec<(&'static str, String)>> {
        let device = self
            .inner
            .device
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| Error::Protocol("not registered".into()))?;
        let signer = self
            .inner
            .signer
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| Error::Protocol("no signing key".into()))?;
        let ts = self.now_ms();
        let n = nonce16();
        let doc = sign_doc(
            signer.as_ref(),
            L_REQ,
            req_doc(&device, method, path_q, ts, &n, body),
        )?;
        let sig = doc["sig"].as_str().unwrap_or_default().to_string();
        Ok(vec![
            ("X-DK-Device", device),
            ("X-DK-Ts", ts.to_string()),
            ("X-DK-Nonce", n),
            ("X-DK-Sig", sig),
        ])
    }

    /// Streams a signed `GET` (the update file, PROTOCOL 4.5) into `dest` (created new, 0600): at most `max_bytes`, nothing
    /// is followed (no redirects). Returns `(sha256 hex, size)`; a server refusal is `Error::Server` (`update_token_gone`).
    pub async fn download_file(
        &self,
        path_q: String,
        dest: std::path::PathBuf,
        max_bytes: u64,
    ) -> Result<(String, u64)> {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.download_blocking(&path_q, &dest, max_bytes))
            .await
            .map_err(|e| Error::Net(format!("join: {e}")))?
    }

    fn download_blocking(
        &self,
        path_q: &str,
        dest: &std::path::Path,
        max_bytes: u64,
    ) -> Result<(String, u64)> {
        let base = self
            .inner
            .base
            .read()
            .map(|b| b.clone())
            .unwrap_or_default();
        let agent = self
            .inner
            .agent
            .read()
            .map_err(|_| Error::Net("lock".into()))?
            .clone();
        let mut req = agent
            .get(&format!("{base}{path_q}"))
            .set("X-DK-Proto", &PROTO.to_string())
            .set("X-DK-App", &self.inner.app);
        for (k, v) in self.signed_headers("GET", path_q, &[])? {
            req = req.set(k, &v);
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(407, _)) => return Err(Error::Net("proxy_auth".into())),
            Err(ureq::Error::Status(code, r)) => {
                let mut s = String::new();
                let _ = r.into_reader().take(MAX_RESPONSE).read_to_string(&mut s);
                let e: Value = serde_json::from_str(&s).unwrap_or(Value::Null);
                return Err(Error::Server {
                    status: code,
                    code: e["error"]["code"]
                        .as_str()
                        .map(String::from)
                        .unwrap_or_else(|| format!("http_{code}")),
                    message: String::new(),
                    retry_after_ms: None,
                    details: None,
                });
            }
            Err(ureq::Error::Transport(t)) => return Err(Error::Net(transport_code(&t))),
        };
        if resp
            .header("Content-Length")
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|n| n > max_bytes)
        {
            return Err(Error::Protocol("too_large".into()));
        }
        use std::os::unix::fs::OpenOptionsExt;
        // create_new = O_EXCL: an existing file or symlink at `dest` is refused, never followed
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dest)
            .map_err(|e| Error::Io(e.to_string()))?;
        let mut rd = resp.into_reader().take(max_bytes + 1);
        let mut h = ring::digest::Context::new(&ring::digest::SHA256);
        let (mut buf, mut total) = (vec![0u8; 64 * 1024], 0u64);
        loop {
            let n = rd
                .read(&mut buf)
                .map_err(|_| Error::Net("network".into()))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > max_bytes {
                return Err(Error::Protocol("too_large".into()));
            }
            h.update(&buf[..n]);
            std::io::Write::write_all(&mut f, &buf[..n]).map_err(|e| Error::Io(e.to_string()))?;
        }
        Ok((hex::encode(h.finish().as_ref()), total))
    }

    /// `POST update/check` (DSK signed): the offline-signed manifest + the device's rollout + a one-time download URL.
    pub async fn update_check(&self, body: Value) -> Result<Value> {
        self.call("POST", format!("{API}/update/check"), Some(body), true)
            .await
    }
    /// `POST update/report {version, result, code}` (DSK signed).
    pub async fn update_report(&self, body: Value) -> Result<Value> {
        self.call("POST", format!("{API}/update/report"), Some(body), true)
            .await
    }
    /// `GET /api/desktop/v2/krl` (CRYPTO-v2 3.3): the ROOT-signed revocation list; unsigned request.
    pub async fn krl(&self) -> Result<Value> {
        self.call("GET", "/api/desktop/v2/krl".into(), None, false)
            .await
    }

    fn call_blocking(
        &self,
        method: &str,
        path_q: &str,
        body: Option<Vec<u8>>,
        signed: bool,
    ) -> Result<Value> {
        let base = self
            .inner
            .base
            .read()
            .map(|b| b.clone())
            .unwrap_or_default();
        let url = format!("{base}{path_q}");
        let agent = self
            .inner
            .agent
            .read()
            .map_err(|_| Error::Net("lock".into()))?
            .clone();
        let mut req = agent
            .request(method, &url)
            .set("X-DK-Proto", &PROTO.to_string())
            .set("X-DK-App", &self.inner.app)
            .set("Accept", "application/json");
        if signed {
            for (k, v) in self.signed_headers(method, path_q, body.as_deref().unwrap_or(&[]))? {
                req = req.set(k, &v);
            }
        }
        let t_send = local_now_ms();
        let res = match body {
            Some(b) => req
                .set("Content-Type", "application/json; charset=utf-8")
                .send_bytes(&b),
            None => req.call(),
        };
        let t_recv = local_now_ms();
        let note_time = |r: &ureq::Response| {
            if let Some(st) = r
                .header("X-DK-Server-Time")
                .and_then(|v| v.parse::<i64>().ok())
            {
                self.set_offset_ms(crate::proto::clock_offset(st, t_send, t_recv));
            }
        };
        match res {
            Ok(resp) => {
                note_time(&resp);
                let mut s = String::new();
                resp.into_reader()
                    .take(MAX_RESPONSE)
                    .read_to_string(&mut s)
                    .map_err(|_| Error::Net("network".into()))?;
                let v: Value = serde_json::from_str(&s)
                    .map_err(|_| Error::Protocol("bad response json".into()))?;
                v.get("data")
                    .cloned()
                    .ok_or_else(|| Error::Protocol("response without data".into()))
            }
            // 407 can only come from a proxy (our server never sends it): no credential is ever offered, so it is final
            Err(ureq::Error::Status(407, _)) => Err(Error::Net("proxy_auth".into())),
            Err(ureq::Error::Status(code, resp)) => {
                note_time(&resp);
                let header_retry = resp
                    .header("Retry-After")
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|s| s * 1000);
                let mut s = String::new();
                let _ = resp.into_reader().take(MAX_RESPONSE).read_to_string(&mut s);
                let e: Value = serde_json::from_str(&s).unwrap_or(Value::Null);
                let code_s = e["error"]["code"]
                    .as_str()
                    .map(String::from)
                    .unwrap_or_else(|| format!("http_{code}"));
                if let Some(st) = e["error"]["details"]["server_time"].as_i64() {
                    self.set_offset_ms(crate::proto::clock_offset(st, t_send, t_recv));
                }
                Err(Error::Server {
                    status: code,
                    code: code_s,
                    message: e["error"]["message"]
                        .as_str()
                        .unwrap_or("")
                        .chars()
                        .take(200)
                        .collect(),
                    // body `error.retry_after` > 0 first, then the header (PROTOCOL 2.7.1: 0 = not given)
                    retry_after_ms: e["error"]["retry_after"]
                        .as_u64()
                        .filter(|s| *s > 0)
                        .map(|s| s * 1000)
                        .or(header_retry),
                    details: e["error"].get("details").cloned(),
                })
            }
            Err(ureq::Error::Transport(t)) => Err(Error::Net(transport_code(&t))),
        }
    }

    async fn call(
        &self,
        method: &'static str,
        path_q: String,
        body: Option<Value>,
        signed: bool,
    ) -> Result<Value> {
        let bytes = match body {
            Some(v) => Some(cj::canon(&v)?.into_bytes()),
            None => None,
        };
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.call_blocking(method, &path_q, bytes, signed))
            .await
            .map_err(|e| Error::Net(format!("join: {e}")))?
    }

    /// `GET /time` and set the offset from it.
    pub async fn sync_time(&self) -> Result<u64> {
        let t0 = local_now_ms();
        let v = self.call("GET", format!("{API}/time"), None, false).await?;
        let t1 = local_now_ms();
        let st = v["server_time"]
            .as_i64()
            .ok_or_else(|| Error::Protocol("server_time".into()))?;
        self.set_offset_ms(crate::proto::clock_offset(st, t0, t1));
        Ok(st as u64)
    }

    /// Signed release manifest (`?platform=&arch=&channel=&distro=&v=`, PROTOCOL 4.3); the server's panel decides
    /// (min_version, blocked versions, force) per OS/arch/distro/channel. Values are reduced to `[A-Za-z0-9._-]`.
    pub async fn version(&self, arch: &str, channel: &str, distro: &str) -> Result<Value> {
        let clean = |s: &str| {
            s.chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                .take(32)
                .collect::<String>()
        };
        let d = clean(distro);
        let dq = if d.is_empty() {
            String::new()
        } else {
            format!("&distro={d}")
        };
        self.call(
            "GET",
            format!(
                "{API}/version?platform=linux&arch={}&channel={}{}&v={}",
                clean(arch),
                clean(channel),
                dq,
                crate::APP_VERSION
            ),
            None,
            false,
        )
        .await
    }
    pub async fn register_begin(&self, body: Value) -> Result<Value> {
        self.call("POST", format!("{API}/register/begin"), Some(body), false)
            .await
    }
    pub async fn register_finish(&self, body: Value) -> Result<Value> {
        self.call("POST", format!("{API}/register/finish"), Some(body), false)
            .await
    }
    pub async fn config(&self) -> Result<Value> {
        self.call("GET", format!("{API}/config"), None, true).await
    }
    pub async fn inventory(&self, seq: u64, inventory: Value, fp: Value) -> Result<Value> {
        self.call(
            "POST",
            format!("{API}/inventory"),
            Some(json!({"seq": seq, "inventory": inventory, "fp": fp})),
            true,
        )
        .await
    }
    /// `intent_url` comes from a verified offer and is server-relative (`/api/desktop/v1/vote/intent/<token>`).
    pub async fn intent(&self, intent_url: &str, body: Value) -> Result<Value> {
        if !intent_url.starts_with("/api/desktop/v1/vote/intent/") {
            return Err(Error::Protocol("bad intent url".into()));
        }
        self.call("POST", intent_url.to_string(), Some(body), true)
            .await
    }
    pub async fn revoke(&self, reason: &str) -> Result<Value> {
        self.call(
            "POST",
            format!("{API}/revoke"),
            Some(json!({"scope": "all_accounts", "reason": reason})),
            true,
        )
        .await
    }
}
