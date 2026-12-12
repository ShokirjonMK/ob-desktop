//! The persistent channel (spec PROTOCOL.md 5, schemas/ws-frames.json): `challenge` -> signed `hello` -> `ready`, then a signed
//! heartbeat chain (`n` = previous `n_next`) and server pushes. One call = one connection; the supervisor reconnects with
//! backoff. Presence lives exactly as long as this connection: no heartbeat ack within 2 x hb_s = the app closes and goes offline.
//! Heartbeats are jittered (TAMPER.md 6.1): each interval is `hb_s * U`, `U` uniform in [0.80, 1.00]; every `hb` carries
//! the handler's `tamper` report inside the signed document.
use crate::config::Config;
use crate::proto::{hb_doc, hello_doc, sign_doc, DskSigner, L_HB, L_HELLO, WS_SUBPROTOCOL};
use crate::{cj, Error, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

pub const MAX_FRAME: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct Ready {
    pub conn_id: String,
    pub hb_s: u64,
    pub presence_ttl_s: u64,
    /// the challenge `n` of this connection (revoke documents must carry it)
    pub conn_n: String,
}

/// Why a session ended. `code` is the WebSocket close code when the server closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    Shutdown,
    Lost(String),
    Closed {
        code: u16,
        reason: String,
    },
    /// server sent `bye`
    Bye {
        retry_after_s: u64,
    },
    /// the WS upgrade was refused by the server with a 4xx (a server answer, NOT a network failure): its code (`X-DK-Error`
    /// header or body; `rate_limited` for a bare 429) and `Retry-After` (0 = none), Windows 1.0.16
    Refused {
        code: String,
        retry_after_ms: u64,
    },
    /// the WS upgrade got a 5xx (`ws_unavailable`, DK-SRV-2). A Cloudflare 520..530 edge answer and a 502/504 without
    /// `Retry-After` (S9: the proxy in front has no backend) count as transport failures for the base ring (PROTOCOL 2.4
    /// band 6, `base::transport_failure`); 500/503 and a 502/504 with `Retry-After` are our server restarting. The wait
    /// stays the ordinary backoff (2.7.4).
    Unavailable {
        status: u16,
        /// `Retry-After` header in ms (0 = none)
        retry_after_ms: u64,
    },
    /// verified revoke document (reason)
    Revoked(String),
    UpdateRequired(String),
    /// the handler asked to stop (e.g. a config turned the kill switch on)
    Requested(String),
}

/// What the daemon does with server frames. Frames are already parsed strictly (OB-CJ1 parser: duplicate keys refused).
#[async_trait::async_trait]
pub trait Handler: Send + Sync {
    async fn on_ready(&self, ready: &Ready);
    /// `vote_offer`; the handler verifies the Ed25519 offer and shows it (asynchronously, it must not block the channel).
    async fn on_offer(&self, offer: &Value);
    async fn on_offer_cancel(&self, offer_id: &str, reason: &str);
    /// `config` frame: verify + apply. Return Some(reason) to end the session (kill switch).
    async fn on_config(&self, config: &Value) -> Option<String>;
    /// `revoke`: verify against the connection challenge. Some(reason) = verified, the session ends.
    async fn on_revoke(&self, revoke: &Value, conn_n: &str) -> Option<String>;
    async fn on_inventory_request(&self, reason: &str);
    /// Current heartbeat inputs: (state, fp_all). state = idle | offer_shown | updating | locked
    fn hb_state(&self) -> (String, String);
    /// Sign every Nth heartbeat (config `desktop.hb.sign_every`, default 1 = all).
    fn sign_every(&self) -> u64 {
        1
    }
    /// `tamper` object for the next heartbeat (TAMPER.md 2); None = not sent (the server applies `report_missing`).
    fn hb_tamper(&self) -> Option<Value> {
        None
    }
    /// `hb_ack.vote_block` of every acknowledged heartbeat (None = not blocked), TAMPER.md 5.
    async fn on_vote_block(&self, _vote_block: Option<&Value>) {}
    /// Sender for app frames of the live session (Some after `ready`, None when it ends).
    fn set_outbox(&self, _tx: Option<mpsc::Sender<Value>>) {}
    /// `link_claim_ack` (PROTOCOL 4.4).
    async fn on_link_claim_ack(&self, _ack: &Value) {}
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type BoxIo = Box<dyn Io>;
type Ws = tokio_tungstenite::WebSocketStream<BoxIo>;

struct Target {
    tls: bool,
    host: String,
    port: u16,
}

fn parse_target(url: &str) -> Result<Target> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err(Error::Config("bad ws url".into()));
    };
    let auth = rest.split('/').next().unwrap_or("");
    let (host, port) = match auth.rsplit_once(':') {
        Some((h, p)) if !auth.ends_with(']') => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| Error::Config("bad ws port".into()))?,
        ),
        _ => (auth.to_string(), if tls { 443 } else { 80 }),
    };
    Ok(Target {
        tls,
        host: host.trim_matches(['[', ']']).to_string(),
        port,
    })
}

async fn connect(cfg: &Config, pins: &[String], arch: &str) -> Result<Ws> {
    let url = cfg.ws_url();
    let t = parse_target(&url)?;
    if !t.tls && !cfg.is_http() {
        return Err(Error::Config(
            "plain ws only in a LAN build with an http base".into(),
        ));
    }
    // the proxy (root-owned config only) is transport only: pins and signatures are unchanged through it
    let proxy = cfg.proxy_cfg();
    let tcp = super::proxy::dial(&t.host, t.port, proxy.for_host(&t.host)).await?;
    let io: BoxIo = if t.tls {
        let tls = super::tls::client_config(pins)?;
        let name = rustls::pki_types::ServerName::try_from(t.host.clone())
            .map_err(|_| Error::Net("tls_untrusted".into()))?;
        Box::new(
            tokio_rustls::TlsConnector::from(tls)
                .connect(name, tcp)
                .await
                .map_err(|e| Error::Net(super::proxy::classify_tls(&e.to_string()).into()))?,
        )
    } else {
        Box::new(tcp)
    };
    let mut req = url
        .as_str()
        .into_client_request()
        .map_err(|_| Error::Net("blocked".into()))?;
    let h = req.headers_mut();
    h.insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(WS_SUBPROTOCOL),
    );
    h.insert("X-DK-Proto", HeaderValue::from_static("1"));
    if let Ok(v) = HeaderValue::from_str(&format!("linux/{arch}/{}", crate::APP_VERSION)) {
        h.insert("X-DK-App", v);
    }
    let wscfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    let (ws, resp) = tokio::time::timeout(
        Duration::from_secs(10),
        tokio_tungstenite::client_async_with_config(req, io, Some(wscfg)),
    )
    .await
    .map_err(|_| Error::Net("timeout".into()))?
    .map_err(refusal)?;
    if resp
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|v| v.to_str().ok())
        != Some(WS_SUBPROTOCOL)
    {
        // upgrade answered, but not by our server (a proxy / middlebox page): the persistent channel is blocked
        return Err(Error::Net("blocked".into()));
    }
    Ok(ws)
}

/// Upgrade refused with an HTTP status: keep the server error code from the body (`{"error":{"code":..}}`) so that
/// `proto_unsupported` / `app_outdated` / `app_version_blocked` end in OUTDATED instead of a reconnect loop (audit O-6).
fn refusal(e: tokio_tungstenite::tungstenite::Error) -> Error {
    if let tokio_tungstenite::tungstenite::Error::Http(resp) = &e {
        let status = resp.status().as_u16();
        // the server may send the code ONLY in `X-DK-Error` (empty body) and the wait in `Retry-After`
        let mut code = header_code(resp.headers())
            .or_else(|| resp.body().as_deref().and_then(error_code_from_body))
            .unwrap_or_default();
        let retry_after_ms = header_retry_after_s(resp.headers()).map(|s| s * 1000);
        // 5xx on the upgrade (502/503/504: the server is restarting) is "server busy" (DK-SRV-2), NOT a blocked channel
        // (DK-NET-5, "check your proxy / firewall"). P-19, Windows 1.0.2-1.0.3.
        if status >= 500 && !is_update_code(&code) {
            code = "ws_unavailable".into();
        }
        return Error::Server {
            status,
            code,
            message: "ws upgrade refused".into(),
            retry_after_ms,
            details: None,
        };
    }
    use tokio_tungstenite::tungstenite::Error as T;
    match &e {
        T::Io(io) => Error::Net(super::proxy::classify_io(io).into()),
        T::Tls(_) => Error::Net("tls".into()),
        // anything else on the handshake (protocol violation, 3xx/other statuses without a body) = the upgrade is blocked
        _ => Error::Net("blocked".into()),
    }
}

/// How a failed upgrade ends the session (V27 `ws_upgrade_reject`).
pub fn connect_end(e: Error) -> End {
    match e {
        Error::Server { code, .. } if is_update_code(&code) => End::UpdateRequired(code),
        // 4xx = the server answered: its code + Retry-After decide (not a network failure, no base fallback count)
        Error::Server {
            status,
            code,
            retry_after_ms,
            ..
        } if (400..500).contains(&status) && (!code.is_empty() || status == 429) => End::Refused {
            code: if code.is_empty() {
                "rate_limited".into()
            } else {
                code
            },
            retry_after_ms: retry_after_ms.unwrap_or(0),
        },
        Error::Server {
            status,
            code,
            retry_after_ms,
            ..
        } if status >= 500 && code == "ws_unavailable" => End::Unavailable {
            status,
            retry_after_ms: retry_after_ms.unwrap_or(0),
        },
        // the cause is kept as a code (`ws_dns`, ...) for the tray's DK code; no connection was made
        e => End::Lost(connect_error_code(&e)),
    }
}

/// `last_error` code of a failed WS connect: `ws_<cause>` (`ws_dns`, `ws_timeout`, `ws_refused`, `ws_pin_mismatch`,
/// `ws_proxy_auth`, `ws_blocked`, `ws_unavailable`, ...). Server codes (4xx bodies) stay as they are.
pub fn connect_error_code(e: &Error) -> String {
    match e {
        Error::Net(c) => super::proxy::ws_code(c),
        Error::Server { code, status, .. } if *status >= 500 && code == "ws_unavailable" => {
            code.clone()
        }
        Error::Server { code, .. } if !code.is_empty() => code.clone(),
        Error::Server { .. } => "ws_blocked".into(),
        Error::Config(_) => "ws_blocked".into(),
        _ => "ws_blocked".into(),
    }
}

/// `X-DK-Error` value: a code token only (`[a-z0-9_]{1,64}`), anything else is ignored.
pub fn header_code(h: &tokio_tungstenite::tungstenite::http::HeaderMap) -> Option<String> {
    let v = h.get("X-DK-Error")?.to_str().ok()?.trim();
    (!v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'))
    .then(|| v.to_string())
}

/// `Retry-After` in seconds (digits only, at most one day).
pub fn header_retry_after_s(h: &tokio_tungstenite::tungstenite::http::HeaderMap) -> Option<u64> {
    let v = h.get("Retry-After")?.to_str().ok()?.trim();
    if v.is_empty() || v.len() > 12 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse::<u64>().ok().map(|s| s.min(86_400))
}

/// `error.code` of an HTTP error body (pure, tested).
pub fn error_code_from_body(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    v.get("error")?.get("code")?.as_str().map(str::to_string)
}

/// Server codes after which the app is OUTDATED and does not retry by itself (only a reconnect / new version re-checks).
pub fn is_update_code(code: &str) -> bool {
    matches!(
        code,
        "proto_unsupported" | "app_outdated" | "app_version_blocked"
    )
}

enum In {
    Frame(Value),
    Closed(u16, String),
}

async fn recv(ws: &mut Ws, timeout: Duration) -> Result<In> {
    loop {
        match tokio::time::timeout(timeout, ws.next()).await {
            Err(_) => return Err(Error::Net("timeout".into())),
            Ok(None) => return Err(Error::Net("closed".into())),
            Ok(Some(Err(e))) => return Err(Error::Net(e.to_string())),
            Ok(Some(Ok(Message::Text(t)))) => {
                let v = cj::parse_strict(t.as_str())
                    .map_err(|e| Error::Protocol(format!("frame: {e}")))?;
                if !v.is_object() || v.get("t").and_then(Value::as_str).is_none() {
                    return Err(Error::Protocol("frame without t".into()));
                }
                return Ok(In::Frame(v));
            }
            Ok(Some(Ok(Message::Close(c)))) => {
                return Ok(match c {
                    Some(f) => In::Closed(u16::from(f.code), f.reason.to_string()),
                    None => In::Closed(1005, String::new()),
                })
            }
            Ok(Some(Ok(_))) => continue, // ping/pong handled by tungstenite; binary ignored
        }
    }
}

async fn send(ws: &mut Ws, v: &Value) -> Result<()> {
    ws.send(Message::text(cj::canon(v)?))
        .await
        .map_err(|e| Error::Net(e.to_string()))
}

async fn sign_async(signer: &Arc<dyn DskSigner>, label: &'static str, doc: Value) -> Result<Value> {
    let s = signer.clone();
    tokio::task::spawn_blocking(move || sign_doc(s.as_ref(), label, doc))
        .await
        .map_err(|e| Error::Platform(format!("join: {e}")))?
}

fn t(v: &Value) -> &str {
    v.get("t").and_then(Value::as_str).unwrap_or("")
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// Run one channel session. `now` = server-adjusted clock (ms); `on_server_time` lets the caller keep the offset fresh.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    cfg: &Config,
    pins: &[String],
    arch: &str,
    device_id: &str,
    app: Value,
    cfg_seq: u64,
    local_port: Option<u16>,
    signer: Arc<dyn DskSigner>,
    handler: Arc<dyn Handler>,
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
    on_server_time: Arc<dyn Fn(u64, u64, u64) + Send + Sync>,
    mut shutdown: watch::Receiver<bool>,
) -> End {
    let t_send = crate::replay::now_ms();
    let mut ws = match connect(cfg, pins, arch).await {
        Ok(w) => w,
        Err(e) => return connect_end(e),
    };
    // ---- authentication
    let hs: std::result::Result<(Ready, String), End> = async {
        let ch = match recv(&mut ws, Duration::from_secs(10)).await {
            Ok(In::Frame(f)) if t(&f) == "challenge" => f,
            Ok(In::Closed(code, reason)) => return Err(End::Closed { code, reason }),
            Ok(In::Frame(f)) if t(&f) == "error" => {
                return Err(End::Closed {
                    code: 0,
                    reason: s(&f, "code").to_string(),
                })
            }
            Ok(_) => return Err(End::Lost("expected challenge".into())),
            Err(e) => return Err(End::Lost(e.to_string())),
        };
        if ch.get("proto").and_then(Value::as_u64) != Some(1) {
            return Err(End::Lost("proto".into()));
        }
        let n = s(&ch, "n").to_string();
        if let Some(st) = ch.get("server_time").and_then(Value::as_u64) {
            on_server_time(st, t_send, crate::replay::now_ms());
        }
        let hello = sign_async(
            &signer,
            L_HELLO,
            hello_doc(device_id, &app, cfg_seq, &n, now(), local_port),
        )
        .await
        .map_err(|e| End::Lost(e.to_string()))?;
        send(&mut ws, &hello)
            .await
            .map_err(|e| End::Lost(e.to_string()))?;
        match recv(&mut ws, Duration::from_secs(10)).await {
            Ok(In::Frame(f)) if t(&f) == "ready" => {
                let r = Ready {
                    conn_id: s(&f, "conn_id").to_string(),
                    hb_s: f
                        .get("hb_s")
                        .and_then(Value::as_u64)
                        .unwrap_or(15)
                        .clamp(5, 120),
                    presence_ttl_s: f
                        .get("presence_ttl_s")
                        .and_then(Value::as_u64)
                        .unwrap_or(35),
                    conn_n: n.clone(),
                };
                Ok((r, s(&f, "n_next").to_string()))
            }
            Ok(In::Closed(code, reason)) => Err(End::Closed { code, reason }),
            Ok(In::Frame(f)) if t(&f) == "error" => Err(End::Closed {
                code: 0,
                reason: s(&f, "code").to_string(),
            }),
            Ok(_) => Err(End::Lost("expected ready".into())),
            Err(e) => Err(End::Lost(e.to_string())),
        }
    }
    .await;
    let (ready, mut n_next) = match hs {
        Ok(x) => x,
        Err(e) => {
            let _ = ws.close(None).await;
            return e;
        }
    };
    // app -> server frames other than hb (link_claim, PROTOCOL 4.4): the handler gets a sender for this session
    let (tx, mut rx) = mpsc::channel::<Value>(4);
    handler.set_outbox(Some(tx));
    handler.on_ready(&ready).await;

    // ---- heartbeat chain + server pushes
    let hb = Duration::from_secs(ready.hb_s);
    let jitter = || Duration::from_millis(crate::tamper::next_hb_ms(ready.hb_s));
    let mut next_hb = tokio::time::Instant::now() + jitter();
    let mut seq: u64 = 0;
    // PROTOCOL 5.3: no hb_ack within 2 x hb_s (counted from `ready` / the last ack) -> close, offline
    let mut last_ack = tokio::time::Instant::now();
    let end = loop {
        tokio::select! {
            _ = shutdown.changed() => {
                let _ = ws.close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame { code: CloseCode::Normal, reason: "client_exit".into() })).await;
                break End::Shutdown;
            }
            _ = tokio::time::sleep_until(last_ack + hb * 2) => {
                break End::Lost("heartbeat not acknowledged".into());
            }
            _ = tokio::time::sleep_until(next_hb) => {
                next_hb = tokio::time::Instant::now() + jitter();
                seq += 1;
                let (state, fp_all) = handler.hb_state();
                let tamper = handler.hb_tamper();
                let doc = hb_doc(device_id, seq, &n_next, now(), &state, &fp_all, tamper.as_ref());
                let every = handler.sign_every().max(1);
                let frame = if seq.is_multiple_of(every) {
                    match sign_async(&signer, L_HB, doc).await { Ok(f) => f, Err(e) => break End::Lost(format!("sign: {e}")) }
                } else { doc };
                if let Err(e) = send(&mut ws, &frame).await { break End::Lost(e.to_string()); }
            }
            Some(f) = rx.recv() => {
                if let Err(e) = send(&mut ws, &f).await { break End::Lost(e.to_string()); }
            }
            m = recv(&mut ws, hb * 3) => {
                let f = match m {
                    Ok(In::Frame(f)) => f,
                    Ok(In::Closed(code, reason)) => break End::Closed { code, reason },
                    Err(e) => break End::Lost(e.to_string()),
                };
                match t(&f) {
                    "hb_ack" => {
                        if f.get("seq").and_then(Value::as_u64) == Some(seq) {
                            n_next = s(&f, "n_next").to_string();
                            last_ack = tokio::time::Instant::now();
                            handler.on_vote_block(f.get("vote_block")).await;
                        }
                    }
                    "vote_offer" => if let Some(o) = f.get("offer") { handler.on_offer(o).await },
                    "offer_cancel" => handler.on_offer_cancel(s(&f, "offer_id"), s(&f, "reason")).await,
                    "config" => if let Some(c) = f.get("config") { if let Some(r) = handler.on_config(c).await { break End::Requested(r); } },
                    "revoke" => if let Some(r) = f.get("revoke") { if let Some(reason) = handler.on_revoke(r, &ready.conn_n).await { break End::Revoked(reason); } },
                    "update_required" => break End::UpdateRequired(s(&f, "min_version").to_string()),
                    "inventory_request" => handler.on_inventory_request(s(&f, "reason")).await,
                    "link_claim_ack" => handler.on_link_claim_ack(&f).await,
                    "bye" => break End::Bye { retry_after_s: f.get("retry_after_s").and_then(Value::as_u64).unwrap_or(0) },
                    "error" => break End::Closed { code: 0, reason: s(&f, "code").to_string() },
                    _ => {} // unknown server frame: ignored (forward compatibility, README versioning rule)
                }
            }
        }
    };
    handler.set_outbox(None);
    let _ = ws.close(None).await;
    end
}

/// What to do after a session ended (PROTOCOL.md 5.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum After {
    Reconnect,
    /// wait at least this long, then reconnect
    Wait(u64),
    Stop(&'static str),
    Reregister,
    Update,
    /// reconnect with the ordinary backoff, but not sooner than this (server `Retry-After`)
    Backoff(u64),
}

/// The action of a server code (a close `reason` or an upgrade refusal code); None = no special meaning.
fn after_code(code: &str) -> Option<After> {
    Some(match code {
        "device_revoked" | "device_blocked" => After::Stop("revoked"),
        "device_quarantined" => After::Stop("quarantined"),
        "desktop_disabled" => After::Stop("disabled"),
        "app_outdated" | "app_version_blocked" | "proto_unsupported" => After::Update,
        "device_unknown" => After::Reregister,
        _ => return None,
    })
}

pub fn after(end: &End) -> After {
    match end {
        End::Shutdown => After::Stop("shutdown"),
        End::Revoked(r) if r == "quarantined" => After::Stop("quarantined"),
        End::Revoked(r) if r == "kill_switch" => After::Stop("disabled"),
        End::Revoked(_) => After::Stop("revoked"),
        End::UpdateRequired(_) => After::Update,
        End::Requested(_) => After::Stop("disabled"),
        End::Bye { retry_after_s } => After::Wait(retry_after_s * 1000),
        End::Lost(_) | End::Unavailable { .. } => After::Reconnect,
        End::Refused {
            code,
            retry_after_ms,
        } => after_code(code).unwrap_or(After::Backoff(*retry_after_ms)),
        End::Closed { code, reason } => match code {
            4003 => After::Stop("revoked"),
            4030 => After::Stop("quarantined"),
            4050 => After::Stop("disabled"),
            4026 | 4027 => After::Update,
            4404 => After::Reregister,
            4009 => After::Wait(60_000),
            4029 => After::Wait(30_000),
            _ => after_code(reason).unwrap_or(After::Reconnect),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        let t = parse_target("wss://gw.example.invalid/api/desktop/v1/ws").unwrap();
        assert!(t.tls && t.host == "gw.example.invalid" && t.port == 443);
        let t = parse_target("ws://127.0.0.1:9000/x").unwrap();
        assert!(!t.tls && t.port == 9000);
        assert!(parse_target("http://x").is_err());
    }

    #[test]
    fn proto_unsupported_is_terminal_update() {
        // audit O-6: close reason (1008 / 4400 / error frame) and HTTP 400 upgrade refusal -> OUTDATED, no reconnect loop
        for code in [1008u16, 4400, 0] {
            assert_eq!(
                after(&End::Closed {
                    code,
                    reason: "proto_unsupported".into()
                }),
                After::Update
            );
        }
        assert_eq!(
            after(&End::UpdateRequired("proto_unsupported".into())),
            After::Update
        );
        // other 4400 schema errors still back off and reconnect
        assert_eq!(
            after(&End::Closed {
                code: 4400,
                reason: "bad_schema".into()
            }),
            After::Reconnect
        );
        assert_eq!(
            error_code_from_body(br#"{"error":{"code":"proto_unsupported","message":"x"}}"#)
                .as_deref(),
            Some("proto_unsupported")
        );
        assert_eq!(error_code_from_body(b"<html>400</html>"), None);
        assert_eq!(error_code_from_body(br#"{"data":{}}"#), None);
        assert!(is_update_code("proto_unsupported") && is_update_code("app_version_blocked"));
        assert!(!is_update_code("bad_schema"));
    }

    #[test]
    fn close_codes_map_to_spec_actions() {
        assert_eq!(
            after(&End::Closed {
                code: 4003,
                reason: String::new()
            }),
            After::Stop("revoked")
        );
        assert_eq!(
            after(&End::Closed {
                code: 4030,
                reason: String::new()
            }),
            After::Stop("quarantined")
        );
        assert_eq!(
            after(&End::Closed {
                code: 4050,
                reason: String::new()
            }),
            After::Stop("disabled")
        );
        assert_eq!(
            after(&End::Closed {
                code: 4026,
                reason: String::new()
            }),
            After::Update
        );
        assert_eq!(
            after(&End::Closed {
                code: 4404,
                reason: String::new()
            }),
            After::Reregister
        );
        assert_eq!(
            after(&End::Closed {
                code: 4009,
                reason: String::new()
            }),
            After::Wait(60_000)
        );
        assert_eq!(
            after(&End::Closed {
                code: 1011,
                reason: String::new()
            }),
            After::Reconnect
        );
        assert_eq!(after(&End::Bye { retry_after_s: 5 }), After::Wait(5000));
        assert_eq!(
            after(&End::Revoked("staff_revoked".into())),
            After::Stop("revoked")
        );
    }
    fn http_refusal(status: u16, headers: &[(&str, &str)], body: Option<&[u8]>) -> Error {
        let mut b = tokio_tungstenite::tungstenite::http::Response::builder().status(status);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        refusal(tokio_tungstenite::tungstenite::Error::Http(
            b.body(body.map(<[u8]>::to_vec)).unwrap(),
        ))
    }

    /// Windows 1.0.16: the code may come ONLY from `X-DK-Error` (empty body) and the wait from `Retry-After`; 4xx is a server
    /// answer (`End::Refused`), 429 without any code is `rate_limited`.
    #[test]
    fn upgrade_4xx_reads_headers_and_is_not_a_network_failure() {
        let e = http_refusal(
            429,
            &[("X-DK-Error", "rate_limited"), ("Retry-After", "90")],
            None,
        );
        assert!(matches!(
            &e,
            Error::Server { status: 429, code, retry_after_ms: Some(90_000), .. } if code == "rate_limited"
        ));
        // the header wins over the body; a body-only code still works; a bad header value is ignored
        let e = http_refusal(
            403,
            &[("X-DK-Error", "device_blocked")],
            Some(br#"{"error":{"code":"other"}}"#),
        );
        assert!(matches!(&e, Error::Server { code, .. } if code == "device_blocked"));
        let e = http_refusal(
            409,
            &[("X-DK-Error", "Bad Code!"), ("Retry-After", "-5")],
            Some(br#"{"error":{"code":"quote_replay"}}"#),
        );
        assert!(
            matches!(&e, Error::Server { code, retry_after_ms: None, .. } if code == "quote_replay")
        );
        // Retry-After is limited to one day here (the daemon limits it to one hour)
        let e = http_refusal(503, &[("Retry-After", "99999999")], None);
        assert!(matches!(
            &e,
            Error::Server {
                retry_after_ms: Some(86_400_000),
                ..
            }
        ));
        // after(): a refusal with an ordinary code backs off no sooner than Retry-After; special codes keep their action
        let r = |c: &str, ms: u64| End::Refused {
            code: c.into(),
            retry_after_ms: ms,
        };
        assert_eq!(after(&r("rate_limited", 90_000)), After::Backoff(90_000));
        assert_eq!(after(&r("device_revoked", 0)), After::Stop("revoked"));
        assert_eq!(after(&r("device_unknown", 0)), After::Reregister);
    }

    /// V27 `ws_upgrade_reject` (client-rules.json): the failure code, the Retry-After taken and the app's action for a non-101
    /// upgrade answer, read from the spec vector (the DK code is checked by the app crate's reason tests).
    #[test]
    fn v27_ws_upgrade_reject_vectors() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec-vectors/test-vectors/client-rules.json");
        let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let cases = v["ws_upgrade_reject"].as_array().unwrap();
        assert!(cases.len() >= 10);
        for x in cases {
            let (i, want) = (&x["input"], &x["expect"]);
            let mut h: Vec<(&str, &str)> = vec![];
            if let Some(c) = i["x_dk_error"].as_str() {
                h.push(("X-DK-Error", c));
            }
            if let Some(r) = i["retry_after"].as_str() {
                h.push(("Retry-After", r));
            }
            let e = http_refusal(i["status"].as_u64().unwrap() as u16, &h, None);
            let ra_s = match &e {
                Error::Server { retry_after_ms, .. } => retry_after_ms.unwrap_or(0) / 1000,
                _ => 0,
            };
            let end = connect_end(e);
            let fail = match &end {
                End::Refused { code, .. } | End::UpdateRequired(code) | End::Lost(code) => {
                    code.clone()
                }
                End::Unavailable { .. } => "ws_unavailable".into(),
                other => format!("{other:?}"),
            };
            // the daemon: Stop(..) waits 5 minutes in that state; Reconnect / Backoff are the backoff loop
            let action = match after(&end) {
                After::Reconnect => "backoff",
                After::Backoff(_) => "backoff_retry_after",
                After::Update => "update_required",
                After::Reregister => "reregister",
                After::Stop("revoked") => "revoked",
                After::Stop("quarantined") => "quarantined",
                After::Stop("disabled") => "wait_5min",
                _ => "other",
            };
            let name = x["name"].as_str().unwrap_or("");
            assert_eq!(fail, want["fail"].as_str().unwrap(), "{name}");
            assert_eq!(ra_s, want["retry_after_s"].as_u64().unwrap(), "{name}");
            assert_eq!(action, want["action"].as_str().unwrap(), "{name}");
        }
    }

    #[test]
    fn header_helpers() {
        use tokio_tungstenite::tungstenite::http::HeaderMap;
        let mut h = HeaderMap::new();
        assert_eq!((header_code(&h), header_retry_after_s(&h)), (None, None));
        h.insert("x-dk-error", HeaderValue::from_static("proto_unsupported"));
        h.insert("retry-after", HeaderValue::from_static("120"));
        assert_eq!(header_code(&h).as_deref(), Some("proto_unsupported"));
        assert_eq!(header_retry_after_s(&h), Some(120));
        h.insert(
            "retry-after",
            HeaderValue::from_static("Wed, 21 Oct 2026 07:28:00 GMT"),
        );
        assert_eq!(header_retry_after_s(&h), None);
    }
}
