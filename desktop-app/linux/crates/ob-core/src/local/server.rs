//! Socket layer of the loopback channel: 127.0.0.1 and ::1 only, `OPTIONS` (PNA/LNA preflight) and the WebSocket endpoint, all behind the same Origin + Host checks (a foreign origin learns nothing, not even that an
//! app is listening: plain 403 without CORS headers).
use super::caller::CallerCheck;
use super::*;
use crate::replay::now_ms;
use crate::{Error, Result};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_HEAD: usize = 8192;
/// the /proc lookup of the peer process must finish within this time, else the connection is refused
const CALLER_TIMEOUT: Duration = Duration::from_secs(3);

/// Allowed site origins (from the signed config `local_origins`; empty = nobody).
pub type OriginList = Arc<RwLock<Vec<String>>>;

pub struct LocalServer {
    pub port: u16,
    stop: watch::Sender<bool>,
}

impl LocalServer {
    pub fn stop(&self) {
        let _ = self.stop.send(true);
    }
}

impl Drop for LocalServer {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

struct Shared {
    backend: Arc<dyn LocalBackend>,
    callers: Arc<dyn CallerCheck>,
    origins: OriginList,
    conns: Arc<Semaphore>,
}

/// Bind a RANDOM free port on 127.0.0.1 (`127.0.0.1:0`, OS-assigned; + ::1 on the same port when available) and serve.
pub async fn start(
    backend: Arc<dyn LocalBackend>,
    origins: OriginList,
    callers: Arc<dyn CallerCheck>,
) -> Result<LocalServer> {
    let l4 = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .map_err(|e| Error::Net(format!("local bind: {}", e.kind())))?;
    let port = l4
        .local_addr()
        .map_err(|e| Error::Net(format!("local addr: {}", e.kind())))?
        .port();
    let l6 = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port)))
        .await
        .ok();
    let (tx, rx) = watch::channel(false);
    let shared = Arc::new(Shared {
        backend,
        callers,
        origins,
        conns: Arc::new(Semaphore::new(MAX_CONNS)),
    });
    for l in std::iter::once(l4).chain(l6) {
        let shared = shared.clone();
        let mut rx = rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => break,
                    acc = l.accept() => {
                        let Ok((stream, peer)) = acc else { continue };
                        if !peer.ip().is_loopback() {
                            continue;
                        }
                        let Ok(permit) = shared.conns.clone().try_acquire_owned() else { continue };
                        let shared = shared.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let mut stream = stream;
                            // P-01: WHO is calling, before anything of the request is read. Unknown = refused (fail-closed).
                            let Ok(local) = stream.local_addr() else { return };
                            let callers = shared.callers.clone();
                            let verdict = tokio::time::timeout(
                                CALLER_TIMEOUT,
                                tokio::task::spawn_blocking(move || callers.check(peer, local)),
                            )
                            .await;
                            match verdict {
                                Ok(Ok(v)) if v.allowed() => {}
                                other => {
                                    let why = match other {
                                        Ok(Ok(v)) => v.reason(),
                                        _ => "lookup_timeout",
                                    };
                                    log::info!("local caller refused: {why}");
                                    respond(&mut stream, "403 Forbidden", &[]).await;
                                    return;
                                }
                            }
                            let _ = tokio::time::timeout(Duration::from_secs(600), handle(stream, shared)).await;
                        });
                    }
                }
            }
        });
    }
    log::info!("local channel listening on loopback port {port}");
    Ok(LocalServer { port, stop: tx })
}

struct Head {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    len: usize,
}

async fn peek_head(stream: &TcpStream) -> Option<Head> {
    let mut buf = vec![0u8; MAX_HEAD];
    for _ in 0..500 {
        let n = stream.peek(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        if let Some(pos) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
            let text = std::str::from_utf8(&buf[..pos]).ok()?;
            let mut lines = text.split("\r\n");
            let mut p = lines.next()?.split(' ');
            let method = p.next()?.to_string();
            let path = p.next()?.to_string();
            let mut headers = HashMap::new();
            for l in lines {
                if let Some((k, v)) = l.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            return Some(Head {
                method,
                path,
                headers,
                len: pos + 4,
            });
        }
        if n == buf.len() {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    None
}

async fn respond(stream: &mut TcpStream, status: &str, extra: &[(&str, String)]) {
    let mut s = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nVary: Origin\r\n");
    for (k, v) in extra {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    let _ = stream.write_all(s.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn cors(origin: &str) -> Vec<(&'static str, String)> {
    vec![
        ("Access-Control-Allow-Origin", origin.to_string()),
        ("Access-Control-Allow-Private-Network", "true".into()),
        ("Access-Control-Allow-Methods", "GET".into()),
        (
            "Access-Control-Allow-Headers",
            "sec-websocket-protocol".into(),
        ),
        ("Access-Control-Max-Age", "60".into()),
    ]
}

fn wants_subprotocol(h: &HashMap<String, String>) -> bool {
    h.get("sec-websocket-protocol")
        .is_some_and(|v| v.split(',').any(|p| p.trim() == SUBPROTOCOL))
}

async fn handle(mut stream: TcpStream, sh: Arc<Shared>) {
    let Some(head) = tokio::time::timeout(Duration::from_secs(5), peek_head(&stream))
        .await
        .ok()
        .flatten()
    else {
        return;
    };
    let port = stream.local_addr().map(|a| a.port()).unwrap_or(0);
    let origin = head.headers.get("origin").cloned();
    let origins = sh.origins.read().map(|g| g.clone()).unwrap_or_default();
    let ok = origin_allowed(origin.as_deref(), &origins)
        && host_allowed(head.headers.get("host").map(String::as_str), port);
    let is_ws = head
        .headers
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if !ok {
        let mut sink = vec![0u8; head.len.min(MAX_HEAD)];
        let _ = stream.read_exact(&mut sink).await;
        respond(&mut stream, "403 Forbidden", &[]).await;
        return;
    }
    let origin = origin.unwrap_or_default();
    if is_ws && head.method == "GET" && head.path == LOCAL_PATH {
        if !wants_subprotocol(&head.headers) {
            let mut sink = vec![0u8; head.len];
            let _ = stream.read_exact(&mut sink).await;
            respond(&mut stream, "400 Bad Request", &[]).await;
            return;
        }
        let cfg = WebSocketConfig::default()
            .max_message_size(Some(MAX_MESSAGE_BYTES))
            .max_frame_size(Some(MAX_MESSAGE_BYTES));
        #[allow(clippy::result_large_err)]
        let cb =
            |_req: &Request, mut resp: Response| -> std::result::Result<Response, ErrorResponse> {
                resp.headers_mut().insert(
                    "Sec-WebSocket-Protocol",
                    HeaderValue::from_static(SUBPROTOCOL),
                );
                Ok(resp)
            };
        let Ok(ws) = tokio_tungstenite::accept_hdr_async_with_config(stream, cb, Some(cfg)).await
        else {
            return;
        };
        ws_loop(ws, sh).await;
        return;
    }
    let mut sink = vec![0u8; head.len];
    if stream.read_exact(&mut sink).await.is_err() {
        return;
    }
    match (
        head.method.as_str(),
        head.path.split('?').next().unwrap_or(""),
    ) {
        ("OPTIONS", p) if p.starts_with(LOCAL_PATH) => {
            respond(&mut stream, "204 No Content", &cors(&origin)).await
        }
        _ => respond(&mut stream, "404 Not Found", &[]).await,
    }
}

async fn ws_loop(mut ws: tokio_tungstenite::WebSocketStream<TcpStream>, sh: Arc<Shared>) {
    let mut session = Session::default();
    let started = std::time::Instant::now();
    let mut greeted = false;
    loop {
        let wait = if greeted {
            IDLE_TIMEOUT
        } else {
            Duration::from_secs(HELLO_TIMEOUT_S).saturating_sub(started.elapsed())
        };
        let next = match tokio::time::timeout(wait, ws.next()).await {
            Ok(Some(Ok(m))) => m,
            _ => break,
        };
        let text = match next {
            Message::Text(t) => t,
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => continue,
            _ => break,
        };
        let (reply, close) = match session.parse(text.as_str(), now_ms()) {
            Err(r) => (error_json(r.code()), true),
            Ok(LocalRequest::Hello) => {
                greeted = true;
                (hello_json(), false)
            }
            Ok(LocalRequest::Status) => (status_json(&sh.backend.status().await), false),
            Ok(LocalRequest::Link { challenge }) => match sh.backend.link(&challenge).await {
                Ok(r) => (link_result_json(&r), false),
                Err(()) => (error_json("not_ready"), true),
            },
        };
        if ws.send(Message::text(reply)).await.is_err() || close {
            break;
        }
    }
    let _ = ws.close(None).await;
}
