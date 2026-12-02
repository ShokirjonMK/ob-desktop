//! Proxy support (P-02, Windows 1.0.4 W-03 analogue) and transport error classification (`DK-NET-*` causes).
//!
//! * The proxy comes ONLY from the root-owned `/etc/ob-companion/config.json` (`proxy`: `host:port` | `http://host:port` |
//!   `direct`, `proxy_bypass`: wildcard host list). The user's environment (`HTTPS_PROXY`), PAC and desktop settings are NOT
//!   read: a user (or malware running as the user) must not redirect the app's traffic, exactly like the Windows service that
//!   ignores HKCU / PAC / WPAD.
//! * NO credential is ever sent to a proxy (no `Proxy-Authorization`, no NTLM/Negotiate): `407` = `proxy_auth`.
//! * The proxy is transport only: TLS pins and signatures are unchanged, so an inspecting proxy shows up as `pin_mismatch`.
//! * REST goes through `ureq`'s CONNECT; the WebSocket channel dials through [`dial`] (own CONNECT tunnel).
use crate::{Error, Result};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE_HEAD: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySpec {
    pub host: String,
    pub port: u16,
}

impl ProxySpec {
    /// `host:port` as `ureq::Proxy::new` takes it.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyCfg {
    pub spec: Option<ProxySpec>,
    pub bypass: Vec<String>,
}

/// Valid host name or IP literal characters only (the value ends up in a CONNECT line and in a URL).
fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

/// `host:port`, `http://host:port`, `[v6]:port`; no user info, no path, no other scheme (`socks`, `https` -> None).
pub fn parse_spec(s: &str) -> Option<ProxySpec> {
    let s = s.trim();
    if s.is_empty() || s.len() > 300 {
        return None;
    }
    let rest = match s.split_once("://") {
        Some((scheme, r)) if scheme.eq_ignore_ascii_case("http") => r,
        Some(_) => return None,
        None => s,
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains(['/', '@', '?', '#', ' ']) {
        return None;
    }
    let (host, port) = if let Some(r) = rest.strip_prefix('[') {
        let (h, p) = r.split_once("]:")?;
        (h, p.parse::<u16>().ok()?)
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok()?),
            None => (rest, 80),
        }
    };
    (port != 0 && host_ok(host)).then(|| ProxySpec {
        host: host.to_ascii_lowercase(),
        port,
    })
}

impl ProxyCfg {
    /// `proxy` None / empty / `direct` = no proxy. A value that does not parse is an error (the admin must notice).
    pub fn parse(proxy: Option<&str>, bypass: &[String]) -> Result<ProxyCfg> {
        let spec = match proxy.map(str::trim) {
            None | Some("") => None,
            Some(p) if p.eq_ignore_ascii_case("direct") => None,
            Some(p) => Some(parse_spec(p).ok_or_else(|| {
                Error::Config("proxy: expected host:port, http://host:port or direct".into())
            })?),
        };
        if bypass.len() > 64
            || bypass
                .iter()
                .any(|b| b.len() > 253 || b.contains(char::is_whitespace))
        {
            return Err(Error::Config("proxy_bypass: bad list".into()));
        }
        Ok(ProxyCfg {
            spec,
            bypass: bypass.iter().map(|b| b.to_ascii_lowercase()).collect(),
        })
    }

    /// Proxy for a target host: loopback and bypass-listed hosts go direct.
    pub fn for_host(&self, host: &str) -> Option<&ProxySpec> {
        let s = self.spec.as_ref()?;
        (!is_loopback(host) && !bypassed(&self.bypass, host)).then_some(s)
    }
}

pub fn is_loopback(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    h == "localhost" || h == "::1" || h.starts_with("127.")
}

/// `*` wildcard match, case-insensitive; `<local>` = a name without a dot (WinINet bypass rule).
pub fn bypassed(patterns: &[String], host: &str) -> bool {
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    patterns.iter().any(|p| {
        if p == "<local>" {
            return !h.contains('.') && !h.contains(':');
        }
        wildcard(p.as_bytes(), h.as_bytes())
    })
}

fn wildcard(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si, mut star, mut mark) = (0, 0, usize::MAX, 0);
    while si < s.len() {
        if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = pi;
            pi += 1;
            mark = si;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

// ----------------------------------------------------------------------------------------------- error classification

/// `std::io::Error` of a connect / read -> cause code (`dns`, `timeout`, `refused`, `unreachable`, `connect`).
pub fn classify_io(e: &std::io::Error) -> &'static str {
    use std::io::ErrorKind::*;
    let m = e.to_string().to_ascii_lowercase();
    if m.contains("lookup address")
        || m.contains("name or service not known")
        || m.contains("name resolution")
        || m.contains("no address associated")
    {
        return "dns";
    }
    match e.kind() {
        TimedOut | WouldBlock => "timeout",
        ConnectionRefused => "refused",
        HostUnreachable | NetworkUnreachable | NetworkDown => "unreachable",
        _ if m.contains("unreachable") => "unreachable",
        _ => "connect",
    }
}

/// Text of a TLS failure -> `pin_mismatch` (inspecting proxy / antivirus / wrong pins), `tls_untrusted` (chain / name not
/// trusted) or `tls` (handshake could not complete).
pub fn classify_tls(msg: &str) -> &'static str {
    let m = msg.to_ascii_lowercase();
    if m.contains("pin mismatch") {
        "pin_mismatch"
    } else if m.contains("unknownissuer")
        || m.contains("unknown issuer")
        || m.contains("notvalidforname")
        || m.contains("invalid peer certificate")
        || m.contains("certificate")
    {
        "tls_untrusted"
    } else {
        "tls"
    }
}

/// A `Error::Net` text that is a cause code -> the `last_error` code of a WS connect (`ws_<cause>`).
pub fn ws_code(cause: &str) -> String {
    format!("ws_{cause}")
}

// ----------------------------------------------------------------------------------------------------------- dialling

fn dial_err(proxy: bool, cause: &str) -> Error {
    Error::Net(
        if proxy && matches!(cause, "dns" | "refused" | "unreachable" | "connect") {
            format!("proxy_{}", if cause == "dns" { "dns" } else { "connect" })
        } else {
            cause.to_string()
        },
    )
}

/// TCP connect to `host:port`, through `proxy` (HTTP CONNECT, no credentials) when given. Errors are cause codes in
/// `Error::Net`: `dns`, `timeout`, `refused`, `unreachable`, `connect`, `proxy_dns`, `proxy_connect`, `proxy_auth` (407),
/// `proxy_refused` (any other non-2xx answer).
pub async fn dial(host: &str, port: u16, proxy: Option<&ProxySpec>) -> Result<TcpStream> {
    let (h, p) = match proxy {
        Some(s) => (s.host.as_str(), s.port),
        None => (host, port),
    };
    let mut tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((h, p)))
        .await
        .map_err(|_| dial_err(proxy.is_some(), "timeout"))?
        .map_err(|e| dial_err(proxy.is_some(), classify_io(&e)))?;
    let _ = tcp.set_nodelay(true);
    if proxy.is_none() {
        return Ok(tcp);
    }
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    // no Proxy-Authorization, ever
    let req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: ob-companion/{}\r\nProxy-Connection: keep-alive\r\n\r\n",
        crate::APP_VERSION
    );
    let io = async {
        tcp.write_all(req.as_bytes()).await?;
        let mut head = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        // read byte by byte up to the blank line: nothing of the tunnelled stream may be consumed here
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= MAX_RESPONSE_HEAD || tcp.read(&mut byte).await? == 0 {
                return Err(std::io::Error::other("proxy head"));
            }
            head.push(byte[0]);
        }
        Ok::<_, std::io::Error>(head)
    };
    let head = tokio::time::timeout(CONNECT_TIMEOUT, io)
        .await
        .map_err(|_| Error::Net("proxy_connect".into()))?
        .map_err(|_| Error::Net("proxy_refused".into()))?;
    match connect_status(&head) {
        Some(200..=299) => Ok(tcp),
        Some(407) => Err(Error::Net("proxy_auth".into())),
        _ => Err(Error::Net("proxy_refused".into())),
    }
}

/// Status code of `HTTP/1.x NNN ...`.
pub fn connect_status(head: &[u8]) -> Option<u16> {
    let line = head.split(|b| *b == b'\r').next()?;
    let s = std::str::from_utf8(line).ok()?;
    let mut it = s.split(' ');
    it.next().filter(|v| v.starts_with("HTTP/1."))?;
    it.next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn spec_parsing() {
        let sp = |s: &str| parse_spec(s).map(|p| (p.host, p.port));
        assert_eq!(sp("proxy.corp:3128"), Some(("proxy.corp".into(), 3128)));
        assert_eq!(
            sp("http://Proxy.Corp:8080/"),
            Some(("proxy.corp".into(), 8080))
        );
        assert_eq!(sp("10.0.0.1"), Some(("10.0.0.1".into(), 80)));
        assert_eq!(sp("[::1]:3128"), Some(("::1".into(), 3128)));
        for bad in [
            "",
            "socks5://h:1",
            "https://h:1",
            "user:pw@h:1",
            "h:0",
            "h:99999",
            "h:1/x",
            "h h:1",
            "a;b:1",
            "h:1?x",
        ] {
            assert_eq!(sp(bad), None, "{bad}");
        }
        assert_eq!(
            ProxySpec {
                host: "::1".into(),
                port: 1
            }
            .authority(),
            "[::1]:1"
        );
    }

    #[test]
    fn cfg_and_bypass() {
        assert_eq!(ProxyCfg::parse(None, &[]).unwrap().spec, None);
        assert_eq!(ProxyCfg::parse(Some("direct"), &[]).unwrap().spec, None);
        assert!(ProxyCfg::parse(Some("garbage://x"), &[]).is_err());
        let c = ProxyCfg::parse(
            Some("p.corp:3128"),
            &["*.lan.uz".into(), "10.*".into(), "<local>".into()],
        )
        .unwrap();
        assert!(c.for_host("gw.openbudget.uz").is_some());
        assert!(
            c.for_host("a.LAN.uz").is_none(),
            "wildcard, case-insensitive"
        );
        assert!(c.for_host("10.1.2.3").is_none());
        assert!(c.for_host("intranet").is_none(), "<local>: no dot");
        assert!(c.for_host("127.0.0.1").is_none(), "loopback never proxied");
        assert!(c.for_host("localhost").is_none());
        assert!(c.for_host("[::1]").is_none());
    }

    #[test]
    fn classification() {
        use std::io::{Error as E, ErrorKind as K};
        assert_eq!(classify_io(&E::from(K::ConnectionRefused)), "refused");
        assert_eq!(classify_io(&E::from(K::TimedOut)), "timeout");
        assert_eq!(classify_io(&E::from(K::NetworkUnreachable)), "unreachable");
        assert_eq!(
            classify_io(&E::other(
                "failed to lookup address information: Name or service not known"
            )),
            "dns"
        );
        assert_eq!(classify_io(&E::other("boom")), "connect");
        assert_eq!(
            classify_tls("invalid peer certificate: General(\"certificate pin mismatch\")"),
            "pin_mismatch"
        );
        assert_eq!(
            classify_tls("invalid peer certificate: UnknownIssuer"),
            "tls_untrusted"
        );
        assert_eq!(classify_tls("received fatal alert: ProtocolVersion"), "tls");
        assert_eq!(
            connect_status(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"),
            Some(407)
        );
        assert_eq!(
            connect_status(b"HTTP/1.0 200 Connection established\r\n\r\n"),
            Some(200)
        );
        assert_eq!(connect_status(b"garbage"), None);
    }

    /// Mock CONNECT proxy: answers `status`, on 200 echoes one line through the tunnel. Returns (port, received request head).
    async fn mock_proxy(status: &'static str) -> (u16, tokio::sync::oneshot::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let mut n = 0;
            while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                n += s.read(&mut buf[n..]).await.unwrap();
            }
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
            let _ = s
                .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                .await;
            if status.starts_with("200") {
                let mut b = [0u8; 4];
                let _ = s.read_exact(&mut b).await;
                let _ = s.write_all(&b).await;
            }
        });
        (port, rx)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn connect_tunnel_200_and_no_credentials() {
        let (port, rx) = mock_proxy("200 Connection established").await;
        let spec = ProxySpec {
            host: "127.0.0.1".into(),
            port,
        };
        let mut t = dial("gw.example.uz", 443, Some(&spec)).await.unwrap();
        t.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        t.read_exact(&mut b).await.unwrap();
        assert_eq!(
            &b, b"ping",
            "tunnel carries bytes, none consumed by the CONNECT reader"
        );
        let head = rx.await.unwrap();
        assert!(
            head.starts_with("CONNECT gw.example.uz:443 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(
            !head.to_ascii_lowercase().contains("authorization"),
            "no credential ever: {head}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn connect_407_and_other_refusals() {
        for (status, want) in [
            ("407 Proxy Authentication Required", "proxy_auth"),
            ("403 Forbidden", "proxy_refused"),
            ("502 Bad Gateway", "proxy_refused"),
        ] {
            let (port, _rx) = mock_proxy(status).await;
            let spec = ProxySpec {
                host: "127.0.0.1".into(),
                port,
            };
            match dial("gw.example.uz", 443, Some(&spec)).await {
                Err(Error::Net(c)) => assert_eq!(c, want, "{status}"),
                other => panic!("{status}: {:?}", other.map(|_| ())),
            }
        }
        // proxy itself unreachable = proxy_connect (cause is the proxy, not the server)
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let spec = ProxySpec {
            host: "127.0.0.1".into(),
            port,
        };
        match dial("gw.example.uz", 443, Some(&spec)).await {
            Err(Error::Net(c)) => assert_eq!(c, "proxy_connect"),
            other => panic!("{:?}", other.map(|_| ())),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn direct_refused_is_refused_not_proxy() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        match dial("127.0.0.1", port, None).await {
            Err(Error::Net(c)) => assert_eq!(c, "refused"),
            other => panic!("{:?}", other.map(|_| ())),
        }
    }
}
