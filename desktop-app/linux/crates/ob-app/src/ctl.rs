//! Control socket `$XDG_RUNTIME_DIR/ob-companion/ctl.sock` (dir 0700): the running instance takes `status`, `reconnect`,
//! `url` (obvote:// handler) and `quit` from the CLI. Only the same uid may talk to it (SO_PEERCRED check).
//! One JSON object per line in each direction.
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Cmd {
    Status,
    /// tray "Qayta ulash"
    Reconnect,
    /// `obvote://link?...` handed over by the OS (`ob-companion --url URL`)
    Url {
        url: String,
    },
    /// tray "Til" / `ob-companion lang <uz|oz|ru|en|kp>`: the person's language choice (saved for this user)
    Lang {
        code: String,
    },
    /// tray "Yangilanishni tekshirish" / `ob-companion update check`: ask the server for a newer version, install nothing
    UpdateCheck,
    /// tray "Yangilash" / `ob-companion update apply`: check, download, verify and install now
    UpdateApply,
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<serde_json::Value>,
}

impl Reply {
    pub fn ok() -> Self {
        Reply {
            ok: true,
            code: None,
            view: None,
        }
    }
    pub fn err(code: &str) -> Self {
        Reply {
            ok: false,
            code: Some(code.into()),
            view: None,
        }
    }
}

/// Client side (blocking): send one command to the running instance.
pub fn send(sock: &Path, cmd: &Cmd) -> std::io::Result<Reply> {
    let mut s = std::os::unix::net::UnixStream::connect(sock)?;
    s.set_read_timeout(Some(Duration::from_secs(130)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut line = serde_json::to_string(cmd).map_err(std::io::Error::other)?;
    line.push('\n');
    s.write_all(line.as_bytes())?;
    let mut r = String::new();
    BufReader::new(s).take(64 * 1024).read_line(&mut r)?;
    serde_json::from_str(r.trim()).map_err(std::io::Error::other)
}

pub type Handler = std::sync::Arc<
    dyn Fn(Cmd) -> std::pin::Pin<Box<dyn std::future::Future<Output = Reply> + Send>> + Send + Sync,
>;

/// Server side: accept connections until the task is dropped. Peers with another uid are dropped silently.
pub async fn serve(listener: tokio::net::UnixListener, handler: Handler) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let me = ob_platform_linux::paths::unsafe_free_uid();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        match stream.peer_cred() {
            Ok(c) if c.uid() == me => {}
            _ => continue,
        }
        let h = handler.clone();
        tokio::spawn(async move {
            let (rd, mut wr) = stream.into_split();
            let mut line = String::new();
            let mut br = tokio::io::BufReader::new(rd.take(4096));
            if tokio::time::timeout(Duration::from_secs(5), br.read_line(&mut line))
                .await
                .is_err()
            {
                return;
            }
            let reply = match serde_json::from_str::<Cmd>(line.trim()) {
                Ok(cmd) => h(cmd).await,
                Err(_) => Reply::err("bad_command"),
            };
            if let Ok(mut s) = serde_json::to_string(&reply) {
                s.push('\n');
                let _ = wr.write_all(s.as_bytes()).await;
            }
        });
    }
}

/// Bind the socket (removing a stale one; the instance lock guarantees nobody else owns it).
pub fn bind(path: &Path) -> std::io::Result<tokio::net::UnixListener> {
    let _ = std::fs::remove_file(path);
    let l = tokio::net::UnixListener::bind(path)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_roundtrip() {
        let c = Cmd::Reconnect;
        let j = serde_json::to_string(&c).unwrap();
        assert_eq!(j, r#"{"cmd":"reconnect"}"#);
        assert_eq!(serde_json::from_str::<Cmd>(&j).unwrap(), c);
        let c = Cmd::Lang { code: "kp".into() };
        let j = serde_json::to_string(&c).unwrap();
        assert_eq!(j, r#"{"cmd":"lang","code":"kp"}"#);
        assert_eq!(serde_json::from_str::<Cmd>(&j).unwrap(), c);
        for bad in [
            r#"{"cmd":"sign","msg":"x"}"#,
            r#"{"cmd":"pair","code":"x"}"#,
            r#"{"cmd":"vote","offer_id":"x","approve":true}"#,
        ] {
            assert!(
                serde_json::from_str::<Cmd>(bad).is_err(),
                "{bad}: no such command"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn socket_roundtrip() {
        let dir = std::env::temp_dir().join(format!("obctl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("ctl.sock");
        let l = bind(&p).unwrap();
        let h: Handler = std::sync::Arc::new(|c| {
            Box::pin(async move {
                if c == Cmd::Status {
                    Reply::ok()
                } else {
                    Reply::err("nope")
                }
            })
        });
        tokio::spawn(serve(l, h));
        let p2 = p.clone();
        let r = tokio::task::spawn_blocking(move || send(&p2, &Cmd::Status))
            .await
            .unwrap()
            .unwrap();
        assert!(r.ok);
        let p3 = p.clone();
        let r = tokio::task::spawn_blocking(move || send(&p3, &Cmd::Quit))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.code.as_deref(), Some("nope"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
