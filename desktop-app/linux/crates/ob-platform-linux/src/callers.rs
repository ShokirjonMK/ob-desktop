//! Who is on the other end of a loopback connection (P-01). Reads the kernel's socket table, never trusts anything the peer says.
//!
//! 1. `/proc/net/tcp` / `tcp6`: the ESTABLISHED row `local = <client address>`, `remote = <our listening address>` gives the
//!    client socket's owner uid and its inode.
//! 2. `/proc/<pid>/fd/*`: the process that holds `socket:[inode]`.
//! 3. `/proc/<pid>/exe`: the executable (with ` (deleted)` stripped: browsers are replaced under a running instance when they
//!    update), `/proc/<pid>/root/.flatpak-info`: the Flatpak application id.
//!
//! **The setgid problem (matrix 6.1, measured 2026-11-30 in a container with the packaged setgid-`tss` layout):** the app is
//! setgid `tss` for `/dev/tpmrm0`. The kernel lets a process read another process's `/proc/<pid>/{fd,exe}` only if the caller's
//! *filesystem* uid/gid equal ALL of the target's uid/gid (`ptrace_may_access(PTRACE_MODE_READ_FSCREDS)`), so with egid `tss` every
//! lookup fails (`readlink /proc/<pid>/exe` -> EACCES). Dropping the egid for good would lose the TPM. The lookup therefore runs in
//! a short-lived thread that calls `setfsgid(getgid())`: the fs group is per-thread, the process's effective group (and every other
//! thread, e.g. the TPM operations) keeps `tss`. Verified: with `setfsgid` on that thread `exe` reads fine, on the main thread it
//! still fails. A target that marked itself non-dumpable (`PR_SET_DUMPABLE 0`) stays unreadable for any non-root caller: it is
//! then refused (fail-closed). Whether the real browser process that owns the WebSocket (Chrome network service, Firefox socket
//! process) is dumpable must be confirmed on real browsers (README, report).
#![allow(unsafe_code)]

use ob_core::local::caller::{decide, Caller, CallerCheck, Verdict};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

const SCAN_BUDGET: Duration = Duration::from_millis(2500);
const MAX_PROCS: usize = 20_000;
const MAX_FDS: usize = 400_000;

/// `/proc/net/tcp` address field: IPv4 `0100007F:1F90` (bytes reversed), IPv6 four 32-bit words each byte-reversed.
pub fn encode_addr(a: SocketAddr) -> String {
    match a.ip() {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            format!(
                "{:02X}{:02X}{:02X}{:02X}:{:04X}",
                o[3],
                o[2],
                o[1],
                o[0],
                a.port()
            )
        }
        IpAddr::V6(ip) => {
            let o = ip.octets();
            let mut s = String::new();
            for w in o.chunks(4) {
                s.push_str(&format!("{:02X}{:02X}{:02X}{:02X}", w[3], w[2], w[1], w[0]));
            }
            format!("{s}:{:04X}", a.port())
        }
    }
}

/// The ESTABLISHED row of the CLIENT socket: `(uid, inode)`.
pub fn find_row(table: &str, client: SocketAddr, server: SocketAddr) -> Option<(u32, u64)> {
    let (c, s) = (encode_addr(client), encode_addr(server));
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 10
            || !f[1].eq_ignore_ascii_case(&c)
            || !f[2].eq_ignore_ascii_case(&s)
            || f[3] != "01"
        {
            return None;
        }
        let inode: u64 = f[9].parse().ok().filter(|i| *i != 0)?;
        Some((f[7].parse().ok()?, inode))
    })
}

/// Runs `f` on a fresh thread whose filesystem gid is the REAL gid (see the module docs). The thread ends with the call, so the
/// changed fs gid never leaks into a pooled thread that later talks to the TPM.
pub fn on_real_group<T: Send>(f: impl FnOnce() -> T + Send) -> Option<T> {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .name("ob-caller".into())
            .spawn_scoped(s, || {
                // SAFETY: setfsgid/getgid take integers and return the previous value; no memory is passed.
                unsafe {
                    let rgid = libc::getgid();
                    if rgid != libc::getegid() {
                        libc::setfsgid(rgid);
                    }
                }
                f()
            })
            .ok()?
            .join()
            .ok()
    })
}

/// pid holding `socket:[inode]`, by scanning `<proc>/<pid>/fd`.
pub fn pid_of_inode(proc_root: &Path, inode: u64) -> Option<u32> {
    let want = format!("socket:[{inode}]");
    let t0 = Instant::now();
    let (mut procs, mut fds) = (0usize, 0usize);
    for e in std::fs::read_dir(proc_root).ok()?.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        procs += 1;
        if procs > MAX_PROCS || t0.elapsed() > SCAN_BUDGET {
            return None;
        }
        let Ok(rd) = std::fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        for fd in rd.flatten() {
            fds += 1;
            if fds > MAX_FDS {
                return None;
            }
            if let Ok(l) = std::fs::read_link(fd.path()) {
                if l.as_os_str().as_encoded_bytes() == want.as_bytes() {
                    return Some(pid);
                }
            }
        }
    }
    None
}

/// Every component of `path` (from `/`) is owned by root and not group/world writable.
pub fn root_controlled(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mut cur = std::path::PathBuf::new();
    for c in path.components() {
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.uid() == 0 && m.mode() & 0o022 == 0 => {}
            _ => return false,
        }
    }
    true
}

/// `[Application]` `name=` of a Flatpak sandbox's `/.flatpak-info`.
pub fn flatpak_app(info: &str) -> Option<String> {
    let mut in_app = false;
    for l in info.lines() {
        let l = l.trim();
        if l.starts_with('[') {
            in_app = l == "[Application]";
        } else if in_app {
            if let Some(v) = l.strip_prefix("name=") {
                let ok = !v.is_empty()
                    && v.len() <= 128
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
                return ok.then(|| v.to_string());
            }
        }
    }
    None
}

/// Full lookup. `proc_root` = `/proc` (tests pass a real `/proc` too: it needs real sockets).
pub fn lookup(proc_root: &Path, client: SocketAddr, server: SocketAddr) -> Option<Caller> {
    let table = match client.ip() {
        IpAddr::V4(_) => "net/tcp",
        IpAddr::V6(_) => "net/tcp6",
    };
    let text = String::from_utf8_lossy(&std::fs::read(proc_root.join(table)).ok()?).to_string();
    let (uid, inode) = find_row(&text, client, server)?;
    let pid = pid_of_inode(proc_root, inode)?;
    let exe = std::fs::read_link(proc_root.join(pid.to_string()).join("exe")).ok()?;
    let exe = exe.to_string_lossy().to_string();
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string();
    let flatpak_app =
        std::fs::read_to_string(proc_root.join(pid.to_string()).join("root/.flatpak-info"))
            .ok()
            .and_then(|t| flatpak_app(&t));
    let trusted_path = flatpak_app.is_some() || root_controlled(Path::new(&exe));
    Some(Caller {
        pid,
        uid,
        exe,
        trusted_path,
        flatpak_app,
    })
}

/// The production [`CallerCheck`]: `/proc` lookup on the real-group thread, then the shared policy.
pub struct ProcCallers {
    me: u32,
}

impl ProcCallers {
    pub fn new() -> Self {
        ProcCallers {
            me: crate::paths::unsafe_free_uid(),
        }
    }
}

impl Default for ProcCallers {
    fn default() -> Self {
        Self::new()
    }
}

impl CallerCheck for ProcCallers {
    fn check(&self, peer: SocketAddr, local: SocketAddr) -> Verdict {
        let caller = on_real_group(|| lookup(Path::new("/proc"), peer, local)).flatten();
        decide(caller.as_ref(), self.me)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn address_encoding() {
        let a: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(encode_addr(a), "0100007F:1F90");
        let b: SocketAddr = "[::1]:80".parse().unwrap();
        assert_eq!(encode_addr(b), "00000000000000000000000001000000:0050");
        let c: SocketAddr = "192.168.1.2:443".parse().unwrap();
        assert_eq!(encode_addr(c), "0201A8C0:01BB");
    }

    #[test]
    fn table_row_selection() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000 0 5551 1\n\
   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000 0 6662 1\n\
   2: 0100007F:C351 0100007F:1F90 06 00000000:00000000 00:00000000 00000000  1000 0 7773 1\n";
        let client: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let server: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(
            find_row(t, client, server),
            Some((1000, 5551)),
            "the CLIENT socket, not the accepted one"
        );
        assert_eq!(
            find_row(t, "127.0.0.1:50001".parse().unwrap(), server),
            None,
            "not ESTABLISHED"
        );
        assert_eq!(find_row(t, "127.0.0.1:1".parse().unwrap(), server), None);
    }

    #[test]
    fn flatpak_info() {
        let i = "[Application]\nname=org.mozilla.firefox\nruntime=runtime/org.freedesktop.Platform/x86_64/23.08\n[Instance]\nname=evil\n";
        assert_eq!(flatpak_app(i).as_deref(), Some("org.mozilla.firefox"));
        assert_eq!(flatpak_app("[Instance]\nname=x\n"), None);
        assert_eq!(flatpak_app("[Application]\nname=a b\n"), None);
    }

    #[test]
    fn root_controlled_paths() {
        assert!(root_controlled(Path::new("/usr")) || std::fs::metadata("/usr").is_err());
        let d = std::env::temp_dir().join(format!("ob-callers-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        // a path under the (test) user's own temp dir is never root-controlled unless we are root and it is 0755
        let f = d.join("chrome");
        std::fs::write(&f, b"x").unwrap();
        #[allow(unused_imports)]
        use std::os::unix::fs::MetadataExt;
        let me_root = std::fs::metadata(&f).unwrap().uid() == 0;
        if !me_root {
            assert!(
                !root_controlled(&f),
                "a user-owned file is never root-controlled"
            );
        }
        let _ = std::fs::remove_dir_all(d);
    }

    /// A REAL loopback connection made by this very test process is found through /proc: pid, exe, uid.
    #[test]
    fn finds_this_process_as_the_caller() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = l.local_addr().unwrap();
        let c = TcpStream::connect(server).unwrap();
        let (_s, _) = l.accept().unwrap();
        let client = c.local_addr().unwrap();
        let me = on_real_group(|| lookup(Path::new("/proc"), client, server))
            .flatten()
            .expect("own socket found");
        assert_eq!(me.pid, std::process::id());
        assert_eq!(me.uid, crate::paths::unsafe_free_uid());
        let exe = std::env::current_exe().unwrap();
        assert_eq!(Path::new(&me.exe), exe.as_path());
        // the test binary is not a browser: refused by the shared policy
        let v = ProcCallers::new().check(client, server);
        assert_eq!(v, Verdict::NotBrowser);
        // an address nobody connected from: unknown = refused
        assert_eq!(
            ProcCallers::new().check("127.0.0.1:9".parse().unwrap(), server),
            Verdict::Unknown
        );
    }

    #[test]
    fn real_group_thread_leaves_the_caller_thread_alone() {
        let before = unsafe { libc::setfsgid(u32::MAX) };
        let inside = on_real_group(|| unsafe { libc::setfsgid(u32::MAX) }).unwrap();
        let after = unsafe { libc::setfsgid(u32::MAX) };
        assert_eq!(before, after, "the calling thread's fs gid is untouched");
        assert_eq!(
            inside as u32,
            unsafe { libc::getgid() },
            "the lookup thread runs as the real group"
        );
    }
}
