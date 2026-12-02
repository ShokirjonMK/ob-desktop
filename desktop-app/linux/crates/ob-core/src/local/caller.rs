//! Who is calling the loopback port (P-01, Windows 1.0.4 W-01 `CallerPolicy`; audit finding W-01 / L / M).
//!
//! The `Origin` header is only a request header: a local program can write any value. Without this check a malicious program
//! of the same user could connect to the port, send `Origin: https://<site>`, and have the app sign a link challenge
//! (mass-voting threat, README threat model). So the TCP peer is identified from the kernel's socket table
//! (`/proc/net/tcp*` inode -> `/proc/<pid>/fd` -> `/proc/<pid>/exe`) and only a real BROWSER passes. Anything that cannot be
//! determined is refused (fail-closed), before a single byte of the request is read.
//!
//! This module is the platform-independent decision (the same vectors as Windows `CallerPolicy.Decide`); the lookup lives in
//! `ob-platform-linux::callers`. Linux has no Authenticode: instead of a publisher signature the executable must be
//! a well-known browser binary at a place that only root can write (`trusted_path`: every component root-owned and not
//! group/world writable), i.e. one a same-user program cannot swap or plant.
use std::net::SocketAddr;

/// What the platform could learn about the peer process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub pid: u32,
    /// owner uid of the client socket (`/proc/net/tcp` `uid` column)
    pub uid: u32,
    /// `readlink /proc/<pid>/exe`, without a trailing ` (deleted)`
    pub exe: String,
    /// every path component root-owned and not group/world writable
    pub trusted_path: bool,
    /// Flatpak application id (`/proc/<pid>/root/.flatpak-info`), if the process runs in a Flatpak sandbox
    pub flatpak_app: Option<String>,
}

/// Why a caller was refused (log only; nothing of it is sent to the peer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// the socket / process could not be determined (hidepid, other namespace, process gone, non-dumpable target)
    Unknown,
    /// another user's socket (cannot happen on loopback of one session; kept as a hard rule)
    OtherUser,
    /// not a browser binary name
    NotBrowser,
    /// browser-named, but not at a root-controlled install location (planted copy in $HOME, /tmp, ...)
    UntrustedPath,
}

impl Verdict {
    pub fn allowed(self) -> bool {
        self == Verdict::Allow
    }
    pub fn reason(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Unknown => "unknown_peer",
            Verdict::OtherUser => "other_user",
            Verdict::NotBrowser => "not_browser",
            Verdict::UntrustedPath => "untrusted_path",
        }
    }
}

/// Executable base names accepted as a browser (the Windows list: chrome, msedge, firefox, brave, opera, vivaldi, Yandex; plus
/// the Linux packaging names). Lower-case compare. A new browser = a new release (same decision as Windows).
pub const BROWSER_NAMES: &[&str] = &[
    "chrome",
    "google-chrome",
    "google-chrome-stable",
    "google-chrome-beta",
    "google-chrome-unstable",
    "chromium",
    "chromium-browser",
    "msedge",
    "microsoft-edge",
    "microsoft-edge-stable",
    "microsoft-edge-beta",
    "microsoft-edge-dev",
    "firefox",
    "firefox-bin",
    "firefox-esr",
    "brave",
    "brave-browser",
    "brave-browser-stable",
    "opera",
    "vivaldi",
    "vivaldi-bin",
    "vivaldi-stable",
    "yandex_browser",
    "yandex-browser",
];

/// Install roots where a browser binary may live (root-owned system locations, snap mounts). `/usr/bin` holds the
/// distribution's own links / wrappers. Anything under `$HOME`, `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`, `/mnt`, `/media` is
/// refused even when the name matches (per-user installs are the Linux analogue of the DLL side-loading risk).
pub const TRUSTED_ROOTS: &[&str] = &[
    "/usr/bin/",
    "/usr/lib/firefox/",
    "/usr/lib/firefox-esr/",
    "/usr/lib64/firefox/",
    "/usr/lib/chromium/",
    "/usr/lib/chromium-browser/",
    "/usr/lib64/chromium/",
    "/usr/lib64/chromium-browser/",
    "/usr/lib/brave-browser/",
    "/usr/lib/opera/",
    "/opt/google/chrome/",
    "/opt/google/chrome-beta/",
    "/opt/google/chrome-unstable/",
    "/opt/microsoft/msedge/",
    "/opt/microsoft/msedge-beta/",
    "/opt/microsoft/msedge-dev/",
    "/opt/brave.com/",
    "/opt/vivaldi/",
    "/opt/opera/",
    "/opt/yandex/browser/",
    "/snap/",
    "/var/lib/snapd/snap/",
];

/// Snap packages whose binaries count as browsers (`/snap/<name>/<rev>/...`).
pub const SNAP_BROWSERS: &[&str] = &[
    "chromium",
    "firefox",
    "brave",
    "opera",
    "vivaldi",
    "microsoft-edge",
    "google-chrome",
];

/// Flatpak application ids accepted as browsers.
pub const FLATPAK_BROWSERS: &[&str] = &[
    "org.mozilla.firefox",
    "org.chromium.Chromium",
    "com.google.Chrome",
    "com.microsoft.Edge",
    "com.brave.Browser",
    "com.opera.Opera",
    "com.vivaldi.Vivaldi",
    "ru.yandex.Browser",
];

fn base_name(exe: &str) -> &str {
    exe.rsplit('/').next().unwrap_or("")
}

/// Allowed install location by path alone (the root-ownership check is separate: `Caller::trusted_path`).
pub fn root_allowed(exe: &str) -> bool {
    if exe.contains("/../") || exe.contains("//") || !exe.starts_with('/') {
        return false;
    }
    for snap_root in ["/snap/", "/var/lib/snapd/snap/"] {
        if let Some(rest) = exe.strip_prefix(snap_root) {
            // /snap/<name>/<rev|current>/...
            let mut it = rest.split('/');
            let (name, rev) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
            return SNAP_BROWSERS.contains(&name) && !rev.is_empty() && it.next().is_some();
        }
    }
    TRUSTED_ROOTS
        .iter()
        .filter(|r| !r.starts_with("/snap/") && !r.starts_with("/var/lib/snapd/"))
        .any(|r| exe.starts_with(r))
}

/// The decision. `me` = this app's uid. `None` = the peer could not be determined = refused.
pub fn decide(caller: Option<&Caller>, me: u32) -> Verdict {
    let Some(c) = caller else {
        return Verdict::Unknown;
    };
    if c.uid != me {
        return Verdict::OtherUser;
    }
    if c.exe.is_empty() || c.exe.len() > 4096 {
        return Verdict::Unknown;
    }
    // Flatpak: the process sees its own /app tree; the sandbox runtime (root-owned, read-only for the app) writes the
    // application id into /.flatpak-info, so the id is the identity. The executable name is still required to be a browser.
    if let Some(app) = &c.flatpak_app {
        let ok = FLATPAK_BROWSERS.contains(&app.as_str()) && c.exe.starts_with("/app/");
        return if ok {
            Verdict::Allow
        } else if c.exe.starts_with("/app/") {
            Verdict::NotBrowser
        } else {
            Verdict::UntrustedPath
        };
    }
    let name = base_name(&c.exe).to_ascii_lowercase();
    if !BROWSER_NAMES.contains(&name.as_str()) {
        return Verdict::NotBrowser;
    }
    if !root_allowed(&c.exe) || !c.trusted_path {
        return Verdict::UntrustedPath;
    }
    Verdict::Allow
}

/// Looks the connecting process up. Blocking (reads /proc): the server calls it on a blocking thread with a timeout.
pub trait CallerCheck: Send + Sync {
    /// `peer` = the client's address (127.0.0.1:port / [::1]:port), `local` = our listening address.
    fn check(&self, peer: SocketAddr, local: SocketAddr) -> Verdict;
}

/// No check (unit tests of the socket layer; LAN / dev builds with `caller_check: off`).
pub struct AllowAll;

impl CallerCheck for AllowAll {
    fn check(&self, _peer: SocketAddr, _local: SocketAddr) -> Verdict {
        Verdict::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(exe: &str, trusted: bool) -> Caller {
        Caller {
            pid: 4242,
            uid: 1000,
            exe: exe.into(),
            trusted_path: trusted,
            flatpak_app: None,
        }
    }

    /// The same table as the Windows `CallerPolicy` tests: browsers pass, everything else is refused, unknown = refused.
    #[test]
    fn browsers_pass_everything_else_is_refused() {
        for exe in [
            "/opt/google/chrome/chrome",
            "/usr/bin/google-chrome-stable",
            "/usr/lib/chromium/chromium",
            "/usr/lib/chromium-browser/chromium-browser",
            "/usr/lib/firefox/firefox",
            "/usr/lib64/firefox/firefox",
            "/usr/lib/firefox-esr/firefox-esr",
            "/opt/microsoft/msedge/msedge",
            "/opt/brave.com/brave/brave",
            "/opt/vivaldi/vivaldi-bin",
            "/opt/opera/opera",
            "/opt/yandex/browser/yandex_browser",
            "/snap/chromium/3000/usr/lib/chromium-browser/chrome",
            "/snap/firefox/4500/usr/lib/firefox/firefox",
            "/var/lib/snapd/snap/firefox/4500/usr/lib/firefox/firefox-bin",
        ] {
            assert_eq!(decide(Some(&c(exe, true)), 1000), Verdict::Allow, "{exe}");
        }
        for exe in [
            "/usr/bin/curl",
            "/usr/bin/python3",
            "/usr/bin/node",
            "/bin/bash",
            "/usr/bin/nc",
            "/opt/google/chrome/chrome-sandbox-helper",
        ] {
            assert_eq!(
                decide(Some(&c(exe, true)), 1000),
                Verdict::NotBrowser,
                "{exe}"
            );
        }
        assert_eq!(
            decide(None, 1000),
            Verdict::Unknown,
            "unknown peer = refused"
        );
    }

    #[test]
    fn planted_browser_named_copies_are_refused() {
        for exe in [
            "/home/u/.local/bin/chrome",
            "/home/u/Downloads/firefox/firefox",
            "/tmp/chrome",
            "/var/tmp/firefox",
            "/dev/shm/chromium",
            "/run/user/1000/chrome",
            "/opt/google/chrome/../../../tmp/chrome",
            "/usr/local/bin/chrome",
            "/snap/evil/1/chrome",
            "/snap/chromium",
            "relative/chrome",
        ] {
            assert_eq!(
                decide(Some(&c(exe, true)), 1000),
                Verdict::UntrustedPath,
                "{exe}"
            );
        }
        // right place by name, but a path component the user can write (e.g. a user-owned /opt/google) = refused
        assert_eq!(
            decide(Some(&c("/opt/google/chrome/chrome", false)), 1000),
            Verdict::UntrustedPath
        );
    }

    #[test]
    fn other_user_and_empty() {
        let mut x = c("/usr/bin/firefox", true);
        x.uid = 1001;
        assert_eq!(decide(Some(&x), 1000), Verdict::OtherUser);
        assert_eq!(decide(Some(&c("", true)), 1000), Verdict::Unknown);
    }

    #[test]
    fn flatpak_identity_by_application_id() {
        let mut x = c("/app/chromium/chrome", false);
        x.flatpak_app = Some("org.chromium.Chromium".into());
        assert_eq!(decide(Some(&x), 1000), Verdict::Allow);
        x.flatpak_app = Some("org.evil.App".into());
        assert_eq!(decide(Some(&x), 1000), Verdict::NotBrowser);
        // claims to be a browser app but runs outside /app: not trusted
        let mut y = c("/usr/bin/python3", false);
        y.flatpak_app = Some("org.mozilla.firefox".into());
        assert_eq!(decide(Some(&y), 1000), Verdict::UntrustedPath);
    }

    #[test]
    fn verdict_texts() {
        assert!(Verdict::Allow.allowed() && !Verdict::Unknown.allowed());
        assert_eq!(Verdict::UntrustedPath.reason(), "untrusted_path");
    }
}
