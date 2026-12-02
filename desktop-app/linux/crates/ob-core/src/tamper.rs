//! dk-tamper-1 (spec TAMPER.md): what the app observed about itself, sent inside the signed `hb` and vote intent.
//! The app only OBSERVES and REPORTS; it never blocks itself (the server decides, panel `desktop.tamper.<signal>`).
//! Everything here is pure (no OS calls): the flag catalogue, the report builder (sorted bytewise, unique, <= 16), the
//! classifiers the Linux probe feeds with what it read (process names, `/proc/self/maps`, environment, `/proc/self/status`),
//! the heartbeat jitter (TAMPER.md 6.1) and a shape check shared with the test server.
use serde_json::{json, Map, Value};

/// Client flag catalogue v1 (TAMPER.md 3), ascending. The app sends only these names.
pub const FLAGS: [&str; 10] = [
    "automation_tool",
    "bin_location",
    "browser_debug",
    "debugger",
    "hook",
    "injected_input",
    "integrity_fail",
    "preload",
    "remote_control",
    "remote_session",
];

/// `code_sig` values (common.json `$defs/tamper`). Linux has no run-time code signing: always `unsupported`.
pub const CODE_SIG: [&str; 6] = [
    "valid",
    "untrusted_root",
    "invalid",
    "unsigned",
    "unsupported",
    "error",
];

/// Max items of `flags` / `mods`.
pub const MAX_ITEMS: usize = 16;

/// The installed path of the binary (package layout); anything else = `bin_location`.
pub const INSTALLED_BIN: &str = "/usr/bin/ob-companion";

/// Linux remote-control servers (TAMPER.md 3, `remote_control`): exact `/proc/<pid>/comm` names (comm is cut at 15 bytes).
pub const REMOTE_CONTROL: [&str; 7] = [
    "anydesk",
    "krfb",
    "rustdesk",
    "teamviewerd",
    "vino-server",
    "x11vnc",
    "xrdp",
];

/// Linux input-automation tools (TAMPER.md 3, `automation_tool`): exact names; `autokey-*` is a prefix (autokey-gtk/-qt).
pub const AUTOMATION: [&str; 5] = ["actiona", "xdotool", "xte", "ydotool", "ydotoold"];

/// Library directories trusted for `mods` (TAMPER.md 3): mappings from anywhere else are reported by file name.
pub const TRUSTED_LIB_DIRS: [&str; 4] = ["/usr/lib/", "/lib/", "/usr/lib64/", "/lib64/"];

/// Package manifest written by the package build (root-owned, next to the binary it describes): `sha256sum` format, the
/// SHA-256 of `/usr/bin/ob-companion` as packaged. Absent (developer build, hand-copied binary) = no `integrity_fail`.
pub const INTEGRITY_MANIFEST: &str = "/usr/lib/ob-companion/binary.sha256";

/// Browser command-line switches that open a remote-control channel (TAMPER.md 3 `browser_debug`).
pub const BROWSER_DEBUG_ARGS: [&str; 3] = [
    "--remote-debugging-port",
    "--remote-debugging-pipe",
    "--remote-debugging-address",
];

pub fn is_flag(name: &str) -> bool {
    FLAGS.contains(&name)
}

/// `remote_control` | `automation_tool` for a process name (`/proc/<pid>/comm`, trimmed), else None.
pub fn classify_process(comm: &str) -> Option<&'static str> {
    let c = comm.trim();
    if REMOTE_CONTROL.contains(&c) || c.starts_with("xrdp-") {
        // xrdp-sesman / xrdp-chansrv belong to the same RDP server
        return Some("remote_control");
    }
    if AUTOMATION.contains(&c) || c.starts_with("autokey-") {
        return Some("automation_tool");
    }
    None
}

/// `browser_debug` for one process: `raw` = `/proc/<pid>/cmdline` (NUL separated). True when argv[0] is a browser (the same
/// names the local-port caller check accepts, `local::caller::BROWSER_NAMES`) and any later argument is one of
/// [`BROWSER_DEBUG_ARGS`] (bare or `=value`). Pure: the platform reads the file.
pub fn browser_debug_cmdline(raw: &[u8]) -> bool {
    let mut args = raw.split(|b| *b == 0).filter(|a| !a.is_empty());
    let Some(argv0) = args.next() else {
        return false;
    };
    let argv0 = String::from_utf8_lossy(argv0);
    let base = argv0.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    if !crate::local::caller::BROWSER_NAMES.contains(&base.as_str()) {
        return false;
    }
    args.any(|a| {
        let a = String::from_utf8_lossy(a);
        BROWSER_DEBUG_ARGS
            .iter()
            .any(|d| a == *d || a.strip_prefix(d).is_some_and(|r| r.starts_with('=')))
    })
}

/// The SHA-256 (lower-case hex) a manifest names: first token of the first non-empty, non-`#` line, must be 64 hex digits.
pub fn manifest_hash(text: &str) -> Option<String> {
    let t = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))?
        .split_whitespace()
        .next()?;
    (t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())).then(|| t.to_ascii_lowercase())
}

/// `integrity_fail`: `manifest` = the manifest text (None = no manifest: developer build, never a flag), `trusted` = the
/// manifest file is root-owned and not group/world writable, `actual` = SHA-256 of the running binary (64 zeros = could
/// not be read: not checkable, no flag). A manifest that cannot be trusted or does not name the running hash = fail; a
/// manifest without a readable hash (empty file from an interrupted install) is not evidence either way.
pub fn integrity_fail(manifest: Option<&str>, trusted: bool, actual: &str) -> bool {
    let Some(text) = manifest else {
        return false;
    };
    if actual.bytes().all(|b| b == b'0') {
        return false;
    }
    if !trusted {
        return true;
    }
    manifest_hash(text).is_some_and(|h| h != actual.to_ascii_lowercase())
}

/// Schema pattern of a module name: `^[a-z0-9][a-z0-9._+-]{0,63}$`.
pub fn mod_name_valid(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'+' | b'-')
        })
}

/// A mapped file path -> the module name to report, or None (trusted directory, not a shared object, not reportable).
/// `.so` = basename ends with `.so` or contains `.so.` (versioned). The name is the lower-case basename (never a path).
pub fn module_name(path: &str) -> Option<String> {
    let p = path.strip_suffix(" (deleted)").unwrap_or(path);
    if !p.starts_with('/') || TRUSTED_LIB_DIRS.iter().any(|d| p.starts_with(d)) {
        return None;
    }
    let base = p.rsplit('/').next()?.to_ascii_lowercase();
    if !(base.ends_with(".so") || base.contains(".so.")) {
        return None;
    }
    mod_name_valid(&base).then_some(base)
}

/// Executable file mappings of a `/proc/<pid>/maps` text -> reportable module names (sorted, unique, unbounded).
pub fn modules_from_maps(maps: &str) -> Vec<String> {
    let mut out: Vec<String> = maps
        .lines()
        .filter_map(|l| {
            // address perms offset dev inode [path]; the path may contain spaces
            let mut it = l.splitn(6, ' ');
            let (_addr, perms) = (it.next()?, it.next()?);
            if perms.as_bytes().get(2) != Some(&b'x') {
                return None;
            }
            let path = it.nth(3)?.trim_start();
            module_name(path)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// `TracerPid` of a `/proc/<pid>/status` text.
pub fn tracer_pid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("TracerPid:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Real uid (first field of `Uid:`) of a `/proc/<pid>/status` text.
pub fn real_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
}

fn set(get: &impl Fn(&str) -> Option<String>, k: &str) -> bool {
    get(k).is_some_and(|v| !v.trim().is_empty())
}

/// `preload` from the environment: `LD_PRELOAD` or `LD_AUDIT` non-empty.
pub fn preload_env(get: impl Fn(&str) -> Option<String>) -> bool {
    set(&get, "LD_PRELOAD") || set(&get, "LD_AUDIT")
}

/// `/etc/ld.so.preload` content counts when it names anything (blank lines and `#` comments ignored).
pub fn preload_file(content: &str) -> bool {
    content.lines().any(|l| {
        let t = l.split('#').next().unwrap_or("").trim();
        !t.is_empty()
    })
}

/// X11 `DISPLAY` with a non-empty host part (`localhost:10.0` = SSH X11 forwarding, `host:0` = remote X server).
/// Local forms: `:0`, `:1.0`, `unix:0`, `unix/:0`; a path to a socket (`/tmp/.X11-unix/X0`, launchd style) is local too.
pub fn display_is_remote(display: &str) -> bool {
    let d = display.trim();
    if d.is_empty() || d.starts_with('/') {
        return false;
    }
    match d.rsplit_once(':') {
        Some((host, _)) => {
            let h = host.trim_start_matches('[').trim_end_matches(']');
            !(h.is_empty() || h == "unix" || h.starts_with("unix/"))
        }
        None => false,
    }
}

/// `remote_session`: SSH session variables, a remote X11 display or an xrdp session.
pub fn remote_session_env(get: impl Fn(&str) -> Option<String>) -> bool {
    ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "XRDP_SESSION"]
        .iter()
        .any(|k| set(&get, k))
        || get("DISPLAY").is_some_and(|d| display_is_remote(&d))
}

/// One logind session record (`/run/systemd/sessions/<id>`, world-readable `KEY=value` lines).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogindSession {
    pub uid: u32,
    /// `active` | `online` (a logged-in, connected session); `closing` and unknown states are ignored
    pub live: bool,
    /// logind `REMOTE=1` (PAM_RHOST was set: ssh, xrdp, a remote display manager)
    pub remote: bool,
    pub service: String,
}

/// Login services that are remote by nature even if logind did not mark the session `REMOTE=1`.
const REMOTE_SERVICES: &[&str] = &[
    "sshd",
    "sshd-session",
    "xrdp-sesman",
    "gnome-remote-desktop",
    "gnome-remote-desktop-handover",
    "gdm-vnc",
    "cockpit",
];

pub fn parse_logind_session(text: &str) -> Option<LogindSession> {
    let (mut uid, mut state, mut remote, mut service) = (None, "", false, String::new());
    for l in text.lines() {
        match l.split_once('=') {
            Some(("UID", v)) => uid = v.trim().parse().ok(),
            Some(("STATE", v)) => state = v.trim(),
            Some(("REMOTE", v)) => remote = v.trim() == "1",
            Some(("SERVICE", v)) => service = v.trim().chars().take(64).collect(),
            _ => {}
        }
    }
    Some(LogindSession {
        uid: uid?,
        live: matches!(state, "active" | "online"),
        remote,
        service,
    })
}

/// Windows 1.0.4 `RemoteSessions`: ANY live session of this user that is remote counts (not only the one this process was
/// started from: a second ssh / xrdp login of the same account is a remote control path to the same desktop).
pub fn remote_from_logind(sessions: &[LogindSession], me: u32) -> bool {
    sessions.iter().any(|s| {
        s.uid == me && s.live && (s.remote || REMOTE_SERVICES.contains(&s.service.as_str()))
    })
}

/// ESTABLISHED TCP connection whose LOCAL port is a remote-desktop server port (xrdp / gnome-remote-desktop 3389, VNC
/// 5900..5909). `proc_net_tcp` = text of `/proc/net/tcp` or `tcp6`. A VNC / RDP *client* of this computer has the port on the
/// remote side, so it does not match.
pub fn remote_desktop_connection(proc_net_tcp: &str) -> bool {
    proc_net_tcp.lines().skip(1).any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let (Some(local), Some(st)) = (f.get(1), f.get(3)) else {
            return false;
        };
        let port = local
            .rsplit_once(':')
            .and_then(|(_, p)| u16::from_str_radix(p, 16).ok());
        *st == "01" && matches!(port, Some(3389) | Some(5900..=5909))
    })
}

/// Build the `tamper` object. Unknown flag names are dropped (the app sends only the catalogue); flags and mods are
/// sorted bytewise and de-duplicated, invalid module names dropped, at most 16 each; `mods` is omitted when empty and
/// `signer` when None (Linux: always None).
pub fn report(
    bin_sha256: &str,
    code_sig: &str,
    signer: Option<&str>,
    flags: impl IntoIterator<Item = String>,
    mods: impl IntoIterator<Item = String>,
) -> Value {
    let mut f: Vec<String> = flags.into_iter().filter(|x| is_flag(x)).collect();
    f.sort();
    f.dedup();
    f.truncate(MAX_ITEMS);
    let mut m: Vec<String> = mods.into_iter().filter(|x| mod_name_valid(x)).collect();
    m.sort();
    m.dedup();
    m.truncate(MAX_ITEMS);
    let mut o = Map::new();
    o.insert("v".into(), json!(1));
    o.insert("bin_sha256".into(), json!(bin_sha256));
    o.insert("code_sig".into(), json!(code_sig));
    if let Some(s) = signer {
        o.insert("signer".into(), json!(s));
    }
    o.insert("flags".into(), json!(f));
    if !m.is_empty() {
        o.insert("mods".into(), json!(m));
    }
    Value::Object(o)
}

fn hex64(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn tamper_name(s: &str) -> bool {
    // common.json tamper_name: ^[a-z][a-z0-9_]{1,31}$
    let b = s.as_bytes();
    (2..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn sorted_unique(a: &[Value]) -> bool {
    a.windows(2).all(|w| match (w[0].as_str(), w[1].as_str()) {
        (Some(x), Some(y)) => x.as_bytes() < y.as_bytes(),
        _ => false,
    })
}

/// Shape check of a `tamper` object (schema + the server's order rule). Err = what is wrong (server: `bad_schema`).
/// Unknown flag NAMES pass (the server turns them into `unknown_flag`), as long as they match the name pattern.
pub fn validate(t: &Value) -> Result<(), &'static str> {
    let o = t.as_object().ok_or("not an object")?;
    for k in o.keys() {
        if !matches!(
            k.as_str(),
            "v" | "bin_sha256" | "code_sig" | "signer" | "flags" | "mods"
        ) {
            return Err("unknown field");
        }
    }
    if o.get("v") != Some(&json!(1)) {
        return Err("v");
    }
    if !o.get("bin_sha256").is_some_and(hex64) {
        return Err("bin_sha256");
    }
    if !o
        .get("code_sig")
        .and_then(Value::as_str)
        .is_some_and(|c| CODE_SIG.contains(&c))
    {
        return Err("code_sig");
    }
    if o.get("signer").is_some_and(|s| !hex64(s)) {
        return Err("signer");
    }
    let flags = o.get("flags").and_then(Value::as_array).ok_or("flags")?;
    if flags.len() > MAX_ITEMS
        || !flags.iter().all(|f| f.as_str().is_some_and(tamper_name))
        || !sorted_unique(flags)
    {
        return Err("flags");
    }
    if let Some(m) = o.get("mods") {
        let m = m.as_array().ok_or("mods")?;
        if m.is_empty()
            || m.len() > MAX_ITEMS
            || !m.iter().all(|x| x.as_str().is_some_and(mod_name_valid))
            || !sorted_unique(m)
        {
            return Err("mods");
        }
    }
    Ok(())
}

/// Next heartbeat interval (TAMPER.md 6.1, SHART): `hb_s * 1000 * U` ms, `U` uniform in [0.80, 1.00].
/// `unit` is a uniform number in [0, 1] (injected for tests; [`next_hb_ms`] uses the OS RNG).
pub fn hb_interval_ms(hb_s: u64, unit: f64) -> u64 {
    let u = 0.80 + 0.20 * unit.clamp(0.0, 1.0);
    ((hb_s * 1000) as f64 * u).round() as u64
}

pub fn next_hb_ms(hb_s: u64) -> u64 {
    let r = crate::crypto::random::<4>();
    hb_interval_ms(hb_s, u32::from_le_bytes(r) as f64 / u32::MAX as f64)
}

/// The server's `hb_rhythm` rule (TAMPER.md 6.1), here to prove the app's own timing never trips it: from the last
/// `window + 1` arrivals take `window` intervals; population std dev < `min_jitter_ms` (0 = off) or mean < 0.70 * hb_s.
pub fn hb_rhythm_suspicious(
    arrivals: &[u64],
    hb_s: u64,
    window: usize,
    min_jitter_ms: u64,
) -> bool {
    if window == 0 || arrivals.len() < window + 1 {
        return false;
    }
    let tail = &arrivals[arrivals.len() - window - 1..];
    let iv: Vec<f64> = tail.windows(2).map(|w| w[1] as f64 - w[0] as f64).collect();
    let mean = iv.iter().sum::<f64>() / iv.len() as f64;
    let sd = (iv.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / iv.len() as f64).sqrt();
    (min_jitter_ms > 0 && sd < min_jitter_ms as f64) || mean < 0.70 * (hb_s * 1000) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn catalogue_sorted() {
        let mut s = FLAGS.to_vec();
        s.sort();
        assert_eq!(s, FLAGS);
        assert!(FLAGS.iter().all(|f| tamper_name(f)));
    }

    #[test]
    fn report_sorts_dedups_and_omits_empty_mods() {
        let r = report(
            &"a".repeat(64),
            "unsupported",
            None,
            ["remote_session", "debugger", "debugger", "zz_not_ours"].map(String::from),
            Vec::<String>::new(),
        );
        assert_eq!(r["flags"], json!(["debugger", "remote_session"]));
        assert!(r.get("mods").is_none() && r.get("signer").is_none());
        validate(&r).unwrap();
        let mods: Vec<String> = (0..20).rev().map(|i| format!("m{i:02}.so")).collect();
        let r = report(
            &"a".repeat(64),
            "unsupported",
            None,
            vec![],
            mods.into_iter().chain(["Bad/Name".to_string()]),
        );
        let m = r["mods"].as_array().unwrap();
        assert_eq!(m.len(), MAX_ITEMS);
        assert_eq!(m[0], "m00.so");
        validate(&r).unwrap();
    }

    #[test]
    fn validate_rejects_bad_shapes() {
        let ok = report(
            &"0".repeat(64),
            "valid",
            Some(&"b".repeat(64)),
            vec![],
            vec![],
        );
        validate(&ok).unwrap();
        let mut b = ok.clone();
        b["flags"] = json!(["remote_session", "debugger"]);
        assert_eq!(validate(&b), Err("flags"));
        b["flags"] = json!(["debugger", "debugger"]);
        assert_eq!(validate(&b), Err("flags"));
        let mut b = ok.clone();
        b["mods"] = json!([]);
        assert_eq!(validate(&b), Err("mods"));
        let mut b = ok.clone();
        b["code_sig"] = json!("maybe");
        assert_eq!(validate(&b), Err("code_sig"));
        let mut b = ok.clone();
        b["bin_sha256"] = json!("ABC");
        assert_eq!(validate(&b), Err("bin_sha256"));
        let mut b = ok.clone();
        b["path"] = json!("/home/x");
        assert_eq!(validate(&b), Err("unknown field"));
        let mut b = ok;
        b["flags"] = json!(["zz_future_probe"]);
        validate(&b).expect("unknown names are the server's business (unknown_flag)");
    }

    #[test]
    fn process_names() {
        assert_eq!(classify_process("x11vnc\n"), Some("remote_control"));
        assert_eq!(classify_process("xrdp-sesman"), Some("remote_control"));
        assert_eq!(classify_process("teamviewerd"), Some("remote_control"));
        assert_eq!(classify_process("xdotool"), Some("automation_tool"));
        assert_eq!(classify_process("autokey-gtk"), Some("automation_tool"));
        assert_eq!(classify_process("ydotoold"), Some("automation_tool"));
        assert_eq!(classify_process("bash"), None);
        assert_eq!(classify_process("x11vnc-helper"), None, "exact names only");
        assert_eq!(classify_process("autokey"), None);
    }

    #[test]
    fn browser_debug_args() {
        let c = |s: &str| s.replace(' ', "\0").into_bytes();
        assert!(browser_debug_cmdline(&c(
            "/usr/bin/chromium --remote-debugging-port=9222"
        )));
        assert!(browser_debug_cmdline(&c(
            "/opt/google/chrome/chrome --headless --remote-debugging-pipe"
        )));
        assert!(browser_debug_cmdline(&c(
            "firefox --remote-debugging-port 9222"
        )));
        assert!(browser_debug_cmdline(&c(
            "/snap/chromium/1/usr/lib/chromium-browser/chrome --remote-debugging-address=0.0.0.0"
        )));
        assert!(browser_debug_cmdline(&c(
            "/usr/bin/Google-Chrome --remote-debugging-port=0"
        )));
        assert!(!browser_debug_cmdline(&c(
            "/usr/bin/chromium --type=renderer"
        )));
        assert!(!browser_debug_cmdline(&c(
            "/usr/bin/chromium --remote-debugging-portal=1"
        )));
        assert!(
            !browser_debug_cmdline(&c("python3 -c x --remote-debugging-port=9222")),
            "not a browser"
        );
        assert!(
            !browser_debug_cmdline(&c("--remote-debugging-port=1")),
            "argv0 is not an argument"
        );
        assert!(!browser_debug_cmdline(b""));
    }

    #[test]
    fn integrity_manifest() {
        let h = "ab".repeat(32);
        let m = format!("{h}  /usr/bin/ob-companion\n");
        assert_eq!(manifest_hash(&m), Some(h.clone()));
        assert_eq!(
            manifest_hash(&format!("# c\n\n{}\n", h.to_uppercase())),
            Some(h.clone())
        );
        assert_eq!(manifest_hash("garbage"), None);
        assert_eq!(manifest_hash(""), None);
        assert!(!integrity_fail(None, true, &h), "no manifest (dev build)");
        assert!(!integrity_fail(Some(&m), true, &h));
        assert!(integrity_fail(Some(&m), true, &"cd".repeat(32)));
        assert!(integrity_fail(Some(&m), false, &h), "untrusted manifest");
        assert!(
            !integrity_fail(Some("junk"), true, &h),
            "unreadable manifest"
        );
        assert!(
            !integrity_fail(Some(&m), true, &"0".repeat(64)),
            "hash unknown"
        );
    }

    #[test]
    fn modules() {
        assert_eq!(module_name("/usr/lib/x86_64-linux-gnu/libc.so.6"), None);
        assert_eq!(module_name("/lib64/ld-linux-x86-64.so.2"), None);
        assert_eq!(module_name("/tmp/Inject.so"), Some("inject.so".into()));
        assert_eq!(
            module_name("/home/u/.local/lib/libhook.so.1 (deleted)"),
            Some("libhook.so.1".into())
        );
        assert_eq!(
            module_name("/usr/local/lib/libfoo.so"),
            Some("libfoo.so".into())
        );
        assert_eq!(
            module_name("/usr/libexec/x.so"),
            Some("x.so".into()),
            "prefix is a directory"
        );
        assert_eq!(
            module_name("/usr/bin/ob-companion"),
            None,
            "not a shared object"
        );
        assert_eq!(module_name("[vdso]"), None);
        assert_eq!(module_name("/opt/x/_weird.so"), None, "schema pattern");
        let maps = "\
55d0c0a00000-55d0c0a20000 r--p 00000000 08:01 1 /usr/bin/ob-companion
55d0c0a20000-55d0c0b20000 r-xp 00020000 08:01 1 /usr/bin/ob-companion
7f0000000000-7f0000001000 r-xp 00000000 08:01 2 /usr/lib/x86_64-linux-gnu/libc.so.6
7f0000002000-7f0000003000 r-xp 00000000 08:01 3 /tmp/e2e/libobtest.so
7f0000003000-7f0000004000 r--p 00000000 08:01 4 /tmp/e2e/data.so
7f0000004000-7f0000005000 r-xp 00000000 08:01 3 /tmp/e2e/libobtest.so
7f0000005000-7f0000006000 r-xp 00000000 08:01 5 /opt/My Dir/libSpace.so
7ffd00000000-7ffd00001000 r-xp 00000000 00:00 0 [vdso]
7ffd00002000-7ffd00003000 rw-p 00000000 00:00 0
";
        assert_eq!(modules_from_maps(maps), vec!["libobtest.so", "libspace.so"]);
    }

    #[test]
    fn status_fields() {
        let s = "Name:\tob-companion\nUmask:\t0022\nState:\tS\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(tracer_pid(s), Some(0));
        assert_eq!(real_uid(s), Some(1000));
        assert_eq!(tracer_pid("TracerPid:\t4242\n"), Some(4242));
        assert_eq!(tracer_pid("garbage"), None);
    }

    #[test]
    fn environment() {
        assert!(preload_env(env(&[("LD_PRELOAD", "/tmp/x.so")])));
        assert!(preload_env(env(&[("LD_AUDIT", "a.so")])));
        assert!(!preload_env(env(&[("LD_PRELOAD", "  ")])));
        assert!(!preload_env(env(&[])));
        assert!(preload_file("/usr/lib/libjemalloc.so\n"));
        assert!(!preload_file("# nothing\n\n   \n"));
        assert!(display_is_remote("localhost:10.0"));
        assert!(display_is_remote("192.168.1.5:0"));
        assert!(display_is_remote("[::1]:10"));
        for d in [":0", ":1.0", "unix:0", "unix/:0", "/tmp/.X11-unix/X0", ""] {
            assert!(!display_is_remote(d), "{d}");
        }
        assert!(remote_session_env(env(&[(
            "SSH_CONNECTION",
            "10.0.0.1 5555 10.0.0.2 22"
        )])));
        assert!(remote_session_env(env(&[("XRDP_SESSION", "1")])));
        assert!(remote_session_env(env(&[("DISPLAY", "localhost:10.0")])));
        assert!(!remote_session_env(env(&[
            ("DISPLAY", ":0"),
            ("SSH_TTY", "")
        ])));
    }

    #[test]
    fn heartbeat_jitter() {
        assert_eq!(hb_interval_ms(15, 0.0), 12_000);
        assert_eq!(hb_interval_ms(15, 1.0), 15_000);
        assert_eq!(hb_interval_ms(15, 7.0), 15_000, "clamped");
        let xs: Vec<u64> = (0..2000).map(|_| next_hb_ms(15)).collect();
        assert!(xs.iter().all(|x| (12_000..=15_000).contains(x)));
        // the app's own timing never trips the server rule (expected sd ~866 ms at 15 s)
        let mut t = 0u64;
        let arrivals: Vec<u64> = std::iter::once(0)
            .chain(xs.iter().take(200).map(|x| {
                t += x;
                t
            }))
            .collect();
        for end in 21..arrivals.len() {
            assert!(!hb_rhythm_suspicious(&arrivals[..end], 15, 20, 150));
        }
        let fixed: Vec<u64> = (0..21).map(|i| i * 15_000).collect();
        assert!(hb_rhythm_suspicious(&fixed, 15, 20, 150));
    }

    #[test]
    fn logind_remote_sessions() {
        let ssh = "UID=1000
USER=u
ACTIVE=1
STATE=active
REMOTE=1
REMOTE_HOST=10.0.0.5
SERVICE=sshd
TYPE=tty
";
        let local = "UID=1000
STATE=active
REMOTE=0
SERVICE=gdm-password
TYPE=wayland
";
        let s = |t| parse_logind_session(t).unwrap();
        assert!(
            remote_from_logind(&[s(local), s(ssh)], 1000),
            "a second, remote session counts"
        );
        assert!(!remote_from_logind(&[s(local)], 1000));
        assert!(
            !remote_from_logind(&[s(ssh)], 1001),
            "another user's session"
        );
        let closing = ssh.replace("STATE=active", "STATE=closing");
        assert!(
            !remote_from_logind(&[s(&closing)], 1000),
            "closing sessions ignored"
        );
        let rdp = "UID=1000
STATE=online
REMOTE=0
SERVICE=xrdp-sesman
";
        assert!(
            remote_from_logind(&[s(rdp)], 1000),
            "known remote login service"
        );
        assert!(
            parse_logind_session(
                "STATE=active
"
            )
            .is_none(),
            "no uid = unusable"
        );
        assert!(
            !remote_from_logind(&[], 1000),
            "no logind = no flag (headless is not remote)"
        );
    }

    #[test]
    fn remote_desktop_ports() {
        let head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
";
        // 3389 = 0x0D3D, 5900 = 0x170C
        let rdp = format!("{head}   0: 0100007F:0D3D 0200A8C0:C350 01 00000000:00000000 00:00000000 00000000  1000 0 1
");
        let vnc = format!("{head}   0: 0100007F:170C 0200A8C0:C350 01 00000000:00000000 00:00000000 00000000  1000 0 1
");
        let listen = format!("{head}   0: 00000000:0D3D 00000000:0000 0A 00000000:00000000 00:00000000 00000000  0 0 1
");
        let client = format!("{head}   0: 0100007F:C350 0200A8C0:170C 01 00000000:00000000 00:00000000 00000000  1000 0 1
");
        assert!(remote_desktop_connection(&rdp) && remote_desktop_connection(&vnc));
        assert!(!remote_desktop_connection(&listen), "listening only");
        assert!(
            !remote_desktop_connection(&client),
            "this computer is the VNC client"
        );
    }
}
