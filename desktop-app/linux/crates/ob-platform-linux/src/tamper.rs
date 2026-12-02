//! Tamper signals on Linux (spec TAMPER.md 3, Linux column). Every probe is best effort and cheap: an error means the flag
//! is NOT added; the app never blocks itself (the server decides). What is read:
//!
//! * `debugger`: `TracerPid` in `/proc/self/status` != 0
//! * `preload`: `LD_PRELOAD` / `LD_AUDIT` non-empty, or `/etc/ld.so.preload` names a library
//! * `remote_session`: `SSH_CONNECTION` / `SSH_CLIENT` / `SSH_TTY` / `XRDP_SESSION` set, or `DISPLAY` with a host part
//! * `remote_control` / `automation_tool`: names in `/proc/<pid>/comm` (only the entries this user can read)
//! * `bin_location`: `/proc/self/exe` is not `/usr/bin/ob-companion`, is not owned by root, is group/world writable, or
//!   this user may write it (`access(W_OK)`, true for root)
//! * `browser_debug`: a running browser (same names as the local-port caller check) whose `/proc/<pid>/cmdline` has
//!   `--remote-debugging-port` / `-pipe` / `-address` (OBSERVE only: the app does not block anything itself)
//! * `integrity_fail`: SHA-256 of the running binary differs from the package manifest `/usr/lib/ob-companion/binary.sha256`
//!   (written by the package build; must be root-owned and not group/world writable). No manifest = developer build = no
//!   flag; a binary replaced under a running instance (` (deleted)`) is not checked (the package scripts restart it)
//! * `mods`: executable `.so` mappings in `/proc/self/maps` outside `/usr/lib`, `/lib`, `/usr/lib64`, `/lib64`
//! * `bin_sha256`: SHA-256 of the bytes behind `/proc/self/exe` (the running inode, even if the file was replaced)
//! * `code_sig`: always `unsupported` (no run-time code signing on Linux; package signatures are checked by apt/dnf at
//!   install time). `hook` and `injected_input` are not detected on Linux v1 and never sent.
//!
//! The SHA-256 and the maps scan are cached for [`CACHE_TTL`]; [`Probe::refresh`] drops the cache (inventory interval).
use crate::fs::Fs;
use ob_core::tamper;
use serde_json::Value;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const CACHE_TTL: Duration = Duration::from_secs(60);
const SELF_EXE: &str = "/proc/self/exe";

#[allow(unsafe_code)]
mod sys {
    /// `prctl(PR_SET_DUMPABLE, 0)`: no core dumps, no ptrace attach by other processes of the same user without
    /// CAP_SYS_PTRACE. /proc/self/* of this process becomes root-owned, but the process itself can still read its own
    /// status / maps / exe (same thread group), which is all the probes need (checked by the E2E test).
    pub fn set_not_dumpable() -> bool {
        let z: libc::c_ulong = 0; // prctl is variadic: pass full-width unsigned longs
                                  // SAFETY: prctl with integer arguments only; no memory is passed.
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, z, z, z, z) == 0 }
    }

    pub fn dumpable() -> Option<bool> {
        let z: libc::c_ulong = 0;
        // SAFETY: as above.
        let r = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, z, z, z, z) };
        (r >= 0).then_some(r != 0)
    }

    /// access(path, W_OK) with the REAL uid/gid (what this user could do to the file).
    pub fn writable(path: &str) -> bool {
        let Ok(c) = std::ffi::CString::new(path) else {
            return false;
        };
        // SAFETY: c is a valid NUL-terminated string that outlives the call.
        unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
    }
}

/// Call once at startup (TAMPER.md 3, TAVSIYA). Returns false if the kernel refused.
pub fn harden() -> bool {
    sys::set_not_dumpable()
}

/// Current `PR_GET_DUMPABLE` (diagnostics).
pub fn dumpable() -> Option<bool> {
    sys::dumpable()
}

/// SHA-256 (hex) of the running executable (streamed: debug builds are > 100 MB).
pub fn exe_sha256() -> Option<String> {
    let mut f = std::fs::File::open(SELF_EXE).ok()?;
    ob_core::crypto::sha256_hex_reader(&mut f).ok()
}

/// The running binary was replaced on disk (package upgrade under a running instance).
fn exe_deleted() -> bool {
    std::fs::read_link(SELF_EXE).is_ok_and(|l| l.to_string_lossy().ends_with(" (deleted)"))
}

/// `bin_location` (see module docs). None = could not be checked (no flag).
pub fn bin_location() -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let link = std::fs::read_link(SELF_EXE).ok()?;
    let link = link.to_string_lossy();
    // a package upgrade replaces the file under a running instance: " (deleted)"; the package scripts stop old instances
    let path = link.strip_suffix(" (deleted)").unwrap_or(&link);
    if path != tamper::INSTALLED_BIN {
        return Some(true);
    }
    let m = std::fs::metadata(SELF_EXE).ok()?; // the running inode
    Some(m.uid() != 0 || m.mode() & 0o022 != 0 || sys::writable(SELF_EXE))
}

#[derive(Default)]
struct Cache {
    hash: Option<(Instant, String)>,
    mods: Option<(Instant, Vec<String>)>,
}

pub struct Probe {
    fs: Fs,
    /// production: the manifest must be root-owned and not writable by group/other (tests with fixture trees switch it off)
    manifest_owner_check: bool,
    cache: Mutex<Cache>,
}

impl Default for Probe {
    fn default() -> Self {
        Probe::new(Fs::default())
    }
}

impl Probe {
    /// `fs` roots `/proc` and `/etc` reads (tests use fixture trees); `/proc/self/exe` checks always use the real system.
    pub fn new(fs: Fs) -> Self {
        Probe {
            fs,
            manifest_owner_check: true,
            cache: Mutex::new(Cache::default()),
        }
    }

    /// Forget cached hash and module list (called on the inventory interval).
    pub fn refresh(&self) {
        if let Ok(mut c) = self.cache.lock() {
            *c = Cache::default();
        }
    }

    /// SHA-256 of the running binary (cached); all zeros if it cannot be read (the server then sees `bin_unknown`).
    pub fn bin_sha256(&self) -> String {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((t, h)) = &c.hash {
            if t.elapsed() < CACHE_TTL {
                return h.clone();
            }
        }
        let h = exe_sha256().unwrap_or_else(|| "0".repeat(64));
        c.hash = Some((Instant::now(), h.clone()));
        h
    }

    /// Reportable modules of this process (cached).
    pub fn mods(&self) -> Vec<String> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((t, m)) = &c.mods {
            if t.elapsed() < CACHE_TTL {
                return m.clone();
            }
        }
        let m = self
            .fs
            .read_bytes("/proc/self/maps", 4 << 20)
            .map(|b| tamper::modules_from_maps(&String::from_utf8_lossy(&b)))
            .unwrap_or_default();
        c.mods = Some((Instant::now(), m.clone()));
        m
    }

    /// P-05: the system's own view (Windows 1.0.4 `RemoteSessions`): any live logind session of this user that is remote
    /// (`REMOTE=1`, ssh / xrdp / remote-desktop login service), or an established RDP / VNC connection on this computer's
    /// RDP / VNC server port. No logind (headless, containers) = nothing to report, never a false flag. The process environment
    /// (`SSH_*`, `XRDP_SESSION`, remote `DISPLAY`) is checked separately by [`tamper::remote_session_env`].
    pub fn remote_by_system(&self) -> bool {
        let me = crate::paths::unsafe_free_uid();
        let mut sessions = vec![];
        if let Ok(rd) = std::fs::read_dir(self.fs.path("/run/systemd/sessions")) {
            for e in rd.flatten().take(256) {
                let name = e.file_name();
                let name = name.to_string_lossy();
                // session files are `<id>` (digits, or `c1`); `<id>.ref` / `.lock` helpers are skipped
                if name.contains('.') {
                    continue;
                }
                if let Some(s) = self
                    .fs
                    .read(&format!("/run/systemd/sessions/{name}"))
                    .and_then(|t| tamper::parse_logind_session(&t))
                {
                    sessions.push(s);
                }
            }
        }
        tamper::remote_from_logind(&sessions, me)
            || ["/proc/net/tcp", "/proc/net/tcp6"].iter().any(|p| {
                self.fs.read_bytes(p, 4 << 20).is_some_and(|b| {
                    tamper::remote_desktop_connection(&String::from_utf8_lossy(&b))
                })
            })
    }

    /// `remote_control` / `automation_tool` from the process list (only readable `/proc/<pid>/comm`).
    pub fn process_flags(&self) -> Vec<&'static str> {
        let mut out = vec![];
        let Ok(rd) = std::fs::read_dir(self.fs.path("/proc")) else {
            return out;
        };
        for e in rd.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if !name.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let Some(f) = self
                .fs
                .read(&format!("/proc/{name}/comm"))
                .and_then(|c| tamper::classify_process(&c))
            {
                if !out.contains(&f) {
                    out.push(f);
                }
            }
        }
        out
    }

    /// `browser_debug`: any process whose command line is a browser with a remote-debugging switch.
    pub fn browser_debug(&self) -> bool {
        let Ok(rd) = std::fs::read_dir(self.fs.path("/proc")) else {
            return false;
        };
        rd.flatten().any(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.bytes().all(|b| b.is_ascii_digit())
                && self
                    .fs
                    .read_bytes(&format!("/proc/{name}/cmdline"), 64 * 1024)
                    .is_some_and(|c| tamper::browser_debug_cmdline(&c))
        })
    }

    /// `integrity_fail` (see module docs). `actual` = SHA-256 of the running binary.
    pub fn integrity_fail(&self, actual: &str) -> bool {
        use std::os::unix::fs::MetadataExt;
        let Some(text) = self.fs.read(tamper::INTEGRITY_MANIFEST) else {
            return false;
        };
        let trusted = !self.manifest_owner_check
            || std::fs::metadata(self.fs.path(tamper::INTEGRITY_MANIFEST))
                .is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0);
        tamper::integrity_fail(Some(&text), trusted, actual)
    }

    /// Client flags right now (`env` = this process's environment; injected for tests).
    pub fn flags_with(
        &self,
        env: impl Fn(&str) -> Option<String>,
        bin_location: bool,
    ) -> Vec<String> {
        let mut f: Vec<String> = vec![];
        if self
            .fs
            .read("/proc/self/status")
            .and_then(|s| tamper::tracer_pid(&s))
            .is_some_and(|p| p != 0)
        {
            f.push("debugger".into());
        }
        if tamper::preload_env(&env)
            || self
                .fs
                .read("/etc/ld.so.preload")
                .is_some_and(|c| tamper::preload_file(&c))
        {
            f.push("preload".into());
        }
        if tamper::remote_session_env(&env) || self.remote_by_system() {
            f.push("remote_session".into());
        }
        if self.browser_debug() {
            f.push("browser_debug".into());
        }
        if !exe_deleted() && self.integrity_fail(&self.bin_sha256()) {
            f.push("integrity_fail".into());
        }
        f.extend(self.process_flags().into_iter().map(String::from));
        if bin_location {
            f.push("bin_location".into());
        }
        f
    }

    pub fn flags(&self) -> Vec<String> {
        self.flags_with(|k| std::env::var(k).ok(), bin_location().unwrap_or(false))
    }

    /// The `tamper` object for `hb` / intent (sorted, unique, bounded by ob_core::tamper::report).
    pub fn report(&self) -> Value {
        tamper::report(
            &self.bin_sha256(),
            "unsupported",
            None,
            self.flags(),
            self.mods(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> (std::path::PathBuf, Fs) {
        let d = std::env::temp_dir().join(format!(
            "ob-tamper-{}-{}",
            std::process::id(),
            &ob_core::crypto::sha256_hex(files.iter().map(|f| f.0).collect::<String>().as_bytes())
                [..8]
        ));
        let _ = std::fs::remove_dir_all(&d);
        for (p, c) in files {
            let f = d.join(p.trim_start_matches('/'));
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, c).unwrap();
        }
        (d.clone(), Fs::new(d))
    }

    #[test]
    fn fixture_flags_and_mods() {
        let (d, fs) = tree(&[
            ("/proc/self/status", "Name:\tx\nTracerPid:\t77\nUid:\t1000\t1000\t1000\t1000\n"),
            (
                "/proc/self/maps",
                "7f00-7f01 r-xp 00000000 08:01 3      /home/u/hack/Inject.so\n7f01-7f02 r-xp 0 08:01 4 /usr/lib/libc.so.6\n",
            ),
            ("/proc/12/comm", "x11vnc\n"),
            ("/proc/13/comm", "xdotool\n"),
            ("/proc/14/comm", "bash\n"),
            ("/etc/ld.so.preload", "# none\n"),
        ]);
        let p = Probe::new(fs);
        let env = |k: &str| (k == "SSH_CLIENT").then(|| "10.0.0.1 5 22".to_string());
        let mut f = p.flags_with(env, true);
        f.sort();
        assert_eq!(
            f,
            vec![
                "automation_tool",
                "bin_location",
                "debugger",
                "remote_control",
                "remote_session"
            ]
        );
        assert_eq!(p.mods(), vec!["inject.so"]);
        let r = tamper::report(&p.bin_sha256(), "unsupported", None, f, p.mods());
        tamper::validate(&r).unwrap();
        assert_eq!(r["code_sig"], "unsupported");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn browser_debug_fixture() {
        let (d, fs) = tree(&[
            (
                "/proc/20/cmdline",
                "/usr/bin/python3\0-c\0x\0--remote-debugging-port=1\0",
            ),
            (
                "/proc/21/cmdline",
                "/usr/lib/chromium/chromium\0--type=renderer\0",
            ),
            ("/proc/22/comm", "chrome\n"),
        ]);
        assert!(!Probe::new(fs).browser_debug());
        let _ = std::fs::remove_dir_all(d);
        let (d, fs) = tree(&[
            (
                "/proc/21/cmdline",
                "/usr/lib/chromium/chromium\0--type=renderer\0",
            ),
            (
                "/proc/23/cmdline",
                "/usr/bin/chromium\0--remote-debugging-port=9222\0--user-data-dir=/tmp/x\0",
            ),
        ]);
        let p = Probe::new(fs);
        assert!(p.browser_debug());
        let mut p2 = Probe::new(Fs::new(d.clone()));
        p2.manifest_owner_check = false;
        assert!(p2
            .flags_with(|_| None, false)
            .contains(&"browser_debug".to_string()));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn integrity_fixture() {
        let me = "ab".repeat(32);
        let other = "cd".repeat(32);
        let manifest = |h: &str| format!("{h}  /usr/bin/ob-companion\n");
        let mk = |h: &str, owner_check: bool| {
            let text = manifest(h);
            let (d, fs) = tree(&[("/usr/lib/ob-companion/binary.sha256", text.as_str())]);
            let mut pr = Probe::new(fs);
            pr.manifest_owner_check = owner_check;
            (d, pr)
        };
        let (d, p) = mk(&me, false);
        assert!(!p.integrity_fail(&me));
        assert!(p.integrity_fail(&other));
        let _ = std::fs::remove_dir_all(d);
        // production owner check: a fixture file is not root-owned -> untrusted -> fail (unless the tests run as root)
        let (d, p) = mk(&me, true);
        assert_eq!(p.integrity_fail(&me), crate::paths::unsafe_free_uid() != 0);
        let _ = std::fs::remove_dir_all(d);
        // no manifest = developer build
        let (d, fs) = tree(&[("/proc/1/comm", "init\n")]);
        assert!(!Probe::new(fs).integrity_fail(&me));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn clean_fixture_has_no_flags() {
        let (d, fs) = tree(&[
            ("/proc/self/status", "TracerPid:\t0\n"),
            (
                "/proc/self/maps",
                "7f01-7f02 r-xp 0 08:01 4 /lib/x86_64-linux-gnu/libc.so.6\n",
            ),
            ("/proc/1/comm", "systemd\n"),
        ]);
        let p = Probe::new(fs);
        assert!(p.flags_with(|_| None, false).is_empty());
        assert!(p.mods().is_empty());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn real_process_after_harden() {
        // what the app does at startup; our own /proc/self reads must keep working
        assert!(harden());
        assert_eq!(dumpable(), Some(false));
        let p = Probe::default();
        let h = p.bin_sha256();
        assert_eq!(h.len(), 64);
        assert_ne!(
            h,
            "0".repeat(64),
            "/proc/self/exe readable when not dumpable"
        );
        assert!(Fs::default()
            .read("/proc/self/status")
            .and_then(|s| tamper::tracer_pid(&s))
            .is_some());
        assert!(Fs::default()
            .read_bytes("/proc/self/maps", 1 << 20)
            .is_some_and(|m| !m.is_empty()));
        assert_eq!(
            bin_location(),
            Some(true),
            "test binary is not /usr/bin/ob-companion"
        );
        assert!(
            crate::paths::unsafe_free_uid()
                == ob_core::tamper::real_uid(
                    &std::fs::read_to_string("/proc/self/status").unwrap()
                )
                .unwrap()
        );
        tamper::validate(&p.report()).unwrap();
    }
}
