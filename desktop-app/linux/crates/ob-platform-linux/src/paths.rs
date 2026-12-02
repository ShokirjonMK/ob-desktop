//! File locations (XDG Base Directory spec). Nothing secret is stored: the AK blob is encrypted by the TPM itself.
use std::path::PathBuf;

/// System config written by the package (root-owned, conffile): server URL, pins, policy public key.
pub const SYSTEM_CONFIG: &str = "/etc/ob-companion/config.json";

#[derive(Debug, Clone)]
pub struct Paths {
    pub config_file: PathBuf,
    /// per-user state: reg number, drift baseline, AK blob, last policy (`~/.local/state/ob-companion`)
    pub state_dir: PathBuf,
    /// sockets + lock (`$XDG_RUNTIME_DIR/ob-companion`, 0700)
    pub runtime_dir: PathBuf,
}

fn env_path(k: &str) -> Option<PathBuf> {
    std::env::var_os(k)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

impl Paths {
    pub fn from_env() -> Paths {
        let home = env_path("HOME").unwrap_or_else(|| PathBuf::from("/tmp"));
        let state = env_path("XDG_STATE_HOME")
            .unwrap_or_else(|| home.join(".local/state"))
            .join("ob-companion");
        let uid = unsafe_free_uid();
        let runtime = env_path("XDG_RUNTIME_DIR")
            .unwrap_or_else(|| std::env::temp_dir().join(format!("ob-companion-{uid}")))
            .join("ob-companion");
        // OB_CONFIG test override: debug builds and the LAN/dev package only (audit L-06); release = the root-owned conffile
        #[cfg(any(debug_assertions, feature = "dev-env"))]
        let config_file = env_path("OB_CONFIG").unwrap_or_else(|| PathBuf::from(SYSTEM_CONFIG));
        #[cfg(not(any(debug_assertions, feature = "dev-env")))]
        let config_file = PathBuf::from(SYSTEM_CONFIG);
        Paths {
            config_file,
            state_dir: state,
            runtime_dir: runtime,
        }
    }

    pub fn ctl_socket(&self) -> PathBuf {
        self.runtime_dir.join("ctl.sock")
    }

    pub fn lock_file(&self) -> PathBuf {
        self.runtime_dir.join("instance.lock")
    }

    /// Create the state and runtime dirs with mode 0700.
    pub fn ensure(&self) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        for d in [&self.state_dir, &self.runtime_dir] {
            std::fs::create_dir_all(d)?;
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
}

/// Real uid without unsafe: the `Uid:` line of /proc/self/status. (NOT the owner of /proc/self: after
/// `prctl(PR_SET_DUMPABLE, 0)`, see `tamper::harden`, /proc/self is owned by root.)
pub fn unsafe_free_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| ob_core::tamper::real_uid(&s))
        .or_else(|| std::fs::metadata("/proc/self").map(|m| m.uid()).ok())
        .unwrap_or(0)
}
