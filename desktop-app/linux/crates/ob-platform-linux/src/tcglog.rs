//! Where the app gets the TCG measured-boot log for `register/finish.tcg_log` (1.0.11, review H2).
//!
//! The kernel's `/sys/kernel/security/tpm0/binary_bios_measurements` is root-only (0440 root:root) on most distributions and
//! the app runs as the desktop user. A root oneshot at boot (`ob-companion-tcglog.service`, also run by the package scripts)
//! therefore copies it to `/run/ob-companion/tcg-log.bin` (root-owned 0644 in the root-owned 0755 directory: users cannot
//! create, replace or link anything there). The copy needs no trust: the server replays the log into the TPM-signed quote,
//! a changed copy only makes the registration's own check fail. Reading order: the kernel file itself (root, or a distro
//! that makes it readable), then the copy. Nothing found / too large = the field is omitted (the server's policy decides).
//! Test override (debug builds and the LAN / dev package only, like `OB_TCTI`): env `OB_TCG_LOG` = the only file read.
use ob_core::tcglog::RAW_MAX;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub const KERNEL_LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";
pub const COPY_DIR: &str = "/run/ob-companion";
pub const COPY_NAME: &str = "tcg-log.bin";

/// Up to `max + 1` bytes of a file that is opened without following a symlink; None when it cannot be read. `root_only` = the
/// file must be root-owned and writable by nobody else (the copy); securityfs files have size 0 in stat, so only the read
/// length counts.
fn read_bounded(path: &Path, max: usize, root_only: bool) -> Option<Vec<u8>> {
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let md = f.metadata().ok()?;
    if !md.is_file() || (root_only && (md.uid() != 0 || md.mode() & 0o022 != 0)) {
        return None;
    }
    let mut v = Vec::new();
    Read::take(&mut f, max as u64 + 1)
        .read_to_end(&mut v)
        .ok()?;
    Some(v)
}

/// The directory of the copy must be a real directory owned by root and not writable by others.
fn dir_ok(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir)
        .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// The raw log for this registration (None = none to send; also when it is larger than [`RAW_MAX`]).
pub fn read() -> Option<Vec<u8>> {
    #[cfg(any(debug_assertions, feature = "dev-env"))]
    if let Some(p) = std::env::var_os("OB_TCG_LOG") {
        return read_bounded(Path::new(&p), RAW_MAX, false)
            .filter(|v| v.len() <= RAW_MAX && !v.is_empty());
    }
    read_from(Path::new(KERNEL_LOG), Path::new(COPY_DIR), true)
}

/// [`read`] with explicit places (tests): the kernel file first, then the root helper's copy.
pub fn read_from(kernel: &Path, copy_dir: &Path, root_only: bool) -> Option<Vec<u8>> {
    let ok = |v: &Vec<u8>| !v.is_empty() && v.len() <= RAW_MAX;
    if let Some(v) = read_bounded(kernel, RAW_MAX, false).filter(ok) {
        return Some(v);
    }
    if root_only && !dir_ok(copy_dir) {
        return None;
    }
    read_bounded(&copy_dir.join(COPY_NAME), RAW_MAX, root_only).filter(ok)
}

/// Root helper (`ob-companion tcg-log-sync`): copy the kernel's log to `/run/ob-companion/tcg-log.bin`. Returns its size or why
/// there is no copy (`no_log` | `too_large` | `bad_dir` | `write`); a stale copy is removed in every failure case.
pub fn sync() -> Result<usize, &'static str> {
    sync_at(Path::new(KERNEL_LOG), Path::new(COPY_DIR), true)
}

/// [`sync`] with explicit places (tests). `root_only` = the directory must be root-owned (production).
pub fn sync_at(kernel: &Path, dir: &Path, root_only: bool) -> Result<usize, &'static str> {
    if std::fs::symlink_metadata(dir).is_err() {
        // normally created by systemd-tmpfiles (usr/lib/tmpfiles.d/ob-companion.conf)
        let _ = std::fs::DirBuilder::new().mode(0o755).create(dir);
    }
    let dir_good = if root_only {
        dir_ok(dir)
    } else {
        std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
    };
    if !dir_good {
        return Err("bad_dir");
    }
    let dst = dir.join(COPY_NAME);
    let raw = match read_bounded(kernel, RAW_MAX, false) {
        Some(v) if v.len() > RAW_MAX => Err("too_large"),
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err("no_log"),
    };
    let raw = match raw {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&dst);
            return Err(e);
        }
    };
    let tmp = dir.join(".tcg-log.tmp");
    let _ = std::fs::remove_file(&tmp);
    let w = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o644)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(&raw)?;
            // the process umask (077) must not make the copy unreadable for the desktop user
            f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
            f.sync_all()
        })
        .and_then(|_| std::fs::rename(&tmp, &dst));
    if w.is_err() {
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&dst);
        return Err("write");
    }
    Ok(raw.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ob-tcg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn copy_and_read_back() {
        let d = tmp("copy");
        let kernel = d.join("binary_bios_measurements");
        let run = d.join("run");
        // no kernel log: no copy, a stale one is removed
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(run.join(COPY_NAME), b"stale").unwrap();
        assert_eq!(sync_at(&kernel, &run, false), Err("no_log"));
        assert!(!run.join(COPY_NAME).exists());
        std::fs::write(&kernel, b"LOG-BYTES").unwrap();
        assert_eq!(sync_at(&kernel, &run, false), Ok(9));
        let md = std::fs::metadata(run.join(COPY_NAME)).unwrap();
        assert_eq!(md.mode() & 0o777, 0o644, "readable by the desktop user");
        // the kernel file wins; without it the copy is read
        assert_eq!(
            read_from(&kernel, &run, false).as_deref(),
            Some(&b"LOG-BYTES"[..])
        );
        assert_eq!(
            read_from(&d.join("absent"), &run, false).as_deref(),
            Some(&b"LOG-BYTES"[..])
        );
        // too large: refused at both ends, the copy removed
        std::fs::write(&kernel, vec![1u8; RAW_MAX + 1]).unwrap();
        assert_eq!(sync_at(&kernel, &run, false), Err("too_large"));
        assert!(!run.join(COPY_NAME).exists());
        assert_eq!(read_from(&kernel, &run, false), None);
        // a symlink as the copy is never followed
        std::fs::write(d.join("other"), b"OTHER").unwrap();
        std::os::unix::fs::symlink(d.join("other"), run.join(COPY_NAME)).unwrap();
        assert_eq!(read_from(&d.join("absent"), &run, false), None);
        // the directory itself must not be a symlink
        let link = d.join("linkdir");
        std::os::unix::fs::symlink(&run, &link).unwrap();
        std::fs::write(&kernel, b"X").unwrap();
        assert_eq!(sync_at(&kernel, &link, false), Err("bad_dir"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Production rule: the copy (and its directory) must be root-owned and writable by nobody else.
    #[test]
    fn copy_must_be_root_owned_when_root_only() {
        let d = tmp("own");
        let run = d.join("run");
        std::fs::create_dir_all(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(run.join(COPY_NAME), b"LOG").unwrap();
        std::fs::set_permissions(run.join(COPY_NAME), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let am_root = crate::paths::unsafe_free_uid() == 0;
        assert_eq!(
            read_from(&d.join("absent"), &run, true).is_some(),
            am_root,
            "only a root-owned copy counts"
        );
        // group / world writable: never
        std::fs::set_permissions(run.join(COPY_NAME), std::fs::Permissions::from_mode(0o666))
            .unwrap();
        assert_eq!(read_from(&d.join("absent"), &run, true), None);
        std::fs::set_permissions(run.join(COPY_NAME), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(read_from(&d.join("absent"), &run, true), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
