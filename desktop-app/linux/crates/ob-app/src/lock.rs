//! Single instance per user session: an exclusive advisory lock (flock) on `$XDG_RUNTIME_DIR/ob-companion/instance.lock`.
//! The lock dies with the process, so a crash never leaves a stale lock behind.
use std::fs::{File, OpenOptions};
use std::path::Path;

pub struct InstanceLock {
    _file: File,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LockError {
    /// another instance holds the lock
    Busy,
    Io(String),
}

pub fn acquire(path: &Path) -> Result<InstanceLock, LockError> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|e| LockError::Io(e.kind().to_string()))?;
    match f.try_lock() {
        Ok(()) => Ok(InstanceLock { _file: f }),
        Err(std::fs::TryLockError::WouldBlock) => Err(LockError::Busy),
        Err(std::fs::TryLockError::Error(e)) => Err(LockError::Io(e.kind().to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_lock_is_busy_and_released_on_drop() {
        let p = std::env::temp_dir().join(format!("oblock-{}", std::process::id()));
        let a = acquire(&p).unwrap();
        assert_eq!(acquire(&p).err(), Some(LockError::Busy));
        drop(a);
        assert!(acquire(&p).is_ok());
        let _ = std::fs::remove_file(p);
    }
}
