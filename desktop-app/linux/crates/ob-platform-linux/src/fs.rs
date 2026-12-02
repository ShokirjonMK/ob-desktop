//! Rooted read-only file access. Production uses `/`; tests use a fixture tree, so every parser runs without real hardware.
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Fs {
    root: PathBuf,
}

/// Values firmware vendors put in DMI/serial fields when there is no real value. Treated as "absent".
pub const PLACEHOLDERS: &[&str] = &[
    "",
    "to be filled by o.e.m.",
    "to be filled by oem",
    "default string",
    "system serial number",
    "system product name",
    "not specified",
    "not applicable",
    "none",
    "n/a",
    "0",
    "00000000",
    "0123456789",
    "123456789",
    "oem",
    "o.e.m.",
    "invalid",
    "unknown",
    "base board serial number",
    "chassis serial number",
    "03000200-0400-0500-0006-000700080009",
    "00000000-0000-0000-0000-000000000000",
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
];

/// `Some(trimmed)` unless the value is a known placeholder / all zeros / all `f`.
pub fn meaningful(v: &str) -> Option<String> {
    let t = v.trim().trim_matches(char::from(0)).trim();
    let l = t.to_ascii_lowercase();
    if PLACEHOLDERS.contains(&l.as_str())
        || l.chars().all(|c| c == '0' || c == '-' || c == ' ')
        || l.chars().all(|c| c == 'f' || c == '-')
    {
        return None;
    }
    Some(t.to_string())
}

impl Default for Fs {
    fn default() -> Self {
        Fs {
            root: PathBuf::from("/"),
        }
    }
}

impl Fs {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Fs { root: root.into() }
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel.trim_start_matches('/'))
    }

    /// Trimmed UTF-8 (lossy) content, at most 64 KiB; `None` if missing / unreadable (e.g. root-only DMI files).
    pub fn read(&self, rel: &str) -> Option<String> {
        let b = self.read_bytes(rel, 64 * 1024)?;
        Some(String::from_utf8_lossy(&b).trim().to_string())
    }

    /// `read` + placeholder filter.
    pub fn read_meaningful(&self, rel: &str) -> Option<String> {
        self.read(rel).and_then(|s| meaningful(&s))
    }

    pub fn read_bytes(&self, rel: &str, max: usize) -> Option<Vec<u8>> {
        use std::io::Read;
        let f = std::fs::File::open(self.path(rel)).ok()?;
        let mut v = Vec::new();
        f.take(max as u64).read_to_end(&mut v).ok()?;
        Some(v)
    }

    pub fn exists(&self, rel: &str) -> bool {
        self.path(rel).exists()
    }

    /// Error kind when opening (to tell "absent" from "permission denied").
    pub fn open_error(&self, rel: &str) -> Option<std::io::ErrorKind> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.path(rel))
            .err()
            .map(|e| e.kind())
    }

    /// Sorted entry names of a directory (empty when missing).
    pub fn list(&self, rel: &str) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.path(rel))
            .map(|it| {
                it.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    /// Final path component of a symlink target (e.g. the driver name of `.../device/driver`).
    pub fn link_name(&self, rel: &str) -> Option<String> {
        let t = std::fs::read_link(self.path(rel)).ok()?;
        Path::new(&t)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
    }

    /// Full symlink target as text (relative as stored).
    pub fn link_target(&self, rel: &str) -> Option<String> {
        std::fs::read_link(self.path(rel))
            .ok()
            .map(|t| t.to_string_lossy().into_owned())
    }
}

/// `KEY=value` lines (os-release, udev db `E:` lines handled by the caller). Strips quotes.
pub fn kv_lines(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with('#') {
                return None;
            }
            let (k, v) = l.split_once('=')?;
            Some((
                k.trim().to_string(),
                v.trim().trim_matches('"').trim_matches('\'').to_string(),
            ))
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod testutil {
    use std::path::PathBuf;

    /// A throw-away fixture tree under the target dir.
    pub struct Tree {
        pub root: PathBuf,
    }

    impl Tree {
        pub fn new(name: &str) -> Tree {
            let root = std::env::temp_dir().join(format!(
                "obfx-{}-{}-{}",
                name,
                std::process::id(),
                rand_suffix()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            Tree { root }
        }
        pub fn file(&self, rel: &str, content: impl AsRef<[u8]>) -> &Self {
            let p = self.root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, content).unwrap();
            self
        }
        pub fn link(&self, rel: &str, target: &str) -> &Self {
            let p = self.root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let _ = std::fs::remove_file(&p);
            std::os::unix::fs::symlink(target, p).unwrap();
            self
        }
        pub fn fs(&self) -> super::Fs {
            super::Fs::new(&self.root)
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn rand_suffix() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        N.fetch_add(1, Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_absent() {
        for p in [
            "To be filled by O.E.M.",
            "Default string",
            "0",
            "00000000-0000-0000-0000-000000000000",
            "  ",
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
            "System Serial Number",
        ] {
            assert_eq!(meaningful(p), None, "{p}");
        }
        assert_eq!(meaningful(" PF2ABCDE \n").as_deref(), Some("PF2ABCDE"));
    }

    #[test]
    fn kv_parsing() {
        let v =
            kv_lines("ID=ubuntu\nVERSION_ID=\"24.04\"\n# x=y\nPRETTY_NAME='Ubuntu 24.04 LTS'\n");
        assert_eq!(v[0], ("ID".into(), "ubuntu".into()));
        assert_eq!(v[1].1, "24.04");
        assert_eq!(v[2].1, "Ubuntu 24.04 LTS");
    }

    #[test]
    fn rooted_reads() {
        let t = testutil::Tree::new("fs");
        t.file("sys/x", "  hello \n")
            .link("sys/l", "../../bus/pci/drivers/amdgpu");
        let fs = t.fs();
        assert_eq!(fs.read("/sys/x").as_deref(), Some("hello"));
        assert_eq!(fs.read("sys/missing"), None);
        assert_eq!(fs.link_name("sys/l").as_deref(), Some("amdgpu"));
        assert_eq!(fs.list("sys"), vec!["l", "x"]);
    }
}
