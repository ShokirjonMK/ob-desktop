//! Per-user persistent state, ENCRYPTED and integrity-protected (owner requirement: app data must not be readable or
//! alterable by other programs; local state is never trusted, the server is the source of truth).
//!
//! File `~/.local/state/ob-companion/state.bin` (dir 0700, file 0600, process umask 077):
//! `{"v":1,"n":<12-byte nonce b64u>,"c":<AES-256-GCM ciphertext+tag b64u>}`.
//! Key: 32 bytes that exist only SEALED by this machine's TPM (`Tpm::state_key`), kept in an `mlock`ed buffer, zeroized on
//! drop. AAD binds the file to this user and machine: `ob-companion-state-v1|uid=<uid>|mid=<sha256(machine-id)>`.
//! A file that does not decrypt (edited, copied from another user/machine, other TPM, truncated) is DISCARDED: the app
//! starts clean, re-syncs from the server (same EK -> same device_id on re-registration, config re-fetched) and remembers
//! `tampered()` (the spec has no `local_state_tampered` signal yet: noted in the in-memory event ring only).
//! Without a TPM there is no key: state lives in memory only (a TPM-less computer cannot vote anyway).
use ob_platform_linux::harden::Locked;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Store {
    pub install_id: String,
    pub device_id: Option<String>,
    pub reg_number: Option<String>,
    /// canonical text of the last accepted config document
    pub config_doc: Option<String>,
    pub config_seq: u64,
    pub inventory_seq: u64,
    /// fingerprint components of the last inventory sent (local drift log)
    pub last_components: Vec<(String, Option<String>)>,
    pub last_fp_all: Option<String>,
    /// base URL moved to by a signed config (PROTOCOL.md 2.4); None = the bootstrap base of the package
    pub base_url: Option<String>,
    pub base_pins: Vec<String>,
    /// PROTOCOL.md 2.4 band 6: the last config-moved base the ring left (kept in the ring), with its pins
    pub last_good_url: Option<String>,
    pub last_good_pins: Vec<String>,
    /// permanent server refusal code (tpm_untrusted, vm_detected, ...) until the person asks to re-check
    pub rejected: Option<String>,
    pub revoked: Option<String>,
    /// P-17: no registration attempt before this wall-clock time (ms): 5 minutes after a 4xx refusal, longer for
    /// `registration_paused`. Survives restarts and "Qayta ulash" (the server counts every attempt).
    pub reg_not_before: u64,
    /// automatic update (1.0.10): an install handed to the root helper whose outcome is still to be reported to the server
    pub upd_pending: Option<UpdMark>,
    /// the version whose install failed / was rolled back: not tried again for 24 hours (a newer version is tried at once)
    pub upd_failed: Option<UpdMark>,
    /// the held key revocation list (CRYPTO-v2 3.3): seq and revoked kids
    pub krl_seq: i64,
    pub krl_revoked: Vec<String>,
    /// the verified KRL document itself (canonical JSON, 1.0.11): handed to the root update helper with every job
    pub krl_doc: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UpdMark {
    pub version: String,
    pub id: String,
    /// wall-clock ms
    pub at: u64,
}

pub const FILE: &str = "state.bin";
const LEGACY_FILE: &str = "state.json";

pub struct StoreFile {
    path: PathBuf,
    key: Option<Locked<32>>,
    aad: String,
    cache: Mutex<Option<Store>>,
    tampered: AtomicBool,
}

/// AAD: this user + this machine.
pub fn aad_for(uid: u32, machine_id: &str) -> String {
    format!(
        "ob-companion-state-v1|uid={uid}|mid={}",
        ob_core::crypto::sha256_hex(machine_id.trim().as_bytes())
    )
}

fn seal(key: &[u8; 32], aad: &str, plain: &[u8]) -> Option<Vec<u8>> {
    let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).ok()?);
    let n = ob_core::crypto::random::<12>();
    let mut buf = plain.to_vec();
    k.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(n),
        Aad::from(aad.as_bytes()),
        &mut buf,
    )
    .ok()?;
    let doc =
        serde_json::json!({"v": 1, "n": ob_core::crypto::b64(&n), "c": ob_core::crypto::b64(&buf)});
    Some(doc.to_string().into_bytes())
}

fn open(key: &[u8; 32], aad: &str, file: &[u8]) -> Option<Vec<u8>> {
    let v: serde_json::Value = serde_json::from_slice(file).ok()?;
    if v["v"] != 1 {
        return None;
    }
    let n: [u8; 12] = ob_core::crypto::b64d(v["n"].as_str()?)
        .ok()?
        .try_into()
        .ok()?;
    let mut c = ob_core::crypto::b64d(v["c"].as_str()?).ok()?;
    let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).ok()?);
    let plain = k
        .open_in_place(
            Nonce::assume_unique_for_key(n),
            Aad::from(aad.as_bytes()),
            &mut c,
        )
        .ok()?;
    Some(plain.to_vec())
}

impl StoreFile {
    /// `key` = the TPM-unsealed state key (None without a TPM: memory only).
    pub fn new(state_dir: &Path, key: Option<&[u8]>, aad: String) -> Self {
        let key = key
            .and_then(|k| <&[u8; 32]>::try_from(k).ok())
            .map(Locked::new);
        let s = StoreFile {
            path: state_dir.join(FILE),
            key,
            aad,
            cache: Mutex::new(None),
            tampered: AtomicBool::new(false),
        };
        // a plaintext file from a pre-release build: never trusted, removed
        let _ = std::fs::remove_file(state_dir.join(LEGACY_FILE));
        s
    }

    /// Open with the real TPM key and the real uid / machine-id.
    pub fn open_tpm(state_dir: &Path, tpm: &dyn ob_platform_linux::Tpm) -> Self {
        let key = tpm.state_key().ok();
        let mid = std::fs::read_to_string("/etc/machine-id").unwrap_or_default();
        StoreFile::new(
            state_dir,
            key.as_ref().map(|k| k.as_slice()),
            aad_for(ob_platform_linux::paths::unsafe_free_uid(), &mid),
        )
    }

    /// The file existed but failed authentication (edited / copied / other machine) and was discarded.
    pub fn tampered(&self) -> bool {
        self.tampered.load(Ordering::Relaxed)
    }

    fn read_file(&self) -> Store {
        let Some(key) = &self.key else {
            return Store::default();
        };
        let Ok(bytes) = std::fs::read(&self.path) else {
            return Store::default();
        };
        match open(key.get(), &self.aad, &bytes)
            .and_then(|p| serde_json::from_slice::<Store>(&p).ok())
        {
            Some(s) => s,
            None => {
                self.tampered.store(true, Ordering::Relaxed);
                let _ = std::fs::remove_file(&self.path);
                log::warn!("local state failed authentication: discarded, re-sync from the server");
                Store::default()
            }
        }
    }

    pub fn load(&self) -> Store {
        let mut g = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            *g = Some(self.read_file());
        }
        let mut s = g.clone().unwrap_or_default();
        drop(g);
        if s.install_id.len() != 22 {
            s.install_id = ob_core::proto::nonce16();
            self.save(&s);
        }
        s
    }

    pub fn save(&self, s: &Store) {
        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(s.clone());
        let Some(key) = &self.key else { return };
        let Ok(plain) = serde_json::to_vec(s) else {
            return;
        };
        let plain = zeroize::Zeroizing::new(plain);
        let Some(bytes) = seal(key.get(), &self.aad, &plain) else {
            return;
        };
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = self.path.with_extension("tmp");
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
        {
            if f.write_all(&bytes).is_ok() && f.sync_all().is_ok() {
                let _ = std::fs::rename(&tmp, &self.path);
            }
        }
    }

    pub fn update(&self, f: impl FnOnce(&mut Store)) -> Store {
        let mut s = self.load();
        f(&mut s);
        self.save(&s);
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("obstore-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn encrypted_roundtrip_private_and_not_plaintext() {
        let d = dir("rt");
        let k = [9u8; 32];
        let f = StoreFile::new(&d, Some(&k), aad_for(1000, "m1"));
        let s = f.load();
        f.update(|s| s.device_id = Some("a".repeat(32)));
        let raw = std::fs::read_to_string(d.join(FILE)).unwrap();
        assert!(
            !raw.contains("aaaaaaaa") && !raw.contains("device_id") && !raw.contains(&s.install_id),
            "state must not be plaintext"
        );
        let again = StoreFile::new(&d, Some(&k), aad_for(1000, "m1")).load();
        assert_eq!(again.device_id.as_deref(), Some("a".repeat(32).as_str()));
        assert_eq!(again.install_id, s.install_id);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(d.join(FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn edited_copied_or_other_key_is_discarded_and_flagged() {
        let d = dir("tamper");
        let k = [9u8; 32];
        StoreFile::new(&d, Some(&k), aad_for(1000, "m1"))
            .update(|s| s.reg_number = Some("OB-X".into()));
        // 1) flip one byte of the ciphertext
        let mut b = std::fs::read(d.join(FILE)).unwrap();
        let i = b.len() - 10;
        b[i] = if b[i] == b'A' { b'B' } else { b'A' };
        std::fs::write(d.join(FILE), &b).unwrap();
        let f = StoreFile::new(&d, Some(&k), aad_for(1000, "m1"));
        assert_eq!(f.load().reg_number, None);
        assert!(f.tampered());
        // 2) valid file, but another machine / user (AAD) or another TPM (key)
        StoreFile::new(&d, Some(&k), aad_for(1000, "m1"))
            .update(|s| s.reg_number = Some("OB-X".into()));
        let copied = StoreFile::new(&d, Some(&k), aad_for(1000, "other-machine"));
        assert_eq!(copied.load().reg_number, None);
        assert!(copied.tampered());
        StoreFile::new(&d, Some(&k), aad_for(1000, "m1"))
            .update(|s| s.reg_number = Some("OB-X".into()));
        let other_tpm = StoreFile::new(&d, Some(&[1u8; 32]), aad_for(1000, "m1"));
        assert_eq!(other_tpm.load().reg_number, None);
        assert!(other_tpm.tampered());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn without_tpm_memory_only() {
        let d = dir("mem");
        let f = StoreFile::new(&d, None, aad_for(1, "m"));
        f.update(|s| s.reg_number = Some("OB-X".into()));
        assert_eq!(f.load().reg_number.as_deref(), Some("OB-X"));
        assert!(!d.join(FILE).exists());
        let _ = std::fs::remove_dir_all(d);
    }
}
