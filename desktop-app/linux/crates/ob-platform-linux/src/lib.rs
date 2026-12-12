//! ob-platform-linux: everything that touches Linux.
//!
//! * [`Tpm`] trait + `tpm` (feature `tpm`): TPM 2.0 through the system tpm2-tss (`tss-esapi`, `/dev/tpmrm0`)
//! * [`fs::Fs`]: rooted, read-only file access (tests point it at fixture trees)
//! * `inventory`: DMI, CPU, memory, disks, GPU, displays (EDID), network, USB, OS, Secure Boot (sysfs/procfs/udev db)
//! * `virt`: `systemd-detect-virt`-style VM / container / WSL detection (CPUID, DMI strings, cgroup/mountinfo)
//! * `paths`: XDG locations of config/state/runtime files
//! * `tamper`: TAMPER.md signals (debugger, preload, remote session/control, automation, binary location, modules)
//!
//! All hardware access is READ-ONLY. Nothing here writes to the machine except the app's own state files.
//! `unsafe` exists only in `ifaddrs` (getifaddrs(3)) and `tamper::sys` (prctl, access); both are small and audited.
#![deny(unsafe_code)]

pub mod callers;
pub mod edid;
pub mod fs;
/// `unsafe` only for prctl / setrlimit / umask / seccomp / mlock (process self-protection).
pub mod harden;
pub mod inventory;
pub mod paths;
/// `unsafe` only in its small `sys` part (prctl, access).
pub mod tamper;
/// TCG measured-boot log: kernel file / root helper copy (register/finish.tcg_log, 1.0.11)
pub mod tcglog;
pub mod virt;

pub mod cpuid;
#[allow(unsafe_code)]
pub mod ifaddrs;

#[cfg(feature = "tpm")]
pub mod tpm;

pub mod fake;

use ob_core::Result;
use std::sync::Arc;

/// What the app could do with the TPM. Never panics, never blocks for long.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpmStatus {
    /// `/dev/tpmrm0` usable and it answers as a TPM 2.0
    Present,
    /// no TPM 2.0 device at all (no `/dev/tpmrm0`, TPM disabled in firmware, TPM 1.2 only, container/WSL)
    Absent,
    /// the device exists but this user may not open it (not in group `tss`, udev rule not applied yet)
    NoAccess,
    /// TPM / tpm2-tss returned an error (code as text) or the library is missing
    Error(String),
}

impl TpmStatus {
    /// `ok` | `absent` | `no_access` | `error(code)` (what `diag` and the inventory print)
    pub fn label(&self) -> String {
        match self {
            TpmStatus::Present => "ok".into(),
            TpmStatus::Absent => "absent".into(),
            TpmStatus::NoAccess => "no_access".into(),
            TpmStatus::Error(c) => format!("error({c})"),
        }
    }
    pub fn is_present(&self) -> bool {
        matches!(self, TpmStatus::Present)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmFacts {
    /// 4-char TPM manufacturer id ("IFX", "STM", "INTC", "AMD", "NTC", "IBM" = swtpm, ...)
    pub manufacturer: String,
    /// `major.minor` of TPM2_PT_FIRMWARE_VERSION_1 (inventory `tpm.fw_version`)
    pub firmware: String,
    /// both firmware words, hex (diagnostics)
    pub firmware_raw: String,
    pub spec: String,
    /// TPM2_PT_VENDOR_STRING_1..4
    pub vendor_string: String,
    pub revision: Option<u32>,
    /// discrete | firmware | virtual | unknown
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct EkInfo {
    /// SubjectPublicKeyInfo DER of the EK (RSA-2048, TCG template L-1); `ek_hash = SHA-256(spki)`
    pub spki: Vec<u8>,
    /// TPMT_PUBLIC of the EK (the `ek_pub` member of register/begin, no TPM2B prefix)
    pub public_area: Vec<u8>,
    /// EK certificate from NV 0x01C00002 (RSA) first, then the intermediates from NV 0x01C00100 + 0x01C00101 (Intel PTT,
    /// one concatenated DER stream; absent elsewhere -> leaf only), at most 5 (`ob_core::ekchain`). Empty when the TPM has
    /// no leaf (Intel PTT, many fTPMs, vTPMs): then `ek_cert_source = none` and the SERVER fetches it from an
    /// allowlisted manufacturer host (CRYPTO.md 4.3)
    pub cert_chain: Vec<Vec<u8>>,
    /// `persistent` (0x81010001) or `created` (CreatePrimary, default template)
    pub source: &'static str,
}

/// A TPM-resident key as the protocol sees it (AK or DSK).
#[derive(Debug, Clone)]
pub struct KeyInfo {
    /// TPMT_PUBLIC (no TPM2B prefix)
    pub public_area: Vec<u8>,
    /// `000b || SHA-256(public_area)`
    pub name: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct TpmQuote {
    /// TPMS_ATTEST bytes (what was signed)
    pub attest: Vec<u8>,
    /// raw RSASSA signature (256 bytes)
    pub sig: Vec<u8>,
    /// SHA-256 bank values of the quoted PCRs, ascending
    pub pcr_values: Vec<[u8; 32]>,
}

/// A TPM 2.0 as the app uses it (spec CRYPTO.md 4-6). Implementations never panic; failures are `Error::Tpm`.
pub trait Tpm: Send + Sync {
    fn status(&self) -> TpmStatus;
    fn facts(&self) -> Result<TpmFacts>;
    fn ek(&self) -> Result<EkInfo>;
    /// AK: RSA-2048 restricted signing, RSASSA-SHA256, child of the EK. Created once; the TPM-wrapped blob is kept on disk.
    fn ak(&self) -> Result<KeyInfo>;
    /// DSK: RSA-2048 NON-restricted signing (RS256 over arbitrary messages), child of the EK, certified by the AK.
    fn dsk(&self) -> Result<KeyInfo>;
    /// Forget the stored AK/DSK blobs (re-registration / key rotation creates new ones).
    fn reset_keys(&self) -> Result<()>;
    /// TPM2_ActivateCredential (AK + EK policy session). Inputs: PAYLOADS of TPM2B_ID_OBJECT / TPM2B_ENCRYPTED_SECRET.
    fn activate_credential(
        &self,
        credential_blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>>;
    /// TPM2_Certify(DSK) signed by the AK -> (TPMS_ATTEST, raw signature)
    fn certify_dsk(&self, qualifying: &[u8]) -> Result<(Vec<u8>, Vec<u8>)>;
    /// TPM2_Quote by the AK over SHA-256 PCRs `pcrs` (+ the PCR values read just before).
    fn quote(&self, qualifying: &[u8], pcrs: &[u8]) -> Result<TpmQuote>;
    /// RS256 by the DSK (digest computed locally, null hash ticket: allowed for a non-restricted key).
    fn sign_dsk(&self, msg: &[u8]) -> Result<Vec<u8>>;
    /// 32-byte local-state key, unsealed from a TPM-sealed object (see `tpm.rs`).
    fn state_key(&self) -> Result<zeroize::Zeroizing<Vec<u8>>>;
}

/// Adapts the TPM DSK to the core's signer.
pub struct DskSigner {
    tpm: Arc<dyn Tpm>,
}

impl DskSigner {
    pub fn new(tpm: Arc<dyn Tpm>) -> Self {
        DskSigner { tpm }
    }
}

impl ob_core::proto::DskSigner for DskSigner {
    fn sign_rs256(&self, msg: &[u8]) -> Result<Vec<u8>> {
        self.tpm.sign_dsk(msg)
    }
}

/// Verify an RS256 signature with a TPMT_PUBLIC (what the server does; used by tests and `diag`).
pub fn verify_rs256_tpmt(tpmt_public: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let k = ob_core::tpms::TpmtRsa::parse(tpmt_public)?;
    ob_core::crypto::rs256_verify(&k.n, k.exponent, msg, sig)
}

/// `x64` | `arm64` (the `arch` field of the registration body).
pub fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "x64",
    }
}

/// Open the real TPM (or report why not). `tcti` overrides the device (tests: `swtpm:host=...,port=2321`).
pub fn open_tpm(state_dir: &std::path::Path) -> Arc<dyn Tpm> {
    #[cfg(feature = "tpm")]
    {
        Arc::new(tpm::LinuxTpm::open(state_dir))
    }
    #[cfg(not(feature = "tpm"))]
    {
        let _ = state_dir;
        Arc::new(fake::NoTpm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tpm_status_labels() {
        assert_eq!(TpmStatus::Present.label(), "ok");
        assert_eq!(TpmStatus::Absent.label(), "absent");
        assert_eq!(TpmStatus::NoAccess.label(), "no_access");
        assert_eq!(TpmStatus::Error("0x101".into()).label(), "error(0x101)");
    }
}
