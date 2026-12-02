//! TPM 2.0 through the system tpm2-tss (`tss-esapi`, dynamic `libtss2-esys.so.0`), spec CRYPTO.md 4-6.
//!
//! Keys: EK (RSA-2048, TCG template L-1, persistent 0x81010001 or re-created from the EPS), AK (RSA-2048 restricted
//! RSASSA-SHA256, child of the EK), DSK (RSA-2048 non-restricted RSASSA-SHA256, child of the EK, certified by the AK).
//! AK/DSK private parts are wrapped by the TPM; only those blobs are stored (0600) in the state dir.
//!
//! Device: `/dev/tpmrm0` (kernel resource manager, never the raw `/dev/tpm0`). Access: group `tss` only; the packaged binary is
//! setgid `tss` (packaging/udev, postinst), so the desktop user itself gets no TPM access (no `uaccess` ACL, audit L-02).
//! Test override: env `OB_TCTI` (`swtpm:host=H,port=P` | `mssim:...` | `device:...`) exists ONLY in debug builds and in the
//! LAN/dev package (feature `dev-env`); release builds compile it out and always use `device:/dev/tpmrm0` (audit L-01: a
//! production binary must not relay to a remote/software TPM).
//!
//! The ESYS `Context` is not `Send`, so one worker thread owns it and everything else sends jobs to it.
//! Nothing here panics: a missing device, a missing library or a TPM error becomes a [`TpmStatus`] / `Error::Tpm`.
use crate::{EkInfo, KeyInfo, Tpm, TpmFacts, TpmQuote, TpmStatus};
use ob_core::crypto::{b64, b64d, sha256};
use ob_core::{Error, Result};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::Duration;
use tss_esapi::abstraction::{ek, AsymmetricAlgorithmSelection};
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::{CapabilityType, PropertyTag, SessionType};
use tss_esapi::handles::{
    AuthHandle, KeyHandle, ObjectHandle, PersistentTpmHandle, SessionHandle, TpmHandle,
};
use tss_esapi::interface_types::algorithm::{
    HashingAlgorithm, PublicAlgorithm, RsaSchemeAlgorithm,
};
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    CapabilityData, Data, Digest, EncryptedSecret, HashScheme, HashcheckTicket, IdObject,
    PcrSelectionListBuilder, PcrSlot, Private, Public, Signature, SignatureScheme,
    SymmetricDefinition,
};
#[cfg(any(debug_assertions, feature = "dev-env"))]
use tss_esapi::tcti_ldr::NetworkTPMConfig;
use tss_esapi::tcti_ldr::{DeviceConfig, TctiNameConf};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::Context;

pub const DEFAULT_DEVICE: &str = "/dev/tpmrm0";
/// TCG "Provisioning Guidance": persistent handle of the RSA 2048 EK.
const EK_PERSISTENT: u32 = 0x8101_0001;
const JOB_TIMEOUT: Duration = Duration::from_secs(90);

fn terr(what: &str, e: impl std::fmt::Display) -> Error {
    Error::Tpm(format!("{what}: {e}"))
}

/// Whether this build honours the `OB_TCTI` test override (debug builds and the LAN/dev package only).
pub const TCTI_OVERRIDE: bool = cfg!(any(debug_assertions, feature = "dev-env"));

/// Which transport to use: release builds always the kernel resource manager; debug / LAN builds may override (tests).
pub fn tcti_from_env() -> String {
    tcti_override().unwrap_or_else(|| format!("device:{DEFAULT_DEVICE}"))
}

#[cfg(any(debug_assertions, feature = "dev-env"))]
fn tcti_override() -> Option<String> {
    std::env::var("OB_TCTI")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

#[cfg(not(any(debug_assertions, feature = "dev-env")))]
fn tcti_override() -> Option<String> {
    None
}

fn parse_tcti(s: &str) -> Result<TctiNameConf> {
    let (kind, conf) = s.split_once(':').unwrap_or((s, ""));
    match kind {
        // release: only the local resource manager device (no /dev/tpm0, no other path)
        "device" if TCTI_OVERRIDE || conf.is_empty() || conf == DEFAULT_DEVICE => {
            Ok(TctiNameConf::Device(
                DeviceConfig::from_str(if conf.is_empty() {
                    DEFAULT_DEVICE
                } else {
                    conf
                })
                .map_err(|e| terr("tcti", e))?,
            ))
        }
        #[cfg(any(debug_assertions, feature = "dev-env"))]
        "swtpm" => Ok(TctiNameConf::Swtpm(
            NetworkTPMConfig::from_str(conf).map_err(|e| terr("tcti", e))?,
        )),
        #[cfg(any(debug_assertions, feature = "dev-env"))]
        "mssim" => Ok(TctiNameConf::Mssim(
            NetworkTPMConfig::from_str(conf).map_err(|e| terr("tcti", e))?,
        )),
        _ => Err(Error::Tpm("unsupported tcti".into())),
    }
}

/// Pre-flight for the device TCTI without loading tpm2-tss: absent / no access / present.
pub fn probe_device(dev: &Path) -> TpmStatus {
    match std::fs::OpenOptions::new().read(true).write(true).open(dev) {
        Ok(_) => TpmStatus::Present,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => TpmStatus::NoAccess,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => TpmStatus::Absent,
        Err(e) => TpmStatus::Error(format!("open: {}", e.kind())),
    }
}

/// 4-char manufacturer id -> discrete | firmware | virtual
pub fn tpm_kind(manufacturer: &str) -> &'static str {
    match manufacturer.trim() {
        "INTC" | "AMD" | "QCOM" | "ROCC" => "firmware",
        "MSFT" | "IBM" | "GOOG" | "QEMU" | "AMZN" | "SW" => "virtual",
        "IFX" | "STM" | "NTC" | "NSM" | "ATML" | "BRCM" | "SMSC" | "SNS" | "WEC" | "TXN"
        | "INTL" => "discrete",
        _ => "unknown",
    }
}

fn u32_to_ascii(v: u32) -> String {
    v.to_be_bytes()
        .iter()
        .filter(|b| b.is_ascii_graphic())
        .map(|b| *b as char)
        .collect()
}

/// Strip vendor padding after the DER certificate (NV areas are often larger than the certificate).
pub fn trim_der(b: &[u8]) -> Vec<u8> {
    if b.len() < 4 || b[0] != 0x30 {
        return b.to_vec();
    }
    let l0 = b[1] as usize;
    let (hdr, len) = if l0 < 0x80 {
        (2, l0)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 3 || b.len() < 2 + n {
            return b.to_vec();
        }
        (
            2 + n,
            b[2..2 + n]
                .iter()
                .fold(0usize, |a, x| (a << 8) | *x as usize),
        )
    };
    b[..(hdr + len).min(b.len())].to_vec()
}

/// AK / DSK template: RSA-2048, RSASSA-SHA256, fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | sign;
/// `restricted` = AK (attests TPM-generated data only), not restricted = DSK (RS256 over app documents). CRYPTO.md 5.1.
fn child_template(restricted: bool) -> Result<Public> {
    use tss_esapi::structures::{
        PublicBuilder, PublicKeyRsa, PublicRsaParametersBuilder, RsaExponent, RsaScheme,
    };
    let attrs = ObjectAttributesBuilder::new()
        .with_restricted(restricted)
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .with_decrypt(false)
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .build()
        .map_err(|e| terr("attributes", e))?;
    let params = PublicRsaParametersBuilder::new()
        .with_scheme(
            RsaScheme::create(RsaSchemeAlgorithm::RsaSsa, Some(HashingAlgorithm::Sha256))
                .map_err(|e| terr("scheme", e))?,
        )
        .with_key_bits(RsaKeyBits::Rsa2048)
        .with_exponent(RsaExponent::default())
        .with_is_signing_key(true)
        .with_is_decryption_key(false)
        .with_restricted(restricted)
        .build()
        .map_err(|e| terr("rsa params", e))?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Rsa)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_rsa_parameters(params)
        .with_rsa_unique_identifier(PublicKeyRsa::default())
        .build()
        .map_err(|e| terr("template", e))
}

/// A NULL hash-check ticket (TPM_ST_HASHCHECK / TPM_RH_NULL): accepted for non-restricted keys.
fn null_ticket() -> Result<HashcheckTicket> {
    use tss_esapi::constants::tss::{TPM2_RH_NULL, TPM2_ST_HASHCHECK};
    let t = tss_esapi::tss2_esys::TPMT_TK_HASHCHECK {
        tag: TPM2_ST_HASHCHECK,
        hierarchy: TPM2_RH_NULL,
        digest: Default::default(),
    };
    HashcheckTicket::try_from(t).map_err(|e| terr("ticket", e))
}

fn rsassa() -> SignatureScheme {
    SignatureScheme::RsaSsa {
        hash_scheme: HashScheme::new(HashingAlgorithm::Sha256),
    }
}

fn sig_raw(sig: &Signature) -> Result<Vec<u8>> {
    match sig {
        Signature::RsaSsa(s) => Ok(s.signature().value().to_vec()),
        _ => Err(Error::Tpm("unexpected signature type".into())),
    }
}

/// Write a file readable by the owner only (0600), atomically.
fn write_private(path: &Path, data: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
    {
        if f.write_all(data).is_ok() && f.sync_all().is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

// ------------------------------------------------------------------------------------------------ worker

struct Worker {
    ctx: Context,
    state_dir: PathBuf,
    ek: Option<KeyHandle>,
    ek_info: Option<EkInfo>,
    ak: Option<(KeyHandle, KeyInfo)>,
    dsk: Option<(KeyHandle, KeyInfo)>,
}

type Job = Box<dyn FnOnce(&mut Worker) + Send>;

pub struct LinuxTpm {
    status: TpmStatus,
    tx: Option<Mutex<mpsc::Sender<Job>>>,
}

impl LinuxTpm {
    pub fn open(state_dir: &Path) -> Self {
        Self::open_with(&tcti_from_env(), state_dir)
    }

    pub fn open_with(tcti: &str, state_dir: &Path) -> Self {
        if let Some(dev) = tcti.strip_prefix("device:") {
            let st = probe_device(Path::new(if dev.is_empty() { DEFAULT_DEVICE } else { dev }));
            if st != TpmStatus::Present {
                return LinuxTpm {
                    status: st,
                    tx: None,
                };
            }
        }
        let conf = match parse_tcti(tcti) {
            Ok(c) => c,
            Err(e) => {
                return LinuxTpm {
                    status: TpmStatus::Error(e.to_string()),
                    tx: None,
                }
            }
        };
        let (tx, rx) = mpsc::channel::<Job>();
        let (ready_tx, ready_rx) = mpsc::channel::<std::result::Result<(), String>>();
        let dir = state_dir.to_path_buf();
        let is_device = tcti.starts_with("device:");
        let spawned = std::thread::Builder::new()
            .name("tpm".into())
            .spawn(move || {
                let ctx = match Context::new(conf) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("context: {e}")));
                        return;
                    }
                };
                let mut w = Worker {
                    ctx,
                    state_dir: dir,
                    ek: None,
                    ek_info: None,
                    ak: None,
                    dsk: None,
                };
                if !is_device {
                    // simulators have no resource manager: clear transient objects other processes left behind (test path only)
                    w.flush_all_transient();
                }
                match w.family() {
                    Ok(f) if f == "2.0" => {
                        let _ = ready_tx.send(Ok(()));
                    }
                    Ok(f) => {
                        let _ = ready_tx.send(Err(format!("family {f}")));
                        return;
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return;
                    }
                }
                while let Ok(job) = rx.recv() {
                    job(&mut w);
                }
            });
        if spawned.is_err() {
            return LinuxTpm {
                status: TpmStatus::Error("thread".into()),
                tx: None,
            };
        }
        match ready_rx.recv_timeout(Duration::from_secs(30)) {
            Ok(Ok(())) => LinuxTpm {
                status: TpmStatus::Present,
                tx: Some(Mutex::new(tx)),
            },
            Ok(Err(e)) => LinuxTpm {
                status: TpmStatus::Error(e),
                tx: None,
            },
            Err(_) => LinuxTpm {
                status: TpmStatus::Error("timeout".into()),
                tx: None,
            },
        }
    }

    fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Worker) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| Error::Tpm(format!("tpm not available: {}", self.status.label())))?;
        let (rtx, rrx) = mpsc::channel();
        let job: Job = Box::new(move |w| {
            let _ = rtx.send(f(w));
        });
        tx.lock()
            .map_err(|_| Error::Tpm("lock".into()))?
            .send(job)
            .map_err(|_| Error::Tpm("worker gone".into()))?;
        rrx.recv_timeout(JOB_TIMEOUT)
            .map_err(|_| Error::Tpm("timeout".into()))?
    }
}

impl Drop for Worker {
    /// Flush what we loaded (the kernel resource manager does this anyway; simulators do not).
    fn drop(&mut self) {
        for h in [self.ak.take().map(|x| x.0), self.dsk.take().map(|x| x.0)]
            .into_iter()
            .flatten()
        {
            let _ = self.ctx.flush_context(ObjectHandle::from(h));
        }
        if let (Some(h), Some(info)) = (self.ek.take(), self.ek_info.as_ref()) {
            if info.source == "created" {
                let _ = self.ctx.flush_context(ObjectHandle::from(h));
            }
        }
    }
}

impl Worker {
    fn flush_all_transient(&mut self) {
        use tss_esapi::structures::CapabilityData;
        if let Ok((CapabilityData::Handles(list), _)) = self
            .ctx
            .execute_without_session(|c| c.get_capability(CapabilityType::Handles, 0x8000_0000, 64))
        {
            for h in list.iter() {
                if let Ok(obj) = self
                    .ctx
                    .execute_without_session(|c| c.tr_from_tpm_public(*h))
                {
                    let _ = self.ctx.flush_context(obj);
                }
            }
        }
    }

    fn props(&mut self) -> Result<Vec<(PropertyTag, u32)>> {
        let (cap, _) = self
            .ctx
            .execute_without_session(|c| {
                c.get_capability(
                    CapabilityType::TpmProperties,
                    PropertyTag::FamilyIndicator.into(),
                    64,
                )
            })
            .map_err(|e| terr("get_capability", e))?;
        match cap {
            CapabilityData::TpmProperties(list) => {
                Ok(list.iter().map(|p| (p.property(), p.value())).collect())
            }
            _ => Err(Error::Tpm("unexpected capability".into())),
        }
    }

    fn family(&mut self) -> Result<String> {
        let p = self.props()?;
        Ok(p.iter()
            .find(|(t, _)| *t == PropertyTag::FamilyIndicator)
            .map(|(_, v)| u32_to_ascii(*v))
            .unwrap_or_default())
    }

    fn facts(&mut self) -> Result<TpmFacts> {
        let p = self.props()?;
        let get = |t: PropertyTag| p.iter().find(|(x, _)| *x == t).map(|(_, v)| *v);
        let manufacturer = get(PropertyTag::Manufacturer)
            .map(u32_to_ascii)
            .unwrap_or_default();
        let fw1 = get(PropertyTag::FirmwareVersion1).unwrap_or(0);
        let fw2 = get(PropertyTag::FirmwareVersion2).unwrap_or(0);
        let vendor: String = [
            PropertyTag::VendorString1,
            PropertyTag::VendorString2,
            PropertyTag::VendorString3,
            PropertyTag::VendorString4,
        ]
        .iter()
        .filter_map(|t| get(*t))
        .flat_map(|v| v.to_be_bytes())
        .filter(|b| *b != 0)
        .map(|b| b as char)
        .collect();
        Ok(TpmFacts {
            kind: tpm_kind(&manufacturer).to_string(),
            manufacturer,
            // the usual "major.minor" text of TPM2_PT_FIRMWARE_VERSION_1 (16-bit halves), plus the raw words for drift
            firmware: format!("{}.{}", fw1 >> 16, fw1 & 0xffff),
            firmware_raw: format!("{fw1:08x}.{fw2:08x}"),
            spec: get(PropertyTag::FamilyIndicator)
                .map(u32_to_ascii)
                .unwrap_or_default(),
            vendor_string: vendor.trim().to_string(),
            revision: get(PropertyTag::Revision),
        })
    }

    fn ek_handle(&mut self) -> Result<KeyHandle> {
        if let Some(h) = self.ek {
            return Ok(h);
        }
        let persistent = PersistentTpmHandle::new(EK_PERSISTENT).map_err(|e| terr("handle", e))?;
        let mut source = "persistent";
        let mut handle: Option<KeyHandle> = None;
        if let Ok(obj) = self
            .ctx
            .execute_without_session(|c| c.tr_from_tpm_public(TpmHandle::Persistent(persistent)))
        {
            let kh = KeyHandle::from(obj);
            // accept the provisioned key only if it really is the L-1 template (otherwise the cert would not match)
            let ok = self
                .ctx
                .read_public(kh)
                .ok()
                .and_then(|(p, _, _)| p.marshall().ok())
                .and_then(|b| ob_core::tpms::TpmtRsa::parse(&b).ok())
                .is_some_and(|t| t.is_ek_template());
            if ok {
                handle = Some(kh);
            } else {
                let _ = self.ctx.tr_close(&mut ObjectHandle::from(kh));
            }
        }
        let kh = match handle {
            Some(h) => h,
            None => {
                source = "created";
                ek::create_ek_object_2(
                    &mut self.ctx,
                    AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048),
                    None,
                )
                .map_err(|e| terr("create_ek", e))?
            }
        };
        let (public, _, _) = self
            .ctx
            .read_public(kh)
            .map_err(|e| terr("read_public(ek)", e))?;
        let public_area = public.marshall().map_err(|e| terr("marshall", e))?;
        let spki = ob_core::tpms::TpmtRsa::parse(&public_area)?.spki();
        let cert = ek::retrieve_ek_pubcert(
            &mut self.ctx,
            AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048),
        )
        .map(|c| trim_der(&c))
        .ok()
        .filter(|c| c.len() > 16);
        // leaf + Intel PTT intermediates (NV 0x01C00100 + 0x01C00101, one DER stream); missing indices -> leaf only
        let cert_chain = match cert {
            Some(leaf) => {
                let parts: Vec<Option<Vec<u8>>> = ob_core::ekchain::EK_CHAIN_NV
                    .iter()
                    .map(|i| self.read_nv(*i))
                    .collect();
                ob_core::ekchain::ek_chain(&leaf, &parts)
            }
            None => vec![],
        };
        self.ek = Some(kh);
        self.ek_info = Some(EkInfo {
            spki,
            public_area,
            cert_chain,
            source,
        });
        Ok(kh)
    }

    /// Whole NV index (authorized by the index itself, empty auth, like `retrieve_ek_pubcert`); `None` when the index
    /// is not defined or not readable. Existence is checked via GetCapability first so absent indices do not make
    /// tpm2-tss log errors.
    fn read_nv(&mut self, index: u32) -> Option<Vec<u8>> {
        use tss_esapi::abstraction::nv;
        use tss_esapi::handles::NvIndexTpmHandle;
        use tss_esapi::interface_types::resource_handles::NvAuth;
        let present = matches!(
            self.ctx
                .execute_without_session(|c| c.get_capability(CapabilityType::Handles, index, 1)),
            Ok((CapabilityData::Handles(list), _))
                if list.iter().any(|h| u32::from(*h) == index)
        );
        if !present {
            return None;
        }
        let idx = NvIndexTpmHandle::new(index).ok()?;
        let auth = self
            .ctx
            .execute_without_session(|c| {
                c.tr_from_tpm_public(TpmHandle::NvIndex(idx))
                    .map(|v| NvAuth::NvIndex(v.into()))
            })
            .ok()?;
        let r = self
            .ctx
            .execute_with_nullauth_session(|c| nv::read_full(c, auth, idx));
        match r {
            Ok(b) if !b.is_empty() && b.len() <= 8192 => Some(b),
            Ok(_) => None,
            Err(e) => {
                log::info!("ek chain: NV {index:#010x} not readable: {e}");
                None
            }
        }
    }

    /// Policy session satisfying the EK's authPolicy (PolicySecret(TPM_RH_ENDORSEMENT)), WITHOUT parameter encryption.
    ///
    /// Root cause of the tpm2-tss 4.2.0 failure (Kali): tss-esapi's `ak::create_ak`/`load_ak` set decrypt+encrypt on this
    /// unbound, unsalted policy session; ESYS 4.2 derives the parameter-encryption key differently from the TPM for such a
    /// session, so the encrypted first parameter (inSensitive / inPrivate) reaches the TPM garbled -> TPM2_Load TPM_RC_SIZE
    /// (0x1d5, parameter 1). Native tpm2-tools (no encryption) worked on the same TPM. Nothing secret is passed (empty auth,
    /// TPM-wrapped private), so the session simply does not encrypt; this works with every tpm2-tss version.
    fn ek_policy_session(&mut self) -> Result<AuthSession> {
        let (attrs, mask) = SessionAttributesBuilder::new()
            .with_continue_session(false)
            .build();
        let s = self
            .ctx
            .start_auth_session(
                None,
                None,
                None,
                SessionType::Policy,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
            .map_err(|e| terr("session", e))?
            .ok_or_else(|| Error::Tpm("no session".into()))?;
        self.ctx
            .tr_sess_set_attributes(s, attrs, mask)
            .map_err(|e| terr("session attrs", e))?;
        let policy = PolicySession::try_from(s).map_err(|e| terr("policy session", e))?;
        if let Err(e) = self.ctx.execute_with_nullauth_session(|c| {
            c.policy_secret(
                policy,
                AuthHandle::Endorsement,
                Default::default(),
                Default::default(),
                Default::default(),
                None,
            )
        }) {
            let _ = self
                .ctx
                .flush_context(ObjectHandle::from(SessionHandle::from(s)));
            return Err(terr("policy_secret", e));
        }
        Ok(s)
    }

    fn create_child(&mut self, ek: KeyHandle, template: Public) -> Result<(Private, Public)> {
        self.create_child_with(ek, template, None)
    }

    fn create_child_with(
        &mut self,
        ek: KeyHandle,
        template: Public,
        data: Option<tss_esapi::structures::SensitiveData>,
    ) -> Result<(Private, Public)> {
        let s = self.ek_policy_session()?;
        let r = self
            .ctx
            .execute_with_session(Some(s), |c| c.create(ek, template, None, data, None, None))
            .map_err(|e| terr("create key", e));
        // continueSession is clear: the TPM and ESYS close the session after the command (no flush needed)
        r.map(|k| (k.out_private, k.out_public))
    }

    fn load_child(&mut self, ek: KeyHandle, private: Private, public: Public) -> Result<KeyHandle> {
        let s = self.ek_policy_session()?;
        // continueSession is clear: the TPM and ESYS close the session after the command
        self.ctx
            .execute_with_session(Some(s), |c| c.load(ek, private, public))
            .map_err(|e| terr("load key", e))
    }

    /// 32-byte key that encrypts + authenticates the local state file. It exists only SEALED by this TPM (keyed-hash
    /// data object under the EK, `fixedTPM | fixedParent`, no sign/decrypt): the blob on disk is useless on another TPM and
    /// cannot be altered without the load failing. Created from TPM2_GetRandom on first use.
    fn state_key(&mut self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        use tss_esapi::structures::{
            KeyedHashScheme, PublicBuilder, PublicKeyedHashParameters, SensitiveData,
        };
        let ek = self.ek_handle()?;
        // free transient slots first (simulators without a resource manager hold only 3 objects); AK/DSK reload lazily
        for k in [self.ak.take(), self.dsk.take()].into_iter().flatten() {
            let _ = self.ctx.flush_context(ObjectHandle::from(k.0));
        }
        let file = self.key_file("statekey");
        let mut handle = None;
        if let Ok(text) = std::fs::read_to_string(&file) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                if let (Some(pubb), Some(privb)) = (
                    v["pub"].as_str().and_then(|s| b64d(s).ok()),
                    v["priv"].as_str().and_then(|s| b64d(s).ok()),
                ) {
                    if let (Ok(public), Ok(private)) =
                        (Public::unmarshall(&pubb), Private::try_from(privb))
                    {
                        handle = self.load_child(ek, private, public).ok();
                    }
                }
            }
        }
        let h = match handle {
            Some(h) => h,
            None => {
                let rnd = self
                    .ctx
                    .execute_without_session(|c| c.get_random(32))
                    .map_err(|e| terr("get_random", e))?;
                let data = SensitiveData::try_from(rnd.value().to_vec())
                    .map_err(|e| terr("sensitive", e))?;
                let attrs = ObjectAttributesBuilder::new()
                    .with_fixed_tpm(true)
                    .with_fixed_parent(true)
                    .with_user_with_auth(true)
                    .with_no_da(true)
                    .build()
                    .map_err(|e| terr("attributes", e))?;
                let template = PublicBuilder::new()
                    .with_public_algorithm(PublicAlgorithm::KeyedHash)
                    .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
                    .with_object_attributes(attrs)
                    .with_keyed_hash_parameters(PublicKeyedHashParameters::new(
                        KeyedHashScheme::Null,
                    ))
                    .with_keyed_hash_unique_identifier(Digest::default())
                    .build()
                    .map_err(|e| terr("seal template", e))?;
                let (private, public) = self.create_child_with(ek, template, Some(data))?;
                let pubb = public.marshall().map_err(|e| terr("marshall", e))?;
                let privb = private.value().to_vec();
                let h = self.load_child(ek, private, public)?;
                let _ = std::fs::create_dir_all(&self.state_dir);
                write_private(
                    &file,
                    serde_json::json!({"v": 1, "pub": b64(&pubb), "priv": b64(&privb)})
                        .to_string()
                        .as_bytes(),
                );
                h
            }
        };
        let r = self
            .ctx
            .execute_with_nullauth_session(|c| c.unseal(ObjectHandle::from(h)))
            .map_err(|e| terr("unseal", e));
        let _ = self.ctx.flush_context(ObjectHandle::from(h));
        let k = zeroize::Zeroizing::new(r?.value().to_vec());
        if k.len() != 32 {
            return Err(Error::Tpm("sealed state key has a wrong size".into()));
        }
        Ok(k)
    }

    fn key_file(&self, which: &str) -> PathBuf {
        self.state_dir.join(format!("tpm-{which}.json"))
    }

    /// Load (or create and store) a child key of the EK: `which` = ak | dsk.
    fn child_key(&mut self, which: &'static str) -> Result<(KeyHandle, KeyInfo)> {
        let cached = if which == "ak" { &self.ak } else { &self.dsk };
        if let Some(a) = cached {
            return Ok(a.clone());
        }
        let ek = self.ek_handle()?;
        let mut loaded = None;
        if let Ok(text) = std::fs::read_to_string(self.key_file(which)) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let pubb = v["pub"].as_str().and_then(|s| b64d(s).ok());
                let privb = v["priv"].as_str().and_then(|s| b64d(s).ok());
                if let (Some(pubb), Some(privb)) = (pubb, privb) {
                    if let (Ok(public), Ok(private)) =
                        (Public::unmarshall(&pubb), Private::try_from(privb))
                    {
                        loaded = self.load_child(ek, private, public).ok();
                    }
                }
            }
        }
        let kh = match loaded {
            Some(h) => h,
            None => {
                let (out_private, out_public) =
                    self.create_child(ek, child_template(which == "ak")?)?;
                let pubb = out_public.marshall().map_err(|e| terr("marshall", e))?;
                let privb = out_private.value().to_vec();
                let h = self.load_child(ek, out_private, out_public)?;
                let _ = std::fs::create_dir_all(&self.state_dir);
                let body =
                    serde_json::json!({"v": 1, "pub": b64(&pubb), "priv": b64(&privb)}).to_string();
                write_private(&self.key_file(which), body.as_bytes());
                h
            }
        };
        let (public, name, _) = self
            .ctx
            .read_public(kh)
            .map_err(|e| terr("read_public", e))?;
        let info = KeyInfo {
            public_area: public.marshall().map_err(|e| terr("marshall", e))?,
            name: name.value().to_vec(),
        };
        if which == "ak" {
            self.ak = Some((kh, info.clone()));
        } else {
            self.dsk = Some((kh, info.clone()));
        }
        Ok((kh, info))
    }

    fn reset_keys(&mut self) -> Result<()> {
        for k in [self.ak.take(), self.dsk.take()].into_iter().flatten() {
            let _ = self.ctx.flush_context(ObjectHandle::from(k.0));
        }
        for w in ["ak", "dsk"] {
            let _ = std::fs::remove_file(self.key_file(w));
        }
        Ok(())
    }

    fn sign_dsk(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        let (dsk, _) = self.child_key("dsk")?;
        let digest = Digest::try_from(sha256(msg).to_vec()).map_err(|e| terr("digest", e))?;
        let ticket = null_ticket()?;
        let sig = self
            .ctx
            .execute_with_nullauth_session(|c| c.sign(dsk, digest, rsassa(), ticket))
            .map_err(|e| terr("sign", e))?;
        sig_raw(&sig)
    }

    fn certify_dsk(&mut self, qualifying: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let (ak, _) = self.child_key("ak")?;
        let (dsk, _) = self.child_key("dsk")?;
        let data = Data::try_from(qualifying.to_vec()).map_err(|e| terr("qualifying data", e))?;
        let (attest, sig) = self
            .ctx
            .execute_with_sessions(
                (
                    Some(AuthSession::Password),
                    Some(AuthSession::Password),
                    None,
                ),
                |c| c.certify(ObjectHandle::from(dsk), ak, data, rsassa()),
            )
            .map_err(|e| terr("certify", e))?;
        Ok((
            attest.marshall().map_err(|e| terr("marshall", e))?,
            sig_raw(&sig)?,
        ))
    }

    fn quote(&mut self, qualifying: &[u8], pcrs: &[u8]) -> Result<TpmQuote> {
        let (ak, _) = self.child_key("ak")?;
        let mut sorted = pcrs.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let slots: Vec<PcrSlot> = sorted
            .iter()
            .filter_map(|p| PcrSlot::try_from(1u32 << (*p as u32 & 31)).ok())
            .collect();
        let sel = || {
            PcrSelectionListBuilder::new()
                .with_selection(HashingAlgorithm::Sha256, &slots)
                .build()
                .map_err(|e| terr("pcr", e))
        };
        let s1 = sel()?;
        let (_, _, digests) = self
            .ctx
            .execute_without_session(|c| c.pcr_read(s1))
            .map_err(|e| terr("pcr_read", e))?;
        let pcr_values: Vec<[u8; 32]> = digests
            .value()
            .iter()
            .map(|d| d.value().try_into().unwrap_or([0u8; 32]))
            .collect();
        if pcr_values.len() != sorted.len() {
            return Err(Error::Tpm("pcr_read returned fewer values".into()));
        }
        let data = Data::try_from(qualifying.to_vec()).map_err(|e| terr("qualifying data", e))?;
        let s2 = sel()?;
        let (attest, sig) = self
            .ctx
            .execute_with_nullauth_session(|c| c.quote(ak, data, rsassa(), s2))
            .map_err(|e| terr("quote", e))?;
        Ok(TpmQuote {
            attest: attest.marshall().map_err(|e| terr("marshall", e))?,
            sig: sig_raw(&sig)?,
            pcr_values,
        })
    }

    fn activate(&mut self, blob: &[u8], secret: &[u8]) -> Result<Vec<u8>> {
        let (ak, _) = self.child_key("ak")?;
        let ek = self.ek_handle()?;
        let id = IdObject::try_from(blob.to_vec()).map_err(|e| terr("credential blob", e))?;
        let sec =
            EncryptedSecret::try_from(secret.to_vec()).map_err(|e| terr("encrypted secret", e))?;
        let (attrs, mask) = SessionAttributesBuilder::new().build();
        let start = |ctx: &mut Context, t: SessionType| -> Result<AuthSession> {
            let s = ctx
                .start_auth_session(
                    None,
                    None,
                    None,
                    t,
                    SymmetricDefinition::AES_128_CFB,
                    HashingAlgorithm::Sha256,
                )
                .map_err(|e| terr("session", e))?
                .ok_or_else(|| Error::Tpm("no session".into()))?;
            ctx.tr_sess_set_attributes(s, attrs, mask)
                .map_err(|e| terr("session attrs", e))?;
            Ok(s)
        };
        let s1 = start(&mut self.ctx, SessionType::Hmac)?;
        let s2 = start(&mut self.ctx, SessionType::Policy)?;
        let policy = PolicySession::try_from(s2).map_err(|e| terr("policy session", e))?;
        let r = self
            .ctx
            .execute_with_session(Some(s1), |c| {
                c.policy_secret(
                    policy,
                    AuthHandle::Endorsement,
                    Default::default(),
                    Default::default(),
                    Default::default(),
                    None,
                )
            })
            .map_err(|e| terr("policy_secret", e))
            .and_then(|_| {
                self.ctx.set_sessions((Some(s1), Some(s2), None));
                let r = self
                    .ctx
                    .activate_credential(ak, ek, id, sec)
                    .map_err(|e| terr("activate_credential", e));
                self.ctx.clear_sessions();
                r
            });
        for s in [s1, s2] {
            let _ = self
                .ctx
                .flush_context(ObjectHandle::from(SessionHandle::from(s)));
        }
        r.map(|d: Digest| d.value().to_vec())
    }
}

impl Tpm for LinuxTpm {
    fn status(&self) -> TpmStatus {
        self.status.clone()
    }
    fn facts(&self) -> Result<TpmFacts> {
        self.call(|w| w.facts())
    }
    fn ek(&self) -> Result<EkInfo> {
        self.call(|w| {
            w.ek_handle()?;
            w.ek_info.clone().ok_or_else(|| Error::Tpm("ek".into()))
        })
    }
    fn ak(&self) -> Result<KeyInfo> {
        self.call(|w| w.child_key("ak").map(|(_, i)| i))
    }
    fn dsk(&self) -> Result<KeyInfo> {
        self.call(|w| w.child_key("dsk").map(|(_, i)| i))
    }
    fn reset_keys(&self) -> Result<()> {
        self.call(|w| w.reset_keys())
    }
    fn activate_credential(
        &self,
        credential_blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>> {
        let (b, s) = (credential_blob.to_vec(), encrypted_secret.to_vec());
        self.call(move |w| w.activate(&b, &s))
    }
    fn certify_dsk(&self, qualifying: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let q = qualifying.to_vec();
        self.call(move |w| w.certify_dsk(&q))
    }
    fn quote(&self, qualifying: &[u8], pcrs: &[u8]) -> Result<TpmQuote> {
        let (q, p) = (qualifying.to_vec(), pcrs.to_vec());
        self.call(move |w| w.quote(&q, &p))
    }
    fn state_key(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.call(|w| w.state_key())
    }
    fn sign_dsk(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let m = msg.to_vec();
        self.call(move |w| w.sign_dsk(&m))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_device_is_absent_not_a_crash() {
        let t = LinuxTpm::open_with("device:/nonexistent/tpmrm9", Path::new("/tmp"));
        assert_eq!(t.status(), TpmStatus::Absent);
        assert!(t.ek().is_err());
        assert!(t.sign_dsk(b"x").is_err());
    }

    #[test]
    fn bad_tcti_is_error() {
        let t = LinuxTpm::open_with("carrier-pigeon:x", Path::new("/tmp"));
        assert!(matches!(t.status(), TpmStatus::Error(_)));
    }

    #[test]
    fn kinds_and_ascii() {
        assert_eq!(u32_to_ascii(0x4946_5800), "IFX");
        assert_eq!(tpm_kind("INTC"), "firmware");
        assert_eq!(tpm_kind("IBM"), "virtual");
        assert_eq!(tpm_kind("STM"), "discrete");
        assert_eq!(tpm_kind("ZZZZ"), "unknown");
    }

    #[test]
    fn der_trimming() {
        let mut c = vec![0x30, 0x82, 0x00, 0x03, 1, 2, 3];
        c.extend_from_slice(&[0xff; 20]);
        assert_eq!(trim_der(&c), vec![0x30, 0x82, 0x00, 0x03, 1, 2, 3]);
        assert_eq!(trim_der(&[0x30, 0x02, 9, 9, 0, 0]), vec![0x30, 0x02, 9, 9]);
        assert_eq!(trim_der(&[1, 2]), vec![1, 2]);
    }
}
