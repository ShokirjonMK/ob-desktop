//! TPM 2.0 structures as the protocol carries them (CRYPTO.md section 5), pure code: TPMT_PUBLIC (RSA), object names,
//! RSA SPKI, TPMS_ATTEST parsing and the server-side quote/certify checks (used by the mock server and the test vectors).
use crate::crypto::{rs256_verify, sha256};
use crate::{Error, Result};

pub const ALG_RSA: u16 = 0x0001;
pub const ALG_SHA256: u16 = 0x000b;
pub const ALG_AES: u16 = 0x0006;
pub const ALG_CFB: u16 = 0x0043;
pub const ALG_NULL: u16 = 0x0010;
pub const ALG_RSASSA: u16 = 0x0014;
pub const ST_ATTEST_CERTIFY: u16 = 0x8017;
pub const ST_ATTEST_QUOTE: u16 = 0x8018;
pub const GENERATED: u32 = 0xff54_4347;

pub const FIXED_TPM: u32 = 1 << 1;
pub const FIXED_PARENT: u32 = 1 << 4;
pub const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
pub const USER_WITH_AUTH: u32 = 1 << 6;
pub const ADMIN_WITH_POLICY: u32 = 1 << 7;
pub const RESTRICTED: u32 = 1 << 16;
pub const DECRYPT: u32 = 1 << 17;
pub const SIGN: u32 = 1 << 18;

pub const EK_POLICY: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
    0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
];

/// (required, forbidden) attribute masks the server enforces.
pub const RULE_EK: (u32, u32) = (
    FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | ADMIN_WITH_POLICY | RESTRICTED | DECRYPT,
    SIGN | USER_WITH_AUTH,
);
pub const RULE_AK: (u32, u32) = (
    FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | RESTRICTED | SIGN,
    DECRYPT,
);
pub const RULE_DSK: (u32, u32) = (
    FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | SIGN,
    DECRYPT | RESTRICTED,
);

struct Rd<'a> {
    b: &'a [u8],
    o: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let e = self
            .o
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or_else(|| Error::Tpm("short".into()))?;
        let s = &self.b[self.o..e];
        self.o = e;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap_or([0; 8])))
    }
    fn b2(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        if self.o == self.b.len() {
            Ok(())
        } else {
            Err(Error::Tpm("trailing bytes".into()))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmtRsa {
    pub name_alg: u16,
    pub attrs: u32,
    pub policy: Vec<u8>,
    pub sym: u16,
    pub sym_bits: u16,
    pub sym_mode: u16,
    pub scheme: u16,
    pub scheme_hash: u16,
    pub key_bits: u16,
    pub exponent: u32,
    pub n: Vec<u8>,
}

impl TpmtRsa {
    /// Parse an RSA TPMT_PUBLIC (no TPM2B prefix). Other key types are refused.
    pub fn parse(b: &[u8]) -> Result<TpmtRsa> {
        let mut r = Rd { b, o: 0 };
        if r.u16()? != ALG_RSA {
            return Err(Error::Tpm("not RSA".into()));
        }
        let name_alg = r.u16()?;
        let attrs = r.u32()?;
        let policy = r.b2()?.to_vec();
        let sym = r.u16()?;
        let (mut sym_bits, mut sym_mode) = (0, 0);
        if sym != ALG_NULL {
            sym_bits = r.u16()?;
            sym_mode = r.u16()?;
        }
        let scheme = r.u16()?;
        let scheme_hash = if scheme != ALG_NULL { r.u16()? } else { 0 };
        let key_bits = r.u16()?;
        let exponent = r.u32()?;
        let n = r.b2()?.to_vec();
        r.end()?;
        Ok(TpmtRsa {
            name_alg,
            attrs,
            policy,
            sym,
            sym_bits,
            sym_mode,
            scheme,
            scheme_hash,
            key_bits,
            exponent,
            n,
        })
    }

    pub fn exponent_or_default(&self) -> u32 {
        if self.exponent == 0 {
            65537
        } else {
            self.exponent
        }
    }

    pub fn spki(&self) -> Vec<u8> {
        rsa_spki(&self.n, self.exponent_or_default())
    }

    /// required/forbidden masks + the common rules (SHA-256 name, 2048 bits, e in {0, 65537}).
    pub fn check(&self, rule: (u32, u32)) -> bool {
        self.name_alg == ALG_SHA256
            && self.key_bits == 2048
            && (self.exponent == 0 || self.exponent == 65537)
            && self.attrs & rule.0 == rule.0
            && self.attrs & rule.1 == 0
    }

    /// The TCG L-1 EK template (CRYPTO.md 4.3 step 1).
    pub fn is_ek_template(&self) -> bool {
        self.check(RULE_EK)
            && self.policy == EK_POLICY
            && self.sym == ALG_AES
            && self.sym_bits == 128
            && self.sym_mode == ALG_CFB
            && self.scheme == ALG_NULL
    }
}

/// `Name = 0x000B || SHA-256(TPMT_PUBLIC)`
pub fn name(tpmt_public: &[u8]) -> Vec<u8> {
    let mut v = ALG_SHA256.to_be_bytes().to_vec();
    v.extend_from_slice(&sha256(tpmt_public));
    v
}

fn der_len(n: usize, out: &mut Vec<u8>) {
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let b = n.to_be_bytes();
        let first = b.iter().position(|x| *x != 0).unwrap_or(b.len() - 1);
        out.push(0x80 | (b.len() - first) as u8);
        out.extend_from_slice(&b[first..]);
    }
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    der_len(body.len(), &mut v);
    v.extend_from_slice(body);
    v
}

fn der_uint(be: &[u8]) -> Vec<u8> {
    let mut b = be;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    let mut body = Vec::with_capacity(b.len() + 1);
    if b.is_empty() || b[0] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(b);
    der(0x02, &body)
}

/// RSA SubjectPublicKeyInfo DER (rsaEncryption + NULL, RSAPublicKey{n, e}); `ek_hash = SHA-256(this)`.
pub fn rsa_spki(n: &[u8], e: u32) -> Vec<u8> {
    let alg = der(
        0x30,
        &[
            &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
            ][..],
            &[0x05, 0x00][..],
        ]
        .concat(),
    );
    let key = der(0x30, &[der_uint(n), der_uint(&e.to_be_bytes())].concat());
    let mut bits = vec![0u8];
    bits.extend_from_slice(&key);
    der(0x30, &[alg, der(0x03, &bits)].concat())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attest {
    pub magic: u32,
    pub typ: u16,
    pub signer: Vec<u8>,
    pub extra: Vec<u8>,
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: u8,
    pub fw: u64,
    /// quote: (hash alg, selected PCRs) per selection
    pub selections: Vec<(u16, Vec<u8>)>,
    pub pcr_digest: Vec<u8>,
    /// certify
    pub cert_name: Vec<u8>,
    pub qualified_name: Vec<u8>,
}

impl Attest {
    pub fn parse(b: &[u8]) -> Result<Attest> {
        let mut r = Rd { b, o: 0 };
        let mut a = Attest {
            magic: r.u32()?,
            typ: r.u16()?,
            signer: r.b2()?.to_vec(),
            extra: r.b2()?.to_vec(),
            clock: r.u64()?,
            reset_count: r.u32()?,
            restart_count: r.u32()?,
            safe: r.u8()?,
            fw: r.u64()?,
            selections: vec![],
            pcr_digest: vec![],
            cert_name: vec![],
            qualified_name: vec![],
        };
        if a.typ == ST_ATTEST_QUOTE {
            let count = r.u32()?;
            if count > 16 {
                return Err(Error::Tpm("too many selections".into()));
            }
            for _ in 0..count {
                let hash = r.u16()?;
                let sz = r.u8()? as usize;
                let map = r.take(sz)?;
                let pcrs: Vec<u8> = (0..sz * 8)
                    .filter(|p| map[p >> 3] & (1 << (p & 7)) != 0)
                    .map(|p| p as u8)
                    .collect();
                a.selections.push((hash, pcrs));
            }
            a.pcr_digest = r.b2()?.to_vec();
        } else if a.typ == ST_ATTEST_CERTIFY {
            a.cert_name = r.b2()?.to_vec();
            a.qualified_name = r.b2()?.to_vec();
        }
        r.end()?;
        Ok(a)
    }
}

/// Server quote check (CRYPTO.md 6.3 steps 1-5). `pcrs` = (index, 32-byte value) ascending. Returns the spec's result code.
pub fn verify_quote(
    attest: &[u8],
    sig: &[u8],
    ak_tpmt: &[u8],
    expected_extra: &[u8],
    pcrs: &[(u8, Vec<u8>)],
    required: &[u8],
) -> &'static str {
    let Ok(ak) = TpmtRsa::parse(ak_tpmt) else {
        return "bad_structure";
    };
    if rs256_verify(&ak.n, ak.exponent, attest, sig).is_err() {
        return "bad_signature";
    }
    let Ok(a) = Attest::parse(attest) else {
        return "bad_structure";
    };
    if a.magic != GENERATED {
        return "bad_magic";
    }
    if a.typ != ST_ATTEST_QUOTE {
        return "bad_type";
    }
    if a.extra != expected_extra {
        return "nonce_mismatch";
    }
    if a.selections.len() != 1 || a.selections[0].0 != ALG_SHA256 {
        return "pcr_bank";
    }
    let mut req = required.to_vec();
    req.sort_unstable();
    if a.selections[0].1 != req {
        return "pcr_selection";
    }
    let mut keys: Vec<&(u8, Vec<u8>)> = pcrs.iter().collect();
    keys.sort_by_key(|(i, _)| *i);
    if keys.iter().map(|(i, _)| *i).collect::<Vec<_>>() != a.selections[0].1 {
        return "pcr_values_missing";
    }
    let cat: Vec<u8> = keys.iter().flat_map(|(_, v)| v.iter().copied()).collect();
    if sha256(&cat).as_slice() != a.pcr_digest.as_slice() {
        return "pcr_digest";
    }
    "ok"
}

/// Server certify check (CRYPTO.md 6.4).
pub fn verify_certify(
    attest: &[u8],
    sig: &[u8],
    ak_tpmt: &[u8],
    expected_extra: &[u8],
    dsk_tpmt: &[u8],
) -> &'static str {
    let Ok(ak) = TpmtRsa::parse(ak_tpmt) else {
        return "bad_structure";
    };
    if rs256_verify(&ak.n, ak.exponent, attest, sig).is_err() {
        return "bad_signature";
    }
    let Ok(a) = Attest::parse(attest) else {
        return "bad_structure";
    };
    if a.magic != GENERATED {
        return "bad_magic";
    }
    if a.typ != ST_ATTEST_CERTIFY {
        return "bad_type";
    }
    if a.extra != expected_extra {
        return "nonce_mismatch";
    }
    if a.cert_name != name(dsk_tpmt) {
        return "name_mismatch";
    }
    match TpmtRsa::parse(dsk_tpmt) {
        Ok(d) if d.attrs & RULE_DSK.0 == RULE_DSK.0 && d.attrs & RULE_DSK.1 == 0 => "ok",
        _ => "dsk_attributes",
    }
}

/// Wrap a payload as TPM2B (u16 size prefix).
pub fn tpm2b(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

/// Strip and check a TPM2B size prefix (the wire carries `credential_blob` / `encrypted_secret` with it).
pub fn un_tpm2b(b: &[u8]) -> Result<&[u8]> {
    if b.len() < 2 {
        return Err(Error::Tpm("short TPM2B".into()));
    }
    let n = u16::from_be_bytes([b[0], b[1]]) as usize;
    if b.len() != 2 + n {
        return Err(Error::Tpm("TPM2B size mismatch".into()));
    }
    Ok(&b[2..])
}
