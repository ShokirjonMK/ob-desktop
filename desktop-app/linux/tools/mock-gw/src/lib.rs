//! DEV/TEST ONLY: the server-side cryptography of protocol v1 that the app never needs (spec CRYPTO.md 4.3, 6.1):
//! TPM2_MakeCredential (RSA-OAEP + KDFa + AES-128-CFB + HMAC), a software ActivateCredential with a TEST EK private key
//! (conformance V06), and the EK certificate checks (chain to an allowlisted CA, key binding, manufacturer allowlist).
use ob_core::crypto::{hmac_sha256, kdfa};
use ob_core::tpms::{tpm2b, TpmtRsa};
use rsa::{BigUint, Oaep, RsaPrivateKey, RsaPublicKey};

pub mod server;

pub const OAEP_LABEL: &str = "IDENTITY\0";

fn aes128_cfb(key: &[u8], data: &[u8], encrypt: bool) -> Vec<u8> {
    use aes::cipher::{AsyncStreamCipher, KeyIvInit};
    let mut buf = data.to_vec();
    let iv = [0u8; 16];
    if encrypt {
        cfb_mode::Encryptor::<aes::Aes128>::new(key.into(), &iv.into()).encrypt(&mut buf);
    } else {
        cfb_mode::Decryptor::<aes::Aes128>::new(key.into(), &iv.into()).decrypt(&mut buf);
    }
    buf
}

fn mgf1(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut c: u32 = 0;
    while out.len() < len {
        let mut m = seed.to_vec();
        m.extend_from_slice(&c.to_be_bytes());
        out.extend_from_slice(&ob_core::crypto::sha256(&m));
        c += 1;
    }
    out.truncate(len);
    out
}

/// RSAES-OAEP(SHA-256, MGF1-SHA-256, label) with an explicit OAEP seed (deterministic for vectors).
pub fn oaep_encrypt_with_seed(
    n: &[u8],
    e: u32,
    msg: &[u8],
    label: &[u8],
    oseed: &[u8; 32],
) -> Vec<u8> {
    let k = n.len();
    let h_len = 32;
    let mut db = ob_core::crypto::sha256(label).to_vec();
    db.extend(std::iter::repeat_n(0u8, k - msg.len() - 2 * h_len - 2));
    db.push(1);
    db.extend_from_slice(msg);
    let db_mask = mgf1(oseed, k - h_len - 1);
    let masked_db: Vec<u8> = db.iter().zip(&db_mask).map(|(a, b)| a ^ b).collect();
    let seed_mask = mgf1(&masked_db, h_len);
    let masked_seed: Vec<u8> = oseed.iter().zip(&seed_mask).map(|(a, b)| a ^ b).collect();
    let mut em = vec![0u8];
    em.extend_from_slice(&masked_seed);
    em.extend_from_slice(&masked_db);
    let m = BigUint::from_bytes_be(&em);
    let c = m.modpow(&BigUint::from(e), &BigUint::from_bytes_be(n));
    let mut out = c.to_bytes_be();
    while out.len() < k {
        out.insert(0, 0);
    }
    out
}

#[derive(Debug, Clone)]
pub struct Credential {
    pub sym_key: Vec<u8>,
    pub hmac_key: Vec<u8>,
    pub enc_identity: Vec<u8>,
    pub outer_hmac: Vec<u8>,
    /// TPM2B_ID_OBJECT incl. size
    pub credential_blob: Vec<u8>,
    /// TPM2B_ENCRYPTED_SECRET incl. size
    pub encrypted_secret: Vec<u8>,
}

/// TPM2_MakeCredential as the SERVER does it (CRYPTO.md 6.1).
pub fn make_credential(
    ek_tpmt: &[u8],
    ak_name: &[u8],
    secret: &[u8],
    seed: &[u8; 32],
    oaep_seed: &[u8; 32],
) -> ob_core::Result<Credential> {
    let ek = TpmtRsa::parse(ek_tpmt)?;
    let enc_seed = oaep_encrypt_with_seed(
        &ek.n,
        ek.exponent_or_default(),
        seed,
        OAEP_LABEL.as_bytes(),
        oaep_seed,
    );
    let sym_key = kdfa(seed, "STORAGE", ak_name, &[], 128);
    let enc_identity = aes128_cfb(&sym_key, &tpm2b(secret), true);
    let hmac_key = kdfa(seed, "INTEGRITY", &[], &[], 256);
    let mut m = enc_identity.clone();
    m.extend_from_slice(ak_name);
    let outer_hmac = hmac_sha256(&hmac_key, &m).to_vec();
    let mut id = tpm2b(&outer_hmac);
    id.extend_from_slice(&enc_identity);
    Ok(Credential {
        credential_blob: tpm2b(&id),
        encrypted_secret: tpm2b(&enc_seed),
        sym_key,
        hmac_key,
        enc_identity,
        outer_hmac,
    })
}

/// Software ActivateCredential with a TEST EK private key (JWK of keys.json). Err("integrity_failure") for a wrong name.
pub fn activate_soft(
    ek_jwk: &serde_json::Value,
    ak_name: &[u8],
    credential_blob: &[u8],
    encrypted_secret: &[u8],
) -> Result<Vec<u8>, String> {
    let g = |k: &str| {
        ob_core::crypto::b64d(ek_jwk[k].as_str().unwrap_or(""))
            .map(|b| BigUint::from_bytes_be(&b))
            .map_err(|e| e.to_string())
    };
    let key = RsaPrivateKey::from_components(g("n")?, g("e")?, g("d")?, vec![g("p")?, g("q")?])
        .map_err(|e| e.to_string())?;
    let es = ob_core::tpms::un_tpm2b(encrypted_secret).map_err(|e| e.to_string())?;
    let seed = key
        .decrypt(Oaep::new_with_label::<sha2::Sha256, _>(OAEP_LABEL), es)
        .map_err(|e| e.to_string())?;
    let id = ob_core::tpms::un_tpm2b(credential_blob).map_err(|e| e.to_string())?;
    let hl = u16::from_be_bytes([id[0], id[1]]) as usize;
    let (outer, enc_identity) = (&id[2..2 + hl], &id[2 + hl..]);
    let hmac_key = kdfa(&seed, "INTEGRITY", &[], &[], 256);
    let mut m = enc_identity.to_vec();
    m.extend_from_slice(ak_name);
    if !ob_core::crypto::ct_eq(&hmac_sha256(&hmac_key, &m), outer) {
        return Err("integrity_failure".into());
    }
    let plain = aes128_cfb(
        &kdfa(&seed, "STORAGE", ak_name, &[], 128),
        enc_identity,
        false,
    );
    let n = u16::from_be_bytes([plain[0], plain[1]]) as usize;
    Ok(plain[2..2 + n].to_vec())
}

/// RSA public key of a TPMT_PUBLIC (for completeness / tests).
pub fn rsa_public(tpmt: &[u8]) -> ob_core::Result<RsaPublicKey> {
    let t = TpmtRsa::parse(tpmt)?;
    RsaPublicKey::new(
        BigUint::from_bytes_be(&t.n),
        BigUint::from(t.exponent_or_default()),
    )
    .map_err(|e| ob_core::Error::Protocol(e.to_string()))
}

// ------------------------------------------------------------------------------------------------ EK certificate checks

pub struct CertParts {
    pub tbs: Vec<u8>,
    pub sig: Vec<u8>,
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    /// RSA modulus of the subject key (None for non-RSA keys)
    pub rsa_n: Option<Vec<u8>>,
    pub sig_alg_oid: String,
}

pub fn parse_cert(der: &[u8]) -> Result<CertParts, String> {
    use x509_cert::der::{Decode, Encode};
    let c = x509_cert::Certificate::from_der(der).map_err(|e| e.to_string())?;
    let tbs = c.tbs_certificate.to_der().map_err(|e| e.to_string())?;
    let spki_bits = c
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    // RSAPublicKey ::= SEQUENCE { n INTEGER, e INTEGER }
    let rsa_n = (c
        .tbs_certificate
        .subject_public_key_info
        .algorithm
        .oid
        .to_string()
        == "1.2.840.113549.1.1.1")
        .then(|| rsa_modulus(spki_bits))
        .flatten();
    Ok(CertParts {
        tbs,
        sig: c.signature.raw_bytes().to_vec(),
        issuer: c
            .tbs_certificate
            .issuer
            .to_der()
            .map_err(|e| e.to_string())?,
        subject: c
            .tbs_certificate
            .subject
            .to_der()
            .map_err(|e| e.to_string())?,
        rsa_n,
        sig_alg_oid: c.signature_algorithm.oid.to_string(),
    })
}

fn rsa_modulus(b: &[u8]) -> Option<Vec<u8>> {
    // minimal DER walk: 30 len 02 len n...
    let mut i = 0;
    let tl = |b: &[u8], i: &mut usize| -> Option<(u8, usize)> {
        let t = *b.get(*i)?;
        let l0 = *b.get(*i + 1)? as usize;
        *i += 2;
        let len = if l0 < 0x80 {
            l0
        } else {
            let n = l0 & 0x7f;
            let mut l = 0usize;
            for _ in 0..n {
                l = (l << 8) | *b.get(*i)? as usize;
                *i += 1;
            }
            l
        };
        Some((t, len))
    };
    let (t, _) = tl(b, &mut i)?;
    if t != 0x30 {
        return None;
    }
    let (t, l) = tl(b, &mut i)?;
    if t != 0x02 {
        return None;
    }
    let mut n = b.get(i..i + l)?.to_vec();
    while n.len() > 1 && n[0] == 0 {
        n.remove(0);
    }
    Some(n)
}

/// CRYPTO.md 4.3 steps 2-4 (simplified for the mock): leaf key == EK, leaf signed by an allowlisted CA (RSA-SHA256),
/// manufacturer on the allowlist. Returns the spec error code on failure.
pub fn check_ek_cert(
    ek_tpmt: &[u8],
    certs: &[Vec<u8>],
    trusted_cas: &[Vec<u8>],
    manufacturer: &str,
    allowed_mfr: &[String],
) -> Result<(), &'static str> {
    let ek = TpmtRsa::parse(ek_tpmt).map_err(|_| "ek_invalid")?;
    if !ek.is_ek_template() {
        return Err("ek_invalid");
    }
    let leaf_der = certs.first().ok_or("ek_cert_missing")?;
    let leaf = parse_cert(leaf_der).map_err(|_| "ek_invalid")?;
    if leaf.rsa_n.as_deref() != Some(ek.n.as_slice()) {
        return Err("ek_invalid");
    }
    let chained = trusted_cas
        .iter()
        .filter_map(|c| parse_cert(c).ok())
        .any(|ca| {
            ca.subject == leaf.issuer
                && ca.rsa_n.as_ref().is_some_and(|n| {
                    leaf.sig_alg_oid == "1.2.840.113549.1.1.11"
                        && ob_core::crypto::rs256_verify(n, 65537, &leaf.tbs, &leaf.sig).is_ok()
                })
        });
    if !chained {
        return Err("tpm_untrusted");
    }
    if !allowed_mfr.iter().any(|m| m == manufacturer) {
        return Err("tpm_untrusted");
    }
    Ok(())
}

/// PEM -> DER (first certificate).
pub fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let b: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    use base64_lite::decode;
    decode(&b)
}

mod base64_lite {
    pub fn decode(s: &str) -> Option<Vec<u8>> {
        let t: String = s
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_");
        ob_core::crypto::b64d(&t).ok()
    }
}
