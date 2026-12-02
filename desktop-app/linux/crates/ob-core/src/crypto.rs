//! Hashes, strict base64url, RS256 / Ed25519 verification (ring, already linked by rustls: no extra crypto code in the binary),
//! KDFa (TPM 2.0 Part 1 11.4.10.2) and a software RS256 signer used ONLY by tests and the mock server.
use crate::{Error, Result};
use base64::Engine;
use ring::hmac;
use ring::signature::{self, UnparsedPublicKey};

pub const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub fn b64(data: &[u8]) -> String {
    B64.encode(data)
}

/// Strict base64url (RFC 4648 section 5) without padding: `=`, `+`, `/` and whitespace are refused (CRYPTO.md section 3).
pub fn b64d(s: &str) -> Result<Vec<u8>> {
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::Protocol("bad base64url".into()));
    }
    B64.decode(s)
        .map_err(|_| Error::Protocol("bad base64url".into()))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    let mut o = [0u8; 32];
    o.copy_from_slice(d.as_ref());
    o
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

/// SHA-256 (hex) of everything a reader yields, streamed in 64 KiB chunks (no size limit, constant memory).
pub fn sha256_hex_reader(r: &mut impl std::io::Read) -> std::io::Result<String> {
    let mut c = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(hex::encode(c.finish()));
        }
        c.update(&buf[..n]);
    }
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let t = hmac::sign(&k, msg);
    let mut o = [0u8; 32];
    o.copy_from_slice(t.as_ref());
    o
}

/// Constant-time equality (length may leak).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// `KDFa(SHA-256, key, label, U, V, bits)`: counter mode, label NUL-terminated.
pub fn kdfa(key: &[u8], label: &str, ctx_u: &[u8], ctx_v: &[u8], bits: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i: u32 = 1;
    while (out.len() as u32) * 8 < bits {
        let mut m = Vec::with_capacity(4 + label.len() + 1 + ctx_u.len() + ctx_v.len() + 4);
        m.extend_from_slice(&i.to_be_bytes());
        m.extend_from_slice(label.as_bytes());
        m.push(0);
        m.extend_from_slice(ctx_u);
        m.extend_from_slice(ctx_v);
        m.extend_from_slice(&bits.to_be_bytes());
        out.extend_from_slice(&hmac_sha256(key, &m));
        i += 1;
    }
    out.truncate((bits / 8) as usize);
    out
}

/// RSASSA-PKCS1-v1_5 / SHA-256 verification with a raw modulus (big-endian) and exponent.
pub fn rs256_verify(n: &[u8], e: u32, msg: &[u8], sig: &[u8]) -> Result<()> {
    let e = if e == 0 { 65537 } else { e };
    let eb = e.to_be_bytes();
    let first = eb.iter().position(|b| *b != 0).unwrap_or(3);
    let pk = signature::RsaPublicKeyComponents { n, e: &eb[first..] };
    pk.verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
        .map_err(|_| Error::Signature)
}

/// Ed25519 verification with the 32-byte raw public key.
pub fn ed25519_verify(public_raw: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    UnparsedPublicKey::new(&signature::ED25519, public_raw)
        .verify(msg, sig)
        .map_err(|_| Error::Signature)
}

/// Software RSA-2048 key for TESTS and the MOCK server only (the app's keys live in the TPM).
pub struct SoftRsa {
    kp: signature::RsaKeyPair,
}

impl SoftRsa {
    /// From the JWK components of `spec/test-vectors/keys.json` (base64url big-endian integers).
    pub fn from_jwk(j: &serde_json::Value) -> Result<SoftRsa> {
        let g = |k: &str| {
            j[k].as_str()
                .ok_or_else(|| Error::Protocol(format!("jwk.{k}")))
                .and_then(b64d)
        };
        let (n, e, d, p, q, dp, dq, qi) = (
            g("n")?,
            g("e")?,
            g("d")?,
            g("p")?,
            g("q")?,
            g("dp")?,
            g("dq")?,
            g("qi")?,
        );
        let c = ring::rsa::KeyPairComponents {
            public_key: ring::rsa::PublicKeyComponents {
                n: &n[..],
                e: &e[..],
            },
            d: &d[..],
            p: &p[..],
            q: &q[..],
            dP: &dp[..],
            dQ: &dq[..],
            qInv: &qi[..],
        };
        signature::RsaKeyPair::from_components(&c)
            .map(|kp| SoftRsa { kp })
            .map_err(|e| Error::Protocol(format!("rsa key: {e}")))
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let mut sig = vec![0u8; self.kp.public().modulus_len()];
        self.kp
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &ring::rand::SystemRandom::new(),
                msg,
                &mut sig,
            )
            .map_err(|_| Error::Signature)?;
        Ok(sig)
    }

    pub fn modulus(&self) -> Vec<u8> {
        use signature::KeyPair;
        // public_key() DER = RSAPublicKey SEQUENCE { n, e }; take n via the components API
        let pk = self.kp.public_key();
        let comps: signature::RsaPublicKeyComponents<Vec<u8>> = pk.into();
        let mut n = comps.n;
        while n.len() > 256 && n[0] == 0 {
            n.remove(0);
        }
        n
    }
}

/// Fresh random bytes from the OS CSPRNG.
pub fn random<const N: usize>() -> [u8; N] {
    use ring::rand::SecureRandom;
    let mut b = [0u8; N];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("OS RNG");
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn strict_b64url() {
        let d = [0xfbu8, 0xff, 0xfe, 1];
        assert_eq!(b64d(&b64(&d)).unwrap(), d);
        for bad in ["+//+AQ", "-__-AQ==", "-__- AQ", "!!"] {
            assert!(b64d(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ct() {
        assert!(ct_eq(b"ab", b"ab") && !ct_eq(b"ab", b"ac") && !ct_eq(b"ab", b"abc"));
    }
}
