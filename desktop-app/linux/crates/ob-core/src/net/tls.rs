//! TLS client configuration: rustls (ring) + webpki roots, plus optional SPKI pinning (05 section 1: two pins, current + spare).
use crate::{Error, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::sync::Arc;

/// (tag, header length, content length) of the DER TLV at the start of `b`.
fn tlv(b: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    if l0 < 0x80 {
        return Some((tag, 2, l0));
    }
    let n = l0 & 0x7f;
    if n == 0 || n > 4 || b.len() < 2 + n {
        return None;
    }
    let mut len = 0usize;
    for x in &b[2..2 + n] {
        len = (len << 8) | *x as usize;
    }
    Some((tag, 2 + n, len))
}

/// The SubjectPublicKeyInfo (whole DER SEQUENCE) of an X.509 certificate.
pub fn spki_of_cert(cert: &[u8]) -> Option<&[u8]> {
    let (t, h, l) = tlv(cert)?;
    if t != 0x30 || cert.len() < h + l {
        return None;
    }
    let tbs_all = &cert[h..h + l];
    let (t, h, l) = tlv(tbs_all)?;
    if t != 0x30 {
        return None;
    }
    let mut rest = &tbs_all[h..h + l];
    // optional [0] version, then serial, sigalg, issuer, validity, subject, spki
    let (t0, h0, l0) = tlv(rest)?;
    if t0 == 0xa0 {
        rest = &rest[h0 + l0..];
    }
    for _ in 0..5 {
        let (_, h, l) = tlv(rest)?;
        rest = rest.get(h + l..)?;
    }
    let (t, h, l) = tlv(rest)?;
    if t != 0x30 {
        return None;
    }
    rest.get(..h + l)
}

/// `sha256/<base64url(SHA-256(SPKI DER))>` (spec PROTOCOL.md 2.1).
pub fn spki_pin(cert: &[u8]) -> Option<String> {
    let spki = spki_of_cert(cert)?;
    Some(format!(
        "sha256/{}",
        crate::crypto::b64(&crate::crypto::sha256(spki))
    ))
}

#[derive(Debug)]
struct PinnedVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: Vec<String>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        // standard chain + name validation first (system/webpki roots), then the pin: at least one certificate of the
        // presented chain must have its SPKI in the pin set. Both must hold; there is no unpinned fallback.
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        let hit = std::iter::once(end_entity)
            .chain(intermediates.iter())
            .filter_map(|c| spki_pin(c.as_ref()))
            .any(|pin| {
                self.pins
                    .iter()
                    .any(|p| crate::crypto::ct_eq(p.as_bytes(), pin.as_bytes()))
            });
        if hit {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("certificate pin mismatch".into()))
        }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// rustls config (TLS 1.2/1.3 via ring). With `pins` non-empty the leaf SPKI must match one of them.
pub fn client_config(pins: &[String]) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Net(e.to_string()))?;
    let cfg = if pins.is_empty() {
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| Error::Net(e.to_string()))?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
                inner,
                pins: pins.to_vec(),
            }))
            .with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    // self-signed P-256 test certificate (CN=test.invalid), generated with openssl; PIN computed by openssl independently
    const CERT_B64: &str = "MIIBgzCCASmgAwIBAgIUJsMLz0dcVf1g3D63lBzuM6ORYMkwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMdGVzdC5pbnZhbGlkMB4XDTI2MTEyNjA0MTYzNFoXDTM2MTEyMzA0MTYzNFowFzEVMBMGA1UEAwwMdGVzdC5pbnZhbGlkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERuHKtRAl+PipET583xOcKaBbf8fnxK5E6OcL0dvE1/zcjaRckt3iT9+FqBrp4VjRnaZ72cro9AwP0UJ4GlyrjaNTMFEwHQYDVR0OBBYEFK4ygqhP14yITaWHt1aUm1AES+hrMB8GA1UdIwQYMBaAFK4ygqhP14yITaWHt1aUm1AES+hrMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgUsozPRDklBpdJhPPucHVRja97+6j/htz85k8aVSj3uoCIQDlv7dB68xyOE8XQfikJkGO2RaRBtoaNy/te3ZQoM8Jxg==";
    // openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64 (standard alphabet)
    const OPENSSL_PIN_STD: &str = "fQ3wfosgU5svESosFOa2Yl4PCn6pYiC4w2Snm405rGM=";

    #[test]
    fn spki_pin_matches_openssl() {
        use base64::Engine;
        let der = base64::engine::general_purpose::STANDARD
            .decode(CERT_B64)
            .unwrap();
        let want = format!(
            "sha256/{}",
            OPENSSL_PIN_STD
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_")
        );
        assert_eq!(spki_pin(&der).as_deref(), Some(want.as_str()));
    }

    #[test]
    fn garbage_cert_does_not_panic() {
        assert!(spki_of_cert(&[]).is_none());
        assert!(spki_of_cert(&[0x30, 0x03, 1, 2, 3]).is_none());
        assert!(spki_of_cert(&[0xff; 64]).is_none());
    }

    #[test]
    fn configs_build() {
        client_config(&[]).unwrap();
        client_config(&[format!("sha256/{}", "A".repeat(43))]).unwrap();
    }
}
