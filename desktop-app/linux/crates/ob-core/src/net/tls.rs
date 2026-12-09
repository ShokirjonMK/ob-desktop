//! TLS client configuration: rustls (ring) + webpki roots, plus optional SPKI pinning (05 section 1: two pins, current + spare).
//!
//! Pin semantics (PROTOCOL.md 2.1 "a certificate of the chain"): the pin set must name a key of a VERIFIED path
//! leaf -> intermediates -> trust anchor, the trust-store root included. Servers do not send their root, so before 1.0.7
//! (leaf + presented intermediates only) a root pin such as ISRG Root X1/X2 could never match; certificates the server
//! presents but the verified path does not use never count.
use crate::{Error, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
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

fn pin_of_spki(spki: &[u8]) -> String {
    format!(
        "sha256/{}",
        crate::crypto::b64(&crate::crypto::sha256(spki))
    )
}

fn pinned(pins: &[String], pin: &str) -> bool {
    pins.iter()
        .any(|p| crate::crypto::ct_eq(p.as_bytes(), pin.as_bytes()))
}

/// True when some path from `end_entity` (via `intermediates`) to one of `anchors` verifies (signatures, validity at
/// `now`, CA constraints, serverAuth EKU) AND contains a pinned key: the leaf, an intermediate OF THAT PATH, or the anchor.
/// The webpki path builder tries the next candidate path while the callback refuses, so a cross-signed chain with the
/// pinned root on one branch only still matches. Name checks are the caller's (`WebPkiServerVerifier`).
pub fn pinned_path_exists(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    anchors: &[TrustAnchor<'_>],
    pins: &[String],
    algs: &[&dyn SignatureVerificationAlgorithm],
    now: UnixTime,
) -> bool {
    let Ok(ee) = webpki::EndEntityCert::try_from(end_entity) else {
        return false;
    };
    let leaf_pin = spki_pin(end_entity.as_ref());
    let check = |p: &webpki::VerifiedPath<'_>| -> std::result::Result<(), webpki::Error> {
        let hit = leaf_pin.as_deref().is_some_and(|x| pinned(pins, x))
            || p.intermediate_certificates()
                .any(|c| pinned(pins, &pin_of_spki(c.subject_public_key_info().as_ref())))
            || pinned(
                pins,
                &pin_of_spki(webpki::spki_for_anchor(p.anchor()).as_ref()),
            );
        if hit {
            Ok(())
        } else {
            Err(webpki::Error::UnknownIssuer)
        }
    };
    ee.verify_for_usage(
        algs,
        anchors,
        intermediates,
        now,
        webpki::KeyUsage::server_auth(),
        None,
        Some(&check),
    )
    .is_ok()
}

#[derive(Debug)]
struct PinnedVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: Vec<String>,
    roots: Arc<RootCertStore>,
    algs: &'static [&'static dyn SignatureVerificationAlgorithm],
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
        // standard chain + name validation first (webpki roots), then the pin: a verified path to a trust anchor must
        // contain a pinned key (leaf, path intermediate or the anchor itself). Both must hold; no unpinned fallback.
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        if pinned_path_exists(
            end_entity,
            intermediates,
            &self.roots.roots,
            &self.pins,
            self.algs,
            now,
        ) {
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

/// rustls config (TLS 1.2/1.3 via ring). With `pins` non-empty a key of the verified path (leaf, intermediate or the
/// trust-store root) must match one of them.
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
        let roots = Arc::new(roots);
        let algs = provider.signature_verification_algorithms.all;
        let inner = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider)
            .build()
            .map_err(|e| Error::Net(e.to_string()))?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
                inner,
                pins: pins.to_vec(),
                roots,
                algs,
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

    // throw-away P-256 chain (openssl, 10 years from 2026-12-04, private keys deleted): OB Test Root -> OB Test Int ->
    // pin.test.invalid (serverAuth). Pins computed by openssl: x509 -pubkey | pkey -pubin -outform der | sha256 | b64url.
    const ROOT: &str = "MIIBXzCCAQWgAwIBAgIBATAKBggqhkjOPQQDAjAXMRUwEwYDVQQDDAxPQiBUZXN0IFJvb3QwHhcNMjYxMjA0MDYyMjI0WhcNMzYxMjAxMDYyMjI0WjAXMRUwEwYDVQQDDAxPQiBUZXN0IFJvb3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATTNGwO3ezEMv3V4pB0B7it3Y/uHPqFd+cp02foS7hzOQluUWBk7hRFU2dD6zYxqoUIDuT6jIZTV5PBPHAh52wYo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQU3HtJTn1UHAgok5AhkZWWsyLa5XIwCgYIKoZIzj0EAwIDSAAwRQIgUfBPpmYHWBozFi2PcMD2IVc7JBOFt4FK1RAiuJzPPMwCIQDkTTb1KvG40TvEGMCQo9X1dokBjFe74XOsUqsv6i+X6w==";
    const INT: &str = "MIIBgTCCASigAwIBAgIBAjAKBggqhkjOPQQDAjAXMRUwEwYDVQQDDAxPQiBUZXN0IFJvb3QwHhcNMjYxMjA0MDYyMjI0WhcNMzYxMjAxMDYyMjI0WjAWMRQwEgYDVQQDDAtPQiBUZXN0IEludDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABH7xpaWPb1fBca2sS084JpqfkDL5AlZTdtdYLDn1HF6JwUSIESxT3RXGaMTUICeFZyL0EEvc7slwJ81A5A678mejZjBkMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBQAku3dGZSRNI/3rWjHkwVrCprKODAfBgNVHSMEGDAWgBTce0lOfVQcCCiTkCGRlZazItrlcjAKBggqhkjOPQQDAgNHADBEAiA2tNtUMyRDbt35+R6RPMU9d37L5I0g4htNRcP+moieDQIgCxdQ1CPRU/elnpxNnGyZjsGB3uNEhNOSZdBjXk2Xy/s=";
    const LEAF: &str = "MIIBlDCCATmgAwIBAgIBAzAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAtPQiBUZXN0IEludDAeFw0yNjEyMDQwNjIyMjRaFw0zNjEyMDEwNjIyMjRaMBsxGTAXBgNVBAMMEHBpbi50ZXN0LmludmFsaWQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ+jgFMc6d27p4wTK9h7Clpx2yGTes4Z8O/Sj6gW/JpO4siPay+X5R8a4pQSSxaLq3oxCUi+A2crw2TPiLKY0tRo3MwcTAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAbBgNVHREEFDASghBwaW4udGVzdC5pbnZhbGlkMB8GA1UdIwQYMBaAFACS7d0ZlJE0j/etaMeTBWsKmso4MAoGCCqGSM49BAMCA0kAMEYCIQDzSZ3iDWWHdscqwqJJVwfdOovUhkrVa4+PQFqd6pxUwAIhAL3ODcr0qHvUw86Rqf3q8A+qqhTZFbac4BD1VpdXE8lH";
    const ROOT_PIN: &str = "sha256/v1SG-3UNyNmAyk28P-cUlqr4dggcbrjWiXrkD9HzSI4";
    const INT_PIN: &str = "sha256/djeLk4ItwI6tfeeR3fdBuva0VlceEf3gZ9WD6iU-qd8";
    const LEAF_PIN: &str = "sha256/Yk6DIOprZgBAB4DLhGXwTdsC0CrE3OrOB94ijOhEUtE";

    fn der(b64: &str) -> CertificateDer<'static> {
        use base64::Engine;
        CertificateDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap(),
        )
    }

    fn path_ok(pins: &[&str], presented: &[CertificateDer<'static>], with_anchor: bool) -> bool {
        let root = der(ROOT);
        let anchors: Vec<TrustAnchor<'_>> = if with_anchor {
            vec![webpki::anchor_from_trusted_cert(&root).unwrap()]
        } else {
            vec![]
        };
        let pins: Vec<String> = pins.iter().map(|p| p.to_string()).collect();
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_798_761_600)); // 2027-01-01
        pinned_path_exists(
            &der(LEAF),
            presented,
            &anchors,
            &pins,
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .all,
            now,
        )
    }

    #[test]
    fn openssl_pins_of_the_test_chain() {
        assert_eq!(spki_pin(&der(ROOT)).as_deref(), Some(ROOT_PIN));
        assert_eq!(spki_pin(&der(INT)).as_deref(), Some(INT_PIN));
        assert_eq!(spki_pin(&der(LEAF)).as_deref(), Some(LEAF_PIN));
    }

    #[test]
    fn a_root_pin_matches_the_trust_anchor_the_server_never_sends() {
        let presented = [der(INT)]; // like Let's Encrypt: leaf + intermediate, no root
        assert!(path_ok(&[ROOT_PIN], &presented, true), "root (anchor) pin");
        assert!(path_ok(&[INT_PIN], &presented, true), "intermediate pin");
        assert!(path_ok(&[LEAF_PIN], &presented, true), "leaf pin");
        let other = format!("sha256/{}", "A".repeat(43));
        assert!(
            !path_ok(&[other.as_str()], &presented, true),
            "no pinned key on the path"
        );
        assert!(
            !path_ok(&[ROOT_PIN], &presented, false),
            "no trust anchor = no path"
        );
        assert!(
            !path_ok(&[ROOT_PIN], &[], true),
            "intermediate missing = no path"
        );
    }

    #[test]
    fn a_presented_certificate_off_the_path_never_counts() {
        use base64::Engine;
        let stray = CertificateDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(CERT_B64)
                .unwrap(),
        );
        let stray_pin = spki_pin(stray.as_ref()).unwrap();
        assert!(!path_ok(&[stray_pin.as_str()], &[der(INT), stray], true));
    }

    /// The production pins of packaging/config.json (ISRG Root X1 / X2, Let's Encrypt) are trust anchors of the bundled
    /// webpki roots: the anchor-aware verifier can reach them.
    #[test]
    fn isrg_root_pins_are_bundled_anchors() {
        let bundled: Vec<String> = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .map(|a| pin_of_spki(webpki::spki_for_anchor(a).as_ref()))
            .collect();
        for p in [
            "sha256/C5-lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M", // ISRG Root X1
            "sha256/diGVwiVYbubAI3RW4hB9xU8e_CH2GnkuvVFZE8zmgzI", // ISRG Root X2
            "sha256/mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c", // GTS Root R4 (tunnel alt base)
        ] {
            assert!(bundled.iter().any(|b| b == p), "{p}");
        }
    }
}
