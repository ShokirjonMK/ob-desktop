//! Integration test against a software TPM (swtpm) through the real tpm2-tss stack. Runs only when OB_TCTI is set, e.g.
//! `OB_TCTI=swtpm:host=oblin-swtpm,port=2321 OB_SWTPM_CA=/tmp/issuercert.pem` (scripts/test.sh starts the sidecar).
//!
//! Proves on a TPM 2.0 implementation: EK (L-1) + EK certificate from NV, AK (restricted RSASSA), DSK (non-restricted),
//! TPM2_Certify(DSK) by AK, TPM2_Quote with PCR values, TPM2_ActivateCredential of a server-side MakeCredential, RS256 by the
//! DSK - each verified with the SERVER-side code (ob-core tpms + mock-gw). And: swtpm is NOT a real TPM - its EK certificate
//! chains to swtpm's local CA and its manufacturer is IBM, so the strict (production) EK check rejects it: tpm_untrusted.
use ob_core::crypto::sha256;
use ob_core::tpms::{name, verify_certify, verify_quote, TpmtRsa, RULE_AK, RULE_DSK};
use ob_platform_linux::tpm::LinuxTpm;
use ob_platform_linux::{verify_rs256_tpmt, Tpm, TpmStatus};

fn open() -> Option<(LinuxTpm, std::path::PathBuf, String)> {
    let tcti = std::env::var("OB_TCTI").ok()?;
    let dir = std::env::temp_dir().join(format!("obtpm-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    Some((LinuxTpm::open_with(&tcti, &dir), dir, tcti))
}

#[test]
fn swtpm_full_attestation_flow() {
    let Some((t, dir, tcti)) = open() else {
        eprintln!("OB_TCTI not set: skipped");
        return;
    };
    assert_eq!(t.status(), TpmStatus::Present);
    let f = t.facts().unwrap();
    eprintln!(
        "swtpm facts: manufacturer={} fw={} vendor={:?} kind={}",
        f.manufacturer, f.firmware, f.vendor_string, f.kind
    );
    assert_eq!((f.spec.as_str(), f.kind.as_str()), ("2.0", "virtual"));

    let ek = t.ek().unwrap();
    let ekp = TpmtRsa::parse(&ek.public_area).unwrap();
    assert!(ekp.is_ek_template(), "EK is the TCG L-1 template");
    assert_eq!(ek.spki, ekp.spki());
    assert_eq!(ek.cert_chain.len(), 1, "EK certificate in NV 0x01C00002");

    let ak = t.ak().unwrap();
    let dsk = t.dsk().unwrap();
    assert!(TpmtRsa::parse(&ak.public_area).unwrap().check(RULE_AK));
    assert!(TpmtRsa::parse(&dsk.public_area).unwrap().check(RULE_DSK));
    assert_eq!(
        ak.name,
        name(&ak.public_area),
        "server computes the same name"
    );

    // credential activation: server side MakeCredential (mock-gw) -> TPM ActivateCredential
    let secret = sha256(b"swtpm-test-secret");
    let cred = ob_mock_gw::make_credential(
        &ek.public_area,
        &ak.name,
        &secret,
        &sha256(b"seed"),
        &sha256(b"oaep"),
    )
    .unwrap();
    let got = t
        .activate_credential(
            ob_core::tpms::un_tpm2b(&cred.credential_blob).unwrap(),
            ob_core::tpms::un_tpm2b(&cred.encrypted_secret).unwrap(),
        )
        .unwrap();
    assert_eq!(got, secret, "ActivateCredential returns the server secret");
    let wrong = ob_mock_gw::make_credential(
        &ek.public_area,
        &dsk.name,
        &secret,
        &sha256(b"seed"),
        &sha256(b"oaep"),
    )
    .unwrap();
    assert!(
        t.activate_credential(
            ob_core::tpms::un_tpm2b(&wrong.credential_blob).unwrap(),
            ob_core::tpms::un_tpm2b(&wrong.encrypted_secret).unwrap()
        )
        .is_err(),
        "credential for another key name must fail"
    );

    // certify + quote checked with the server code
    let cx = ob_core::proto::certify_extra("AAAAAAAAAAAAAAAAAAAAAA", "n").unwrap();
    let (ca, cs) = t.certify_dsk(&cx).unwrap();
    assert_eq!(
        verify_certify(&ca, &cs, &ak.public_area, &cx, &dsk.public_area),
        "ok"
    );
    let qx = sha256(b"qualifying");
    let q = t.quote(&qx, &[0, 1, 2, 3, 4, 5, 6, 7]).unwrap();
    let pcrs: Vec<(u8, Vec<u8>)> = q
        .pcr_values
        .iter()
        .enumerate()
        .map(|(i, v)| (i as u8, v.to_vec()))
        .collect();
    assert_eq!(
        verify_quote(
            &q.attest,
            &q.sig,
            &ak.public_area,
            &qx,
            &pcrs,
            &[0, 1, 2, 3, 4, 5, 6, 7]
        ),
        "ok"
    );

    // RS256 by the DSK
    let msg =
        ob_core::cj::message("ob.dk.hb.v1", &serde_json::json!({"t": "hb", "seq": 1})).unwrap();
    let sig = t.sign_dsk(&msg).unwrap();
    verify_rs256_tpmt(&dsk.public_area, &msg, &sig).expect("DSK signature verifies");

    // TPM-sealed local-state key: stable for this TPM, the sealed blob is TPM-wrapped (key bytes never on disk)
    let k1 = t.state_key().unwrap();
    assert_eq!(k1.len(), 32);
    let blob = std::fs::read_to_string(dir.join("tpm-statekey.json")).unwrap();
    assert!(!blob.contains(&ob_core::crypto::b64(&k1)) && !blob.contains(&hex::encode(&*k1)));

    // keys survive a restart (blobs reloaded), reset creates new ones
    drop(t);
    let t2 = LinuxTpm::open_with(&tcti, &dir);
    assert_eq!(
        *t2.state_key().unwrap(),
        *k1,
        "same sealed key after restart"
    );
    assert_eq!(t2.ak().unwrap().public_area, ak.public_area);
    t2.reset_keys().unwrap();
    assert_ne!(
        t2.dsk().unwrap().public_area,
        dsk.public_area,
        "new DSK after reset"
    );

    // EK certificate checks: strict production rules reject swtpm; trusting swtpm's local CA (TEST ONLY) passes
    let strict: Vec<String> = ["IFX", "STM", "NTC", "INTC", "AMD"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(
        ob_mock_gw::check_ek_cert(
            &ek.public_area,
            &ek.cert_chain,
            &[],
            &f.manufacturer,
            &strict
        ),
        Err("tpm_untrusted")
    );
    if let Some(ca) = std::env::var("OB_SWTPM_CA")
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|p| ob_mock_gw::pem_to_der(&p))
    {
        assert_eq!(
            ob_mock_gw::check_ek_cert(
                &ek.public_area,
                &ek.cert_chain,
                std::slice::from_ref(&ca),
                &f.manufacturer,
                &strict
            ),
            Err("tpm_untrusted"),
            "chain ok but IBM is not an allowed manufacturer"
        );
        let mut lab = strict.clone();
        lab.push("IBM".into());
        assert_eq!(
            ob_mock_gw::check_ek_cert(
                &ek.public_area,
                &ek.cert_chain,
                &[ca],
                &f.manufacturer,
                &lab
            ),
            Ok(()),
            "TEST-ONLY trust of the swtpm CA"
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}
