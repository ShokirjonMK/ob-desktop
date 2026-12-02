//! V06 (credential.json): MakeCredential with the vector seeds reproduces the blobs byte for byte, and the software
//! ActivateCredential with the TEST EK private key returns the secret (wrong name -> integrity failure).
use ob_core::crypto::b64d;
use serde_json::Value;

fn vec(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec-vectors/test-vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(p).expect("spec vectors")).unwrap()
}

#[test]
fn v06_make_and_activate_credential() {
    let v = vec("credential.json");
    let i = &v["inputs"];
    let h = |k: &str| hex::decode(i[k].as_str().unwrap()).unwrap();
    let ek = b64d(i["ek_tpmt_public_b64u"].as_str().unwrap()).unwrap();
    let ak_name = h("ak_name_hex");
    let c = ob_mock_gw::make_credential(
        &ek,
        &ak_name,
        &h("secret_hex"),
        &h("seed_hex").try_into().unwrap(),
        &h("oaep_seed_hex").try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(
        hex::encode(&c.sym_key),
        v["intermediate"]["sym_key_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&c.enc_identity),
        v["intermediate"]["enc_identity_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&c.outer_hmac),
        v["intermediate"]["outer_hmac_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&c.credential_blob),
        v["expect"]["credential_blob_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&c.encrypted_secret),
        v["expect"]["encrypted_secret_hex"].as_str().unwrap()
    );
    let keys = vec("keys.json");
    let jwk = &keys["ek"]["private_jwk_TEST_ONLY"];
    assert_eq!(
        ob_mock_gw::activate_soft(jwk, &ak_name, &c.credential_blob, &c.encrypted_secret).unwrap(),
        h("secret_hex")
    );
    let other = hex::decode(
        v["negative"]["activation_with_other_name_hex"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        ob_mock_gw::activate_soft(jwk, &other, &c.credential_blob, &c.encrypted_secret)
            .unwrap_err(),
        "integrity_failure"
    );
}
