//! Conformance V01-V10 + V12 (spec CONFORMANCE.md 2): the shared test vectors are READ from `desktop-app/spec/test-vectors`
//! (never copied into code). Path override: env `OB_SPEC_DIR`. Copy of desktop-app/spec kept in `spec-vectors/` (scripts/sync-spec.sh).
use ob_core::crypto::{b64, b64d, ed25519_verify, kdfa, rs256_verify, sha256_hex, SoftRsa};
use ob_core::inv::{classify_drift, fingerprint, projection, to_wire, DriftPolicy, RawInventory};
use ob_core::local::{host_allowed, origin_allowed};
use ob_core::tpms::{
    name, verify_certify, verify_quote, Attest, TpmtRsa, RULE_AK, RULE_DSK, RULE_EK,
};
use ob_core::{cj, norm, regno, version};
use serde_json::Value;

fn spec_dir() -> std::path::PathBuf {
    std::env::var_os("OB_SPEC_DIR")
        .map(Into::into)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec-vectors")
        })
}

fn vec(name: &str) -> Value {
    let p = spec_dir().join("test-vectors").join(name);
    let t = std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("spec vectors missing at {}: {e}", p.display()));
    serde_json::from_str(&t).unwrap()
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

#[test]
fn v01_canonical() {
    let v = vec("canonical.json");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 27);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let got = cj::parse_strict(c["input"].as_str().unwrap()).and_then(|x| cj::canon(&x));
        match &c["expect"] {
            Value::String(want) => {
                let got = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(&got, want, "{name}");
                assert_eq!(
                    sha256_hex(got.as_bytes()),
                    c["expect_sha256"].as_str().unwrap(),
                    "{name}"
                );
            }
            e => assert_eq!(got.err().map(|x| x.code()), e["error"].as_str(), "{name}"),
        }
    }
}

#[test]
fn v02_normalization() {
    let v = vec("normalization.json");
    for c in v["text_cases"].as_array().unwrap() {
        let raw = c["raw"].as_str().unwrap();
        let text = norm::n_text(raw);
        assert_eq!(text.as_deref(), c["text"].as_str(), "text {raw:?}");
        let display = if text.is_none() {
            None
        } else {
            Some(norm::n_disp(raw))
        };
        assert_eq!(display.as_deref(), c["display"].as_str(), "display {raw:?}");
    }
    for c in v["hash_cases"].as_array().unwrap() {
        let (t, p, raw) = (
            c["type"].as_str().unwrap(),
            c["path"].as_str().unwrap(),
            c["raw"].as_str().unwrap(),
        );
        assert_eq!(
            norm::normalize(t, raw).as_deref(),
            c["normalized"].as_str(),
            "{t} {raw:?}"
        );
        assert_eq!(
            norm::field_hash(p, t, Some(raw)).as_deref(),
            c["hash"].as_str(),
            "{t} {p} {raw:?}"
        );
    }
    let inv: Vec<&str> = v["invalid_values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(
        inv,
        norm::INVALID,
        "the INVALID list is part of the fingerprint formula"
    );
}

#[test]
fn v03_fingerprint() {
    let v = vec("fingerprint.json");
    let names: Vec<&str> = v["component_names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(names, ob_core::inv::COMPONENT_NAMES);
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let wire =
            to_wire(&RawInventory(c["raw"].clone())).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            cj::canon(&wire).unwrap(),
            cj::canon(&c["wire"]).unwrap(),
            "{name}: wire"
        );
        assert_eq!(
            sha256_hex(cj::canon(&wire).unwrap().as_bytes()),
            c["wire_canonical_sha256"].as_str().unwrap(),
            "{name}"
        );
        for n in names.iter() {
            assert_eq!(
                projection(&wire, n).unwrap(),
                c["projections"][*n],
                "{name}: projection {n}"
            );
        }
        let fp = fingerprint(&wire).unwrap();
        for (k, d) in &fp.components {
            assert_eq!(
                d.as_deref(),
                c["components"][k].as_str(),
                "{name}: component {k}"
            );
        }
        assert_eq!(fp.fp_all, c["fp_all"].as_str().unwrap(), "{name}: fp_all");
        assert_eq!(
            fp.fp_hard,
            c["fp_hard"].as_str().unwrap(),
            "{name}: fp_hard"
        );
    }
}

fn comps(v: &Value) -> Vec<(String, Option<String>)> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, x)| (k.clone(), x.as_str().map(String::from)))
        .collect()
}

#[test]
fn v04_drift() {
    let v = vec("drift.json");
    for c in v["cases"].as_array().unwrap() {
        let p = &c["policy"];
        let strs = |k: &str| {
            p.get(k)
                .and_then(Value::as_array)
                .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
        };
        let policy = DriftPolicy {
            hard: strs("hard"),
            soft: strs("soft"),
            hard_missing: p
                .get("hard_missing")
                .and_then(Value::as_str)
                .map(String::from),
            hard_action: p
                .get("hard_action")
                .and_then(Value::as_str)
                .map(String::from),
            soft_burst: p.get("soft_burst").and_then(Value::as_i64),
            prior_soft_24h: p.get("prior_soft_24h").and_then(Value::as_i64),
        };
        let got = classify_drift(
            &comps(&c["old_components"]),
            &comps(&c["new_components"]),
            &policy,
        );
        assert_eq!(
            serde_json::to_value(&got).unwrap(),
            c["expect"],
            "{}",
            c["name"]
        );
    }
}

#[test]
fn v05_reg_number() {
    let v = vec("reg_number.json");
    let k = h(v["k_device_hex_TEST_ONLY"].as_str().unwrap());
    for c in v["cases"].as_array().unwrap() {
        let id = regno::device_id_of(&k, c["ek_hash"].as_str().unwrap());
        assert_eq!(id, c["device_id"].as_str().unwrap());
        let rn = regno::reg_number(&k, &id);
        assert_eq!(rn, c["reg_number"].as_str().unwrap());
        assert!(regno::reg_number_valid(&rn));
    }
    for c in v["validity"].as_array().unwrap() {
        assert_eq!(
            regno::reg_number_valid(c["reg_number"].as_str().unwrap()),
            c["valid"].as_bool().unwrap(),
            "{}",
            c["reg_number"]
        );
    }
}

#[test]
fn v06_credential_kdfa() {
    // MakeCredential/ActivateCredential maths (RSA-OAEP, AES-CFB) is checked in tools/mock-gw (dev-only crypto crates) and
    // against a real TPM stack (swtpm) in ob-platform-linux/tests/swtpm.rs; here: KDFa intermediates.
    let v = vec("credential.json");
    let ex = &v["intermediate"]["kdfa_example"];
    let out = kdfa(
        &h(ex["key_hex"].as_str().unwrap()),
        ex["label"].as_str().unwrap(),
        &h(ex["context_u_hex"].as_str().unwrap()),
        &h(ex["context_v_hex"].as_str().unwrap()),
        ex["bits"].as_u64().unwrap() as u32,
    );
    assert_eq!(hex::encode(out), ex["out_hex"].as_str().unwrap());
    let seed = h(v["inputs"]["seed_hex"].as_str().unwrap());
    assert_eq!(
        hex::encode(kdfa(&seed, "INTEGRITY", &[], &[], 256)),
        v["intermediate"]["hmac_key_hex"].as_str().unwrap()
    );
}

#[test]
fn v07_signatures() {
    let keys = vec("keys.json");
    let dsk = SoftRsa::from_jwk(&keys["dsk"]["private_jwk_TEST_ONLY"]).unwrap();
    let dsk_n = h(keys["dsk"]["n_hex"].as_str().unwrap());
    let ed_pub = b64d(keys["server_ed25519"]["public_raw_b64u"].as_str().unwrap()).unwrap();
    let v = vec("signatures.json");
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let label = c["label"].as_str().unwrap();
        let msg = cj::message(label, &c["doc"]).unwrap();
        assert_eq!(
            hex::encode(&msg),
            c["message_hex"].as_str().unwrap(),
            "{name}: M(label, doc)"
        );
        assert_eq!(
            cj::canon(&c["doc"]).unwrap(),
            c["canonical"].as_str().unwrap(),
            "{name}"
        );
        // the frame (doc + sig) minus sig gives the same message
        assert_eq!(
            cj::message(label, &cj::without_sig(&c["frame"])).unwrap(),
            msg
        );
        let sig = b64d(c["sig_b64u"].as_str().unwrap()).unwrap();
        match c["alg"].as_str().unwrap() {
            "rs256" => {
                assert_eq!(
                    b64(&dsk.sign(&msg).unwrap()),
                    c["sig_b64u"].as_str().unwrap(),
                    "{name}: RS256 is deterministic"
                );
                rs256_verify(&dsk_n, 65537, &msg, &sig).unwrap();
            }
            "ed25519" => {
                ed25519_verify(&ed_pub, &msg, &sig).unwrap_or_else(|_| panic!("{name}: ed25519"))
            }
            a => panic!("alg {a}"),
        }
    }
    for c in v["negative"].as_array().unwrap() {
        let f = &c["frame"];
        let msg = cj::message(c["label"].as_str().unwrap(), &cj::without_sig(f)).unwrap();
        let sig = b64d(f["sig"].as_str().unwrap()).unwrap();
        assert!(
            rs256_verify(&dsk_n, 65537, &msg, &sig).is_err(),
            "{} must be rejected",
            c["name"]
        );
    }
}

#[test]
fn v07_server_docs_through_keyring() {
    use ob_core::docs::*;
    let keys = vec("keys.json");
    let kid = keys["server_ed25519"]["kid"].as_str().unwrap();
    let ring = KeyRing {
        keys: vec![PinnedKey::from_b64u(
            kid,
            keys["server_ed25519"]["public_raw_b64u"].as_str().unwrap(),
            0,
        )
        .unwrap()],
    };
    let v = vec("signatures.json");
    let frame = |n: &str| {
        v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == n)
            .unwrap()["frame"]
            .clone()
    };
    let cfg = frame("server_config");
    let now = cfg["issued_at"].as_u64().unwrap() + 1000;
    let canon = accept_config(&cfg, &ring, now, None, None).unwrap();
    assert_eq!(
        accept_config(&cfg, &ring, now, None, Some((12, &canon))),
        Ok(canon.clone()),
        "equal seq + identical bytes is accepted"
    );
    assert_eq!(
        accept_config(&cfg, &ring, now, None, Some((13, "x"))),
        Err(DocError::Stale),
        "lower seq refused"
    );
    assert_eq!(
        accept_config(&cfg, &ring, cfg["expires_at"].as_u64().unwrap(), None, None),
        Err(DocError::Expired)
    );
    let mut tampered = cfg.clone();
    tampered["settings"]["kill_switch"] = Value::Bool(true);
    assert_eq!(
        accept_config(&tampered, &ring, now, None, None),
        Err(DocError::BadSignature)
    );
    assert_eq!(
        accept_config(&cfg, &KeyRing::default(), now, None, None),
        Err(DocError::UnknownKid)
    );
    let dev = v["device_id"].as_str().unwrap();
    let offer = frame("server_vote_offer");
    accept_offer(&offer, &ring, offer["issued_at"].as_u64().unwrap(), dev).unwrap();
    assert_eq!(
        accept_offer(
            &offer,
            &ring,
            offer["issued_at"].as_u64().unwrap(),
            "0".repeat(32).as_str()
        ),
        Err(DocError::WrongDevice)
    );
    let rv = frame("server_revoke");
    let n = rv["n"].as_str().unwrap();
    assert_eq!(
        accept_revoke(&rv, &ring, now, dev, n).unwrap(),
        "staff_revoked"
    );
    assert_eq!(
        accept_revoke(&rv, &ring, now, dev, "other-connection"),
        Err(DocError::WrongChannel),
        "revoke is bound to the current connection"
    );
}

/// V28 `config-seq.json` (CRYPTO 8.2, 2026-12-02): equal-seq re-sign with the same settings and a newer issued_at is
/// accepted; same seq + different settings = seq_conflict; lower seq / not newer = stale_seq.
#[test]
fn v28_config_seq() {
    use ob_core::docs::*;
    let v = vec("config-seq.json");
    let held = &v["held"];
    let kid = held["kid"].as_str().unwrap();
    let keys = vec("keys.json");
    assert_eq!(keys["server_ed25519"]["kid"].as_str().unwrap(), kid);
    let ring = KeyRing {
        keys: vec![PinnedKey::from_b64u(
            kid,
            keys["server_ed25519"]["public_raw_b64u"].as_str().unwrap(),
            0,
        )
        .unwrap()],
    };
    let now = v["now"].as_u64().unwrap();
    let htext = accept_config(held, &ring, now, None, None).unwrap();
    let hseq = held["seq"].as_u64().unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 6);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let got = accept_config(&c["frame"], &ring, now, None, Some((hseq, &htext)));
        match c["expect"].as_str().unwrap() {
            "accept" => {
                let t = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                let after: Value = serde_json::from_str(&t).unwrap();
                assert_eq!(after["expires_at"], c["expires_at_after"], "{name}");
            }
            "stale_seq" => assert_eq!(got, Err(DocError::Stale), "{name}"),
            "seq_conflict" => assert_eq!(got, Err(DocError::SeqConflict), "{name}"),
            e => panic!("{name}: unknown expect {e}"),
        }
    }
}

#[test]
fn v08_attestation() {
    let v = vec("attestation.json");
    let ak = b64d(v["ak_tpmt_public_b64u"].as_str().unwrap()).unwrap();
    let dsk = b64d(v["dsk_tpmt_public_b64u"].as_str().unwrap()).unwrap();
    let req: Vec<u8> = v["required_pcrs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap() as u8)
        .collect();
    for q in v["quotes"].as_array().unwrap() {
        let pcrs: Vec<(u8, Vec<u8>)> = q["pcrs"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, x)| (k.parse().unwrap(), h(x.as_str().unwrap())))
            .collect();
        let got = verify_quote(
            &b64d(q["attest_b64u"].as_str().unwrap()).unwrap(),
            &b64d(q["sig_b64u"].as_str().unwrap()).unwrap(),
            &ak,
            &h(q["expected_extra_hex"].as_str().unwrap()),
            &pcrs,
            &req,
        );
        assert_eq!(got, q["expect"].as_str().unwrap(), "{}", q["name"]);
    }
    for c in v["certify"].as_array().unwrap() {
        let got = verify_certify(
            &b64d(c["attest_b64u"].as_str().unwrap()).unwrap(),
            &b64d(c["sig_b64u"].as_str().unwrap()).unwrap(),
            &ak,
            &h(c["expected_extra_hex"].as_str().unwrap()),
            &b64d(c["subject_tpmt_public_b64u"].as_str().unwrap()).unwrap(),
        );
        assert_eq!(got, c["expect"].as_str().unwrap(), "{}", c["name"]);
    }
    assert_eq!(hex::encode(name(&dsk)), v["dsk_name_hex"].as_str().unwrap());
    // binding documents
    let bd = &v["reg_binding_doc"];
    let extra = ob_core::proto::reg_extra(
        bd["reg_session"].as_str().unwrap(),
        bd["nonce"].as_str().unwrap(),
        bd["inv"].as_str().unwrap(),
        &h(bd["dsk_name"].as_str().unwrap()),
        &h(bd["ak_name"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(hex::encode(extra), v["reg_extra_hex"].as_str().unwrap());
    let cd = &v["certify_doc"];
    assert_eq!(
        hex::encode(
            ob_core::proto::certify_extra(
                cd["reg_session"].as_str().unwrap(),
                cd["nonce"].as_str().unwrap()
            )
            .unwrap()
        ),
        v["certify_extra_hex"].as_str().unwrap()
    );
    let sigs = vec("signatures.json");
    let vote_doc = &sigs["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "vote_intent")
        .unwrap()["doc"];
    assert_eq!(
        hex::encode(ob_core::proto::vote_extra(vote_doc).unwrap()),
        v["vote_extra_hex"].as_str().unwrap()
    );
    // parsed quote (TAVSIYA)
    let reg_q = v["quotes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|q| q["name"] == "reg_quote_ok")
        .unwrap();
    let a = Attest::parse(&b64d(reg_q["attest_b64u"].as_str().unwrap()).unwrap()).unwrap();
    let p = &v["parsed_reg_quote"];
    assert_eq!(format!("0x{:x}", a.magic), p["magic"].as_str().unwrap());
    assert_eq!(a.clock.to_string(), p["clock"].as_str().unwrap());
    assert_eq!(a.reset_count as u64, p["reset_count"].as_u64().unwrap());
    assert_eq!(
        hex::encode(&a.pcr_digest),
        p["pcr_digest_hex"].as_str().unwrap()
    );
}

#[test]
fn v09_keys() {
    let k = vec("keys.json");
    for (role, rule) in [("ek", RULE_EK), ("ak", RULE_AK), ("dsk", RULE_DSK)] {
        let t = b64d(k[role]["tpmt_public_b64u"].as_str().unwrap()).unwrap();
        let p = TpmtRsa::parse(&t).unwrap();
        assert!(p.check(rule), "{role} attributes");
        assert_eq!(hex::encode(&p.n), k[role]["n_hex"].as_str().unwrap());
        assert_eq!(
            b64(&p.spki()),
            k[role]["spki_der_b64u"].as_str().unwrap(),
            "{role} SPKI DER"
        );
        assert_eq!(sha256_hex(&p.spki()), k[role]["key_hash"].as_str().unwrap());
        assert_eq!(
            hex::encode(name(&t)),
            k[role]["tpm_name_hex"].as_str().unwrap()
        );
        assert_eq!(
            format!("0x{:08x}", p.attrs),
            k["tpma"][role].as_str().unwrap()
        );
    }
    assert!(
        TpmtRsa::parse(&b64d(k["ek"]["tpmt_public_b64u"].as_str().unwrap()).unwrap())
            .unwrap()
            .is_ek_template()
    );
    for (role, rule) in [("ek", RULE_EK), ("ak", RULE_AK), ("dsk", RULE_DSK)] {
        assert_eq!(
            format!("0x{:08x}", rule.0),
            k["attr_rules"][role]["required"].as_str().unwrap()
        );
        assert_eq!(
            format!("0x{:08x}", rule.1),
            k["attr_rules"][role]["forbidden"].as_str().unwrap()
        );
    }
    assert_eq!(
        hex::encode(ob_core::tpms::EK_POLICY),
        k["ek_policy_hex"].as_str().unwrap()
    );
}

#[test]
fn v10_misc() {
    let v = vec("misc.json");
    for c in v["version_compare"].as_array().unwrap() {
        let got = version::cmp(c["a"].as_str().unwrap(), c["b"].as_str().unwrap());
        match &c["expect"] {
            Value::String(s) => assert_eq!(s, "bad_version", "{c}"),
            n => assert_eq!(got.map(|o| o as i64).ok(), n.as_i64(), "{c}"),
        }
        if c["expect"].is_string() {
            assert!(got.is_err());
        }
    }
    for c in v["clock_skew"].as_array().unwrap() {
        let ok = c["ts"]
            .as_u64()
            .unwrap()
            .abs_diff(c["now"].as_u64().unwrap())
            <= c["skew_s"].as_u64().unwrap() * 1000;
        assert_eq!(ok, c["ok"].as_bool().unwrap());
        assert_eq!(
            ob_core::replay::check_time(
                c["ts"].as_u64().unwrap(),
                c["now"].as_u64().unwrap(),
                c["skew_s"].as_u64().unwrap() * 1000
            )
            .is_ok(),
            c["ok"].as_bool().unwrap()
        );
    }
    for c in v["local_origin"].as_array().unwrap() {
        let allow: Vec<String> = c["allow"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            origin_allowed(c["origin"].as_str(), &allow),
            c["ok"].as_bool().unwrap(),
            "{}",
            c["origin"]
        );
    }
    for c in v["local_host"].as_array().unwrap() {
        assert_eq!(
            host_allowed(c["host"].as_str(), c["port"].as_u64().unwrap() as u16),
            c["ok"].as_bool().unwrap(),
            "{}",
            c["host"]
        );
    }
}

struct SoftDsk(SoftRsa);
impl ob_core::proto::DskSigner for SoftDsk {
    fn sign_rs256(&self, msg: &[u8]) -> ob_core::Result<Vec<u8>> {
        self.0.sign(msg)
    }
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

/// V12 (TAMPER.md, CONFORMANCE V12): `tamper` inside the signed hb / vote intent, byte for byte with the test DSK.
#[test]
fn v12_tamper() {
    use ob_core::{proto, tamper};
    let keys = vec("keys.json");
    let dsk = SoftRsa::from_jwk(&keys["dsk"]["private_jwk_TEST_ONLY"]).unwrap();
    let dsk_n = h(keys["dsk"]["n_hex"].as_str().unwrap());
    let signer = SoftDsk(SoftRsa::from_jwk(&keys["dsk"]["private_jwk_TEST_ONLY"]).unwrap());
    let v = vec("tamper.json");
    assert_eq!(strs(&v["client_flags"]), tamper::FLAGS, "flag catalogue");
    let signed = v["signed"].as_array().unwrap();
    assert!(signed.len() >= 4);
    for c in signed {
        let name = c["name"].as_str().unwrap();
        let label = c["label"].as_str().unwrap();
        let d = &c["doc"];
        let t = &d["tamper"];
        // the builder must sort + de-duplicate whatever order the probes produce
        let mut flags = strs(&t["flags"]);
        flags.reverse();
        flags.extend(flags.clone());
        let mut mods = strs(&t["mods"]);
        mods.reverse();
        mods.extend(mods.clone());
        let built = tamper::report(
            t["bin_sha256"].as_str().unwrap(),
            t["code_sig"].as_str().unwrap(),
            t["signer"].as_str(),
            flags,
            mods,
        );
        assert_eq!(&built, t, "{name}: tamper object");
        tamper::validate(&built).unwrap_or_else(|e| panic!("{name}: {e}"));
        let s = |k: &str| d[k].as_str().unwrap();
        let doc = match label {
            proto::L_HB => proto::hb_doc(
                s("device_id"),
                d["seq"].as_u64().unwrap(),
                s("n"),
                d["ts"].as_u64().unwrap(),
                s("state"),
                s("fp_all"),
                Some(&built),
            ),
            proto::L_VOTE => proto::intent_doc(
                d,
                d["ts"].as_u64().unwrap(),
                d["approve"].as_bool().unwrap(),
                s("fp_all"),
                s("app_version"),
                Some(&built),
            )
            .unwrap(),
            l => panic!("label {l}"),
        };
        assert_eq!(
            cj::canon(&doc).unwrap(),
            c["canonical"].as_str().unwrap(),
            "{name}"
        );
        let msg = cj::message(label, &doc).unwrap();
        assert_eq!(
            hex::encode(&msg),
            c["message_hex"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            sha256_hex(&msg),
            c["message_sha256"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            b64(&dsk.sign(&msg).unwrap()),
            c["sig_b64u"].as_str().unwrap(),
            "{name}: RS256 byte-equal"
        );
        let frame = proto::sign_doc(&signer, label, doc).unwrap();
        assert_eq!(
            cj::canon(&frame).unwrap(),
            cj::canon(&c["frame"]).unwrap(),
            "{name}: frame"
        );
        rs256_verify(
            &dsk_n,
            65537,
            &msg,
            &b64d(c["sig_b64u"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
    }
    for n in v["negative"].as_array().unwrap() {
        let name = n["name"].as_str().unwrap();
        let base = signed.iter().find(|c| c["name"] == n["frame_ref"]).unwrap();
        let mut f = base["frame"].clone();
        for (k, val) in n["mutate"].as_object().unwrap() {
            f["tamper"][k] = val.clone();
        }
        let msg = cj::message(base["label"].as_str().unwrap(), &cj::without_sig(&f)).unwrap();
        let sig_ok = rs256_verify(
            &dsk_n,
            65537,
            &msg,
            &b64d(f["sig"].as_str().unwrap()).unwrap(),
        )
        .is_ok();
        match n["expect"].as_str().unwrap() {
            "bad_schema" => assert!(tamper::validate(&f["tamper"]).is_err(), "{name}"),
            "bad_signature" => {
                tamper::validate(&f["tamper"]).unwrap();
                assert!(n["keep_sig"] == true && !sig_ok, "{name}");
            }
            e => panic!("{name}: expect {e}"),
        }
    }
    for c in v["hb_rhythm"].as_array().unwrap() {
        let arrivals: Vec<u64> = c["arrivals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap())
            .collect();
        assert_eq!(
            tamper::hb_rhythm_suspicious(
                &arrivals,
                c["hb_s"].as_u64().unwrap(),
                c["window"].as_u64().unwrap() as usize,
                c["min_jitter_ms"].as_u64().unwrap()
            ),
            c["expect"].as_bool().unwrap(),
            "{}",
            c["name"]
        );
    }
}

#[test]
fn v13_base_url() {
    use ob_core::base::{self, Base};
    let v = vec("base.json");
    let strs = |x: &Value| {
        x.as_array().map(|a| {
            a.iter()
                .map(|s| s.as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        })
    };
    for c in v["url_rules"].as_array().unwrap() {
        let allowed = strs(&c["allowed_hosts"]);
        let got = match c["url"].as_str() {
            None => "not_canonical",
            Some(u) => base::check(
                u,
                allowed.as_deref(),
                c["prod"].as_bool().unwrap(),
                c["allow_http"].as_bool().unwrap_or(false),
            )
            .err()
            .unwrap_or("ok"),
        };
        assert_eq!(got, c["expect"].as_str().unwrap(), "url_rules {}", c["url"]);
    }
    for d in v["derive"].as_array().unwrap() {
        let b = d["base"].as_str().unwrap();
        assert_eq!(
            base::api_url(b, "/api/desktop/v1/time"),
            d["api_time"].as_str().unwrap()
        );
        assert_eq!(base::ws_url(b), d["ws"].as_str().unwrap());
    }
    let bs = |x: &Value| Base {
        url: x["url"].as_str().unwrap().into(),
        pins: strs(&x["pins"]).unwrap(),
    };
    for c in v["config_decisions"].as_array().unwrap() {
        let st = &c["state"];
        let d = base::decide(
            &bs(&st["held"]),
            c["config"]["sig_ok"].as_bool().unwrap(),
            c["config"].get("base"),
            st["now"].as_u64().unwrap(),
            st["prod"].as_bool().unwrap(),
            st["allow_http"].as_bool().unwrap_or(false),
            |_| st["probe"].as_bool().unwrap(),
        );
        let (a, r) = d.action();
        assert_eq!(a, c["expect"]["action"].as_str().unwrap(), "{}", c["name"]);
        assert_eq!(r, c["expect"]["reason"].as_str().unwrap(), "{}", c["name"]);
    }
    // PROTOCOL 2.4 band 6: the ring (replaces the old 3-failure `fallback` vectors)
    assert_eq!(
        v["rotate_after"].as_u64().unwrap() as u32,
        base::ROTATE_AFTER
    );
    assert_eq!(
        v["max_alt_bases"].as_u64().unwrap() as usize,
        base::MAX_ALT_BASES
    );
    for c in v["alt_bases"].as_array().unwrap() {
        let alt: Vec<(String, Vec<String>)> = c["alt_bases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                (
                    a["base_url"].as_str().unwrap().to_string(),
                    strs(&a["tls_pins"]).unwrap_or_default(),
                )
            })
            .collect();
        let got = base::alternates(
            c["bootstrap_base"].as_str().unwrap(),
            &alt,
            c["prod"].as_bool().unwrap(),
            c["allow_http"].as_bool().unwrap_or(false),
        );
        assert_eq!(
            got.is_ok(),
            c["expect"]["valid"].as_bool().unwrap(),
            "alt_bases {}",
            c["name"]
        );
        if let Ok(list) = got {
            let urls: Vec<String> = list.into_iter().map(|b| b.url).collect();
            assert_eq!(
                Some(urls),
                strs(&c["expect"]["alternates"]),
                "alt_bases {}",
                c["name"]
            );
        }
    }
    for c in v["transport_failure"].as_array().unwrap() {
        let s = c["status"].as_u64().unwrap() as u16;
        // S9 (2026-12-04): optional `retry_after_s` (absent = 0 = no Retry-After)
        let ra = c.get("retry_after_s").and_then(Value::as_u64).unwrap_or(0);
        assert_eq!(
            base::transport_failure(s, ra),
            c["expect"].as_bool().unwrap(),
            "transport_failure {s} retry_after_s={ra}"
        );
    }
    for c in v["ring_rotation"].as_array().unwrap() {
        let ring = strs(&c["ring"]).unwrap();
        let got = base::rotate(
            &ring,
            c["held"].as_str().unwrap(),
            c["failures"].as_u64().unwrap() as u32,
        );
        match c["expect"]["action"].as_str().unwrap() {
            "keep" => assert_eq!(got, None, "{}", c["name"]),
            _ => assert_eq!(got, c["expect"]["next"].as_str(), "{}", c["name"]),
        }
    }
    for c in v["ring_sequences"].as_array().unwrap() {
        let ring = strs(&c["ring"]).unwrap();
        let mut held = c["held"].as_str().unwrap().to_string();
        let mut last_good = None;
        let mut seen = vec![];
        for _ in 0..c["rotations"].as_u64().unwrap() {
            if let Some(n) = base::ring_step(&ring, &mut last_good, &held) {
                seen.push(n.clone());
                held = n;
            }
        }
        assert_eq!(
            Some(seen),
            strs(&c["expect_held_after_each_rotation"]),
            "{}",
            c["name"]
        );
    }
}

#[test]
fn v14_link_hello_consent() {
    use ob_core::proto;
    let s = vec("signatures.json");
    let case = |n: &str| {
        s["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == n)
            .unwrap()
            .clone()
    };
    let l = case("link");
    assert_eq!(l["label"], proto::L_LINK);
    let d = &l["doc"];
    assert_eq!(
        &proto::link_doc(
            d["device_id"].as_str().unwrap(),
            d["ch"].as_str().unwrap(),
            d["ts"].as_u64().unwrap()
        ),
        d
    );
    let h = case("ws_hello");
    let d = &h["doc"];
    let built = proto::hello_doc(
        d["device_id"].as_str().unwrap(),
        &d["app"],
        d["cfg_seq"].as_u64().unwrap(),
        d["n"].as_str().unwrap(),
        d["ts"].as_u64().unwrap(),
        d["local_port"].as_u64().map(|p| p as u16),
    );
    assert_eq!(&built, d);
    // the app never shows / sends consent: registration without it must be valid in the modes without an app window
    for c in vec("consent.json")["cases"].as_array().unwrap() {
        if c["consent"].is_null() && matches!(c["mode"].as_str(), Some("site") | Some("off")) {
            assert_eq!(c["register_ok"], true, "{c}");
        }
    }
}

#[test]
fn v15_link_url_scheme() {
    use ob_core::local::url;
    use ob_core::proto;
    let v = vec("link.json");
    let u = &v["url"];
    assert_eq!(
        url::base_tag(u["base_url"].as_str().unwrap()),
        u["b"].as_str().unwrap()
    );
    for c in v["url_parse"].as_array().unwrap() {
        let r = url::parse(c["url"].as_str().unwrap(), c["base_url"].as_str().unwrap());
        let e = &c["expect"];
        match r {
            Ok((l, ch)) => {
                assert_eq!(e["action"], "claim", "{}", c["name"]);
                assert_eq!(l, e["link_id"].as_str().unwrap());
                assert_eq!(ch, e["challenge"].as_str().unwrap());
            }
            Err(why) => assert_eq!(
                (e["action"].as_str().unwrap(), e["reason"].as_str().unwrap()),
                ("ignore", why),
                "{}",
                c["name"]
            ),
        }
    }
    let cl = &v["claim"];
    assert_eq!(cl["label"], proto::L_LINK_CLAIM);
    let d = &cl["doc"];
    let built = proto::link_claim_doc(
        d["link_id"].as_str().unwrap(),
        d["challenge"].as_str().unwrap(),
        d["reg"].as_str().unwrap(),
        d["ts"].as_u64().unwrap(),
    );
    assert_eq!(&built, d);
    let msg = cj::message(proto::L_LINK_CLAIM, &built).unwrap();
    assert_eq!(hex::encode(&msg), cl["message_hex"].as_str().unwrap());
    let keys = vec("keys.json");
    let dsk = SoftRsa::from_jwk(&keys["dsk"]["private_jwk_TEST_ONLY"]).unwrap();
    assert_eq!(
        b64(&dsk.sign(&msg).unwrap()),
        cl["sig_b64u"].as_str().unwrap(),
        "RS256 deterministic"
    );
}

// ---- V20 / V26: key certificates and the auto-update decision (CRYPTO-v2 3, 12; v2-kcert.json, v2-release.json)
fn roots_of(v: &Value, channel: &str) -> Vec<ob_core::update::RootKey> {
    v["roots"][channel]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| ob_core::update::RootKey {
            kid: r["kid"].as_str().unwrap().into(),
            public_raw: b64d(r["pub"].as_str().unwrap()).unwrap(),
        })
        .collect()
}

#[test]
fn v20_kcert_and_krl_cases() {
    use ob_core::update::{check_kcert, check_krl, kch};
    let v = vec("v2-kcert.json");
    let mut n = 0;
    for c in v["cases"].as_array().unwrap() {
        let ctx = &c["ctx"];
        let ch = ctx["channel"].as_str().unwrap();
        let roles: Vec<&str> = ctx["role"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let revoked: Vec<String> = ctx["revoked"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().into())
            .collect();
        let got = check_kcert(
            &c["kcert"],
            ch,
            &roots_of(&v, ch),
            ctx["now"].as_i64().unwrap(),
            &roles,
            &revoked,
        );
        assert_eq!(got, c["expect"].as_str().unwrap(), "{}", c["name"]);
        n += 1;
    }
    for c in v["krl_cases"].as_array().unwrap() {
        let ctx = &c["ctx"];
        let ch = ctx["channel"].as_str().unwrap();
        let got = check_krl(
            &c["krl"],
            ch,
            &roots_of(&v, ch),
            ctx["held_seq"].as_i64().unwrap(),
        );
        assert_eq!(got, c["expect"].as_str().unwrap(), "{}", c["name"]);
        n += 1;
    }
    assert!(n >= 20);
    for (_, kv) in v["kcerts"].as_object().unwrap() {
        assert_eq!(kch(&kv["kcert"]).unwrap(), kv["kch"].as_str().unwrap());
    }
}

#[test]
fn v26_update_decisions() {
    use ob_core::update::{decide, UpdateInput};
    let v = vec("v2-release.json");
    let kv = vec("v2-kcert.json");
    let roots = roots_of(&kv, "prod");
    let kc = |r: &str| kv["kcerts"][r.rsplit('.').next().unwrap()]["kcert"].clone();
    let revoked = vec!["ShokirjonMK-srv-20261117".to_string()];
    let mut n = 0;
    for c in v["update"].as_array().unwrap() {
        let i = &c["input"];
        let (rel, upd) = (
            kc(i["rel_kcert_ref"].as_str().unwrap()),
            kc(i["rollout_kcert_ref"].as_str().unwrap()),
        );
        let pins: Vec<String> = i["build_pins"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().into())
            .collect();
        let sha = i["file_sha256"].as_str().unwrap();
        let input = UpdateInput {
            now_ms: i["now"].as_i64().unwrap(),
            platform: i["platform"].as_str().unwrap(),
            arch: i["arch"].as_str().unwrap(),
            device_id: i["device_id"].as_str().unwrap(),
            installed: i["installed"].as_str().unwrap(),
            manifest: &i["manifest"],
            rollout: &i["rollout"],
            rel_kcert: Some(&rel),
            rollout_kcert: Some(&upd),
            channel: "prod",
            roots: &roots,
            revoked: &revoked,
            file: Some((sha, i["file_size"].as_u64().unwrap())),
            os_sig_valid: i["os_sig_valid"].as_bool().unwrap(),
            os_signer: i["os_signer"].as_str(),
            build_pins: &pins,
        };
        let (action, code) = decide(&input);
        assert_eq!(
            action,
            c["expect"]["action"].as_str().unwrap(),
            "{}",
            c["name"]
        );
        assert_eq!(code, c["expect"]["code"].as_str(), "{}", c["name"]);
        // before the download the same documents lead to `download` (or the same reject/wait)
        let pre = UpdateInput {
            file: None,
            ..input
        };
        let (a2, c2) = decide(&pre);
        if action == "install" || matches!(code, Some("E-UP-2" | "E-UP-3" | "E-UP-4")) {
            assert_eq!((a2, c2), ("download", None), "{}", c["name"]);
        } else {
            assert_eq!((a2, c2), (action, code), "{}", c["name"]);
        }
        n += 1;
    }
    assert!(n >= 11);
}

/// V27 (`client-rules.json`, PROTOCOL 2.7): registration wait, `registration_paused`, Retry-After + jitter, read from the vector
/// (1.0.11, review L3: the backoff tests used to hard-code these numbers).
#[test]
fn v27_client_rules_waits() {
    use ob_core::backoff::*;
    use std::time::Duration;
    let v = vec("client-rules.json");
    let c = &v["constants"];
    assert_eq!(c["refusal_min_ms"], REGISTRATION_REFUSAL_MIN_MS);
    assert_eq!(c["retry_after_cap_ms"], RETRY_AFTER_CAP_MS);
    assert_eq!(c["paused_min_ms"], REGISTRATION_PAUSED_MIN_MS);
    assert_eq!(c["paused_max_ms"], REGISTRATION_PAUSED_MAX_MS);
    // jitter_max: the largest draw adds less than jitter_max of the wait, never more
    let jm = c["jitter_max"].as_f64().unwrap();
    let w = Duration::from_millis(1_000_000);
    let top = jitter(w, 0.999_999_9);
    assert!(top < w + w.mul_f64(jm) && top >= w + w.mul_f64(jm * 0.99));
    let ms = |x: &Value, k: &str| x[k].as_u64().unwrap();
    let ra = |x: &Value| match ms(x, "retry_after_s") {
        0 => None,
        s => Some(s * 1000),
    };
    let st = |x: &Value| match ms(x, "status") {
        0 => None, // network error: no HTTP status
        s => Some(s as u16),
    };
    let cases = v["registration_wait"].as_array().unwrap();
    assert!(cases.len() >= 5);
    for x in cases {
        let i = &x["input"];
        let base = Duration::from_millis(ms(i, "backoff_ms"));
        let mut wait =
            registration_wait(base, st(i), "refused", ra(i), REGISTRATION_REFUSAL_MIN_MS);
        let hold = is_refusal(st(i));
        if hold {
            wait = jitter(wait, i["u"].as_f64().unwrap());
        }
        assert_eq!(
            wait.as_millis() as u64,
            ms(&x["expect"], "wait_ms"),
            "{}",
            x["name"]
        );
        assert_eq!(
            hold,
            x["expect"]["hold"].as_bool().unwrap(),
            "{}",
            x["name"]
        );
    }
    let cases = v["registration_paused"].as_array().unwrap();
    assert!(!cases.is_empty());
    for x in cases {
        let w = registration_wait(
            Duration::from_millis(1_000),
            Some(503),
            "registration_paused",
            ra(x),
            REGISTRATION_REFUSAL_MIN_MS,
        );
        assert_eq!(w.as_millis() as u64, ms(x, "expect_ms"), "{x}");
    }
    let cases = v["retry_after_wait"].as_array().unwrap();
    assert!(!cases.is_empty());
    for x in cases {
        let w = retry_after_floor(ms(x, "backoff_ms"), ra(x));
        let w = jitter(Duration::from_millis(w), x["u"].as_f64().unwrap());
        assert_eq!(w.as_millis() as u64, ms(x, "expect_ms"), "{x}");
    }
}
