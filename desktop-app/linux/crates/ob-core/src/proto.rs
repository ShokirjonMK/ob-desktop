//! App -> server documents of protocol v1 (spec schemas/ws-frames.json, register.json, vote-intent.json, CRYPTO.md 2.4, 6.5, 8.3).
//! Every builder returns the document WITHOUT `sig`; [`sign_doc`] adds `sig = RS256_DSK(M(label, doc))`.
use crate::cj;
use crate::crypto::{b64, sha256, sha256_hex};
use crate::{Error, Result};
use serde_json::{json, Value};

pub const PROTO: u32 = 1;
pub const L_REQ: &str = "ob.dk.req.v1";
pub const L_HELLO: &str = "ob.dk.ws.hello.v1";
pub const L_HB: &str = "ob.dk.hb.v1";
pub const L_VOTE: &str = "ob.dk.vote.v1";
pub const L_REG: &str = "ob.dk.reg.v1";
pub const L_CERTIFY: &str = "ob.dk.certify.v1";
pub const API: &str = "/api/desktop/v1";
pub const WS_PATH: &str = "/api/desktop/v1/ws";
pub const WS_SUBPROTOCOL: &str = "ob-dk.v1";

/// The device signing key (DSK: RSA-2048 non-restricted in the TPM). RS256 over arbitrary messages.
pub trait DskSigner: Send + Sync {
    fn sign_rs256(&self, msg: &[u8]) -> Result<Vec<u8>>;
}

/// Signs `M(label, doc)` and returns the document with `sig` added.
pub fn sign_doc(signer: &dyn DskSigner, label: &str, mut doc: Value) -> Result<Value> {
    let msg = cj::message(label, &doc)?;
    let sig = signer.sign_rs256(&msg)?;
    doc.as_object_mut()
        .ok_or_else(|| Error::Protocol("doc must be an object".into()))?
        .insert("sig".into(), Value::String(b64(&sig)));
    Ok(doc)
}

/// `app` object of hello / register.
pub fn app_info(version: &str, arch: &str, build: Option<&str>, channel: Option<&str>) -> Value {
    let mut a = json!({"version": version, "platform": "linux", "arch": arch});
    if let Some(b) = build {
        a["build"] = json!(b);
    }
    if let Some(c) = channel {
        a["channel"] = json!(c);
    }
    a
}

/// `local_port` = the random 127.0.0.1 port of the local channel (LOCAL-PORT.md 2), inside the signature; None = no channel.
pub fn hello_doc(
    device_id: &str,
    app: &Value,
    cfg_seq: u64,
    n: &str,
    ts: u64,
    local_port: Option<u16>,
) -> Value {
    let mut d = json!({"t": "hello", "proto": PROTO, "device_id": device_id, "app": app, "cfg_seq": cfg_seq, "n": n, "ts": ts});
    if let Some(p) = local_port {
        d["local_port"] = json!(p);
    }
    d
}

/// Site link (LOCAL-PORT.md 5): `sig = RS256(DSK)` over `M("ob.dk.link.v1", {device_id, ch, ts})`.
pub const L_LINK: &str = "ob.dk.link.v1";
/// URL-scheme link claim (PROTOCOL 4.4): `sig = RS256(DSK)` over `M("ob.dk.link.claim.v1", {link_id, challenge, reg, ts})`.
pub const L_LINK_CLAIM: &str = "ob.dk.link.claim.v1";
pub fn link_claim_doc(link_id: &str, challenge: &str, reg: &str, ts: u64) -> Value {
    json!({"link_id": link_id, "challenge": challenge, "reg": reg, "ts": ts})
}

pub fn link_doc(device_id: &str, challenge: &str, ts: u64) -> Value {
    json!({"device_id": device_id, "ch": challenge, "ts": ts})
}

/// state: idle | offer_shown | updating | locked. `tamper` (TAMPER.md 2) goes inside the signed document.
pub fn hb_doc(
    device_id: &str,
    seq: u64,
    n: &str,
    ts: u64,
    state: &str,
    fp_all: &str,
    tamper: Option<&Value>,
) -> Value {
    let mut d = json!({"t": "hb", "device_id": device_id, "seq": seq, "n": n, "ts": ts, "state": state, "fp_all": fp_all});
    if let Some(t) = tamper {
        d["tamper"] = t.clone();
    }
    d
}

/// HTTP request signature document (CRYPTO.md 8.3): path WITH query exactly as sent; `b` = hex SHA-256 of the raw body.
pub fn req_doc(
    device_id: &str,
    method: &str,
    path_and_query: &str,
    ts: u64,
    nonce: &str,
    body: &[u8],
) -> Value {
    json!({"d": device_id, "m": method, "p": path_and_query, "ts": ts, "n": nonce, "b": sha256_hex(body)})
}

/// Registration quote qualifyingData = SHA-256(M("ob.dk.reg.v1", {reg_session, nonce, inv, dsk_name, ak_name})).
pub fn reg_extra(
    reg_session: &str,
    nonce: &str,
    inv_digest_hex: &str,
    dsk_name: &[u8],
    ak_name: &[u8],
) -> Result<[u8; 32]> {
    let d = json!({"reg_session": reg_session, "nonce": nonce, "inv": inv_digest_hex, "dsk_name": hex::encode(dsk_name), "ak_name": hex::encode(ak_name)});
    Ok(sha256(&cj::message(L_REG, &d)?))
}

/// DSK certify qualifyingData = SHA-256(M("ob.dk.certify.v1", {reg_session, nonce})).
pub fn certify_extra(reg_session: &str, nonce: &str) -> Result<[u8; 32]> {
    Ok(sha256(&cj::message(
        L_CERTIFY,
        &json!({"reg_session": reg_session, "nonce": nonce}),
    )?))
}

/// Vote intent (vote-intent.json): every field copied from the verified offer; `tamper` (TAMPER.md 2) inside the signature.
pub fn intent_doc(
    offer: &Value,
    ts: u64,
    approve: bool,
    fp_all: &str,
    app_version: &str,
    tamper: Option<&Value>,
) -> Result<Value> {
    let g = |k: &str| {
        offer
            .get(k)
            .cloned()
            .ok_or_else(|| Error::Protocol(format!("offer.{k}")))
    };
    let mut d = json!({
        "typ": "dk-vote-intent-1", "offer_id": g("offer_id")?, "device_id": g("device_id")?, "initiative_id": g("initiative_id")?,
        "season_id": g("season_id")?, "n": g("n")?, "ts": ts, "approve": approve, "fp_all": fp_all, "app_version": app_version,
    });
    if let Some(t) = tamper {
        d["tamper"] = t.clone();
    }
    Ok(d)
}

/// Vote quote qualifyingData = SHA-256(M("ob.dk.vote.v1", intent without sig)).
pub fn vote_extra(intent_without_sig: &Value) -> Result<[u8; 32]> {
    Ok(sha256(&cj::message(L_VOTE, intent_without_sig)?))
}

/// A fresh client nonce: 16 random bytes, base64url (22 chars).
pub fn nonce16() -> String {
    b64(&crate::crypto::random::<16>())
}

/// Server time offset (CRYPTO.md 9): `offset = server_time - (t_send + t_recv) / 2`.
pub fn clock_offset(server_time: i64, t_send: i64, t_recv: i64) -> i64 {
    server_time - (t_send + t_recv) / 2
}
