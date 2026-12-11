//! Server-signed documents (Ed25519, spec schemas/server-docs.json, CRYPTO.md 8.2): config, revoke, vote offer, release.
//! The app acts on a document only after: kid pinned (build keys + announced `next_keys` past `not_before`), signature over
//! `M(label, doc without sig)` valid, and the per-type rules (seq monotonic, not expired, bound to this device / connection).
use crate::cj;
use crate::crypto::{b64d, ed25519_verify};
use serde_json::Value;

pub const L_CONFIG: &str = "ob.dk.config.v1";
pub const L_REVOKE: &str = "ob.dk.revoke.v1";
pub const L_OFFER: &str = "ob.dk.offer.v1";
pub const L_RELEASE: &str = "ob.dk.release.v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocError {
    Malformed(&'static str),
    UnknownKid,
    BadSignature,
    Expired,
    /// CRYPTO 8.2 `stale_seq`: lower seq, or equal seq + same settings without a newer `issued_at`
    Stale,
    /// CRYPTO 8.2 `seq_conflict`: equal seq with DIFFERENT settings (a tamper sign: rejected, journalled)
    SeqConflict,
    WrongDevice,
    WrongChannel,
}

impl std::fmt::Display for DocError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKey {
    pub kid: String,
    pub public_raw: [u8; 32],
    /// ms; 0 = always valid (build pins)
    pub not_before: u64,
}

impl PinnedKey {
    pub fn from_b64u(kid: &str, public_raw_b64u: &str, not_before: u64) -> Option<PinnedKey> {
        let b = b64d(public_raw_b64u).ok()?;
        Some(PinnedKey {
            kid: kid.to_string(),
            public_raw: b.try_into().ok()?,
            not_before,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct KeyRing {
    pub keys: Vec<PinnedKey>,
}

impl KeyRing {
    pub fn find(&self, kid: &str, now_ms: u64) -> Option<&PinnedKey> {
        self.keys
            .iter()
            .find(|k| k.kid == kid && k.not_before <= now_ms)
    }

    /// Add the `next_keys` a verified config announces (build pins are never removed).
    pub fn absorb_next_keys(&mut self, settings: &Value) {
        if let Some(a) = settings.get("next_keys").and_then(Value::as_array) {
            for k in a {
                if let (Some(kid), Some(raw), Some(nb)) = (
                    k["kid"].as_str(),
                    k["public_raw"].as_str(),
                    k["not_before"].as_u64(),
                ) {
                    if self.keys.iter().all(|x| x.kid != kid) {
                        if let Some(p) = PinnedKey::from_b64u(kid, raw, nb) {
                            self.keys.push(p);
                        }
                    }
                }
            }
        }
    }
}

/// Signature check only (kid + Ed25519 over M(label, doc without sig)).
pub fn verify_sig(label: &str, doc: &Value, ring: &KeyRing, now_ms: u64) -> Result<(), DocError> {
    let kid = doc
        .get("kid")
        .and_then(Value::as_str)
        .ok_or(DocError::Malformed("kid"))?;
    let sig = doc
        .get("sig")
        .and_then(Value::as_str)
        .ok_or(DocError::Malformed("sig"))?;
    let sig = b64d(sig).map_err(|_| DocError::Malformed("sig"))?;
    if sig.len() != 64 {
        return Err(DocError::Malformed("sig"));
    }
    let key = ring.find(kid, now_ms).ok_or(DocError::UnknownKid)?;
    let msg =
        cj::message(label, &cj::without_sig(doc)).map_err(|_| DocError::Malformed("canonical"))?;
    ed25519_verify(&key.public_raw, &msg, &sig).map_err(|_| DocError::BadSignature)
}

fn u(doc: &Value, k: &'static str) -> Result<u64, DocError> {
    doc.get(k)
        .and_then(Value::as_u64)
        .ok_or(DocError::Malformed(k))
}
fn s<'a>(doc: &'a Value, k: &'static str) -> Result<&'a str, DocError> {
    doc.get(k)
        .and_then(Value::as_str)
        .ok_or(DocError::Malformed(k))
}

/// Accept a config document. `held` = (seq, canonical text) of the config the app already holds.
/// Returns the canonical text to store. CRYPTO 8.2 seq rule (2026-12-02, vectors `config-seq.json` V28): lower seq =
/// `Stale`; equal seq: identical bytes = accept, same settings (canonical) + newer `issued_at` = accept (the server re-signs
/// on every `GET /config` with fresh `issued_at` / `expires_at`, E-CFG-1), same settings otherwise = `Stale`, different
/// settings = `SeqConflict`.
pub fn accept_config(
    doc: &Value,
    ring: &KeyRing,
    now_ms: u64,
    device_id: Option<&str>,
    held: Option<(u64, &str)>,
) -> Result<String, DocError> {
    if s(doc, "typ")? != "dk-config-1" {
        return Err(DocError::Malformed("typ"));
    }
    verify_sig(L_CONFIG, doc, ring, now_ms)?;
    let seq = u(doc, "seq")?;
    if u(doc, "expires_at")? <= now_ms {
        return Err(DocError::Expired);
    }
    let scope = s(doc, "scope")?;
    if scope != "global" {
        match (scope.strip_prefix("device:"), device_id) {
            (Some(d), Some(me)) if d == me => {}
            _ => return Err(DocError::WrongDevice),
        }
    }
    if !doc.get("settings").is_some_and(Value::is_object) {
        return Err(DocError::Malformed("settings"));
    }
    let canon = cj::canon(doc).map_err(|_| DocError::Malformed("canonical"))?;
    if let Some((hseq, htext)) = held {
        if seq < hseq {
            return Err(DocError::Stale);
        }
        if seq == hseq && canon != htext {
            let h: Value = serde_json::from_str(htext).map_err(|_| DocError::Stale)?;
            let same = matches!(
                (cj::canon(&h["settings"]), cj::canon(&doc["settings"])),
                (Ok(a), Ok(b)) if a == b
            );
            if !same {
                return Err(DocError::SeqConflict);
            }
            if u(doc, "issued_at")? <= h["issued_at"].as_u64().unwrap_or(u64::MAX) {
                return Err(DocError::Stale);
            }
        }
    }
    Ok(canon)
}

/// Accept a revoke document: must name this device and the CURRENT connection challenge.
pub fn accept_revoke(
    doc: &Value,
    ring: &KeyRing,
    now_ms: u64,
    device_id: &str,
    conn_n: &str,
) -> Result<String, DocError> {
    if s(doc, "typ")? != "dk-revoke-1" {
        return Err(DocError::Malformed("typ"));
    }
    verify_sig(L_REVOKE, doc, ring, now_ms)?;
    if s(doc, "device_id")? != device_id {
        return Err(DocError::WrongDevice);
    }
    if s(doc, "n")? != conn_n {
        return Err(DocError::WrongChannel);
    }
    Ok(s(doc, "reason")?.to_string())
}

/// Accept a vote offer: this device, not expired, sane title, server-relative one-time intent URL.
pub fn accept_offer(
    doc: &Value,
    ring: &KeyRing,
    now_ms: u64,
    device_id: &str,
) -> Result<(), DocError> {
    if s(doc, "typ")? != "dk-vote-offer-1" {
        return Err(DocError::Malformed("typ"));
    }
    verify_sig(L_OFFER, doc, ring, now_ms)?;
    if s(doc, "device_id")? != device_id {
        return Err(DocError::WrongDevice);
    }
    if u(doc, "expires_at")? <= now_ms {
        return Err(DocError::Expired);
    }
    let title = s(doc, "title")?;
    if title.is_empty()
        || title.chars().count() > 300
        || title
            .chars()
            .any(|c| (c as u32) < 0x20 || c as u32 == 0x7f || c == '\u{2028}' || c == '\u{2029}')
    {
        return Err(DocError::Malformed("title"));
    }
    let url = s(doc, "intent_url")?;
    let tok = url
        .strip_prefix("/api/desktop/v1/vote/intent/")
        .ok_or(DocError::Malformed("intent_url"))?;
    if tok.len() != 32
        || !tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DocError::Malformed("intent_url"));
    }
    Ok(())
}

/// Accept a release manifest (signed by the offline release key family).
pub fn accept_release(
    doc: &Value,
    release_ring: &KeyRing,
    now_ms: u64,
    platform: &str,
    arch: &str,
) -> Result<(), DocError> {
    if s(doc, "typ")? != "dk-release-1" {
        return Err(DocError::Malformed("typ"));
    }
    verify_sig(L_RELEASE, doc, release_ring, now_ms)?;
    if s(doc, "platform")? != platform || s(doc, "arch")? != arch {
        return Err(DocError::WrongDevice);
    }
    if u(doc, "expires_at")? <= now_ms {
        return Err(DocError::Expired);
    }
    release_min_version(doc)?;
    Ok(())
}

/// Audit L3: `min_version` of a release manifest is mandatory and must be a strict `MAJOR.MINOR.PATCH`. A missing or
/// unreadable value is an error (fail closed), never `0.0.0` ("everything is allowed").
pub fn release_min_version(doc: &Value) -> Result<&str, DocError> {
    let m = s(doc, "min_version")?;
    crate::version::parse(m).ok_or(DocError::Malformed("min_version"))?;
    Ok(m)
}

#[cfg(test)]
mod release_min_tests {
    use super::*;
    use serde_json::json;

    /// Audit L3: a release manifest without a usable `min_version` is an error, never "0.0.0".
    #[test]
    fn min_version_is_mandatory_and_strict() {
        assert_eq!(
            release_min_version(&json!({"min_version": "1.0.9"})),
            Ok("1.0.9")
        );
        for bad in [
            json!({}),
            json!({"min_version": null}),
            json!({"min_version": 1}),
            json!({"min_version": ""}),
            json!({"min_version": "1.0"}),
            json!({"min_version": "01.0.0"}),
            json!({"min_version": "1.0.0-rc1"}),
        ] {
            assert!(release_min_version(&bad).is_err(), "{bad}");
        }
    }
}
