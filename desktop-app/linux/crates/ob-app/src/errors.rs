//! Server error catalogue -> what the app does (spec test-vectors/errors.json, PROTOCOL.md 9). Unknown codes behave like
//! `internal_error` (README versioning rule). The app shows no error texts: the code is kept for `status`, the site explains.

/// (code, app_action) exactly as errors.json; the conformance test compares the two.
pub const CATALOGUE: &[(&str, &str)] = &[
    ("bad_request", "fix_client"),
    ("bad_schema", "fix_client"),
    ("bad_canonical", "fix_client"),
    ("proto_unsupported", "update"),
    ("app_outdated", "update"),
    ("app_version_blocked", "update"),
    ("desktop_disabled", "wait"),
    ("clock_skew", "resync_time"),
    ("bad_signature", "reregister"),
    ("nonce_replayed", "retry_new_nonce"),
    ("nonce_unknown", "retry_new_nonce"),
    ("device_unknown", "reregister"),
    ("device_revoked", "show_revoked"),
    ("device_blocked", "show_blocked"),
    ("device_quarantined", "show_quarantine"),
    ("device_offline", "reconnect"),
    ("tpm_required", "show_tpm_help"),
    ("attestation_kind_unsupported", "show_unsupported"),
    ("tpm_untrusted", "show_unsupported"),
    ("ek_cert_missing", "retry_later"),
    ("ek_invalid", "show_unsupported"),
    ("ak_invalid", "reregister"),
    ("dsk_invalid", "reregister"),
    ("credential_mismatch", "reregister"),
    ("quote_invalid", "reregister"),
    ("quote_replay", "reregister"),
    ("vm_detected", "show_unsupported"),
    ("os_unsupported", "show_unsupported"),
    ("inventory_invalid", "fix_client"),
    ("inventory_fp_mismatch", "fix_client"),
    ("device_clone_suspect", "show_quarantine"),
    ("reg_session_gone", "restart_registration"),
    ("download_token_gone", "restart_download"),
    ("not_linked", "relink"),
    ("link_gone", "relink"),
    ("offer_gone", "none"),
    ("offer_used", "none"),
    ("offer_mismatch", "none"),
    ("vote_not_allowed", "show_state"),
    ("device_limit", "show_limit"),
    ("device_account_limit", "show_limit"),
    ("rate_limited", "backoff"),
    ("registry_unavailable", "backoff"),
    ("internal_error", "backoff"),
    ("tamper_blocked", "show_tamper"),
    // 2026-11-27 (5), S-8: v2 / yangilanish kodlari. v1 ilova ularni olmaydi (v2 va updater yo'q), lekin katalog to'liq (V11).
    ("aead_failed", "reconnect"),
    ("rekey_required", "reconnect"),
    ("entry_required", "none"),
    ("session_unbound", "reconnect"),
    ("update_unavailable", "none"),
    ("update_token_gone", "retry_check"),
    // 2026-11-27 (6): faqat register/*
    ("registration_paused", "wait"),
    // 2026-11-27 (7): faqat macOS App Attest; Linux ularni olmaydi, lekin katalog errors.json bilan to'liq
    ("apple_unsupported_hw", "show_unsupported"),
    ("apple_vm", "show_unsupported"),
    ("apple_sip_off", "show_unsupported"),
    ("apple_os_too_old", "update_os"),
    ("apple_attest_invalid", "restart_registration"),
    ("apple_assertion_invalid", "reregister"),
    ("apple_assertion_replay", "reregister"),
    // 2026-11-30 (a3beec60): diag/* (encrypted diagnostics upload). Linux v1 has no diag upload; the catalogue stays complete.
    ("diag_bad_envelope", "fix_client"),
    ("diag_kid_unknown", "retry_later"),
    ("diag_unconfigured", "retry_later"),
    ("payload_too_large", "fix_client"),
];

pub fn action(code: &str) -> &'static str {
    CATALOGUE
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, a)| *a)
        .unwrap_or("backoff")
}

/// Registration refusals that are permanent until something changes on the machine (no retry loop).
pub fn is_permanent_refusal(code: &str) -> bool {
    matches!(
        action(code),
        "show_unsupported"
            | "show_tpm_help"
            | "show_revoked"
            | "show_blocked"
            | "show_quarantine"
            | "update"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v11_catalogue_matches_spec() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec-vectors/test-vectors/errors.json");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(p).expect("spec errors.json")).unwrap();
        let codes = v["codes"].as_array().unwrap();
        assert_eq!(codes.len(), CATALOGUE.len(), "every spec code is handled");
        for c in codes {
            let code = c["code"].as_str().unwrap();
            assert_eq!(action(code), c["app_action"].as_str().unwrap(), "{code}");
        }
        assert_eq!(
            action("something_new"),
            "backoff",
            "unknown code = internal_error behaviour"
        );
        assert!(
            is_permanent_refusal("tpm_untrusted")
                && is_permanent_refusal("vm_detected")
                && !is_permanent_refusal("rate_limited")
        );
        assert!(!is_permanent_refusal("tamper_blocked"));
    }
}
