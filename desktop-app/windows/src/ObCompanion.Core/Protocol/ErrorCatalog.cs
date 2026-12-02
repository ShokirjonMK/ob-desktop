using System;
using System.Collections.Generic;

namespace ObCompanion.Core.Protocol
{
    /// <summary>
    /// Xato kodi -&gt; ilova harakati (spec/test-vectors/errors.json; CONFORMANCE V11). Foydalanuvchiga matn harakat bo'yicha
    /// lokallashtiriladi (string kaliti "err_" + harakat); server "message" faqat jurnalga. Test vektor fayli bilan solishtiriladi.
    /// </summary>
    public static class ErrorCatalog
    {
        public static readonly IReadOnlyDictionary<string, string> Actions = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["bad_request"] = "fix_client", ["bad_schema"] = "fix_client", ["bad_canonical"] = "fix_client",
            ["proto_unsupported"] = "update", ["app_outdated"] = "update", ["app_version_blocked"] = "update",
            ["desktop_disabled"] = "wait", ["registration_paused"] = "wait", ["clock_skew"] = "resync_time", ["bad_signature"] = "reregister",
            ["nonce_replayed"] = "retry_new_nonce", ["nonce_unknown"] = "retry_new_nonce", ["device_unknown"] = "reregister",
            ["device_revoked"] = "show_revoked", ["device_blocked"] = "show_blocked", ["device_quarantined"] = "show_quarantine",
            ["device_offline"] = "reconnect", ["tpm_required"] = "show_tpm_help", ["attestation_kind_unsupported"] = "show_unsupported",
            ["tpm_untrusted"] = "show_unsupported", ["ek_cert_missing"] = "retry_later", ["ek_invalid"] = "show_unsupported",
            ["ak_invalid"] = "reregister", ["dsk_invalid"] = "reregister", ["credential_mismatch"] = "reregister",
            ["quote_invalid"] = "reregister", ["quote_replay"] = "reregister", ["vm_detected"] = "show_unsupported",
            ["os_unsupported"] = "show_unsupported", ["inventory_invalid"] = "fix_client", ["inventory_fp_mismatch"] = "fix_client",
            ["device_clone_suspect"] = "show_quarantine", ["reg_session_gone"] = "restart_registration",
            ["download_token_gone"] = "restart_download", ["not_linked"] = "relink", ["link_gone"] = "relink",
            ["offer_gone"] = "none", ["offer_used"] = "none", ["offer_mismatch"] = "none",
            ["vote_not_allowed"] = "show_state", ["device_limit"] = "show_limit", ["device_account_limit"] = "show_limit",
            ["rate_limited"] = "backoff", ["registry_unavailable"] = "backoff", ["internal_error"] = "backoff",
            ["tamper_blocked"] = "show_tamper",
            // protokol v2 kodlari (errors.json, 9ae8aea): v1 ilova ularni olmaydi, katalog to'liqligi uchun
            ["aead_failed"] = "reconnect", ["rekey_required"] = "reconnect", ["entry_required"] = "none", ["session_unbound"] = "reconnect",
            ["update_unavailable"] = "none", ["update_token_gone"] = "retry_check",
            // 2026-11-27 (7): faqat macOS App Attest; Windows ularni olmaydi, lekin katalog errors.json bilan to'liq
            ["apple_unsupported_hw"] = "show_unsupported", ["apple_vm"] = "show_unsupported", ["apple_sip_off"] = "show_unsupported",
            ["apple_os_too_old"] = "update_os", ["apple_attest_invalid"] = "restart_registration",
            ["apple_assertion_invalid"] = "reregister", ["apple_assertion_replay"] = "reregister",
            // 2026-11-30: shifrlangan diagnostika (POST /api/desktop/v1/diag)
            ["diag_bad_envelope"] = "fix_client", ["diag_kid_unknown"] = "retry_later", ["diag_unconfigured"] = "retry_later", ["payload_too_large"] = "fix_client",
        };

        /// <summary>Kod (yoki "kod:tafsilot") -&gt; harakat; noma'lum kod = backoff (tarmoq/ichki).</summary>
        public static string ActionOf(string? code)
        {
            if (string.IsNullOrEmpty(code)) return "none";
            var c = code!;
            int colon = c.IndexOf(':');
            if (colon > 0) c = c.Substring(0, colon);
            return Actions.TryGetValue(c, out var a) ? a : "backoff";
        }

        /// <summary>Foydalanuvchiga ko'rsatiladigan matn kaliti.</summary>
        public static string TextKey(string? code) => "err_" + ActionOf(code);
    }
}
