//! Stable reason codes (`DK-...`, K14; docs/14-SABAB-KODLARI.md): app state + last error -> ONE code. The code is shown in the
//! tray status line (`Holat: <text> (DK-NET-3)`; online shows no code) and in `ob-companion status --json` (`dk`). Codes never
//! change meaning; a new situation gets a new code.
//!
//! This is the Linux port of Windows `ObCompanion.Core/Protocol/ReasonCodes.cs` (`ReasonCodes.From`) with the SAME priority and the
//! same test vectors (`windows_vectors` below): updating > vote block (online only) > terminal state > start-up phase > last
//! error (network, server) > process state. Not on Linux: `DK-SVC-1` (no separate service) and the macOS-only `DK-MAC-*`.
use crate::i18n::{text, Lang};
use crate::view::UiState;

pub const OK: &str = "DK-OK-0";
pub const OK_UPDATE: &str = "DK-OK-1";
pub const STARTING: &str = "DK-RUN-1";
pub const REGISTERING: &str = "DK-RUN-2";
pub const CONNECTING: &str = "DK-RUN-3";
pub const NET_DOWN: &str = "DK-NET-1";
pub const NET_TLS_INSPECT: &str = "DK-NET-2";
pub const NET_PROXY: &str = "DK-NET-3";
pub const NET_DNS: &str = "DK-NET-4";
pub const NET_WS_BLOCKED: &str = "DK-NET-5";
pub const NET_TLS: &str = "DK-NET-6";
pub const TPM_MISSING: &str = "DK-TPM-0";
pub const TPM_ACTIVATE: &str = "DK-TPM-1";
pub const TPM_TIMEOUT: &str = "DK-TPM-2";
pub const TPM_REJECTED: &str = "DK-TPM-3";
pub const TPM_EK_CERT: &str = "DK-TPM-4";
pub const CHAIN: &str = "DK-CHAIN-1";
pub const VM: &str = "DK-VM-1";
pub const OS: &str = "DK-OS-1";
pub const OUTDATED: &str = "DK-VER-1";
pub const UPDATING: &str = "DK-UPD-1";
pub const UPDATE_FAILED: &str = "DK-UPD-2";
pub const REVOKED: &str = "DK-DEV-1";
pub const QUARANTINED: &str = "DK-DEV-2";
pub const VOTE_BLOCKED: &str = "DK-VOTE-1";
pub const LIMIT_REACHED: &str = "DK-LIM-1";
pub const SERVER_STOPPED: &str = "DK-SRV-1";
pub const SERVER_BUSY: &str = "DK-SRV-2";
pub const REG_PAUSED: &str = "DK-REG-PAUSED";
pub const CLOCK: &str = "DK-TIME-1";
pub const REAUTH: &str = "DK-AUTH-1";
pub const SERVER_UNSET: &str = "DK-CFG-1";
pub const CONSENT: &str = "DK-CFG-2";
pub const APP_ERROR: &str = "DK-APP-1";

/// Every code this app can show (same set as Windows minus `DK-SVC-1`).
#[cfg(test)]
pub const ALL: &[&str] = &[
    OK,
    OK_UPDATE,
    STARTING,
    REGISTERING,
    CONNECTING,
    NET_DOWN,
    NET_TLS_INSPECT,
    NET_PROXY,
    NET_DNS,
    NET_WS_BLOCKED,
    NET_TLS,
    TPM_MISSING,
    TPM_ACTIVATE,
    TPM_TIMEOUT,
    TPM_REJECTED,
    TPM_EK_CERT,
    CHAIN,
    VM,
    OS,
    OUTDATED,
    UPDATING,
    UPDATE_FAILED,
    REVOKED,
    QUARANTINED,
    VOTE_BLOCKED,
    LIMIT_REACHED,
    SERVER_STOPPED,
    SERVER_BUSY,
    REG_PAUSED,
    CLOCK,
    REAUTH,
    SERVER_UNSET,
    CONSENT,
    APP_ERROR,
];

/// `DK-NET-1` -> `dk_net_1` (key of the tray text).
pub fn text_key(code: &str) -> String {
    format!("dk_{}", code[3..].to_ascii_lowercase().replace('-', "_"))
}

/// Tray text of a code in a language.
pub fn code_text(lang: Lang, code: &str) -> &'static str {
    text(lang, &text_key(code))
}

/// Format `DK-[A-Z]{2,6}-([0-9]|[A-Z]{2,8})` (spec local-port.json `dk`) and a known code.
#[cfg(test)]
pub fn valid(code: &str) -> bool {
    ALL.contains(&code)
}

/// `state` = Windows state-machine names (`online`, `no_tpm`, `update_required`, `unsupported`, ...);
/// `phase` = start-up phase (`tpm_timeout`, `tpm_activate`, `server_unset`) or ""; `error` = last error code (`code:detail` allowed);
/// `update` = "" | "install" | "failed".
pub fn from(
    state: &str,
    phase: &str,
    error: Option<&str>,
    blocked: bool,
    update_available: bool,
    update: &str,
) -> &'static str {
    let err = error.unwrap_or("");
    let e = err.split(':').next().unwrap_or("");
    if update == "install" {
        return UPDATING;
    }
    if blocked && state == "online" {
        return VOTE_BLOCKED;
    }
    // linking refused (the app stays online): the last link_claim result shows the limit
    if state == "online" && matches!(e, "device_account_limit" | "device_limit") {
        return LIMIT_REACHED;
    }
    match state {
        "online" => return if update_available { OK_UPDATE } else { OK },
        "no_tpm" => return TPM_MISSING,
        "revoked" => return REVOKED,
        "quarantined" => return QUARANTINED,
        "update_required" => {
            return if update == "failed" {
                UPDATE_FAILED
            } else {
                OUTDATED
            }
        }
        "disabled" => return SERVER_STOPPED,
        "unsupported" => {
            return match e {
                "vm_detected" => VM,
                "os_unsupported" => OS,
                "tpm_untrusted" => CHAIN,
                "ek_invalid" | "attestation_kind_unsupported" => TPM_REJECTED,
                "consent_required" => CONSENT,
                // a refusal whose code has its own reason (e.g. tpm_required, device_revoked, proto_unsupported)
                _ => from_error(e).unwrap_or(APP_ERROR),
            };
        }
        _ => {}
    }
    match phase {
        "tpm_timeout" => return TPM_TIMEOUT,
        "tpm_activate" => return TPM_ACTIVATE,
        "server_unset" => return SERVER_UNSET,
        _ => {}
    }
    if let Some(c) = from_error(e) {
        return c;
    }
    match state {
        "registering" => REGISTERING,
        "connecting" => CONNECTING,
        "offline" => NET_DOWN,
        _ => STARTING,
    }
}

/// Transport or server error code -> DK code; unknown / empty = None (decided by the state).
pub fn from_error(e: &str) -> Option<&'static str> {
    if e.is_empty() {
        return None;
    }
    if let Some(inner) = e.strip_prefix("ws_") {
        if inner == "pin_mismatch" || inner == "tls_untrusted" {
            return Some(NET_TLS_INSPECT);
        }
        if inner.starts_with("proxy_") {
            return Some(NET_PROXY);
        }
        if inner == "dns" {
            return Some(NET_DNS);
        }
        // WS upgrade answered 5xx (the server is restarting): "server busy", NOT a firewall block (P-19, DK-SRV-2)
        if inner == "unavailable" {
            return Some(SERVER_BUSY);
        }
        return Some(NET_WS_BLOCKED);
    }
    if e.starts_with("proxy_") {
        return Some(NET_PROXY);
    }
    if e.starts_with("http_5") {
        return Some(SERVER_BUSY);
    }
    Some(match e {
        "pin_mismatch" | "tls_untrusted" => NET_TLS_INSPECT,
        "dns" => NET_DNS,
        "tls" => NET_TLS,
        "timeout" | "refused" | "unreachable" | "connect" | "network" | "hb_timeout"
        | "offline" => NET_DOWN,
        "session_stopped" | "desktop_disabled" => SERVER_STOPPED,
        "rate_limited" | "internal_error" | "registry_unavailable" => SERVER_BUSY,
        "registration_paused" => REG_PAUSED,
        "device_account_limit" | "device_limit" => LIMIT_REACHED,
        "clock_skew" => CLOCK,
        "ek_cert_missing" => TPM_EK_CERT,
        "tpm_required" => TPM_MISSING,
        "activate_credential" => TPM_ACTIVATE,
        "bad_signature" | "device_unknown" | "auth_4401" | "tpm_key_lost" | "reg_session_gone" => {
            REAUTH
        }
        "app_outdated" | "app_version_blocked" | "proto_unsupported" => OUTDATED,
        "server_unset" => SERVER_UNSET,
        "consent_required" => CONSENT,
        "device_revoked" | "device_blocked" => REVOKED,
        "device_quarantined" | "device_clone_suspect" => QUARANTINED,
        "vm_detected" => VM,
        "os_unsupported" => OS,
        "tpm_untrusted" => CHAIN,
        "ek_invalid" | "attestation_kind_unsupported" => TPM_REJECTED,
        "internal"
        | "bad_request"
        | "bad_schema"
        | "bad_canonical"
        | "inventory_invalid"
        | "inventory_fp_mismatch" => APP_ERROR,
        _ => return None,
    })
}

/// The code of the app's current view. Linux states -> the Windows state machine's names:
/// TPM without access / TPM error = `DK-TPM-2` ("TPM not responding: restart the computer", which also re-applies the udev
/// group); not configured = `DK-CFG-1`.
pub fn of_view(
    state: UiState,
    error: Option<&str>,
    vote_blocked: bool,
    update_available: bool,
) -> &'static str {
    let (s, phase) = match state {
        UiState::Unconfigured => ("starting", "server_unset"),
        UiState::NoTpm => ("no_tpm", ""),
        UiState::TpmNoAccess | UiState::TpmError => ("starting", "tpm_timeout"),
        UiState::Unregistered => ("starting", ""),
        UiState::Registering => ("registering", ""),
        UiState::Rejected => ("unsupported", ""),
        UiState::Connecting => ("connecting", ""),
        UiState::Offline => ("offline", ""),
        UiState::Online => ("online", ""),
        UiState::Outdated => ("update_required", ""),
        UiState::Quarantined => ("quarantined", ""),
        UiState::Revoked => ("revoked", ""),
        UiState::Disabled => ("disabled", ""),
    };
    from(s, phase, error, vote_blocked, update_available, "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::ALL as LANGS;

    /// Exactly the vectors of Windows `ReasonCodeTests.Map` (SeniorTests.cs).
    #[test]
    fn windows_vectors() {
        // (state, phase, error, blocked, update_available, update, expected)
        let v: &[(&str, &str, &str, bool, bool, &str, &str)] = &[
            ("online", "", "", false, false, "", "DK-OK-0"),
            ("online", "", "", false, true, "", "DK-OK-1"),
            ("online", "", "", true, false, "", "DK-VOTE-1"),
            ("online", "", "", false, false, "install", "DK-UPD-1"),
            (
                "update_required",
                "",
                "app_outdated",
                false,
                false,
                "",
                "DK-VER-1",
            ),
            (
                "update_required",
                "",
                "app_outdated",
                false,
                false,
                "failed",
                "DK-UPD-2",
            ),
            (
                "starting",
                "server_down",
                "dns",
                false,
                false,
                "",
                "DK-NET-4",
            ),
            (
                "starting",
                "server_down",
                "refused",
                false,
                false,
                "",
                "DK-NET-1",
            ),
            (
                "starting",
                "server_down",
                "timeout",
                false,
                false,
                "",
                "DK-NET-1",
            ),
            ("offline", "", "pin_mismatch", false, false, "", "DK-NET-2"),
            (
                "offline",
                "",
                "ws_tls_untrusted",
                false,
                false,
                "",
                "DK-NET-2",
            ),
            ("offline", "", "proxy_auth", false, false, "", "DK-NET-3"),
            (
                "offline",
                "",
                "ws_proxy_refused",
                false,
                false,
                "",
                "DK-NET-3",
            ),
            ("offline", "", "ws_blocked", false, false, "", "DK-NET-5"),
            ("offline", "", "ws_refused", false, false, "", "DK-NET-5"),
            (
                "offline",
                "",
                "ws_unavailable",
                false,
                false,
                "",
                "DK-SRV-2",
            ),
            (
                "online",
                "",
                "device_account_limit",
                false,
                false,
                "",
                "DK-LIM-1",
            ),
            ("offline", "", "tls", false, false, "", "DK-NET-6"),
            (
                "offline",
                "",
                "session_stopped",
                false,
                false,
                "",
                "DK-SRV-1",
            ),
            (
                "disabled",
                "",
                "desktop_disabled",
                false,
                false,
                "",
                "DK-SRV-1",
            ),
            ("offline", "", "http_502", false, false, "", "DK-SRV-2"),
            (
                "starting",
                "",
                "registration_paused",
                false,
                false,
                "",
                "DK-REG-PAUSED",
            ),
            (
                "no_tpm",
                "",
                "tpm_required:absent",
                false,
                false,
                "",
                "DK-TPM-0",
            ),
            (
                "starting",
                "tpm_activate",
                "activate_credential:X",
                false,
                false,
                "",
                "DK-TPM-1",
            ),
            (
                "starting",
                "tpm_timeout",
                "tpm_timeout",
                false,
                false,
                "",
                "DK-TPM-2",
            ),
            (
                "unsupported",
                "",
                "vm_detected",
                false,
                false,
                "",
                "DK-VM-1",
            ),
            (
                "unsupported",
                "",
                "tpm_untrusted",
                false,
                false,
                "",
                "DK-CHAIN-1",
            ),
            (
                "unsupported",
                "",
                "consent_required",
                false,
                false,
                "",
                "DK-CFG-2",
            ),
            (
                "starting",
                "server_unset",
                "server_unset",
                false,
                false,
                "",
                "DK-CFG-1",
            ),
            ("revoked", "", "", false, false, "", "DK-DEV-1"),
            ("quarantined", "", "", false, false, "", "DK-DEV-2"),
            ("registering", "", "", false, false, "", "DK-RUN-2"),
            ("connecting", "", "", false, false, "", "DK-RUN-3"),
            ("starting", "tpm_check", "", false, false, "", "DK-RUN-1"),
            ("offline", "", "", false, false, "", "DK-NET-1"),
        ];
        for (st, ph, er, bl, up, upd, want) in v {
            let e = (!er.is_empty()).then_some(*er);
            assert_eq!(
                from(st, ph, e, *bl, *up, upd),
                *want,
                "{st}/{ph}/{er}/{bl}/{up}/{upd}"
            );
        }
    }

    #[test]
    fn linux_states_map_to_codes() {
        use UiState::*;
        assert_eq!(of_view(NoTpm, None, false, false), "DK-TPM-0");
        assert_eq!(of_view(TpmNoAccess, None, false, false), "DK-TPM-2");
        assert_eq!(of_view(TpmError, Some("x"), false, false), "DK-TPM-2");
        assert_eq!(
            of_view(Unconfigured, Some("placeholder_server"), false, false),
            "DK-CFG-1"
        );
        assert_eq!(of_view(Online, None, false, false), "DK-OK-0");
        assert_eq!(of_view(Online, None, false, true), "DK-OK-1");
        assert_eq!(of_view(Online, None, true, false), "DK-VOTE-1");
        assert_eq!(
            of_view(Online, Some("device_account_limit"), false, false),
            "DK-LIM-1"
        );
        assert_eq!(
            of_view(Outdated, Some("proto_unsupported"), false, false),
            "DK-VER-1"
        );
        assert_eq!(
            of_view(Offline, Some("ws_unavailable"), false, false),
            "DK-SRV-2"
        );
        assert_eq!(of_view(Offline, Some("dns"), false, false), "DK-NET-4");
        assert_eq!(of_view(Offline, None, false, false), "DK-NET-1");
        assert_eq!(
            of_view(Rejected, Some("vm_detected"), false, false),
            "DK-VM-1"
        );
        assert_eq!(
            of_view(Rejected, Some("os_unsupported"), false, false),
            "DK-OS-1"
        );
        assert_eq!(
            of_view(Rejected, Some("tpm_untrusted"), false, false),
            "DK-CHAIN-1"
        );
        assert_eq!(
            of_view(Rejected, Some("ek_invalid"), false, false),
            "DK-TPM-3"
        );
        assert_eq!(
            of_view(Rejected, Some("tpm_required"), false, false),
            "DK-TPM-0"
        );
        assert_eq!(
            of_view(Rejected, Some("show_unknown"), false, false),
            "DK-APP-1"
        );
        assert_eq!(
            of_view(Unregistered, Some("registration_paused"), false, false),
            "DK-REG-PAUSED"
        );
        assert_eq!(
            of_view(Unregistered, Some("quote_replay"), false, false),
            "DK-RUN-1"
        );
        assert_eq!(of_view(Disabled, None, false, false), "DK-SRV-1");
        assert_eq!(of_view(Revoked, None, false, false), "DK-DEV-1");
        assert_eq!(of_view(Quarantined, None, false, false), "DK-DEV-2");
    }

    /// local-port.json `dk` pattern `^DK-[A-Z]{2,6}-([0-9]|[A-Z]{2,8})$`; all unique; every code has a text in 5 languages.
    #[test]
    fn codes_are_valid_unique_and_translated() {
        let ok = |c: &str| {
            let p: Vec<&str> = c.split('-').collect();
            p.len() == 3
                && p[0] == "DK"
                && (2..=6).contains(&p[1].len())
                && p[1].bytes().all(|b| b.is_ascii_uppercase())
                && ((p[2].len() == 1 && p[2].bytes().all(|b| b.is_ascii_digit()))
                    || ((2..=8).contains(&p[2].len())
                        && p[2].bytes().all(|b| b.is_ascii_uppercase())))
        };
        let mut seen = std::collections::HashSet::new();
        for c in ALL {
            assert!(ok(c), "{c}");
            assert!(seen.insert(*c), "duplicate {c}");
            for l in LANGS {
                assert!(!code_text(l, c).is_empty(), "{c} {l:?}");
            }
        }
        assert_eq!(text_key("DK-NET-1"), "dk_net_1");
        assert_eq!(text_key("DK-REG-PAUSED"), "dk_reg_paused");
        assert!(valid("DK-NET-3") && !valid("<script>") && !valid("DK-SVC-1"));
    }

    /// docs/14 section 3 table and the tray strings agree on which codes exist (drift guard, W-18).
    #[test]
    fn docs_14_lists_exactly_our_codes() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../docs/14-SABAB-KODLARI.md");
        let Ok(md) = std::fs::read_to_string(p) else {
            return; // packaged source without the docs tree
        };
        for c in ALL {
            assert!(
                md.contains(&format!("`{c}`")),
                "{c} missing in docs/14-SABAB-KODLARI.md"
            );
        }
    }

    #[test]
    fn spot_texts() {
        assert_eq!(code_text(Lang::Uz, "DK-OK-0"), "Onlayn");
        assert_eq!(
            code_text(Lang::En, "DK-SRV-2"),
            "Server connection is temporarily unavailable, the app will reconnect by itself"
        );
        assert_eq!(
            code_text(Lang::Ru, "DK-NET-3"),
            "Прокси не разрешил подключение"
        );
    }
}
