using System;

namespace ObCompanion.Core.Protocol
{
    /// <summary>
    /// Barqaror sabab kodlari (K14; docs/14-SABAB-KODLARI.md): ilova holati + oxirgi xato -&gt; bitta "DK-..." kod. Kod tray "Holat"
    /// qatorida, pipe/--status javobida va mahalliy port <c>status</c> javobida (sayt) ko'rinadi. Maxfiy ma'lumot yo'q: faqat kod.
    /// Kodlar o'zgarmaydi (yangi kod qo'shiladi, eskisining ma'nosi almashtirilmaydi).
    /// </summary>
    public static class ReasonCodes
    {
        public const string Ok = "DK-OK-0", OkUpdate = "DK-OK-1", Starting = "DK-RUN-1", Registering = "DK-RUN-2", Connecting = "DK-RUN-3",
            ServiceDown = "DK-SVC-1",
            NetDown = "DK-NET-1", NetTlsInspect = "DK-NET-2", NetProxy = "DK-NET-3", NetDns = "DK-NET-4", NetWsBlocked = "DK-NET-5", NetTls = "DK-NET-6",
            TpmMissing = "DK-TPM-0", TpmActivate = "DK-TPM-1", TpmTimeout = "DK-TPM-2", TpmRejected = "DK-TPM-3", TpmEkCert = "DK-TPM-4",
            Chain = "DK-CHAIN-1", Vm = "DK-VM-1", Os = "DK-OS-1",
            Outdated = "DK-VER-1", Updating = "DK-UPD-1", UpdateFailed = "DK-UPD-2",
            Revoked = "DK-DEV-1", Quarantined = "DK-DEV-2", VoteBlocked = "DK-VOTE-1", LimitReached = "DK-LIM-1",
            ServerStopped = "DK-SRV-1", ServerBusy = "DK-SRV-2", RegPaused = "DK-REG-PAUSED",
            LinkBase = "DK-LINK-1", LinkBad = "DK-LINK-2",
            Clock = "DK-TIME-1", Reauth = "DK-AUTH-1", ServerUnset = "DK-CFG-1", Consent = "DK-CFG-2", AppError = "DK-APP-1";

        public static readonly string[] All =
        {
            Ok, OkUpdate, Starting, Registering, Connecting, ServiceDown,
            NetDown, NetTlsInspect, NetProxy, NetDns, NetWsBlocked, NetTls,
            TpmMissing, TpmActivate, TpmTimeout, TpmRejected, TpmEkCert, Chain, Vm, Os,
            Outdated, Updating, UpdateFailed, Revoked, Quarantined, VoteBlocked, LimitReached,
            ServerStopped, ServerBusy, RegPaused, LinkBase, LinkBad, Clock, Reauth, ServerUnset, Consent, AppError,
        };

        /// <summary>Tray matn kaliti: DK-NET-1 -&gt; dk_net_1.</summary>
        public static string TextKey(string code) => "dk_" + code.Substring(3).ToLowerInvariant().Replace('-', '_');

        /// <summary>Format: DK-[A-Z]+-([0-9]|[A-Z]+) (pipe/mahalliy port orqali kelgan qiymat shu bilan tekshiriladi).</summary>
        public static bool Valid(string? code) => code != null && Array.IndexOf(All, code) >= 0;

        /// <param name="state">StateMachine.Code</param>
        /// <param name="phase">boshlang'ich bosqich (tpm_check, tpm_timeout, tpm_activate, server_unset, server_connect, server_down) yoki bo'sh</param>
        /// <param name="error">oxirgi xato kodi ("kod:tafsilot" bo'lishi mumkin) yoki bo'sh</param>
        /// <param name="update">yangilanish holati: "" | "install" (yuklanmoqda/o'rnatilmoqda) | "failed" (avtomatik yangilash o'tmadi)</param>
        public static string From(string state, string phase, string? error, bool blocked, bool updateAvailable, string update)
        {
            string err = error ?? "";
            int c = err.IndexOf(':');
            string e = c > 0 ? err.Substring(0, c) : err;
            if (update == "install") return Updating;
            if (blocked && state == "online") return VoteBlocked;
            // bog'lash rad etildi (ilova onlayn qoladi): oxirgi link_claim natijasi limit bo'lsa tray shuni ko'rsatadi
            if (state == "online" && (e == "device_account_limit" || e == "device_limit")) return LimitReached;
            switch (state)
            {
                case "online": return updateAvailable ? OkUpdate : Ok;
                case "no_tpm": return TpmMissing;
                case "revoked": return Revoked;
                case "quarantined": return Quarantined;
                case "update_required": return update == "failed" ? UpdateFailed : Outdated;
                case "disabled": return ServerStopped;
                case "unsupported":
                    switch (e)
                    {
                        case "vm_detected": return Vm;
                        case "os_unsupported": return Os;
                        case "tpm_untrusted": return Chain;
                        case "ek_invalid": case "attestation_kind_unsupported": return TpmRejected;
                        case "consent_required": return Consent;
                        default: return AppError;
                    }
            }
            switch (phase)
            {
                case "tpm_timeout": return TpmTimeout;
                case "tpm_activate": return TpmActivate;
                case "server_unset": return ServerUnset;
            }
            string? byErr = FromError(e);
            if (byErr != null) return byErr;
            switch (state)
            {
                case "registering": return Registering;
                case "connecting": return Connecting;
                case "offline": return NetDown;
                default: return Starting;
            }
        }

        /// <summary>Xato kodi (transport yoki server) -&gt; DK kod; noma'lum/bo'sh = null (holat bo'yicha).</summary>
        public static string? FromError(string e)
        {
            if (e.Length == 0) return null;
            if (e.StartsWith("ws_", StringComparison.Ordinal))
            {
                string inner = e.Substring(3);
                if (inner == "pin_mismatch" || inner == "tls_untrusted") return NetTlsInspect;
                if (inner.StartsWith("proxy_", StringComparison.Ordinal)) return NetProxy;
                if (inner == "dns") return NetDns;
                // WS upgrade'ga 5xx (server qayta ishga tushmoqda) = server band, firewall bloki emas (14-SABAB-KODLARI: DK-SRV-2)
                if (inner == "unavailable") return ServerBusy;
                return NetWsBlocked;
            }
            if (e.StartsWith("proxy_", StringComparison.Ordinal)) return NetProxy;
            if (e.StartsWith("http_5", StringComparison.Ordinal)) return ServerBusy;
            switch (e)
            {
                case "pin_mismatch": case "tls_untrusted": return NetTlsInspect;
                case "dns": return NetDns;
                case "tls": return NetTls;
                case "timeout": case "refused": case "unreachable": case "connect": case "network": case "hb_timeout": return NetDown;
                case "session_stopped": case "desktop_disabled": return ServerStopped;
                case "rate_limited": case "internal_error": case "registry_unavailable": return ServerBusy;
                case "registration_paused": return RegPaused;
                case "device_account_limit": case "device_limit": return LimitReached;
                case "clock_skew": return Clock;
                case "ek_cert_missing": return TpmEkCert;
                case "tpm_required": return TpmMissing;
                case "activate_credential": return TpmActivate;
                case "bad_signature": case "device_unknown": case "auth_4401": case "tpm_key_lost": case "reg_session_gone": return Reauth;
                case "app_outdated": case "app_version_blocked": case "proto_unsupported": return Outdated;
                case "server_unset": return ServerUnset;
                case "consent_required": return Consent;
                case "internal": case "bad_request": case "bad_schema": case "bad_canonical": case "inventory_invalid": case "inventory_fp_mismatch": return AppError;
                default: return null;
            }
        }
    }
}
