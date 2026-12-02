// Mijoz majburiyatlari (PROTOCOL §2.7, CONFORMANCE V27, `test-vectors/client-rules.json`): ro'yxat rad etilgandan keyin kutish,
// `registration_paused`, umumiy Retry-After kutishi, config'ni oldindan yangilash, intent qayta yuborish va WS upgrade rad javobi.
// Sof funksiyalar (Linux testlari): tasodif `u` ([0,1)) tashqaridan beriladi, vektor bilan bayt-bayt (ms) solishtiriladi.
import Foundation

public enum ClientRules {
    public static let refusalMinMs: Int64 = 300_000
    public static let retryAfterCapMs: Int64 = 3_600_000
    public static let jitterMax = 0.2
    public static let pausedMinMs: Int64 = 900_000
    public static let pausedMaxMs: Int64 = 21_600_000
    public static let configRefreshAheadMs: Int64 = 10_800_000
    public static let configRefreshCheckMs: Int64 = 300_000
    public static let intentRetryDelaysMs: [Int64] = [300, 1000]

    static func clampedRetryAfterMs(_ s: Int?) -> Int64 { min(Int64(max(0, s ?? 0)) * 1000, retryAfterCapMs) }
    /// floor(u * 0.2 * ms): faqat qo'shiladi, hech qachon ayirmaydi.
    static func jitter(_ ms: Int64, u: Double) -> Int64 { Int64((min(max(0, u), 1) * jitterMax * Double(ms)).rounded(.down)) }

    /// `registration_wait` (§2.7.2): m = max(backoff, Retry-After [<= 1 soat]); 4xx: max(m, 5 daqiqa) + jitter, hold = true; aks holda m (jitter yo'q:
    /// backoff allaqachon tasodifiy), hold = false.
    /// `floored` = 5 daqiqalik pol haqiqatan qo'llandi (backoff va Retry-After poldan kichik edi).
    public static func registrationWait(status: Int, retryAfterS: Int?, backoffMs: Int64, u: Double,
                                        floorMs: Int64 = refusalMinMs) -> (waitMs: Int64, hold: Bool, floored: Bool) {
        let m = max(backoffMs, clampedRetryAfterMs(retryAfterS))
        guard (400..<500).contains(status) else { return (m, false, false) }
        let w = max(m, floorMs)
        return (w + jitter(w, u: u), true, m < floorMs)
    }

    /// `registration_paused`: min(6 soat, max(Retry-After, 15 daqiqa)).
    public static func registrationPausedMs(retryAfterS: Int?) -> Int64 {
        min(pausedMaxMs, max(Int64(max(0, retryAfterS ?? 0)) * 1000, pausedMinMs))
    }

    /// `retry_after_wait` (umumiy): m = max(backoff, Retry-After [<= 1 soat]) + jitter(m).
    public static func retryAfterWait(backoffMs: Int64, retryAfterS: Int?, u: Double) -> Int64 {
        let m = max(backoffMs, clampedRetryAfterMs(retryAfterS))
        return m + jitter(m, u: u)
    }

    /// `config_refresh` (§2.7.5): expires_at - server_now < 3 soat (muddati o'tgan ham) = yangilash.
    public static func configNeedsRefresh(now: Int64, expiresAt: Int64) -> Bool { expiresAt - now < configRefreshAheadMs }

    /// `intent_retry` (§2.7.6): faqat status 0 (tarmoq) yoki 5xx, ko'pi bilan 2 qayta yuborish (300, 1000 ms), offer muddati ichida va bekor qilinmagan.
    public static func intentRetry(status: Int, retriesDone: Int, now: Int64, offerExpires: Int64, cancelled: Bool,
                                   delays: [Int64] = intentRetryDelaysMs) -> Int64? {
        guard status == 0 || status >= 500, !cancelled, retriesDone >= 0, retriesDone < delays.count else { return nil }
        let d = delays[retriesDone]
        return now + d < offerExpires ? d : nil
    }

    public struct UpgradeReject: Equatable, Sendable {
        /// xato kodi: `ws_unavailable` | `rate_limited` | `ws_blocked` | server katalog kodi (`X-DK-Error`)
        public let fail: String
        /// `backoff` | `backoff_retry_after` | `update_required` | `revoked` | `quarantined` | `wait_5min` | `reregister`
        public let action: String
        public let dk: String?
        public let retryAfterS: Int
    }

    /// `ws_upgrade_reject`: 101 bo'lmagan WS upgrade javobi. 5xx = server band (kod qanday bo'lmasin); 429 = rate_limited; 4xx + to'g'ri
    /// `X-DK-Error` = server qarori; kodsiz/noto'g'ri kodli 4xx = server qarori emas (`ws_blocked`, DK-NET-5). Retry-After faqat butun soniya.
    public static func wsUpgradeReject(status: Int, xDkError: String?, retryAfter: String?) -> UpgradeReject {
        let ra = retryAfterSeconds(retryAfter)
        if status >= 500 { return UpgradeReject(fail: "ws_unavailable", action: "backoff", dk: "DK-SRV-2", retryAfterS: ra) }
        if status == 429 { return UpgradeReject(fail: "rate_limited", action: "backoff_retry_after", dk: "DK-SRV-2", retryAfterS: ra) }
        guard (400..<500).contains(status), let code = xDkError.flatMap(strictCode) else {
            return UpgradeReject(fail: "ws_blocked", action: "backoff", dk: "DK-NET-5", retryAfterS: ra)
        }
        switch code {
        case "proto_unsupported", "app_outdated", "app_version_blocked":
            return UpgradeReject(fail: code, action: "update_required", dk: "DK-VER-1", retryAfterS: ra)
        case "device_revoked", "device_blocked": return UpgradeReject(fail: code, action: "revoked", dk: "DK-DEV-1", retryAfterS: ra)
        case "device_quarantined", "device_clone_suspect": return UpgradeReject(fail: code, action: "quarantined", dk: "DK-DEV-2", retryAfterS: ra)
        case "desktop_disabled": return UpgradeReject(fail: code, action: "wait_5min", dk: "DK-SRV-1", retryAfterS: ra)
        case "device_unknown": return UpgradeReject(fail: code, action: "reregister", dk: nil, retryAfterS: ra)
        case "rate_limited": return UpgradeReject(fail: code, action: "backoff_retry_after", dk: "DK-SRV-2", retryAfterS: ra)
        default: return UpgradeReject(fail: code, action: "backoff", dk: "DK-SRV-2", retryAfterS: ra)
        }
    }

    /// Katalog kodi shakli `[a-z][a-z0-9_]{0,47}` (bo'sh joysiz, katta harfsiz): aks holda e'tiborsiz.
    static func strictCode(_ s: String) -> String? { regexMatch("^[a-z][a-z0-9_]{0,47}$", s) != nil ? s : nil }

    /// Faqat manfiy bo'lmagan butun soniya; HTTP-date, kasr, manfiy = 0.
    public static func retryAfterSeconds(_ s: String?) -> Int {
        guard let t = s?.trimmingCharacters(in: .whitespaces), !t.isEmpty, t.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }), t.utf8.count <= 9, let n = Int(t) else { return 0 }
        return n
    }
}
