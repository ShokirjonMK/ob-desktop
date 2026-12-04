// `--selfcheck` server aloqasi (0-bosqich, 2026-12-02): bootstrap'dagi BARCHA bazalar (base_url, keyin alt_bases — panelning
// `desktop.client.base_url_next` tunneli shu yerda) ketma-ket tekshiriladi, har biri uchun alohida natija. Bittasi ishlasa server ulanadi.
// Sof mantiq (Linux testlari); tarmoq so'rovi ObOvozApp/SelfCheck.swift da. Chiqishda faqat xost (IP/kalit/pin yo'q).
import Foundation

public struct BaseProbe: Equatable, Sendable {
    public let name: String
    public let host: String
    public let tcp: Bool
    /// `GET /api/desktop/v1/time` HTTP kodi (0 = javob yo'q)
    public let http: Int
    /// transport xato kodi (`pin_mismatch`, `tls_untrusted`, `network`, ...), 200 bo'lib tana v1 konverti emas = `bad_time_body`, yoki nil
    public let error: String?
    public init(name: String, host: String, tcp: Bool, http: Int, error: String?) {
        self.name = name; self.host = host; self.tcp = tcp; self.http = http; self.error = error
    }
    /// 1.1.10: faqat 200 VA haqiqiy `/time` tanasi (error nil). Avval faqat status: proksining 200 HTML sahifasi ("Tayyorlanmoqda") OK bo'lardi.
    public var ok: Bool { http == 200 && error == nil }
}

/// `GET /api/desktop/v1/time` javobi haqiqiy v1 konvertimi: 2xx, JSON obyekt `{"data":{"server_time":<ms>}}` (Engine.syncTime o'qiydigan
/// va tools/mock-gw qaytaradigan shakl). HTML, bo'sh, buzuq JSON, `data` yoki `server_time` yo'q, son emas yoki ms oralig'ida emas = nil.
public enum TimeBody {
    /// server_time millisekundda (common.json ts_ms): 2017-07-14 .. 2100-01-01 oralig'idan tashqari (masalan soniyada yuborilgan) = yaroqsiz
    public static let validMs: ClosedRange<Int64> = 1_500_000_000_000...4_102_444_800_000

    public static func serverTime(status: Int, body: Data) -> Int64? {
        guard (200...299).contains(status), !body.isEmpty, let j = try? OBCJ1.parse(body), j.object != nil,
              let s = j["data"]?["server_time"]?.int, validMs.contains(s) else { return nil }
        return s
    }
}

public enum SelfCheckBases {
    /// Tekshirish tartibi = ilovaning manzil halqasi tartibi (PROTOCOL §2.4 band 6): bootstrap, keyin alt_bases. Takror URL bir marta.
    public static func targets(bootstrap: BaseTarget, alt: [BaseTarget]) -> [(name: String, base: BaseTarget)] {
        var seen = Set<String>(), out: [(String, BaseTarget)] = []
        for (i, b) in ([bootstrap] + alt).enumerated() where seen.insert(b.url).inserted {
            out.append((i == 0 ? "base_url" : "alt_bases[\(i - 1)]", b))
        }
        return out
    }

    public struct Verdict: Equatable, Sendable {
        public let reachableVia: String?
        public let blockers: [String]
        public let warnings: [String]
    }

    /// Hech biri ishlamasa blocker `server_unreachable`; ishlamagan har baza = ogohlantirish `base_unreachable:<nom>`.
    public static func evaluate(_ probes: [BaseProbe]) -> Verdict {
        let via = probes.first(where: \.ok)?.name
        let down = probes.filter { !$0.ok }.map { "base_unreachable:" + $0.name }
        return Verdict(reachableVia: via, blockers: via == nil ? ["server_unreachable"] : [], warnings: down)
    }
}
