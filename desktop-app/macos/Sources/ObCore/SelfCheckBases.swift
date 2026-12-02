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
    /// transport xato kodi (`pin_mismatch`, `tls_untrusted`, `network`, ...) yoki nil
    public let error: String?
    public init(name: String, host: String, tcp: Bool, http: Int, error: String?) {
        self.name = name; self.host = host; self.tcp = tcp; self.http = http; self.error = error
    }
    public var ok: Bool { http == 200 }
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
