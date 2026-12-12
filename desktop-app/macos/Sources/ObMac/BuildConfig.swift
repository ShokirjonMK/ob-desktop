// Bootstrap (bundle ichidagi bootstrap.json, imzolangan .app ning bir qismi). `dev` = ilova target'idagi OB_DEV bayrog'i
// (SwiftPM paket target'lariga Xcode'ning SWIFT_ACTIVE_COMPILATION_CONDITIONS o'tmaydi, shu sabab parametr sifatida).
//  dev  (Debug/Dev konfiguratsiya): http:// base (LAN) va http:// sayt Origin'i ruxsat, os_log yoqiq.
//  prod : faqat https + >= 2 SPKI pin; http bootstrap = ishga tushmaydi (holat unsupported:bootstrap). Log yo'q.
// Boshqa hech qanday qoida bundle'da yo'q: hammasi imzolangan config/manifestdan (PANEL-SETTINGS).
#if os(macOS)
import Foundation
import ObCore
import os

public struct BuildConfig {
    public let engine: EngineConfig
    public let teamID: String?
    public let dev: Bool

    public static func load(dev: Bool, bundle: Bundle = .main) -> BuildConfig? {
        guard let url = bundle.url(forResource: "bootstrap", withExtension: "json"), let data = try? Data(contentsOf: url),
              let j = try? OBCJ1.parse(data), let base = j["base_url"]?.string else { return nil }
        let pins = j["pins"]?.array?.compactMap { $0.string } ?? []
        // 1.1.4 (PROTOCOL §2.4 band 6): ixtiyoriy `alt_bases: [{base_url, tls_pins[]}]` (<= 4; https bo'lsa >= 1 pin). Noto'g'ri yozuv = bootstrap to'liq emas (Windows kabi)
        guard let list = BootstrapList.parse(j, prod: !dev, allowHTTP: dev) else { return nil }
        // prod: https + >= 2 pin; dev: http (LAN) ham
        let check = BaseURL.check(base, allowed: nil, prod: !dev, allowHTTP: dev)
        guard check == "ok", base.hasPrefix("http://") || pins.count >= 2 else { return nil }
        func keys(_ k: String) -> [String: String] {
            var out = [String: String]()
            for (kid, v) in j[k]?.object ?? [:] { if let s = v.string { out[kid] = s } }
            return out
        }
        let version = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0.0"
        let build = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        let app = AppInfo(version: version, build: build, channel: j["channel"]?.string ?? "stable")
        var cfg = EngineConfig(app: app, bootstrap: BaseTarget(url: base, pins: pins), prod: !dev, allowHTTP: dev, allowHTTPOrigins: dev,
                               srvKeys: keys("srv_keys"), relKeys: keys("rel_keys"),
                               defaultOrigins: j["local_origins"]?.array?.compactMap { $0.string } ?? [],
                               extendedTamperFlags: j["extended_tamper_flags"]?.bool ?? false)
        cfg.bootstrapAltBases = list.alt
        // CRYPTO-v2 §12 (1.1.12): `update` bo'limi; noto'g'ri = bootstrap yaroqsiz (Windows kabi), bo'sh/yoqilmagan = v2 o'chiq (v1 /version qoladi)
        switch UpdateConfig.parse(j["update"]) {
        case .invalid: return nil
        case .enabled(let u): cfg.update = u
        case .disabled: break
        }
        let team = bundle.object(forInfoDictionaryKey: "OBTeamID") as? String
        return BuildConfig(engine: cfg, teamID: team?.hasPrefix("$(") == true ? nil : team, dev: dev)
    }
}

/// Release'da log YO'Q (fayl ham, os_log ham): sir, imzo, nonce, seriya hech qayerga yozilmaydi (CRYPTO §11, TAMPER).
/// Ilova target'i faqat OB_DEV yig'mada `Log.enabled = true` qiladi.
public enum Log {
    nonisolated(unsafe) public static var enabled = false
    static let logger = Logger(subsystem: "uz.openbudget.ObOvoz", category: "engine")
    public static func write(_ s: String) {
        if enabled { logger.debug("\(s, privacy: .public)") }
    }
}
#endif
