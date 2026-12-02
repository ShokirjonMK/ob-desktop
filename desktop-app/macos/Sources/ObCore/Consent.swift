// Rozilik rejimlari (PROTOCOL §2.5, schemas register.json `consent`, server-docs.json `settings.consent`, vektor consent.json; MAC-JAVOBLAR-2 §3).
// `site` (standart, dev va prod) / `off`: ilovada oyna YO'Q, `register/begin` consent'siz. `app_short` (bitta gap + "Davom etish") /
// `app_full` (to'liq matn): ro'yxatdan OLDIN joriy versiyaga rozilik shart, `register/begin.consent = {version, accepted_at, lang}`.
// Versiya oshsa rozilik qayta so'raladi. Rejim va matn ro'yxatdan oldin ommaviy `GET /api/desktop/v1/consent?lang=` dan, keyin imzolangan config'dan.
// Sof mantiq (Linux testlari); oyna ObMac/ConsentWindow.swift da.
import Foundation

public enum ConsentMode: String, Sendable, CaseIterable {
    case site, appShort = "app_short", appFull = "app_full", off
    public var needsApp: Bool { self == .appShort || self == .appFull }
}

/// Foydalanuvchi qabul qilgan rozilik (Keychain'dagi holatda saqlanadi).
public struct AcceptedConsent: Codable, Sendable, Equatable {
    public var version: String
    public var lang: String
    public var acceptedAt: Int64
    public init(version: String, lang: String, acceptedAt: Int64) { self.version = version; self.lang = lang; self.acceptedAt = acceptedAt }
}

/// Ko'rsatiladigan rozilik: rejim, versiya, til va (tozalangan) matnlar.
public struct ConsentInfo: Sendable, Equatable {
    public let mode: ConsentMode
    public let version: String
    public let lang: String
    public let short: String
    public let full: String
}

public enum ConsentPolicy {
    public static let langs = ["uz", "oz", "ru", "en", "kp"]
    public static let shortMax = 400
    public static let fullMax = 20_000

    /// common.json `consent_version`: YYYY-MM-DD yoki YYYY-MM-DD.n
    public static func validVersion(_ v: String) -> Bool { regexMatch("^[0-9]{4}-[0-9]{2}-[0-9]{2}(\\.[0-9]{1,3})?\\z", v) != nil }

    /// Imzolangan config `settings.consent {mode, version}`: server DOIM yuboradi (S7). YO'Q = fail-closed zaxira `app_full` (versiya noma'lum = nil: matn bilan birga ommaviy endpointdan).
    /// Yaroqsiz (noma'lum rejim, noto'g'ri versiya) = fail-closed `app_full`.
    public static func fromSettings(_ c: JSON?) -> (mode: ConsentMode, version: String?) {
        guard let c else { return (.appFull, nil) }
        guard let m = c["mode"]?.string.flatMap(ConsentMode.init(rawValue:)), let v = c["version"]?.string, validVersion(v) else { return (.appFull, nil) }
        return (m, v)
    }

    /// Ommaviy `GET /consent?lang=` javobi `{mode, version, lang, short, full}`. Matnlar oddiy matn sifatida tozalanadi (boshqaruv belgilari,
    /// uzunlik); rejim/versiya yaroqsiz bo'lsa nil (chaqiruvchi ro'yxatni boshlamaydi — fail-closed).
    public static func parsePublic(_ j: JSON, requestedLang: String) -> ConsentInfo? {
        guard let m = j["mode"]?.string.flatMap(ConsentMode.init(rawValue:)), let v = j["version"]?.string, validVersion(v) else { return nil }
        let l = j["lang"]?.string.flatMap { langs.contains($0) ? $0 : nil } ?? (langs.contains(requestedLang) ? requestedLang : "uz")
        let short = sanitize(j["short"]?.string ?? "", max: shortMax), full = sanitize(j["full"]?.string ?? "", max: fullMax)
        if m.needsApp && (short.isEmpty || (m == .appFull && full.isEmpty)) { return nil } // ko'rsatiladigan matnsiz rozilik so'ralmaydi
        return ConsentInfo(mode: m, version: v, lang: l, short: short, full: full)
    }

    /// Oddiy matn: boshqaruv belgilari (yangi qatordan tashqari) olib tashlanadi, Unicode yo'nalish belgilari (U+202A..202E, U+2066..2069) ham.
    public static func sanitize(_ s: String, max: Int) -> String {
        let bad: (Unicode.Scalar) -> Bool = { u in
            (u.value < 0x20 && u != "\n") || u.value == 0x7F || (0x80...0x9F).contains(u.value)
                || (0x202A...0x202E).contains(u.value) || (0x2066...0x2069).contains(u.value)
        }
        var out = String.UnicodeScalarView()
        for u in s.unicodeScalars where !bad(u) { out.append(u) }
        return String(String(out).trimmingCharacters(in: .whitespacesAndNewlines).prefix(max))
    }

    /// Ilovada rozilik so'ralishi kerakmi: faqat `app_*` va joriy versiya + yaroqli til bilan qabul qilinmagan bo'lsa.
    public static func needsPrompt(mode: ConsentMode, currentVersion: String, accepted: AcceptedConsent?) -> Bool {
        guard mode.needsApp else { return false }
        guard let a = accepted else { return true }
        return a.version != currentVersion || !langs.contains(a.lang)
    }

    /// `register/begin.consent`: `app_*` da joriy versiyaga rozilik bo'lsa {version, accepted_at, lang}; `site`/`off` da YO'Q (nil).
    public static func beginBlock(mode: ConsentMode, currentVersion: String, accepted: AcceptedConsent?) -> JSON? {
        guard mode.needsApp, let a = accepted, !needsPrompt(mode: mode, currentVersion: currentVersion, accepted: a) else { return nil }
        return ["version": .string(a.version), "accepted_at": .int(a.acceptedAt), "lang": .string(a.lang)]
    }

    /// consent.json `register_ok` (server qoidasi): `app_*` da consent joriy versiya va yaroqli til bilan bo'lishi shart; boshqa rejimlarda o'tadi.
    public static func registerOK(mode: ConsentMode, current: String, consent: JSON?) -> Bool {
        guard mode.needsApp else { return true }
        guard let c = consent, c["version"]?.string == current, let l = c["lang"]?.string else { return false }
        return langs.contains(l)
    }

    /// Server `bad_schema` javobi rozilik bilan bog'liqmi (`details.path` = `$.consent...`): saqlangan rozilik eskirgan, qayta so'raladi.
    public static func isConsentRefusal(code: String, details: JSON?) -> Bool {
        code == "bad_schema" && (details?["path"]?.string ?? "").hasPrefix("$.consent")
    }
}
