// Ilova holat mashinasi (PROTOCOL §7.1, macOS moslashuvi: rozilik oynasi va CHECK_TPM yo'q -> CHECK_ATTEST),
// WS yopish kodlari siyosati (§5.5) va obvote://link URL sxemasi (SPEC-QOSHIMCHA §6).
import Foundation

public enum AppState: Equatable, Sendable {
    case starting
    /// App Attest yo'q (Intel, macOS < 15, VM, sandbox) yoki server doimiy rad etdi. Mahalliy port `not_ready` va DK sabab kodini qaytaradi.
    case unsupported(String)
    case registering
    case offline
    case online
    case offerShown
    case outdated(String)
    case quarantined
    case revoked
    case disabled

    /// Menyu satri belgisi rangi (ilovada boshqa matn/oyna yo'q, egasi qarori).
    public var color: StatusColor {
        switch self {
        case .online, .offerShown: return .green
        case .starting, .registering, .offline: return .yellow
        case .disabled: return .gray
        case .unsupported, .outdated, .quarantined, .revoked: return .red
        }
    }

    /// Menyu "Holat" qatori uchun qisqa kod (lokalizatsiya qilinmagan diagnostika kodi).
    public var code: String {
        switch self {
        case .starting: return "starting"
        case .unsupported(let r): return "unsupported:\(r)"
        case .registering: return "registering"
        case .offline: return "offline"
        case .online: return "online"
        case .offerShown: return "offer"
        case .outdated(let v): return "outdated:\(v)"
        case .quarantined: return "quarantined"
        case .revoked: return "revoked"
        case .disabled: return "disabled"
        }
    }

    public var isTerminal: Bool {
        switch self { case .revoked, .unsupported: return true; default: return false }
    }
}

public enum StatusColor: String, Sendable { case green, yellow, red, gray }

/// Barqaror sabab kodi (desktop-app/docs/14-SABAB-KODLARI.md, LOCAL-PORT §5 `status`/`error.dk`) va mahalliy port `status.state`
/// (schemas/local-port.json). Identifikator, port, hisob YO'Q. Xarita Windows `ReasonCodes.From` bilan bir g'oyada (ustuvorlik: ovoz bloki >
/// terminal holat > oxirgi xato > jarayon holati). macOS: App Attest/Secure Enclave yo'q yoki rad = `DK-MAC-1`, SIP/Full Security o'chiq = `DK-MAC-2` (docs/14).
public enum ReasonCode {
    /// `lastError`: oxirgi xato kodi (server katalogi kodi yoki transport: `network`, `dns`, `pin_mismatch`, `tls_untrusted`, `ws_blocked`).
    public static func dk(_ s: AppState, lastError: String? = nil, voteBlocked: Bool = false) -> String {
        switch s {
        case .online, .offerShown: return voteBlocked ? "DK-VOTE-1" : "DK-OK-0"
        case .starting: return "DK-RUN-1"
        case .outdated: return "DK-VER-1"
        case .quarantined: return "DK-DEV-2"
        case .revoked: return "DK-DEV-1"
        case .disabled: return "DK-SRV-1"
        case .unsupported(let r):
            if r.contains("vm") { return "DK-VM-1" }
            if r == "bootstrap" || r.hasPrefix("store_") { return "DK-CFG-1" } // 1.1.10: store_* = App Store kanali yopiq (AppStoreChannel)
            if r == "macos_old" || r == "os_too_old" || r.hasPrefix("os_too_old:") || r == "os_unsupported" { return "DK-OS-1" }
            if r == "inventory" || r == "no_serial" { return "DK-APP-1" }
            // docs/14 (2026-11-28): macOS kodlari
            // aclBlob = "SIP + Full Security" kalit siyosati (APPLE.md §6.1 #6): docs/14 DK-MAC-2
            if r == "apple_sip_off" || r == "apple_attest_invalid:acl" { return "DK-MAC-2" }
            if r == "intel" || r == "app_attest" || r == "secure_enclave" || r == "keychain_unavailable" || r == "apple_unsupported_hw"
                || r == "attestation_kind_unsupported" || r.hasPrefix("apple_attest_invalid") { return "DK-MAC-1" }
            return "DK-TPM-3"
        case .registering, .offline:
            switch lastError ?? "" {
            case "registration_paused": return "DK-REG-PAUSED"
            case "consent_required": return "DK-CFG-2" // docs/14: rozilik kerak (PROTOCOL §2.5)
            case "device_account_limit", "device_limit": return "DK-LIM-1"
            case "clock_skew": return "DK-TIME-1"
            case "rate_limited", "internal_error", "registry_unavailable", "app_attest_unavailable": return "DK-SRV-2"
            case "desktop_disabled": return "DK-SRV-1"
            case "bad_signature", "device_unknown", "apple_assertion_invalid", "apple_assertion_replay", "reg_session_gone", "auth_4401": return "DK-AUTH-1"
            case "pin_mismatch", "tls_untrusted": return "DK-NET-2"
            case "tls": return "DK-NET-6"
            case "dns": return "DK-NET-4"
            case "ws_blocked": return "DK-NET-5"
            // WS upgrade'ga 4xx (429 IP gate, 400 va h.k.) = server javob berdi, tarmoq bloki emas (audit2 M2)
            case "ws_rejected": return "DK-SRV-2"
            // WS upgrade'ga 5xx (server qayta yig'ilmoqda) = server band, firewall bloki emas (P-19, docs/14 DK-SRV-2)
            case "ws_unavailable": return "DK-SRV-2"
            // S9: o'z edge'imiz upstream'siz 502/504 (Retry-After'siz) = server ishlamayapti; halqa keyingi manzilga o'tadi
            case "edge_unavailable": return "DK-SRV-2"
            // proksi 407 / CONNECT rad (P-02, docs/14 DK-NET-3)
            case "proxy_auth", "proxy_refused", "proxy_connect", "proxy_dns": return "DK-NET-3"
            case "network", "hb_timeout", "cf_edge": return "DK-NET-1"
            case "": return s == .registering ? "DK-RUN-2" : "DK-NET-1"
            default:
                let a = ErrorCatalog.entry(lastError ?? "").action
                return a == "fix_client" ? "DK-APP-1" : (s == .registering ? "DK-RUN-2" : "DK-NET-1")
            }
        }
    }

    /// LOCAL-PORT §5 `status.state` (local-port.json enum).
    public static func localState(_ s: AppState) -> String {
        switch s {
        case .starting: return "starting"
        case .registering: return "registering"
        case .offline: return "offline"
        case .online, .offerShown: return "online"
        case .unsupported: return "unsupported"
        case .outdated: return "update_required"
        case .quarantined: return "quarantined"
        case .revoked: return "revoked"
        case .disabled: return "disabled"
        }
    }
}

/// Menyu satri matnlari (egasi qarori: faqat "Holat / Qayta ulash / Chiqish", qisqa so'zlar) 5 tilda: uz, oz (kirill), ru, en, kp (qoraqalpoq).
/// Til = OS tili (`Locale.preferredLanguages`), topilmasa uz. Batafsil matn saytda (dk kodi bo'yicha).
public enum StatusText {
    public static let languages = ["uz", "oz", "ru", "en", "kp"]

    /// "uz-Cyrl-UZ" -> oz, "uz-Latn"/"uz" -> uz, "kaa" -> kp, "ru-RU" -> ru, "en-US" -> en; birinchi mos keladigan.
    public static func language(preferred: [String]) -> String {
        for p in preferred.map({ $0.lowercased() }) {
            if p.hasPrefix("uz-cyrl") { return "oz" }
            if p == "uz" || p.hasPrefix("uz-") || p.hasPrefix("uz_") { return "uz" }
            if p == "kaa" || p.hasPrefix("kaa-") || p.hasPrefix("kaa_") { return "kp" }
            if p == "ru" || p.hasPrefix("ru-") || p.hasPrefix("ru_") { return "ru" }
            if p == "en" || p.hasPrefix("en-") || p.hasPrefix("en_") { return "en" }
        }
        return "uz"
    }

    static let table: [String: [String: String]] = [
        "uz": ["retry_in": "Keyingi urinish", "diag_save": "Diagnostikani saqlash", "app_title": "Open Budget Ovoz", "ver_label": "Versiya", "ver_latest": "oxirgi versiya", "ver_new": "yangi versiya bor", "ver_required": "yangilash majburiy",
               "language": "Til", "about": "Ilova haqida", "about_desc": "Kompyuterdan ovoz berishni tasdiqlaydigan rasmiy ilova. Ovoz faqat shu ilova orqali beriladi.", "about_site": "Sayt",
               "status": "Holat", "reconnect": "Qayta ulash", "quit": "Chiqish", "starting": "Ishga tushmoqda", "registering": "Ro'yxatdan o'tmoqda",
               "offline": "Offline — ulanishni kutyapti", "online": "Onlayn", "offer": "Imzolanmoqda", "unsupported": "Mos emas", "outdated": "Yangilash kerak",
               "quarantined": "Karantin", "revoked": "Bekor qilingan", "disabled": "To'xtatilgan"],
        "oz": ["retry_in": "Кейинги уриниш", "diag_save": "Диагностикани сақлаш", "app_title": "Open Budget Ovoz", "ver_label": "Версия", "ver_latest": "охирги версия", "ver_new": "янги версия бор", "ver_required": "янгилаш мажбурий",
               "language": "Тил", "about": "Илова ҳақида", "about_desc": "Компьютердан овоз беришни тасдиқлайдиган расмий илова. Овоз фақат шу илова орқали берилади.", "about_site": "Сайт",
               "status": "Ҳолат", "reconnect": "Қайта улаш", "quit": "Чиқиш", "starting": "Ишга тушмоқда", "registering": "Рўйхатдан ўтмоқда",
               "offline": "Офлайн — уланишни кутяпти", "online": "Онлайн", "offer": "Имзоланмоқда", "unsupported": "Мос эмас", "outdated": "Янгилаш керак",
               "quarantined": "Карантин", "revoked": "Бекор қилинган", "disabled": "Тўхтатилган"],
        "ru": ["retry_in": "Повтор через", "diag_save": "Сохранить диагностику", "app_title": "Open Budget Ovoz", "ver_label": "Версия", "ver_latest": "последняя версия", "ver_new": "доступна новая версия", "ver_required": "обновление обязательно",
               "language": "Язык", "about": "О приложении", "about_desc": "Официальное приложение, подтверждающее голосование с компьютера. Голосовать можно только через него.", "about_site": "Сайт",
               "status": "Состояние", "reconnect": "Переподключить", "quit": "Выход", "starting": "Запуск", "registering": "Регистрация",
               "offline": "Офлайн — ожидание соединения", "online": "В сети", "offer": "Подпись", "unsupported": "Не поддерживается", "outdated": "Нужно обновление",
               "quarantined": "Карантин", "revoked": "Отозван", "disabled": "Приостановлено"],
        "en": ["retry_in": "Retry in", "diag_save": "Save diagnostics", "app_title": "Open Budget Ovoz", "ver_label": "Version", "ver_latest": "latest version", "ver_new": "new version available", "ver_required": "update required",
               "language": "Language", "about": "About", "about_desc": "The official app that confirms voting from this computer. Voting is only possible through it.", "about_site": "Site",
               "status": "Status", "reconnect": "Reconnect", "quit": "Quit", "starting": "Starting", "registering": "Registering",
               "offline": "Offline — waiting for connection", "online": "Online", "offer": "Signing", "unsupported": "Not supported", "outdated": "Update required",
               "quarantined": "Quarantine", "revoked": "Revoked", "disabled": "Paused"],
        "kp": ["retry_in": "Keyingi urınıw", "diag_save": "Diagnostikanı saqlaw", "app_title": "Open Budget Ovoz", "ver_label": "Versiya", "ver_latest": "sa'ng'i versiya", "ver_new": "jan'a versiya bar", "ver_required": "jan'alaw ma'jbu'riy",
               "language": "Til", "about": "Qosimsha haqqinda", "about_desc": "Kompyuterden dawis beriwdi tastiyiqlaytug'in rásmiy qosimsha. Dawis tek usi qosimsha arqali beriledi.", "about_site": "Sayt",
               "status": "Jag'day", "reconnect": "Qayta jalg'aw", "quit": "Shıg'ıw", "starting": "Iske tu'spekte", "registering": "Dizimnen o'tpekte",
               "offline": "Offline — baylanıstı kútip tur", "online": "Onlayn", "offer": "Qol qoyılmaqta", "unsupported": "Sa'ykes emes", "outdated": "Jan'alaw kerek",
               "quarantined": "Karantin", "revoked": "Biykar etilgen", "disabled": "Toqtatılg'an"],
    ]

    public static func text(_ key: String, lang: String) -> String {
        table[lang]?[key] ?? extra[lang]?[key] ?? table["uz"]?[key] ?? extra["uz"]?[key] ?? key
    }

    static func key(_ s: AppState) -> String {
        switch s {
        case .starting: return "starting"
        case .registering: return "registering"
        case .offline: return "offline"
        case .online: return "online"
        case .offerShown: return "offer"
        case .unsupported: return "unsupported"
        case .outdated: return "outdated"
        case .quarantined: return "quarantined"
        case .revoked: return "revoked"
        case .disabled: return "disabled"
        }
    }

    /// "Holat: Aloqa yo'q (DK-NET-2)"; onlayn holatda kodsiz (docs/14 §1). `reg` (reg_number) faqat ma'lum bo'lsa.
    public static func statusLine(_ s: AppState, dk: String, reg: String?, lang: String) -> String {
        var t = text("status", lang: lang) + ": " + text(key(s), lang: lang)
        if dk != "DK-OK-0" { t += " (\(dk))" }
        if let reg { t += " · \(reg)" }
        return t
    }
}

public enum CloseAction: Equatable, Sendable {
    case reconnect(afterMs: Int64?) // nil = backoff
    case reconnectOnceAfter(Int64)  // 4009
    case resyncTime                 // 4401
    case reregister                 // 4404
    case stop(AppState)
    case pollConfig                 // 4050
}

public enum ClosePolicy {
    /// PROTOCOL §5.5
    public static func action(code: Int, retryAfterS: Int? = nil) -> CloseAction {
        switch code {
        case 1000, 1001, 1011, 1013, 4400: return .reconnect(afterMs: nil)
        case 4003: return .stop(.revoked)
        case 4009: return .reconnectOnceAfter(60_000)
        case 4026: return .stop(.outdated("min"))
        case 4027: return .stop(.outdated("blocked"))
        case 4029: return .reconnect(afterMs: Int64(retryAfterS ?? 60) * 1000)
        case 4030: return .stop(.quarantined)
        case 4050: return .pollConfig
        case 4401: return .resyncTime
        case 4404: return .reregister
        case 4408: return .reconnect(afterMs: 0)
        case 4421, 4422: return .reconnect(afterMs: 0) // v2 (aead/rekey): yangi ulanish
        default: return .reconnect(afterMs: nil)
        }
    }
}

public enum URLScheme {
    public enum Result: Equatable, Sendable {
        case claim(linkId: String, challenge: String)
        case ignore(String)
    }

    /// b = b64u(SHA-256("ob-dk-b1" || 0x00 || base_url))[0..8 bayt]  (PROTOCOL §4.4)
    public static func baseTag(_ baseURL: String) -> String {
        var m = Data("ob-dk-b1".utf8); m.append(0); m.append(Data(baseURL.utf8))
        return B64U.encode(Hash.sha256(m).prefix(8))
    }

    static func isB64U(_ s: Substring, _ n: Int) -> Bool {
        s.utf8.count == n && s.utf8.allSatisfy { (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d || $0 == 0x5f }
    }

    /// LOCAL-PORT §8.3 (SHART; vektor link.json -> url_parse). Birinchi mos kelmaslik = e'tiborsiz, sabab faqat jurnalga.
    public static func parse(_ url: String, baseURL: String) -> Result { parse(url, trusted: [baseURL]) }

    /// 1.1.6 (PROTOCOL "obvote b tegi"): `b` ishonchli to'plamdagi ISTALGAN base'ga mos kelsa qabul qilinadi (hammasi bir server);
    /// hech biriga mos kelmasa (yoki to'plam bo'sh) `base_mismatch`. `b` yo'q bo'lsa to'plam tekshirilmaydi.
    public static func parse(_ url: String, trusted: [String]) -> Result {
        if url.utf8.count > 256 { return .ignore("too_long") }
        guard url.count >= 9, url.prefix(9).lowercased() == "obvote://" else { return .ignore("bad_scheme") }
        let rest = url.dropFirst(9)
        let query: Substring
        if rest.hasPrefix("link?") { query = rest.dropFirst(5) } else if rest.hasPrefix("link/?") { query = rest.dropFirst(6) } else { return .ignore("bad_host") }
        if query.contains(where: { $0 == "#" || $0 == "%" || $0 == "+" || $0 == " " }) { return .ignore("bad_param") }
        var l: Substring?, c: Substring?, b: Substring?
        for part in query.split(separator: "&", omittingEmptySubsequences: false) {
            guard let eq = part.firstIndex(of: "=") else { return .ignore("bad_param") }
            let k = part[..<eq], v = part[part.index(after: eq)...]
            if k.isEmpty { return .ignore("bad_param") }
            switch k {
            case "l": if l != nil { return .ignore("dup_param") }; l = v
            case "c": if c != nil { return .ignore("dup_param") }; c = v
            case "b": if b != nil { return .ignore("dup_param") }; b = v
            default: continue // noma'lum kalit e'tiborsiz (oldinga moslik)
            }
        }
        guard let l, let c else { return .ignore("missing_param") }
        guard isB64U(l, 22), isB64U(c, 43) else { return .ignore("bad_param") }
        if let b {
            guard isB64U(b, 11) else { return .ignore("bad_param") }
            if !trusted.contains(where: { String(b) == baseTag($0) }) { return .ignore("base_mismatch") }
        }
        return .claim(linkId: String(l), challenge: String(c))
    }
}

/// 1.1.6: obvote:// havola rad etilganda menyuda ko'rsatiladigan kod (docs/14: DK-LINK-1 = `b` hech bir ishonchli manzilga mos emas;
/// DK-LINK-2 = yaroqsiz/eskirgan/`link_url_scheme` o'chiq). URL va qiymatlar saqlanmaydi.
public enum LinkReject {
    public static let base = "DK-LINK-1", bad = "DK-LINK-2"
    public static let all = [base, bad]
    /// `URLScheme.parse` sababi (yoki "expired"/"disabled") -> kod. Faqat base_mismatch = DK-LINK-1 (Windows `ReasonCodes.LinkBase/LinkBad` bilan bir xil).
    public static func code(reason: String) -> String { reason == "base_mismatch" ? base : bad }
    /// Menyu qatori ko'rinadigan muddat (Windows `LinkErrShowMs`)
    public static let showMs: Int64 = 120_000
    /// Menyu matni: "<matn> (DK-LINK-x)"; noma'lum kod = nil
    public static func line(code: String, lang: String) -> String? {
        guard all.contains(code) else { return nil }
        return StatusText.text(code == base ? "dk_link_1" : "dk_link_2", lang: lang) + " (\(code))"
    }
}

/// 1.1.7 (M4): menyudagi ulash so'rovi matnlari (5 til). Faqat matn: URL, link_id, challenge, hisob, IP ko'rsatilmaydi.
public enum LinkRequestText {
    public static func lines(lang: String) -> (header: String, approve: String, reject: String) {
        (StatusText.text("link_req", lang: lang), StatusText.text("link_approve", lang: lang), StatusText.text("link_reject", lang: lang))
    }
}

/// Oddiy tezlik cheklagichi (obvote://link: daqiqada ko'pi bilan N ta imzo).
public struct RateWindow: Sendable {
    let windowMs: Int64, limit: Int
    var stamps: [Int64] = []
    public init(windowMs: Int64, limit: Int) { self.windowMs = windowMs; self.limit = limit }
    public mutating func allow(now: Int64) -> Bool {
        stamps = stamps.filter { now - $0 < windowMs }
        guard stamps.count < limit else { return false }
        stamps.append(now)
        return true
    }
}
