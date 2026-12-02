// Windows 1.0.4-1.0.15 -> macOS paritet: platformadan mustaqil sof mantiq (Linux'da testlanadi).
//   P-17 RegistrationRefusal   P-09 VersionText/UpdatePage   P-10 LanguageChoice/AboutText   P-05 RemoteSessions
//   P-02 AuthChallengePolicy   P-14 InstancePolicy/StalePolicy
import Foundation

// MARK: P-17 (1.0.15)

/// Ro'yxatdan o'tishda server 4xx bilan rad etsa keyingi urinish kamida 5 daqiqadan keyin. Sabab: server HAR `register/begin|finish`
/// urinishini sanaydi (kompyuter/kun va manzil/soat limiti, muvaffaqiyatsizi ham): 2026-11-30 da 4 urinish 22 soniyada kunlik limitni yeb qo'ygan.
public enum RegistrationRefusal {
    public static let minMs: Int64 = 5 * 60_000
    public static func delayMs(_ backoffMs: Int64, status: Int, floorMs: Int64 = minMs) -> Int64 {
        (400..<500).contains(status) ? max(backoffMs, floorMs) : backoffMs
    }
}

// MARK: P-09 (1.0.7): menyudagi versiya qatori

public enum VersionText {
    /// "Versiya: 1.0.6 - oxirgi versiya" | "... - yangi versiya bor: 1.0.7" | "... - yangilash majburiy (1.0.7)" | faqat "Versiya: 1.0.6"
    /// (server hali oxirgi versiyani aytmagan). Windows `VersionText.Line` bilan bir xil qoidalar.
    public static func line(lang: String, current: String, latest: String?, updateRequired: Bool) -> String {
        let head = StatusText.text("ver_label", lang: lang) + ": " + (current.isEmpty ? "?" : current)
        let lat = sanitizeLatest(latest)
        if updateRequired { return head + " - " + StatusText.text("ver_required", lang: lang) + (lat.map { " (\($0))" } ?? "") }
        if let lat, let c = try? Version.compare(lat, current) {
            return c > 0 ? head + " - " + StatusText.text("ver_new", lang: lang) + ": " + lat : head + " - " + StatusText.text("ver_latest", lang: lang)
        }
        return head
    }

    /// Faqat `x.y.z` (raqam/nuqta, <= 20 belgi); aks holda nil (status'ga begona matn kirmasin).
    public static func sanitizeLatest(_ s: String?) -> String? {
        guard let s, s.utf8.count <= 20, s.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2e }), (try? Version.parse(s)) != nil else { return nil }
        return s
    }
}

/// Rasmiy yuklash sahifasi: faqat host joriy/bootstrap base_url hosti bilan bir xil bo'lgan manifest `download_page`; aks holda base_url (sayt) ning o'zi.
public enum UpdatePage {
    public static func resolve(downloadPage: String?, heldBase: String, bootstrapBase: String) -> String? {
        func host(_ u: String) -> String? {
            guard let c = URLComponents(string: u), c.scheme == "https" || c.scheme == "http", c.user == nil, c.password == nil,
                  let h = c.host, !h.isEmpty else { return nil }
            return h.lowercased()
        }
        if let d = downloadPage, d.utf8.count <= 300, let dh = host(d), dh == host(heldBase) || dh == host(bootstrapBase) { return d }
        return host(heldBase) != nil ? heldBase : nil
    }
}

// MARK: P-10 (1.0.8): til tanlash va "Ilova haqida"

public enum LanguageChoice {
    /// UserDefaults kaliti (domen: uz.openbudget.desktop). Saqlanadigan qiymat faqat `StatusText.languages` dan biri.
    public static let defaultsKey = "lang"
    public static let names: [String: String] = ["uz": "O\u{2018}zbekcha", "oz": "Ўзбекча", "ru": "Русский", "en": "English", "kp": "Qaraqalpaqsha"]

    /// Saqlangan tanlov bo'lsa u, aks holda OS tili (topilmasa uz).
    public static func resolve(saved: String?, preferred: [String]) -> String {
        if let s = saved, StatusText.languages.contains(s) { return s }
        return StatusText.language(preferred: preferred)
    }

    /// Faqat ma'lum til kodi saqlanadi.
    public static func sanitize(_ code: String?) -> String? {
        guard let c = code, StatusText.languages.contains(c) else { return nil }
        return c
    }
}

public enum AboutText {
    /// "Ilova haqida" submenyusi: o'chirilgan qatorlar (nom + versiya, tavsif, sayt hosti).
    public static func lines(lang: String, version: String, siteHost: String?) -> [String] {
        var out = [StatusText.text("app_title", lang: lang) + (version.isEmpty ? "" : " " + version), StatusText.text("about_desc", lang: lang)]
        if let h = siteHost, !h.isEmpty { out.append(StatusText.text("about_site", lang: lang) + ": " + h) }
        return out
    }
}

// MARK: P-05 (1.0.4 W-07): masofaviy sessiya

/// `utmpx` (who) dagi bitta yozuv: faqat tur, foydalanuvchi, tty va masofaviy xost.
public struct UtmpxEntry: Sendable, Equatable {
    public var userProcess: Bool
    public var user: String
    public var line: String
    public var host: String
    public init(userProcess: Bool, user: String, line: String, host: String) { self.userProcess = userProcess; self.user = user; self.line = line; self.host = host }
}

public enum RemoteSessions {
    /// Kiruvchi (mahalliy port shu) o'rnatilgan TCP ulanish bor port: SSH 22, Screen Sharing/VNC/ARD 5900, ARD 3283.
    public static let remotePorts: Set<Int> = [22, 5900, 3283]

    /// `netstat -an -p tcp` chiqishidan: mahalliy port `ports` dan birida ESTABLISHED ulanish bormi.
    /// macOS formati: "tcp4  0  0  10.0.0.5.5900  10.0.0.9.51322  ESTABLISHED".
    public static func establishedOnPorts(_ netstat: String, ports: Set<Int> = remotePorts) -> Bool {
        for raw in netstat.split(separator: "\n") {
            let f = raw.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard f.count >= 6, f[0].hasPrefix("tcp"), f.last == "ESTABLISHED" else { continue }
            let local = f[3]
            if let dot = local.lastIndex(of: "."), let p = Int(local[local.index(after: dot)...]), ports.contains(p) { return true }
        }
        return false
    }

    /// `ssh` kirishi: shu foydalanuvchining USER_PROCESS yozuvi, masofaviy xostli (konsol/Terminal yozuvlarida xost bo'sh).
    public static func hasRemoteLogin(_ entries: [UtmpxEntry], user: String) -> Bool {
        entries.contains { $0.userProcess && $0.user == user && !$0.host.isEmpty && $0.line != "console" }
    }

    /// Qaror. Signal olinmasa (`netstat` ishlamadi, nil) remote hisoblanMAYDI (faqat noaniqlik; qaror server siyosatida).
    public static func anyRemote(sshEnv: Bool, utmpx: [UtmpxEntry], user: String, netstat: String?) -> Bool {
        if sshEnv || hasRemoteLogin(utmpx, user: user) { return true }
        if let n = netstat, establishedOnPorts(n) { return true }
        return false
    }
}

// MARK: P-02 (1.0.4 W-03): proksi autentifikatsiyasi

/// URLSession autentifikatsiya so'rovi qarori: faqat server TLS ishonchi (pin bilan) baholanadi. Boshqa HAMMA (proksi Basic/NTLM/Negotiate/Digest,
/// server HTTP auth) = bekor, hech qanday credential (Keychain, autologon, foydalanuvchi hisobi) yuborilmaydi. 407 = `proxy_auth` (DK-NET-3).
public enum AuthChallengePolicy {
    public enum Action: Equatable, Sendable { case evaluateServerTrust, cancel(String) }
    public static func decide(method: String, isProxy: Bool) -> Action {
        if isProxy { return .cancel("proxy_auth") }
        if method == "NSURLAuthenticationMethodServerTrust" { return .evaluateServerTrust }
        return .cancel("auth_refused")
    }
    /// HTTP javob 407 = proxy_auth.
    public static func transportCode(forHTTPStatus s: Int) -> String? { s == 407 ? "proxy_auth" : nil }
}

// MARK: P-14 (1.0.11/1.0.13): bitta nusxa, eskirgan nusxa o'zi chiqadi

public enum InstancePolicy {
    public struct Inst: Sendable, Equatable {
        public var pid: Int32
        public var startMs: Int64
        public init(pid: Int32, startMs: Int64) { self.pid = pid; self.startMs = startMs }
        func later(than o: Inst) -> Bool { startMs > o.startMs || (startMs == o.startMs && pid > o.pid) }
    }
    /// "Eng yangi ishga tushgan g'olib": o'zimdan KEYIN ishga tushgan nusxa bo'lsa o'zim chiqaman (u eskilarni to'xtatadi);
    /// o'zimdan OLDIN ishga tushganlar to'xtatiladi (yangilangan nusxa eskisini almashtiradi: eski kod ishlab qolmaydi).
    /// Ikkalasi bir vaqtda ishga tushsa ham bitta qoladi (to'liq tartib: vaqt, keyin PID).
    public static func decide(me: Inst, others: [Inst]) -> (exitSelf: Bool, terminate: [Int32]) {
        if others.contains(where: { $0.later(than: me) }) { return (true, []) }
        return (false, others.filter { me.later(than: $0) }.map { $0.pid })
    }
}

public enum StalePolicy {
    /// Diskdagi paket versiyasi ishlayotgan nusxanikidan farq qilsa nusxa eskirgan (yangilash o'rnatildi). Disk o'qilmasa/yaroqsiz = eskirgan EMAS.
    public static func isStale(running: String, onDisk: String?) -> Bool {
        guard let d = onDisk, (try? Version.parse(d)) != nil, (try? Version.parse(running)) != nil else { return false }
        return d != running
    }
}

// MARK: audit2 2026-11-30 (M2): server rad javobi sarlavhalari

/// Server rad javobining (WS upgrade 4xx, tanasi bo'sh) `X-DK-Error` va `Retry-After` sarlavhalari. Server `proto_unsupported`ni shu sarlavhada yuboradi.
public enum ServerReject {
    /// Faqat katalog kodi shakli (`[a-z][a-z0-9_]{0,47}`): begona matn holat/jurnalga o'tmasin.
    public static func sanitizeCode(_ s: String) -> String? {
        let t = s.trimmingCharacters(in: .whitespaces)
        return regexMatch("^[a-z][a-z0-9_]{0,47}$", t) != nil ? t : nil
    }
    /// Butun soniya (HTTP-date qo'llab-quvvatlanmaydi = nil); manfiy = 0. Yuqori chegara va jitter `RetryAfter`da.
    public static func retryAfter(_ s: String?) -> Int? {
        guard let t = s?.trimmingCharacters(in: .whitespaces), let n = Int(t) else { return nil }
        return max(0, n)
    }
}

// MARK: audit2 (M3, M8): menyu matnlari uchun sof mantiq

public enum HoldText {
    /// "Keyingi urinish: 4:32" (qolgan vaqt mm:ss, soatdan oshsa h:mm:ss); blok yo'q (<= 0) = nil.
    public static func line(lang: String, remainingMs: Int64) -> String? {
        guard remainingMs > 0 else { return nil }
        let total = Int((remainingMs + 999) / 1000)
        let h = total / 3600, m = (total % 3600) / 60, sec = total % 60
        let t = h > 0 ? String(format: "%d:%02d:%02d", h, m, sec) : String(format: "%d:%02d", m, sec)
        return StatusText.text("retry_in", lang: lang) + ": " + t
    }
}

// MARK: audit2 (M10): mahalliy tinglovchini qayta ishga tushirish

public enum ListenerBackoff {
    /// 1, 2, 4, ... eng ko'pi 60 s (urinish 0 dan).
    public static func delayS(attempt: Int) -> Double { min(60, pow(2, Double(min(max(0, attempt), 6)))) }
}
