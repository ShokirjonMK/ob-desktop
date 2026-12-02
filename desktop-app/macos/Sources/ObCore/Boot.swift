// 1.1.0 (P1): o'rnatish/birinchi ishga tushish bosqichlari menyu-satri qatorlari sifatida (OYNA YO'Q, egasi qarori).
//   BootStage / BootProgress   3 bosqich: qurilma tekshiruvi (SE, App Attest, macOS, Apple Silicon) -> ro'yxat -> ulanish; har birida taymaut
//   Preflight                  aniq sabab + DK kodi (mavjud ReasonCode), abadiy kutish yo'q
//   NextStep                   har DK kodi uchun "keyingi qadam" matni (5 til)
//   HoldClock / MenuModel      "HH:mm da qayta urinadi" (hold_wait) va menyu qatorlarining sof modeli (Linux'da testlanadi)
// Hamma mantiq sof (soat va TimeZone parametr bilan): ObMac faqat tayyor matnlarni NSMenuItem'ga qo'yadi.
import Foundation

public enum BootStage: Int, CaseIterable, Sendable {
    case check = 1, register, connect
    public var textKey: String {
        switch self {
        case .check: return "boot_check"
        case .register: return "boot_register"
        case .connect: return "boot_connect"
        }
    }
}

public enum BootStatus: Equatable, Sendable {
    case pending
    case running
    case done
    /// server 4xx (rate_limited va h.k.) dan keyin majburiy kutish; `untilMs` = localNow (ms)
    case waiting(untilMs: Int64)
    case failed(dk: String)
    /// bosqich taymauti o'tdi: ilova baribir o'zi qayta uriniladi (jim, cheksiz holat emas: menyuda ko'rinadi)
    case timedOut
}

/// Bosqich taymautlari (ms). Standart kodda xavfsiz; panel `settings.boot_timeout_s` = {"check":s,"register":s,"connect":s} bilan almashtiriladi.
public struct BootTimeouts: Sendable, Equatable {
    public var checkMs: Int64 = 15_000
    public var registerMs: Int64 = 180_000
    public var connectMs: Int64 = 60_000
    public init() {}
    /// `settings.boot_timeout_s` obyekti (yo'q yoki yaroqsiz = standart); har qiymat 5..900 s ga qisqartiriladi.
    public init(settings: JSON?) {
        self.init()
        guard let o = settings?.object else { return }
        func v(_ k: String, _ d: Int64) -> Int64 { o[k]?.int.map { min(900, max(5, $0)) * 1000 } ?? d }
        checkMs = v("check", checkMs); registerMs = v("register", registerMs); connectMs = v("connect", connectMs)
    }
    public func ms(_ s: BootStage) -> Int64 {
        switch s { case .check: return checkMs; case .register: return registerMs; case .connect: return connectMs }
    }
}

public struct BootProgress: Equatable, Sendable {
    var st: [BootStatus] = [.pending, .pending, .pending]
    var started: [Int64] = [0, 0, 0]
    public init() {}

    public func status(_ s: BootStage) -> BootStatus { st[s.rawValue - 1] }

    /// Bosqichni (qayta) boshlaydi: oldingi bosqichlar tugagan hisoblanadi (xato bo'lmasa), keyingilari kutilmoqda.
    public mutating func start(_ s: BootStage, nowMs: Int64) {
        for p in BootStage.allCases where p.rawValue < s.rawValue {
            if case .failed = st[p.rawValue - 1] { continue }
            st[p.rawValue - 1] = .done
        }
        st[s.rawValue - 1] = .running
        started[s.rawValue - 1] = nowMs
        for n in BootStage.allCases where n.rawValue > s.rawValue { st[n.rawValue - 1] = .pending }
    }

    public mutating func complete(_ s: BootStage) { st[s.rawValue - 1] = .done }
    public mutating func fail(_ s: BootStage, dk: String) { st[s.rawValue - 1] = .failed(dk: dk) }
    public mutating func wait(_ s: BootStage, untilMs: Int64) { st[s.rawValue - 1] = .waiting(untilMs: untilMs) }
    public mutating func reset() { self = BootProgress() }

    public var isComplete: Bool { st.allSatisfy { $0 == .done } }

    /// Birinchi tugallanmagan bosqich.
    public var current: BootStage? { BootStage.allCases.first { st[$0.rawValue - 1] != .done } }

    /// Ishlayotgan bosqich taymauti o'tgan bo'lsa belgilaydi va o'sha bosqichni qaytaradi (bir marta).
    @discardableResult
    public mutating func expire(nowMs: Int64, timeouts: BootTimeouts) -> BootStage? {
        for s in BootStage.allCases where st[s.rawValue - 1] == .running && nowMs - started[s.rawValue - 1] > timeouts.ms(s) {
            st[s.rawValue - 1] = .timedOut
            return s
        }
        return nil
    }

    /// Menyu qatorlari: "✓ 1/3 Qurilma tekshiruvi", "… 2/3 Ro'yxatdan o'tish", "✗ 1/3 ... (DK-MAC-1)", "◷ 2/3 ...: 14:32".
    public func lines(lang: String, tz: TimeZone = .current) -> [String] {
        BootStage.allCases.map { s in
            let name = "\(s.rawValue)/3 " + StatusText.text(s.textKey, lang: lang)
            switch st[s.rawValue - 1] {
            case .done: return "✓ " + name
            case .running: return "… " + name
            case .pending: return "· " + name
            case .failed(let dk): return "✗ " + name + " (\(dk))"
            case .waiting(let until): return "◷ " + name + ": " + HoldClock.hhmm(ms: until, tz: tz)
            case .timedOut: return "… " + name + " — " + StatusText.text("boot_timeout", lang: lang)
            }
        }
    }
}

/// Dvigatel va menyu o'rtasidagi umumiy, qulflangan surat.
public final class BootTracker: @unchecked Sendable {
    let lock = NSLock()
    var p = BootProgress()
    public var timeouts = BootTimeouts()
    public init() {}

    public func start(_ s: BootStage, nowMs: Int64) { lock.withLock { p.start(s, nowMs: nowMs) } }
    public func complete(_ s: BootStage) { lock.withLock { p.complete(s) } }
    public func fail(_ s: BootStage, dk: String) { lock.withLock { p.fail(s, dk: dk) } }
    public func wait(_ s: BootStage, untilMs: Int64) { lock.withLock { p.wait(s, untilMs: untilMs) } }
    public func reset() { lock.withLock { p.reset() } }
    @discardableResult
    public func expire(nowMs: Int64) -> BootStage? { lock.withLock { p.expire(nowMs: nowMs, timeouts: timeouts) } }
    /// Menyu uchun: taymaut hisobga olingan (saqlanmagan) ko'rinish.
    public func snapshot(nowMs: Int64) -> BootProgress {
        lock.withLock { var c = p; c.expire(nowMs: nowMs, timeouts: timeouts); return c }
    }
    public func setTimeouts(_ t: BootTimeouts) { lock.withLock { timeouts = t } }
}

// MARK: pre-flight

public struct PreflightResult: Equatable, Sendable {
    public let ok: Bool
    /// `AppState.unsupported(reason)` sababi (intel | macos_old | secure_enclave | app_attest), ok bo'lsa ""
    public let reason: String
    public let dk: String
}

public enum Preflight {
    public static let minimumVotingOSMajor = 27

    /// Mahalliy tekshiruv (serverga hech narsa yuborilmaydi; ro'yxat kvotasi yemaydi). Tartib: Apple Silicon -> macOS -> Secure Enclave -> App Attest.
    /// SIP/VM bu yerda RAD EMAS (qaror serverda, aclBlob; bu qonuniy o'rnatishni buzmasligi uchun): ular faqat signal.
    public static func evaluate(_ p: Posture, attestSupported: Bool, minOSMajor: Int = minimumVotingOSMajor) -> PreflightResult {
        func fail(_ r: String) -> PreflightResult { PreflightResult(ok: false, reason: r, dk: ReasonCode.dk(.unsupported(r))) }
        if !p.appleSilicon { return fail("intel") }
        if p.osMajor < minOSMajor { return fail("macos_old") }
        if !p.secureEnclave { return fail("secure_enclave") }
        if !attestSupported { return fail("app_attest") }
        return PreflightResult(ok: true, reason: "", dk: "DK-OK-0")
    }
}

// MARK: keyingi qadam matnlari

public enum NextStep {
    /// DK kodi -> matn kaliti; nil = matn kerak emas (onlayn, ishga tushish, yangilanish).
    public static func key(dk: String) -> String? {
        switch dk {
        case "DK-OK-0", "DK-OK-1", "DK-RUN-1", "DK-UPD-1": return nil
        case "DK-RUN-2": return "next_wait"
        case "DK-NET-1", "DK-NET-4", "DK-NET-5", "DK-NET-6": return "next_net"
        case "DK-NET-2": return "next_tls"
        case "DK-NET-3": return "next_proxy"
        case "DK-SRV-2": return "next_srv_busy"
        case "DK-SRV-1", "DK-REG-PAUSED": return "next_paused"
        case "DK-VER-1": return "next_update"
        case "DK-TIME-1": return "next_time"
        case "DK-OS-1": return "next_os"
        case "DK-MAC-1": return "next_hw"
        case "DK-MAC-2": return "next_sip"
        case "DK-VM-1": return "next_vm"
        case "DK-DEV-1", "DK-DEV-2", "DK-LIM-1": return "next_support"
        case "DK-AUTH-1": return "next_auth"
        case "DK-VOTE-1": return "next_vote"
        case "DK-CFG-1", "DK-APP-1", "DK-TPM-3": return "next_reinstall"
        default: return "next_generic"
        }
    }
    public static func text(dk: String, lang: String) -> String? { key(dk: dk).map { StatusText.text($0, lang: lang) } }
}

// MARK: hold_wait ("HH:mm da qayta urinadi")

public enum HoldClock {
    /// Mahalliy vaqt HH:mm (24 soat, invariant format; docs/14 §2.1).
    public static func hhmm(ms: Int64, tz: TimeZone = .current) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = tz
        f.dateFormat = "HH:mm"
        return f.string(from: Date(timeIntervalSince1970: Double(ms) / 1000))
    }

    /// `hold_wait` matni: {0} = (hozir + qolgan) HH:mm. Kod qo'shilmaydi (chaqiruvchi qavsda qo'shadi).
    public static func holdWait(lang: String, nowMs: Int64, remainingMs: Int64, tz: TimeZone = .current) -> String {
        StatusText.text("hold_wait", lang: lang).replacingOccurrences(of: "{0}", with: hhmm(ms: nowMs + remainingMs, tz: tz))
    }
}

// MARK: menyu modeli

public struct MenuModel: Equatable, Sendable {
    public var statusLine: String
    /// "Keyingi urinish: 4:32" (hold_wait ko'rinmagan holatlar uchun); yo'q = nil
    public var holdLine: String?
    public var bootLines: [String]
    public var nextStep: String?
    /// 1.1.6: rad etilgan obvote havolasi (DK-LINK-1/2) bildirishnoma qatori; yo'q = nil. Faqat matn + kod (URL/qiymat/manzil yo'q).
    public var linkLine: String?

    /// - hold > 0 va dk == DK-SRV-2 (rate_limited kabi server 4xx kutishi): holat matni o'rniga `hold_wait` (+ "(DK-SRV-2)").
    /// - boot qatorlari faqat ishga tushish/ro'yxat/oflayn/mos emas holatlarida va hamma bosqich tugamaganda.
    /// - nextStep: onlayn bo'lmagan yoki ovoz bloki bor holatlarda DK kodiga mos qisqa matn.
    public static func build(state: AppState, dk: String, reg: String?, lang: String, boot: BootProgress, holdRemainingMs: Int64, nowMs: Int64,
                             tz: TimeZone = .current, voteBlock: VoteBlockInfo? = nil, retryRemainingMs: Int64 = 0,
                             linkReject: String? = nil) -> MenuModel {
        var status = StatusText.statusLine(state, dk: dk, reg: reg, lang: lang)
        var holdLine: String?
        if holdRemainingMs > 0 && dk == "DK-SRV-2" {
            status = HoldClock.holdWait(lang: lang, nowMs: nowMs, remainingMs: holdRemainingMs, tz: tz) + " (DK-SRV-2)"
            if let reg { status += " · \(reg)" }
        } else {
            holdLine = HoldText.line(lang: lang, remainingMs: holdRemainingMs)
        }
        // 1.1.3 (M-C): server yetib bo'lmasa (DK-NET-*): "Serverga ulanib bo'lmadi (DK-NET-x)" + "Keyingi urinish: HH:mm". Manzil/IP/kalit YO'Q.
        switch state {
        case .offline, .registering:
            if dk.hasPrefix("DK-NET-") {
                status = StatusText.text("net_unreachable", lang: lang) + " (\(dk))"
                if let reg { status += " · \(reg)" }
                holdLine = retryRemainingMs > 0
                    ? StatusText.text("net_retry_at", lang: lang).replacingOccurrences(of: "{0}", with: HoldClock.hhmm(ms: nowMs + retryRemainingMs, tz: tz)) : holdLine
            }
        default: break
        }
        var showBoot = false
        switch state { case .starting, .registering, .offline, .unsupported: showBoot = !boot.isComplete; default: break }
        var next = NextStep.text(dk: dk, lang: lang)
        if state == .unsupported("macos_old") {
            next = StatusText.text("voting_os", lang: lang).replacingOccurrences(of: "{0}", with: String(Preflight.minimumVotingOSMajor))
        }
        // 1.1.2: ovoz bloki (DK-VOTE-1): signal nomisiz yechim ("keyingi qadam") + "HH:MM gacha (qoldi m:ss)" (blok tugagan bo'lsa qo'shilmaydi)
        if dk == "DK-VOTE-1", let vb = voteBlock {
            let l = VoteBlockText.lines(info: vb, nowMs: nowMs, lang: lang, tz: tz)
            next = l.solution
            if let w = l.wait { holdLine = w }
        }
        return MenuModel(statusLine: status, holdLine: holdLine, bootLines: showBoot ? boot.lines(lang: lang, tz: tz) : [],
                         nextStep: next, linkLine: linkReject.flatMap { LinkReject.line(code: $0, lang: lang) })
    }
}

// MARK: quvvat (App Nap)

public enum PowerPolicy {
    /// Faol ulanish (WS presence + heartbeat vaqtida) bo'lsa App Nap'ni o'chirish (soat kechikmasin, hb_ack taym-auti bo'lmasin);
    /// oflayn/terminal holatda tizim ilovani uxlatsin (batareya). Tizim uyqusiga to'sqinlik QILINMAYDI (idleSystemSleep ruxsat).
    public static func wantsActivity(_ s: AppState) -> Bool {
        switch s { case .online, .offerShown: return true; default: return false }
    }
}
