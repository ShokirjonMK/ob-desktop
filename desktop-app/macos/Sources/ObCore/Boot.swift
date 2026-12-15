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
    /// Egasi qarori (2026-12-07): ilova macOS 15.7.4 da ham ishlaydi (App Attest mavjudligi `isSupported` bilan tekshiriladi, fail-closed).
    /// Pol 15; server `desktop.apple.min_os` faqat oshira oladi. Store yig'masi alohida: `AppStoreChannel.minOSMajor` = 27 (LSMinimumSystemVersion).
    public static let minimumVotingOSMajor = 15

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

    /// Ilova darvozasi (main.swift, Secure Enclave kaliti va dvigateldan OLDIN): macOS < `minimumVotingOSMajor` yoki App Attest yo'q = `unsupported` sababi,
    /// ro'yxat oqimi umuman boshlanmaydi. nil = davom etish. OS va isSupported tashqaridan beriladi (unit test).
    public static func gate(osMajor: Int, attestSupported: Bool, minOSMajor: Int = minimumVotingOSMajor) -> String? {
        if osMajor < minOSMajor { return "macos_old" }
        if !attestSupported { return "app_attest" }
        return nil
    }

    /// 1.1.9: yangi binar birinchi ishga tushishda `isSupported` vaqtincha false bo'lishi kuzatildi (MAC-SINOV-HISOBOTI 9-sinov).
    /// macOS >= pol da false bo'lsa shu kutishlar bilan qayta so'raladi (jami 15 s). Kutish paytida Secure Enclave kaliti yaratilmaydi va
    /// serverga hech narsa yuborilmaydi; oxirida ham false = `app_attest` (fail-closed o'zgarmaydi).
    public static let attestRetryDelaysMs = [1000, 2000, 4000, 8000]

    public static func gateWithRetry(osMajor: Int, attestSupported: @Sendable () -> Bool, delaysMs: [Int] = attestRetryDelaysMs,
                                     sleep: @Sendable (Int) async -> Void, minOSMajor: Int = minimumVotingOSMajor) async -> String? {
        var reason = gate(osMajor: osMajor, attestSupported: attestSupported(), minOSMajor: minOSMajor)
        for d in delaysMs where reason == "app_attest" {
            await sleep(d)
            reason = gate(osMajor: osMajor, attestSupported: attestSupported(), minOSMajor: minOSMajor)
        }
        return reason
    }

    /// macOS yangilash kerak bo'lgan holatlar: mahalliy `macos_old` va server `apple_os_too_old` (`os_too_old[:<min_os>]`).
    /// Natija = ko'rsatiladigan eng kichik versiya (hech qachon polden past emas: server qiymati faqat oshira oladi), aks holda nil.
    public static func requiredOS(_ s: AppState) -> String? {
        guard case .unsupported(let r) = s else { return nil }
        let floor = String(minimumVotingOSMajor)
        if r == "macos_old" || r == "os_too_old" { return floor }
        guard r.hasPrefix("os_too_old:") else { return nil }
        let v = String(r.dropFirst("os_too_old:".count))
        guard let major = sanitizeOSVersion(v).flatMap({ Int($0.split(separator: ".")[0]) }), major >= minimumVotingOSMajor else { return floor }
        return v
    }

    /// Server `details.min_os` (`NN.N[.N]`): faqat raqam va nuqta, <= 3 qism, har qism <= 3 raqam; aks holda nil (menyuga xom satr chiqmaydi).
    public static func sanitizeOSVersion(_ v: String) -> String? {
        let parts = v.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...3).contains(parts.count), parts.allSatisfy({ (1...3).contains($0.count) && $0.allSatisfy(\.isASCII) && $0.allSatisfy(\.isNumber) }) else { return nil }
        return v
    }
}

/// Ro'yxat/so'rov javobidagi DOIMIY server kodlari -> terminal holat (PROTOCOL §7.1, APPLE.md §8). nil = vaqtinchalik (backoff, kutish).
public enum ServerRefusal {
    public static func permanentState(code: String, details: JSON?) -> AppState? {
        if code == "attestation_kind_unsupported", details?["reason"]?.string == "store_not_configured" {
            return .unsupported("store_not_configured")
        }
        switch code {
        case "attestation_kind_unsupported", "vm_detected", "os_unsupported", "tpm_untrusted", "tpm_required",
             "apple_unsupported_hw", "apple_vm", "apple_sip_off":
            return .unsupported(code)
        case "apple_attest_invalid":
            // MAC-JAVOBLAR-2 §4: bundle_version = "Yangilash kerak" (app_outdated UX); boshqa sabablar = xato holati. Ikkalasida avtomatik qayta urinish YO'Q.
            let reason = details?["reason"]?.string.flatMap(ServerReject.sanitizeCode) ?? "unknown"
            if reason == "aaguid", let reported = details?["aaguid"]?.string,
               ["production", "development", "sandbox", "unknown"].contains(reported) {
                let expected = details?["expected"]?.string ?? ""
                let policy = ["production", "development"].contains(expected) ? expected : "unknown"
                return .unsupported("apple_attest_invalid:aaguid:" + reported + ":" + policy)
            }
            if reason == "devicecheck" { return nil } // APPLE.md §4.7: Apple tokenni rad etdi: yangi token bilan qayta boshlanadi (terminal emas)
            return reason == "bundle_version" ? .outdated("bundle_version") : .unsupported("apple_attest_invalid:" + reason)
        case "apple_os_too_old":
            // details.min_os menyuda ko'rsatiladi (tozalangan); yo'q/yaroqsiz = pol
            let v = details?["min_os"]?.string.flatMap(Preflight.sanitizeOSVersion)
            return .unsupported(v.map { "os_too_old:" + $0 } ?? "os_too_old")
        case "device_revoked", "device_blocked": return .revoked
        case "device_quarantined", "device_clone_suspect": return .quarantined
        case "app_outdated", "app_version_blocked": return .outdated(details?["min_version"]?.string ?? code)
        // CHANGELOG v2 o'tish davri: server `desktop.protocol.min_version = 2` (yoki v1 sunset) bo'lsa v1 so'rovga 400 proto_unsupported
        // (katalog harakati `update`): cheksiz backoff emas, holat "Yangilash kerak"
        case "proto_unsupported": return .outdated("proto")
        case "desktop_disabled": return .disabled
        default: return nil
        }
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
        case "DK-CFG-2": return "next_consent"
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
    /// 0-bosqich (2026-12-02): "macOS'ni yangilash" bandi (System Settings > Software Update) ko'rinsinmi: macOS < pol yoki server `apple_os_too_old`.
    public var osUpdate: Bool = false
    /// `hb_ack.proto_warn`: "Ilovani yangilang: ... {sana} da tugaydi" (sana mahalliy YYYY-MM-DD); yo'q = nil
    public var protoWarnLine: String?

    /// - hold > 0 va dk == DK-SRV-2 (rate_limited kabi server 4xx kutishi): holat matni o'rniga `hold_wait` (+ "(DK-SRV-2)").
    /// - boot qatorlari faqat ishga tushish/ro'yxat/oflayn/mos emas holatlarida va hamma bosqich tugamaganda.
    /// - nextStep: onlayn bo'lmagan yoki ovoz bloki bor holatlarda DK kodiga mos qisqa matn.
    public static func build(state: AppState, dk: String, reg: String?, lang: String, boot: BootProgress, holdRemainingMs: Int64, nowMs: Int64,
                             tz: TimeZone = .current, voteBlock: VoteBlockInfo? = nil, retryRemainingMs: Int64 = 0,
                             linkReject: String? = nil, protoSunsetMs: Int64? = nil, storeChannel: Bool = false) -> MenuModel {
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
        // 1.1.10: App Store yig'masi saytdan (.pkg) qayta o'rnatishni hech qachon taklif qilmaydi (DK kodi o'zgarmaydi)
        if storeChannel, NextStep.key(dk: dk) == "next_reinstall" { next = StatusText.text("next_store_reinstall", lang: lang) }
        // 1.1.10: sababga xos matn (DK kodi o'zgarmaydi): server `os_unsupported` (DK-OS-1) = bu Mac kanali serverda hozir yo'q, macOS
        // yangilash emas; `store_identity_pending` (DK-CFG-1) = Store orqali ulash hali yo'q (AppStoreChannel). Boshqa `store_*` (masalan
        // `store_bundle_id`) o'z DK tavsiyasida qoladi: Store yig'masida "App Store orqali qayta o'rnating" (yuqorida)
        if case .unsupported(let r) = state {
            if r == "keychain_unavailable" { next = StatusText.text("next_keychain", lang: lang) }
            if r == "app_attest" { next = StatusText.text("next_app_attest", lang: lang) }
            if dk == "DK-MAC-1", r == "attestation_kind_unsupported" || r == "apple_unsupported_hw" || r.hasPrefix("apple_attest_invalid:") {
                next = StatusText.text("next_registration_refused", lang: lang) + " (" + ReasonCopy.sanitize(r) + ")"
            }
            if r == "os_unsupported" { next = StatusText.text("next_channel_off", lang: lang) }
            if r == "store_identity_pending" || r == "store_not_configured" { next = StatusText.text("next_store_pending", lang: lang) }
        }
        let osReq = Preflight.requiredOS(state)
        if let v = osReq {
            next = StatusText.text("voting_os", lang: lang).replacingOccurrences(of: "{0}", with: v)
        }
        // 1.1.2: ovoz bloki (DK-VOTE-1): signal nomisiz yechim ("keyingi qadam") + "HH:MM gacha (qoldi m:ss)" (blok tugagan bo'lsa qo'shilmaydi)
        if dk == "DK-VOTE-1", let vb = voteBlock {
            let l = VoteBlockText.lines(info: vb, nowMs: nowMs, lang: lang, tz: tz)
            next = l.solution
            if let w = l.wait { holdLine = w }
        }
        return MenuModel(statusLine: status, holdLine: holdLine, bootLines: showBoot ? boot.lines(lang: lang, tz: tz) : [],
                         nextStep: next, linkLine: linkReject.flatMap { LinkReject.line(code: $0, lang: lang) }, osUpdate: osReq != nil,
                         protoWarnLine: protoSunsetMs.map { ProtoWarn.line(sunsetMs: $0, lang: lang, tz: tz) })
    }
}

// MARK: sabab kodini nusxalash (S6, MAC-JAVOBLAR-2)

/// Ro'yxatdan oldingi xatoda imzosiz diagnostika kanali YO'Q (S6): foydalanuvchi menyudan sabab kodi va vaqtni nusxalab qo'llab-quvvatlashga beradi,
/// server o'z jurnalidan (desktop_events) topadi. Matnda faqat DK kodi, xato kodi (tozalangan), UTC vaqt va ilova versiyasi; qurilma identifikatori,
/// kalit, URL, hisob YO'Q.
public enum ReasonCopy {
    /// Xato kodi: faqat [A-Za-z0-9_:.-], 64 belgigacha (server/OS matni kirib qolmaydi)
    public static func sanitize(_ s: String) -> String {
        let ok = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_:.-")
        return String(String(s.filter { ok.contains($0) }).prefix(64))
    }

    /// Nusxalanadigan sabab: onlayn (DK-OK-*) = nil; terminal holat (`unsupported:..`, `outdated:..`) yoki oxirgi xato, bo'lmasa holat kodi.
    public static func reason(state: AppState, dk: String, lastError: String?) -> String? {
        if dk.hasPrefix("DK-OK-") { return nil }
        let r: String
        switch state {
        case .unsupported, .outdated: r = state.code
        default: r = lastError ?? state.code
        }
        let c = sanitize(r)
        return c.isEmpty ? state.code : c
    }

    /// "DK-MAC-1 · unsupported:apple_attest_invalid:acl · 2026-12-02T10:15:00Z · macOS 1.1.8 (10)"
    public static func text(dk: String, reason: String, atMs: Int64, version: String, build: String?) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        f.timeZone = TimeZone(identifier: "UTC")
        let t = f.string(from: Date(timeIntervalSince1970: Double(atMs) / 1000))
        let v = sanitize(version) + (build.map { " (\(sanitize($0)))" } ?? "")
        return "\(sanitize(dk)) · \(sanitize(reason)) · \(t) · macOS \(v)"
    }
}

// MARK: protokol v1 tugashi (hb_ack.proto_warn)

public enum ProtoWarn {
    public static func date(ms: Int64, tz: TimeZone = .current) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = tz
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: Date(timeIntervalSince1970: Double(ms) / 1000))
    }
    public static func line(sunsetMs: Int64, lang: String, tz: TimeZone = .current) -> String {
        StatusText.text("proto_warn", lang: lang).replacingOccurrences(of: "{0}", with: date(ms: sunsetMs, tz: tz))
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

public enum StartupRecovery: Equatable, Sendable {
    case checking, retry, blocked, running
    public static func failure(_ reason: String) -> Self {
        switch reason {
        case "macos_old", "app_attest", "keychain_unavailable": return .retry
        default: return .blocked
        }
    }
    public var canReconnect: Bool { self == .running || self == .retry }
    public var acceptsLink: Bool { self == .checking || self == .running }
}
