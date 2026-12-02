// 1.1.0 (P2): o'z-yaxlitlik va anti-debug QAROR mantig'i (sof; tekshiruvning o'zi ObMac/TamperProbe'da: SecStaticCode/SecCode, sysctl P_TRACED).
//
// Senior ramka: tizim klientga ishonmaydi; imzo Secure Enclave/App Attest kaliti bilan, binarda maxfiy kalit YO'Q. Bu qatlam hujum narxini
// oshiradi (kodi o'zgartirilgan yoki debugger ulangan nusxa ovoz imzolamaydi va serverga signal beradi), mutlaq kafolat EMAS.
// Himoya buzilsa: serverga signal (`integrity_fail`, `debugger`, `code_sig`) + DEGRADE (ovoz imzolash to'xtaydi,
// holat kodi DK-VOTE-1), lekin JIM CRASH YO'Q: hb/presence davom etadi, shunda server signalni ko'radi.
// Qonuniy o'rnatishni buzmaslik: tekshirib bo'lmaydigan holat ("error", "unsupported") degrade QILMAYDI (qaror serverda); dev/Debug yig'mada o'chirilgan.
import Foundation

public enum IntegrityVerdict: Equatable, Sendable {
    case ok
    case fail(String)
}

public enum IntegrityPolicy {
    public static let flag = "integrity_fail"

    /// `codeSig` = TamperReport.codeSig (valid | untrusted_root | invalid | unsigned | unsupported | error).
    /// enforced = false (Debug/Dev yig'ma): doim ok. Aks holda faqat aniq buzilish (invalid | unsigned | untrusted_root) = fail.
    public static func evaluate(codeSig: String, enforced: Bool) -> IntegrityVerdict {
        guard enforced else { return .ok }
        switch codeSig {
        case "invalid", "unsigned", "untrusted_root": return .fail(codeSig)
        default: return .ok // valid; error/unsupported = tekshirib bo'lmadi: fail-open (server code_sig'ni o'zi ko'radi)
        }
    }
}

public enum AntiDebugPolicy {
    /// debugger signali = spec'dagi mavjud `debugger` nomi
    public static let flag = "debugger"

    public struct Plan: Equatable, Sendable {
        public var denyAttach: Bool
        public var signal: Bool
    }

    /// Ishga tushishda. `traced` = P_TRACED allaqachon o'rnatilgan. PT_DENY_ATTACH jarayon allaqachon kuzatilayotgan bo'lsa yadro jarayonni
    /// O'LDIRADI (crash): shuning uchun kuzatilayotgan bo'lsa chaqirilmaydi, signal beriladi (degrade). Enforced emas: hech narsa.
    public static func startupPlan(traced: Bool, enforced: Bool) -> Plan {
        guard enforced else { return Plan(denyAttach: false, signal: false) }
        return traced ? Plan(denyAttach: false, signal: true) : Plan(denyAttach: true, signal: false)
    }
}

/// Himoya holati (jarayon umri bilan "yopishqoq": degrade qaytmaydi; qayta ishga tushirish tozalaydi).
public final class SecurityGuard: @unchecked Sendable {
    let lock = NSLock()
    public let enforced: Bool
    var integrityReason: String?
    var debugger = false

    public init(enforced: Bool) { self.enforced = enforced }

    /// Ishga tushishdagi anti-debug natijasi (`AntiDebugPolicy.startupPlan.signal`).
    public func noteStartupDebugger() { lock.withLock { if enforced { debugger = true } } }

    /// Tamper hisobotini baholaydi. Yangi degrade paydo bo'lsa true (birinchi marta).
    @discardableResult
    public func observe(_ r: TamperReport) -> Bool {
        lock.withLock {
            let before = integrityReason != nil || debugger
            if case .fail(let why) = IntegrityPolicy.evaluate(codeSig: r.codeSig, enforced: enforced), integrityReason == nil { integrityReason = why }
            if enforced && r.flags.contains("debugger") { debugger = true }
            return !before && (integrityReason != nil || debugger)
        }
    }

    public var degraded: Bool { lock.withLock { integrityReason != nil || debugger } }
    public var integrityFailed: Bool { lock.withLock { integrityReason != nil } }
    public var debuggerDetected: Bool { lock.withLock { debugger } }

    /// Hisobotga signallarni qo'shadi (`TamperReport.json(extendedFlags:)` faqat katalogdagilarini yuboradi: eski serverda `integrity_fail` yuborilmaydi
    /// (katalogda yo'q), lekin `debugger` va `code_sig` baribir yetadi).
    public func apply(to r: TamperReport) -> TamperReport {
        lock.withLock {
            var t = r
            if integrityReason != nil { t.flags.insert(IntegrityPolicy.flag) }
            if debugger { t.flags.insert(AntiDebugPolicy.flag) }
            return t
        }
    }
}
