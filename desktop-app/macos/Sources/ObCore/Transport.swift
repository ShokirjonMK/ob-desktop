// Platforma bog'liqliklari uchun interfeyslar: HTTP, WebSocket, App Attest, inventar/posture/tamper, holat ombori.
// Mac: ObMac (URLSession, URLSessionWebSocketTask, DCAppAttestService, IOKit, Keychain). Test: ObTestKit (POSIX soket, soxta attester).
import Foundation

public struct HTTPRequest: Sendable {
    public var method: String
    public var path: String // so'rov qatoridagi aynan shakl (query bilan) — X-DK-Sig `p` maydoni shu
    public var headers: [String: String]
    public var body: Data
    public init(method: String, path: String, headers: [String: String] = [:], body: Data = Data()) {
        self.method = method; self.path = path; self.headers = headers; self.body = body
    }
}

public struct HTTPResponse: Sendable {
    public var status: Int
    public var headers: [String: String] // kichik harfli nomlar
    public var body: Data
    public init(status: Int, headers: [String: String], body: Data) { self.status = status; self.headers = headers; self.body = body }
}

public protocol HTTPTransport: Sendable {
    /// `base` = joriy base_url va uning pinlari (http base: pin yo'q). TLS pin mos kelmasa: xato (pinsiz zaxira yo'l TAQIQ).
    func send(_ request: HTTPRequest, base: BaseTarget) async throws -> HTTPResponse
}

public enum WSEvent: Sendable, Equatable {
    case text(String)
    case closed(Int)
}

public protocol WSConnection: Sendable {
    func send(_ text: String) async throws
    /// Bekor qilinsa (Task cancel) yoki ulanish yopilsa `.closed(code)`.
    func receive() async -> WSEvent
    func close(_ code: Int) async
    /// WS upgrade javobi 101 bo'lmagan bo'lsa uning HTTP statusi (aks holda nil). Engine `5xx` ni `ws_unavailable` (DK-SRV-2, server band)
    /// deb ajratadi: "bloklangan" (DK-NET-5) emas (P-19). Standart nil.
    var upgradeFailureStatus: Int? { get }
    /// WS upgrade rad javobining sarlavhalari (kichik harfli nomlar): `x-dk-error` (server kodi, masalan proto_unsupported; tana bo'sh),
    /// `retry-after` (audit2 M2). Standart bo'sh.
    var upgradeFailureHeaders: [String: String] { get }
}

public extension WSConnection {
    var upgradeFailureStatus: Int? { nil }
    var upgradeFailureHeaders: [String: String] { [:] }
}

public protocol WSConnector: Sendable {
    /// `{base ws url}`, subprotocol `ob-dk.v1`, siqish YO'Q, qo'shimcha sarlavhalar (X-DK-Proto, X-DK-App).
    func connect(base: BaseTarget, headers: [String: String]) async throws -> WSConnection
}

/// Transport darajasidagi xato (server javob bermagan): sabab kodi faqat diagnostika/dk uchun (`network`, `dns`, `pin_mismatch`,
/// `tls_untrusted`, `tls`, `ws_blocked`). Server javob bergan xato = `ApiError`. E-BASE-5 hisoblagichi faqat shular bilan oshadi.
public struct TransportError: Error, Equatable, Sendable, CustomStringConvertible {
    public let code: String
    /// Server HTTP javob qaytardi (masalan WS upgrade'ga kodsiz 4xx = `ws_blocked`): manzil almashtirish hisobiga KIRMAYDI (§2.4 band 6, E-BASE-5)
    public let answered: Bool
    public init(_ code: String, answered: Bool = false) { self.code = code; self.answered = answered }
    public var description: String { "transport:\(code)" }
}

public enum AttestError: Error, Equatable, Sendable {
    case unsupported
    case invalidKey      // kalit yaroqsiz (qayta o'rnatish, tiklash): yangisi yaratiladi
    case serverUnavailable // Apple xizmati vaqtincha
    case other(String)
}

/// App Attest (DCAppAttestService). keyId = Apple bergan standart base64 satr.
public protocol AppAttester: Sendable {
    var isSupported: Bool { get }
    func generateKey() async throws -> String
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data
}

/// Apple DeviceCheck (APPLE.md §4.7): qurilma tokeni. Faqat Store yig'masi; har ro'yxatda YANGI token.
public protocol DeviceCheckTokens: Sendable {
    var isSupported: Bool { get }
    func generateToken() async throws -> Data
}

/// Ilova signal yuboradi, qarorni server qiladi (aclBlob, inventar, tamper). Lokal rad faqat App Attest umuman yo'q bo'lsa.
public struct Posture: Sendable, Equatable {
    public var appleSilicon: Bool
    public var osMajor: Int
    public var vm: Bool
    public var rosetta: Bool
    public var sipEnabled: Bool?
    /// "full" | "reduced" | "permissive" | "unknown" (Apple Silicon boot siyosati; ilova o'qiy olmasa "unknown", isbot = aclBlob)
    public var security: String
    public var hwModel: String
    public var osVersion: String // "27.1"
    /// 1.1.0 (pre-flight): Secure Enclave mavjud (CryptoKit `SecureEnclave.isAvailable`); noma'lum bo'lsa true (rad faqat aniq "yo'q" da).
    public var secureEnclave: Bool
    public init(appleSilicon: Bool, osMajor: Int, vm: Bool, rosetta: Bool, sipEnabled: Bool?, security: String = "unknown",
                hwModel: String = "", osVersion: String = "", secureEnclave: Bool = true) {
        self.appleSilicon = appleSilicon; self.osMajor = osMajor; self.vm = vm; self.rosetta = rosetta; self.sipEnabled = sipEnabled
        self.security = security; self.hwModel = hwModel; self.osVersion = osVersion; self.secureEnclave = secureEnclave
    }
}

public protocol PlatformProbe: Sendable {
    func posture() -> Posture
    /// INV_SPEC xom shakli (Inventory.toWire kirishi). `sections` = config `settings.inventory` (yo'q = yoqiq).
    func inventoryRaw(sections: [String: Bool], nowMs: Int64) -> JSON
    func tamper() -> TamperReport
}

public struct PersistedState: Codable, Sendable, Equatable {
    public var installId: String
    public var deviceId: String?
    public var regNumber: String?
    public var keyId: String?          // App Attest keyId (standart base64, Apple shakli)
    public var configCanonical: String?
    public var invSeq: Int64 = 0
    public var held: BaseTarget?
    public var bootstrapLockSeq: Int64 = 0 // E-BASE-5: bootstrap HAQIQATAN javob bergach shu seq'gacha bo'lgan config base'ni qayta ko'chirmaydi
    /// 1.1.3: bootstrap'ga qaytilgan, lekin bootstrap hali javob bermagan: qulf KUTILMOQDA (o'lik qulf tuzatmasi). Javob kelgach `bootstrapLockSeq` ga o'tadi.
    public var pendingLockSeq: Int64?
    /// 1.1.3: oxirgi haqiqatan javob bergan (ready yoki config) base: bootstrap yetib bo'lmasa shunga qaytiladi.
    public var lastGood: BaseTarget?
    public var revoked = false
    public var quarantined = false
    /// PROTOCOL §2.5: `app_short`/`app_full` da qabul qilingan rozilik (versiya, til, vaqt)
    public var consent: AcceptedConsent?
    /// CRYPTO-v2 §3.3: saqlangan eng katta KRL `seq` (kichigi rad: E-KC-6) va bekor qilingan kid'lar
    public var krlSeq: Int64 = 0
    public var krlRevoked: [String] = []
    /// 1.1.12: o'rnatuvchi ochilgan versiya; keyingi ishga tushishda `installed`/`failed` hisoboti yuboriladi (Windows upd_pending bilan bir xil)
    public var updPending: String?
    public init(installId: String) { self.installId = installId }

    /// Upgrade-in-place (1.1.0): eski versiyaning Keychain yozuvida bo'lmagan kalitlar (yoki kelajakdagi ortiqcha kalitlar) dekodlashni
    /// BUZMASIN: avval sintezlangan dekoder har bir (standart qiymatli) maydon uchun kalit talab qilardi — yangi maydon qo'shilsa
    /// `load()` nil qaytarib, qurilma "yangi o'rnatilgan" deb qayta ro'yxatdan o'tardi. Faqat `installId` majburiy.
    enum CodingKeys: String, CodingKey {
        case installId, deviceId, regNumber, keyId, configCanonical, invSeq, held, bootstrapLockSeq, pendingLockSeq, lastGood, revoked, quarantined, consent, krlSeq, krlRevoked, updPending
    }
    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        installId = try c.decode(String.self, forKey: .installId)
        deviceId = try c.decodeIfPresent(String.self, forKey: .deviceId)
        regNumber = try c.decodeIfPresent(String.self, forKey: .regNumber)
        keyId = try c.decodeIfPresent(String.self, forKey: .keyId)
        configCanonical = try c.decodeIfPresent(String.self, forKey: .configCanonical)
        invSeq = try c.decodeIfPresent(Int64.self, forKey: .invSeq) ?? 0
        held = try c.decodeIfPresent(BaseTarget.self, forKey: .held)
        bootstrapLockSeq = try c.decodeIfPresent(Int64.self, forKey: .bootstrapLockSeq) ?? 0
        pendingLockSeq = try c.decodeIfPresent(Int64.self, forKey: .pendingLockSeq)
        lastGood = try c.decodeIfPresent(BaseTarget.self, forKey: .lastGood)
        revoked = try c.decodeIfPresent(Bool.self, forKey: .revoked) ?? false
        quarantined = try c.decodeIfPresent(Bool.self, forKey: .quarantined) ?? false
        consent = try? c.decodeIfPresent(AcceptedConsent.self, forKey: .consent)
        krlSeq = try c.decodeIfPresent(Int64.self, forKey: .krlSeq) ?? 0
        krlRevoked = try c.decodeIfPresent([String].self, forKey: .krlRevoked) ?? []
        updPending = try c.decodeIfPresent(String.self, forKey: .updPending)
    }
}

public protocol StateStore: Sendable {
    func load() -> PersistedState?
    func save(_ s: PersistedState)
    func wipe()
}

/// Bitta iste'molchili, bekor qilinadigan asinxron navbat (transportlar o'quvchi oqimdan freymlarni shu yerga quyadi).
public actor AsyncQueue<T: Sendable> {
    var items: [T] = []
    var waiter: CheckedContinuation<T?, Never>?
    var finished = false
    public init() {}

    public func push(_ x: T) {
        if let w = waiter { waiter = nil; w.resume(returning: x) } else { items.append(x) }
    }

    public func finish() {
        finished = true
        if let w = waiter { waiter = nil; w.resume(returning: nil) }
    }

    func cancelWaiter() { if let w = waiter { waiter = nil; w.resume(returning: nil) } }

    /// nil = tugadi yoki bekor qilindi.
    public func next() async -> T? {
        if !items.isEmpty { return items.removeFirst() }
        if finished || Task.isCancelled { return nil }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (c: CheckedContinuation<T?, Never>) in self.waiter = c }
        } onCancel: {
            Task { await self.cancelWaiter() }
        }
    }
}

public struct TimeoutError: Error {}

public func withTimeout<T: Sendable>(ms: Int64, _ op: @escaping @Sendable () async throws -> T) async throws -> T {
    try await withThrowingTaskGroup(of: T.self) { g in
        g.addTask { try await op() }
        g.addTask {
            try await Task.sleep(nanoseconds: UInt64(max(0, ms)) * 1_000_000)
            throw TimeoutError()
        }
        guard let r = try await g.next() else { throw TimeoutError() }
        g.cancelAll()
        return r
    }
}

/// Birinchi tugagan natija (op yoki taymaut). `withTimeout`dan farqi: `op` bekor qilinmasa (Apple DeviceCheck chaqiruvlari bekor qilinmaydi)
/// ham taymautda DARHOL qaytadi; `op` fonda tugaguncha davom etadi (natijasi tashlanadi).
final class FirstOnce: @unchecked Sendable {
    let l = NSLock()
    var done = false
    func first() -> Bool { l.withLock { if done { return false }; done = true; return true } }
}

public func firstOf<T: Sendable>(timeoutMs: Int64, _ op: @escaping @Sendable () async throws -> T) async throws -> T {
    let once = FirstOnce()
    return try await withCheckedThrowingContinuation { (c: CheckedContinuation<T, Error>) in
        let timer = Task { try? await Task.sleep(nanoseconds: UInt64(max(0, timeoutMs)) * 1_000_000); if once.first() { c.resume(throwing: TimeoutError()) } }
        Task {
            do { let r = try await op(); if once.first() { timer.cancel(); c.resume(returning: r) } }
            catch { if once.first() { timer.cancel(); c.resume(throwing: error) } }
        }
    }
}
