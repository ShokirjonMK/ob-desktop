// Ilova dvigateli: o'zi ro'yxatdan o'tadi (apple_se), doimiy WSS (presence), heartbeat zanjiri, vote_offer -> oynasiz intent,
// obvote://link -> link_claim, config/base/revoke. App Attest assertion: hello, hb, intent, ulash, imzolangan REST (APPLE.md §7). Ilovada oyna, rozilik, tasdiq, xabarnoma YO'Q (egasi qarori): faqat holat.
import Foundation

public struct EngineConfig: Sendable {
    public var app: AppInfo
    public var bootstrap: BaseTarget
    public var prod: Bool
    public var allowHTTP: Bool          // faqat dev yig'ma (OB_DEV): http base (LAN)
    public var allowHTTPOrigins: Bool   // faqat dev yig'ma: http:// sayt Origin'i
    public var srvKeys: [String: String] // kid -> Ed25519 public raw (b64u)
    public var relKeys: [String: String]
    public var defaultOrigins: [String]
    public var extendedTamperFlags: Bool // SPEC-QOSHIMCHA §5 nomlari (server katalogi yangilangach true)
    /// APPLE.md §4.7: Mac App Store yig'masi (identifikatorsiz inventar, DeviceCheck, apple_se.channel = "store")
    public var storeChannel = false
    /// CRYPTO-v2 §12 (1.1.12): bootstrap `update` (ROOT pinlari + imzolovchi Team ID). nil = v2 yangilanish o'chiq (v1 /version qoladi).
    public var update: UpdateConfig?
    public var linkPerMinute = 6
    /// P-17: ro'yxatdan o'tishda server 4xx rad etgach keyingi urinishgacha eng kam kutish (kodda; Windows `RegistrationRefusalMinMs`).
    public var registrationRefusalMinMs: Int64 = RegistrationRefusal.minMs
    /// audit2 M5: vote intent tarmoq/5xx xatosida (bir xil tana) jami urinishlar soni va ular orasidagi asos kutish (ms; urinishga ko'paytiriladi)
    /// §2.7.6 / client-rules.json `intent_retry`: qayta yuborish kechikishlari (ko'pi bilan 2 ta: 300, 1000 ms); jami urinish = count + 1
    public var intentRetryDelaysMs: [Int64] = ClientRules.intentRetryDelaysMs
    public var intentMaxAttempts: Int { intentRetryDelaysMs.count + 1 }
    /// audit2 M6: "Revoked"dan qo'lda qayta tekshirishlar orasidagi eng kam vaqt (har bosish config + WS hello, register EMAS)
    public var revokedRecheckMinMs: Int64 = 30_000
    /// audit2 M9: bad_signature ro'yxatni o'chirishdan oldin ketma-ket tasdiqlashlar soni va ular orasidagi eng kam kutish
    public var badSignatureConfirmations = 3
    public var badSignatureMinGapMs: Int64 = 10_000
    /// §2.7.5 (client-rules.json `config_refresh`): ONLINE da har shuncha ms da `expires_at` tekshiriladi (3 soatdan kam qolsa GET /config)
    public var configRefreshCheckMs: Int64 = ClientRules.configRefreshCheckMs
    /// audit2 M1: ketma-ket shuncha `pin_mismatch`dan keyin saqlangan base/pinlar bootstrap'ga qaytariladi
    public var pinMismatchResetAfter = 3
    /// 1.1.7 (M5, Windows 1.0.26 `BaseProbeRetryMs`): imzolangan config yangi base e'lon qildi, lekin sinov o'tmadi — shu orada jonli sessiyada har shuncha ms'da qayta sinaladi
    /// (o'tsa WS yopiladi va yangi manzilga darhol qayta ulanadi: server turtkisi/bye'ni kutmaymiz).
    public var baseProbeRetryMs: Int64 = 60_000
    /// 1.1.7 (M4): menyudagi ulash so'rovi muddati = obvote havolasi muddati (server `desktop.link.ttl`, hozir 60 s)
    public var linkRequestTTLMs: Int64 = 60_000
    /// 1.1.8 (W5 2-bosqich, PROTOCOL MUST): `link_preview` javobi shuncha ms ichida kelmasa (eski server / yo'qolgan javob) tasdiq ko'rsatkichsiz so'raladi
    public var linkPreviewWaitMs: Int64 = 2000
    /// 1.1.4 (PROTOCOL §2.4 band 6): bootstrap `alt_bases` (tartibli, ko'pi bilan 4; har biri o'z pinlari bilan). Bo'sh = faqat `bootstrap`.
    public var bootstrapAltBases: [BaseTarget] = []
    /// 1.1.3: tarmoq xatosidan keyingi backoff chegarasi/asosi (test uchun kamaytiriladi; prodda 60 s / 1 s, PROTOCOL 5.5)
    public var backoffCapMs: Double = 60_000
    public var backoffBaseMs: Double = 1000
    /// 1.1.0: kutish siklida bayroq/taymaut tekshiruvi oralig'i (ms). Avval 250 ms (4 uyg'onish/s) — idle CPU; wake kechikishi shuncha.
    public var pauseSliceMs: Int64 = 1000
    /// `apple_assertion_invalid` (WS 4401) dan keyingi kutish: qayta-ro'yxat YO'Q, saqlangan kalit bilan (standart 15 daqiqa)
    public var assertionInvalidHoldMs: Int64 = 15 * 60_000
    /// Yaroqsiz App Attest kaliti (assertion `invalidKey`) tufayli qayta-ro'yxat: bir jarayonda eng ko'pi
    public var assertionKeyResetMax = 2
    /// Boshqa DCError (`dc_*`) ketma-ket shuncha marta bo'lsa kalit ishlamaydi deb hisoblanadi
    public var assertionKeyFailStreak = 3
    public init(app: AppInfo, bootstrap: BaseTarget, prod: Bool, allowHTTP: Bool, allowHTTPOrigins: Bool, srvKeys: [String: String],
                relKeys: [String: String], defaultOrigins: [String], extendedTamperFlags: Bool) {
        self.app = app; self.bootstrap = bootstrap; self.prod = prod; self.allowHTTP = allowHTTP; self.allowHTTPOrigins = allowHTTPOrigins
        self.srvKeys = srvKeys; self.relKeys = relKeys; self.defaultOrigins = defaultOrigins; self.extendedTamperFlags = extendedTamperFlags
    }
}

public struct ApiError: Error, Sendable, CustomStringConvertible {
    public let status: Int
    public let code: String
    public let retryAfter: Int?
    public let details: JSON?
    public var description: String { "api:\(status):\(code)" }
}

enum Stop: Error { case state(AppState) }

enum SessionEnd: Sendable { case closed(Int), hbTimeout, bye(Int?), stop(AppState), switchBase }

/// Mahalliy port imzosi uchun sinxron surat (NWListener oqimidan chaqiriladi).
public final class LinkBox: @unchecked Sendable {
    let lock = NSLock()
    var deviceId: String?
    var online = false
    var supported = true
    var offset: Int64 = 0
    var origins: [String] = []
    var localEnabled = true
    var status = LocalStatus(state: "starting", dk: "DK-RUN-1")
    var latestVersion: String?
    var updatePageURL: String?
    var holdUntilMs: Int64 = 0
    var retryAtMs: Int64 = 0
    var voteBlockInfo: VoteBlockInfo?
    /// `hb_ack.proto_warn.v1_sunset` (ms): protokol v1 tugash sanasi; menyuda "ilovani yangilang" (MAC-JAVOBLAR-2 §2)
    var protoSunsetMs: Int64?
    /// PROTOCOL §2.5: kutilayotgan rozilik so'rovi (app_short/app_full) va foydalanuvchi qarori; menyu/oyna tili
    var consentInfo: ConsentInfo?
    /// S6 (MAC-JAVOBLAR-2): oxirgi sabab (DK kodi + xato kodi + mahalliy vaqt) menyudan nusxalash uchun; onlayn = nil. Identifikator/kalit YO'Q.
    var reasonInfo: (dk: String, reason: String, atMs: Int64)?
    var consentDecision: Bool?
    var uiLangCode = "uz"
    var appConfirmFlag = false
    var diagFlag = false
    var linkRejectCode = ""
    var linkRejectAtMs: Int64 = 0
    var linkRejectCount = 0
    var linkReqUntil: Int64 = 0
    var linkReqCount = 0
    /// 1.1.8 (W5 2-bosqich): so'rov bosqichi va server bergan hisob oxiri (BAYT massivi: o'chirishda nollanadi). Hech qayerga yozilmaydi/chop etilmaydi.
    var linkReqPhase: LinkAskPhase = .ask
    var linkReqHint: [UInt8] = []
    /// 1.1.11 b15: mahalliy portda oxirgi chaqiruvchi rad sababi (`caller_*`, LOCAL-PORT §3.1-6) — faqat diagnostika; PID/yo'l/imzo YO'Q.
    var callerRejectCode = ""
    var callerRejectAtMs: Int64 = 0
    var callerRejectCount = 0
    public init() {}
    public func noteCallerReject(_ code: String, nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) {
        guard LogFilter.isSafe(code), code.hasPrefix("caller_") else { return }
        lock.lock(); callerRejectCode = code; callerRejectAtMs = nowMs; callerRejectCount += 1; lock.unlock()
    }
    public func lastCallerReject() -> (code: String, atMs: Int64, count: Int)? {
        lock.lock(); defer { lock.unlock() }
        return callerRejectCode.isEmpty ? nil : (callerRejectCode, callerRejectAtMs, callerRejectCount)
    }
    /// 1.1.6: so'nggi rad etilgan obvote havolasi kodi (DK-LINK-1/2) `LinkReject.showMs` davomida; yo'q = nil. URL/qiymat saqlanmaydi.
    public func linkReject(nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) -> String? {
        lock.lock(); defer { lock.unlock() }
        return !linkRejectCode.isEmpty && nowMs - linkRejectAtMs < LinkReject.showMs ? linkRejectCode : nil
    }
    /// 1.1.7 (M4): menyuda tasdiq kutayotgan ulash so'rovi bormi (muddati o'tmagan). Faqat bayroq: havola/challenge/hisob YO'Q.
    public func linkRequestPending(nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return linkReqUntil > nowMs
    }
    /// 1.1.8: menyu surati (bosqich + hisob oxiri); so'rov yo'q yoki muddati o'tgan = nil. Qiymat chop etilganda yashiriladi.
    public func linkRequestView(nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) -> LinkRequestView? {
        lock.lock(); defer { lock.unlock() }
        guard linkReqUntil > nowMs else { return nil }
        return LinkRequestView(phase: linkReqPhase, hint: linkReqPhase == .ask && !linkReqHint.isEmpty ? String(decoding: linkReqHint, as: UTF8.self) : nil)
    }
    /// Har yangi so'rovda oshadi (testlar).
    public var linkRequestSeq: Int { lock.lock(); defer { lock.unlock() }; return linkReqCount }
    func setLinkRequest(until: Int64?, phase: LinkAskPhase = .ask) {
        lock.lock(); linkReqUntil = until ?? 0; if until != nil { linkReqCount += 1 }
        wipeHintLocked(); linkReqPhase = phase; lock.unlock()
    }
    /// 1.1.8: bosqichni (va hisob oxirini) yangilaydi; `until` ixtiyoriy (qisqartirish). So'rovni YARATMAYDI (sanagich oshmaydi).
    func updateLinkRequest(phase: LinkAskPhase, hint: String?, until: Int64? = nil) {
        lock.lock()
        wipeHintLocked()
        linkReqPhase = phase
        if let hint { linkReqHint = Array(hint.utf8) }
        if let until { linkReqUntil = until }
        lock.unlock()
    }
    func wipeHintLocked() {
        for i in linkReqHint.indices { linkReqHint[i] = 0 }
        linkReqHint.removeAll(keepingCapacity: false)
    }
    /// Har yangi rad etishda oshadi (testlar va takror ko'rsatish uchun).
    public var linkRejectSeq: Int { lock.lock(); defer { lock.unlock() }; return linkRejectCount }
    func noteLinkReject(_ code: String, nowMs: Int64) {
        lock.lock(); linkRejectCode = code; linkRejectAtMs = nowMs; linkRejectCount += 1; lock.unlock()
    }
    /// 1.1.0: diagnostika yuborish mumkin (config'da diag_pubkey + sealer tayyor); menyu bandi shunga qarab ko'rinadi
    public var diagAvailable: Bool { lock.lock(); defer { lock.unlock() }; return diagFlag }
    /// audit2 M3: server 4xx (429 Retry-After va h.k.) dan keyin qayta urinish bloklangan qolgan vaqt (ms); 0 = blok yo'q. Menyu ko'rsatadi.
    public func holdRemainingMs(nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) -> Int64 {
        lock.lock(); defer { lock.unlock() }
        return max(0, holdUntilMs - nowMs)
    }
    /// audit2 M11: panel `app_confirm` (hozircha faqat holat/diagnostika)
    public var appConfirm: Bool { lock.lock(); defer { lock.unlock() }; return appConfirmFlag }
    /// 1.1.2: server ovoz bloki (signal ro'yxati + mahalliy tugash vaqti); nil = blok yo'q. Menyu ko'rsatadi (signal nomisiz).
    public var voteBlock: VoteBlockInfo? { lock.lock(); defer { lock.unlock() }; return voteBlockInfo }
    public var protoSunset: Int64? { lock.lock(); defer { lock.unlock() }; return protoSunsetMs }
    /// Menyu "Sabab kodini nusxalash": (dk, sabab, mahalliy ms) yoki nil (onlayn)
    public var lastReason: (dk: String, reason: String, atMs: Int64)? { lock.lock(); defer { lock.unlock() }; return reasonInfo }
    /// Sabab o'zgarmasa vaqt saqlanadi (birinchi paydo bo'lgan vaqt)
    func setReason(dk: String, reason: String?, atMs: Int64) {
        lock.lock(); defer { lock.unlock() }
        guard let r = reason else { reasonInfo = nil; return }
        if reasonInfo?.dk == dk && reasonInfo?.reason == r { return }
        reasonInfo = (dk, r, atMs)
    }
    /// Ko'rsatilishi kerak bo'lgan rozilik (nil = yo'q)
    public var consentRequest: ConsentInfo? { lock.lock(); defer { lock.unlock() }; return consentInfo }
    func setConsentRequest(_ i: ConsentInfo?) { lock.lock(); consentInfo = i; consentDecision = nil; lock.unlock() }
    /// UI: foydalanuvchi qarori (faqat so'rov ochiq bo'lsa)
    public func answerConsent(_ accept: Bool) { lock.lock(); if consentInfo != nil { consentDecision = accept }; lock.unlock() }
    func takeConsentDecision() -> Bool? { lock.lock(); defer { consentDecision = nil; lock.unlock() }; return consentDecision }
    /// Menyu tili (rozilik matni shu tilda so'raladi)
    public var uiLang: String {
        get { lock.lock(); defer { lock.unlock() }; return uiLangCode }
        set { lock.lock(); uiLangCode = ConsentPolicy.langs.contains(newValue) ? newValue : "uz"; lock.unlock() }
    }
    /// true = qiymat o'zgardi
    func setProtoSunset(_ v: Int64?) -> Bool { lock.lock(); defer { lock.unlock() }; let c = protoSunsetMs != v; protoSunsetMs = v; return c }
    func setVoteBlock(_ v: VoteBlockInfo?) { lock.lock(); voteBlockInfo = v; lock.unlock() }
    func setHold(_ until: Int64) { lock.lock(); holdUntilMs = until; lock.unlock() }
    func setRetryAt(_ t: Int64) { lock.lock(); retryAtMs = t; lock.unlock() }
    /// 1.1.3 (M-C): keyingi (o'zi qiladigan) urinishgacha qolgan vaqt (ms); 0 = noma'lum/yo'q. Menyu "Keyingi urinish: HH:mm" uchun (sir yo'q).
    public func retryRemainingMs(nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) -> Int64 {
        lock.lock(); defer { lock.unlock() }
        return max(0, retryAtMs - nowMs)
    }
    /// P-09: imzolangan release_doc.latest (faqat x.y.z) — menyu versiya qatori uchun.
    public var latest: String? { lock.lock(); defer { lock.unlock() }; return latestVersion }
    /// P-09: rasmiy yuklash sahifasi (faqat base_url hosti); bosilsa brauzerda ochiladi.
    public var updatePage: String? { lock.lock(); defer { lock.unlock() }; return updatePageURL }
    public var currentOrigins: [String] { lock.lock(); defer { lock.unlock() }; return origins }
    public var enabled: Bool { lock.lock(); defer { lock.unlock() }; return localEnabled && supported }
    /// LOCAL-PORT §5 `status` (identifikatorsiz surat)
    public var currentStatus: LocalStatus { lock.lock(); defer { lock.unlock() }; return status }
    func setDevice(_ id: String?) { lock.lock(); deviceId = id; lock.unlock() }
}

public actor Engine {
    let cfg: EngineConfig
    let http: HTTPTransport
    let wsc: WSConnector
    let attester: AppAttester
    let deviceCheck: DeviceCheckTokens?
    let probe: PlatformProbe
    let store: StateStore
    let signer: DeviceSigner
    let localNow: @Sendable () -> Int64
    let log: @Sendable (String) -> Void
    let onState: @Sendable (AppState) -> Void
    /// holat yoki sabab kodi (dk, docs/14) o'zgarganda: menyu satri "Holat: ... (DK-...)"
    let onStatus: @Sendable (AppState, String) -> Void
    public nonisolated let linkBox = LinkBox()
    /// 1.1.0: bosqichlar (menyu qatorlari), himoya holati, xotiradagi xavfsiz jurnal, diagnostika shifrlovchisi
    public nonisolated let boot: BootTracker
    public nonisolated let guardian: SecurityGuard
    public nonisolated let secureLog: SecureLog?
    let sealer: DiagSealer
    var lastDiagAt: Int64 = 0
    /// 1.1.1: server 503/413/429 dan keyin shu vaqtgacha (localNow, ms) qayta urinilmaydi
    var diagHoldUntil: Int64 = 0

    var st: PersistedState
    /// 1.1.12: shu ishga tushishda o'rnatuvchi ochilgan (keyingi ishga tushishgacha `installed` hisoboti yuborilmaydi)
    var updPendingThisRun = false
    public private(set) var state: AppState = .starting
    var config: AppConfig?
    var keys: KeyRing
    var clock = ClockSync()
    var failures = 0                 // E-BASE-5: faqat transport xatolari (server javob bermagan)
    var wake = false
    var stopping = false
    var runTask: Task<Void, Never>?
    var runGen = 0
    /// qayta ulanish backoff urinishi: faqat `ready` olingan sessiyadan keyin 0 ga qaytadi (audit 2026-11-28: ready'gacha yopilgan
    /// ulanishlar har safar attempt=0 bilan ~0.5 s da qayta urinardi)
    var reconnectAttempt = 0
    /// P-17: shu vaqtgacha (localNow, ms) qayta urinish YO'Q (server 4xx rad etdi): tarmoq signali ham, "Qayta ulash" ham kutishni uzmaydi
    /// (audit2 M3: endi har qanday server 4xx uchun, nomi eski)
    var registrationHoldUntil: Int64 = 0
    var consecutivePinMismatch = 0
    var consecutiveBadSignature = 0
    var lastRevokedRecheckAt: Int64 = 0
    /// diagnostika (M8): oxirgi xato kodlari (kod + vaqt); identifikator/qiymat YO'Q
    var recentErrors: [(code: String, at: Int64)] = []
    var latestCheckedAt: Int64 = 0
    var peakReconnectAttempt = 0 // faqat test/diagnostika
    var reachedReady = false
    /// shu WS sessiyasida server yuborgan oxirgi `error {code}` (yopishdan oldin keladi: 4050, 4400 proto_unsupported farqi uchun)
    var lastServerError: String?
    /// oxirgi xato (server kodi yoki transport kodi) — faqat dk (docs/14) uchun
    public private(set) var lastError: String?
    var lastDK = ""

    // sessiya
    var ws: WSConnection?
    var challenge = ""
    var nNext = ""
    var hbSeq: Int64 = 0
    var hbS = 15
    var lastAck: Int64 = 0
    var lastConfigCheck: Int64 = 0
    var consentCheckRunning = false
    var configRefreshing = false
    var currentOffer: String?
    var pendingClaim: (linkId: String, challenge: String, until: Int64)?
    /// 1.1.7 (M4): menyuda tasdiq kutayotgan havola (URL emas, faqat l/c); bitta, yangisi eskisini almashtiradi
    var awaitingLink: (linkId: String, challenge: String, until: Int64)?
    var linkRequestGen = 0
    /// 1.1.8: so'rov bosqichi (`checking` = link_preview javobi kutilmoqda) va server bergan hisob oxiri (BAYT: o'chirishda nollanadi; hech qayerga yozilmaydi)
    var linkPhase: LinkAskPhase = .ask
    var acctHint: [UInt8] = []
    /// link_preview YUBORILGAN link_id'lar (MUST: bir link_id ga BITTA so'rov, qayta urinish yo'q). Maxfiy emas (qiymat serverdan kelgan emas, havoladan).
    var previewRequested: [String] = []
    var claimInFlight: (linkId: String, at: Int64, token: Int)?
    var nextBaseProbeAt: Int64 = 0
    var baseProbeInFlight = false
    var baseSwitchedInSession = false
    var lastClaimAt: Int64 = 0
    var linkRate: RateWindow
    var localPort: Int?
    var wire: JSON?
    var fp: Inventory.Fingerprint?
    var lastInventoryAt: Int64 = 0
    public private(set) var lastLinkResult: String?
    public private(set) var voteBlockedUntil: Int64?
    public private(set) var stats: [String: Int] = [:]
    // App Attest assertion: BITTA serial FIFO navbat (SPEC-QOSHIMCHA §4). Yaratish va yuborish ketma-ketligi bir xil:
    // navbat egasi assertion yaratadi, yuboradi va yetkazilgach (javob/ack) `releaseAssert` qiladi; keyingisi shundan keyin yaratiladi.
    // Ijara (lease) muddati tugasa (javob kelmasa) navbat o'zi keyingisiga o'tadi. Barcha yo'llar (WS, REST, sayt/link) bir xil navbatdan.
    // Egalik TOKEN bilan (audit 2026-11-28): bo'shatishni faqat ijara egasi qiladi; eskirgan token (ijara tugagan, boshqa egaga o'tgan)
    // e'tiborsiz. Avval `hb_ack`/sessiya oxiri/xato yo'llari tokensiz bo'shatardi va boshqa yo'lning (REST, intent) ijarasini tortib olardi:
    // keyingi assertion oldingisi yetkazilmasdan yaratilib, server `apple_assertion_replay` (4401) berishi mumkin edi.
    var assertHeld = false
    var assertGen = 0
    var assertWaiters: [(cont: CheckedContinuation<Int, Never>, holdMs: Int64)] = []
    var hbAssertToken: Int?      // hb assertion ijarasi: mos `hb_ack` kelganda bo'shatiladi
    var helloAssertToken: Int?   // hello assertion ijarasi: `ready` kelganda
    var signedHb: Int64 = 0
    var consecutive4401 = 0
    var assertKeyResets = 0
    var assertKeyFailStreak = 0

    public init(config: EngineConfig, http: HTTPTransport, ws: WSConnector, attester: AppAttester, deviceCheck: DeviceCheckTokens? = nil, probe: PlatformProbe, store: StateStore,
                signer: DeviceSigner, localNow: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
                log: @escaping @Sendable (String) -> Void = { _ in }, onState: @escaping @Sendable (AppState) -> Void = { _ in },
                onStatus: @escaping @Sendable (AppState, String) -> Void = { _, _ in },
                boot: BootTracker = BootTracker(), guardian: SecurityGuard = SecurityGuard(enforced: false), secureLog: SecureLog? = nil,
                sealer: DiagSealer = HybridDiagSealer()) {
        self.boot = boot; self.guardian = guardian; self.secureLog = secureLog; self.sealer = sealer
        cfg = config; self.http = http; wsc = ws; self.attester = attester; self.deviceCheck = deviceCheck; self.probe = probe; self.store = store; self.signer = signer
        self.localNow = localNow; self.log = log; self.onState = onState; self.onStatus = onStatus
        keys = KeyRing(pinned: config.srvKeys)
        linkRate = RateWindow(windowMs: 60_000, limit: config.linkPerMinute)
        st = store.load() ?? PersistedState(installId: SecureRandom.nonce16())
        if st.held == nil { st.held = config.bootstrap }
        // 1.1.7 (M5): saqlangan base/lastGood ham qayta tekshiriladi: prod'da http (masalan Dev yig'madan qolgan holat) yoki pinsiz https = bootstrap'ga qaytish.
        // "faqat https + pin" qoidasi diskdagi holatga ham tegishli (imzolangan config yo'li BaseURL.acceptPins orqali o'tadi).
        if let h = st.held, !Engine.baseUsable(h, prod: config.prod, allowHTTP: config.allowHTTP) { st.held = config.bootstrap }
        if let g = st.lastGood, !Engine.baseUsable(g, prod: config.prod, allowHTTP: config.allowHTTP) { st.lastGood = nil }
        // 1.1.7 (M3): Origin allowlist FAQAT imzolangan config `local_origins` dan (Windows `FromServer` kabi). Bootstrap `local_origins` (eskirgan lhr.life kabi)
        // endi ruxsat ro'yxati EMAS: config qabul qilinguncha bo'sh = hech bir Origin o'tmaydi.
        linkBox.origins = []
    }

    /// base_url shakli (`BaseURL.check`: prod'da faqat https) + https bo'lsa >= 1 yaroqli pin; http faqat dev (`allowHTTP`).
    static func baseUsable(_ t: BaseTarget, prod: Bool, allowHTTP: Bool) -> Bool {
        guard BaseURL.check(t.url, allowed: nil, prod: prod, allowHTTP: allowHTTP) == "ok" else { return false }
        return t.isHTTP || !BaseURL.validPins(t.pins).isEmpty
    }

    var now: Int64 { clock.now(local: localNow()) }
    var held: BaseTarget { st.held ?? cfg.bootstrap }

    func bump(_ k: String) { stats[k, default: 0] += 1 }

    /// Xavfsiz jurnal (xotira, MAC-zanjir): faqat kod/bosqich/vaqt; filtr sir naqshlarini "redacted" qiladi.
    func slog(_ code: String, _ stage: String = "") { secureLog?.append(code, stage: stage, tMs: localNow()) }

    /// audit2 M1: transportga beriladigan base: pin to'plami saqlangan UNION build UNION config `tls_pins` (bir xil host).
    func transportBase(_ b: BaseTarget) -> BaseTarget {
        BaseURL.effective(held: b, bootstrap: cfg.bootstrap, configPins: config?.tlsPins ?? [])
    }

    /// audit2 M3: qayta urinishni `until` gacha (localNow, ms) blokla: tarmoq signali, uyg'onish va "Qayta ulash" kutishni uzmaydi.
    func setHold(_ until: Int64) {
        registrationHoldUntil = until
        linkBox.setHold(until)
        if until > localNow(), let s = boot.snapshot(nowMs: localNow()).current {
            boot.wait(s, untilMs: until) // menyu: "HH:mm da qayta urinadi"
            slog("hold.set", "boot")
            publishStatus(force: true)
        }
    }

    func set(_ s: AppState) {
        guard s != state else { return }
        state = s
        linkBox.lock.lock()
        linkBox.online = (s == .online || s == .offerShown)
        linkBox.deviceId = st.deviceId
        linkBox.offset = clock.offsetMs
        switch s {
        case .unsupported: linkBox.supported = false
        case .online: linkBox.supported = true
        default: break
        }
        linkBox.lock.unlock()
        log("state \(s.code)")
        slog("state." + String(s.code.split(separator: ":").first ?? ""), "boot")
        onState(s)
        if s == .online { lastError = nil }
        publishStatus(force: true)
    }

    /// Oxirgi xato (dk uchun); holat o'zgarmasa ham sabab kodi menyuda yangilanadi.
    func noteError(_ code: String?) {
        lastError = code
        if let code { slog("err." + code, "net") }
        if let code { recentErrors.append((String(code.prefix(48)), localNow())); if recentErrors.count > 10 { recentErrors.removeFirst(recentErrors.count - 10) } }
        publishStatus(force: false)
    }

    /// `until` = server soati (ms). Mahalliy soatga o'tkaziladi (menyu HH:MM va qolgan vaqt uchun).
    func setVoteBlock(until: Int64?, signals: [String]) {
        voteBlockedUntil = until
        if let u = until {
            linkBox.setVoteBlock(VoteBlockInfo(signals: VoteBlockText.sanitize(signals), untilLocalMs: u - (now - localNow())))
        } else { linkBox.setVoteBlock(nil) }
    }

    func publishStatus(force: Bool) {
        let dk = ReasonCode.dk(state, lastError: lastError, voteBlocked: (voteBlockedUntil ?? 0) > now || guardian.degraded)
        linkBox.lock.lock()
        linkBox.status = LocalStatus(state: ReasonCode.localState(state), dk: dk)
        linkBox.lock.unlock()
        linkBox.setReason(dk: dk, reason: ReasonCopy.reason(state: state, dk: dk, lastError: lastError), atMs: localNow())
        if force || dk != lastDK { lastDK = dk; onStatus(state, dk) }
    }

    func save() { store.save(st) }

    // MARK: tashqi API

    public func start() {
        guard runTask == nil else { return }
        if st.revoked { set(.revoked); return }
        startRun()
    }

    func startRun() {
        runGen += 1
        let g = runGen
        runTask = Task { await self.run(); self.runDone(g) }
    }

    /// Sikl tugadi (unsupported/outdated/revoked/...): "Qayta ulash" yangi sikl boshlay olsin (avval tugagan Task nil bo'lmay qolardi).
    func runDone(_ g: Int) { if g == runGen { runTask = nil } }

    /// Menyu "Qayta ulash": joriy ulanishni yopadi, backoff'siz qayta urinadi (karantinda: bitta `hello` urinish).
    /// `manual = true` (menyu bosildi): "Revoked" holatida BITTA qayta tekshirishga ruxsat (audit2 M6; Windows `Reconnect()` Revoked -> Starting).
    /// Tizim signallari (uyqudan uyg'onish) `manual = false`: bekor qilingan qurilmani o'zi tiriltirmaydi.
    public func reconnect(manual: Bool = true) async {
        failures = 0
        reconnectAttempt = 0
        wake = true
        if let w = ws { await w.close(1000) }
        if st.revoked {
            // admin blokni olib tashlagan bo'lishi mumkin: server hukm qiladi. Hamon bekor bo'lsa sikl `revoked`ni qayta yozadi.
            // Har bosish config + hello (ro'yxat kvotasini yemaydi), baribir eng kam oraliq bilan.
            guard manual, runTask == nil, localNow() - lastRevokedRecheckAt >= cfg.revokedRecheckMinMs else { return }
            lastRevokedRecheckAt = localNow()
            st.revoked = false; save()
            bump("revoked_recheck")
            set(.starting)
            startRun()
            return
        }
        if runTask == nil || state == .quarantined || state == .disabled {
            if state == .quarantined { st.quarantined = false; save() }
            runTask?.cancel(); runTask = nil
            startRun()
        }
    }

    /// Tarmoq qaytdi / uyqudan uyg'ondi (ObMac SystemEvents): backoff kutishini to'xtatib darhol urinadi; ochiq ulanishga tegmaydi.
    public func nudge() {
        guard state != .online && state != .offerShown else { return }
        reconnectAttempt = 0
        wake = true
    }

    /// Menyu "Chiqish".
    public func shutdown() async {
        stopping = true
        wipeHint()
        if let w = ws {
            let bye: JSON = ["t": "bye", "reason": "client_exit"]
            if let t = try? bye.canonical() { try? await w.send(t) }
            await w.close(1000)
        }
        runTask?.cancel()
    }

    public func setLocalPort(_ p: Int?) { localPort = p }

    /// O'chirish (uninstall/reset): serverga `POST /revoke {scope: all_accounts, reason}` (imzolangan), keyin mahalliy holat tozalanadi.
    @discardableResult
    public func unregister(reason: String = "uninstall") async -> Bool {
        defer { store.wipe() }
        guard st.deviceId != nil else { return false }
        do {
            _ = try await call("POST", "/api/desktop/v1/revoke", body: ["scope": "all_accounts", "reason": .string(reason)], signed: true)
            return true
        } catch { return false }
    }

    /// obvote://link?l=&c=[&b=] (Safari va mahalliy port bloklangan brauzerlar; PROTOCOL §4.4, LOCAL-PORT §8.3).
    /// Brauzerga hech narsa qaytmaydi, oyna yo'q: da'vo WSS orqali serverga (`link_claim`). Kutishda faqat oxirgi URL saqlanadi.
    public func handleURL(_ url: String) async {
        switch URLScheme.parse(url, trusted: trustedBases()) {
        case .ignore(let reason): bump("url_ignored_" + reason); log("url ignored: \(reason)"); noteLinkRejected(reason)
        case .claim(let linkId, let challenge):
            guard config?.linkURLScheme == true else { bump("url_ignored_disabled"); noteLinkRejected("disabled"); return }
            // 1.1.7 (M4, egasi qarori: tray menyuda tasdiq, oyna/dialog YO'Q): havola kelganda link_claim DARHOL yuborilmaydi. Menyuda "Ulash so'rovi:
            // Tasdiqlash / Rad etish" paydo bo'ladi; `approveLink()` bosilgunча hech narsa serverga ketmaydi. Yangi havola eskisini ALMASHTIRADI (bitta so'rov).
            if awaitingLink != nil { bump("link_request_replaced") }
            wipeHint() // almashtirish: eski so'rovning hisob oxiri o'chadi
            awaitingLink = (linkId, challenge, localNow() + cfg.linkRequestTTLMs)
            linkRequestGen += 1
            let g = linkRequestGen
            // 1.1.8 (W5 2-bosqich): tasdiq tugmalari OLDIN link_preview javobi kutiladi ("tekshirilmoqda"). Bir link_id ga bitta so'rov: shu havola avval
            // so'ralgan bo'lsa (qayta ochildi) ko'rsatkichsiz davom etadi.
            let again = previewRequested.contains(linkId)
            linkPhase = again ? .ask : .checking
            linkBox.setLinkRequest(until: awaitingLink!.until, phase: linkPhase)
            bump("link_request"); slog("link.request", "link")
            publishStatus(force: true)
            Task { [ttl = cfg.linkRequestTTLMs] in
                try? await Task.sleep(nanoseconds: UInt64(ttl + 50) * 1_000_000)
                self.expireLinkRequest(gen: g)
            }
            if linkPhase == .checking {
                Task { [wait = cfg.linkPreviewWaitMs] in
                    try? await Task.sleep(nanoseconds: UInt64(max(0, wait)) * 1_000_000)
                    self.previewTimeout(gen: g)
                }
                await sendPreviewIfPossible()
            } else { bump("link_preview_skipped") }
        }
    }

    /// Hisob oxirini xotiradan o'chirish (bayt massivi nollanadi) — tasdiq/rad/muddat/almashtirish/yopilish.
    func wipeHint() {
        for i in acctHint.indices { acctHint[i] = 0 }
        acctHint.removeAll(keepingCapacity: false)
        linkBox.updateLinkRequest(phase: linkPhase, hint: nil)
    }

    /// W5 2-bosqich: tasdiqdan oldin BIR marta `link_preview` (imzosiz). Faqat autentifikatsiyalangan kanalda (ready'dan keyin); yo'q bo'lsa ulanish tiklanganda yuboriladi.
    func sendPreviewIfPossible() async {
        guard let a = awaitingLink, linkPhase == .checking, !previewRequested.contains(a.linkId),
              state == .online || state == .offerShown, let w = ws, config?.linkURLScheme == true else { return }
        previewRequested.append(a.linkId)
        if previewRequested.count > 16 { previewRequested.removeFirst(previewRequested.count - 16) }
        do {
            try await w.send(try PreviewAck.request(linkId: a.linkId).canonical())
            bump("link_preview"); slog("link.preview", "link")
        } catch { bump("link_preview_send_error") } // qayta urinilmaydi: 2 s dan keyin ko'rsatkichsiz
    }

    /// 2 s ichida javob kelmadi (eski server yoki yo'qolgan javob): ko'rsatkichsiz tasdiq (1-bosqich xulqi). Kechikkan javob endi e'tiborsiz.
    func previewTimeout(gen: Int) {
        guard gen == linkRequestGen, awaitingLink != nil, linkPhase == .checking else { return }
        linkPhase = .ask
        linkBox.updateLinkRequest(phase: .ask, hint: nil)
        bump("link_preview_timeout"); slog("link.preview_timeout", "link")
        publishStatus(force: true)
    }

    /// `link_preview_ack`: faqat hozirgi so'rov uchun, so'ralgan, `checking` bosqichida va link_id mos bo'lsa; aks holda e'tiborsiz (kechikkan/begona javob).
    func onPreviewAck(_ f: JSON) {
        guard let a = awaitingLink, linkPhase == .checking, previewRequested.contains(a.linkId), f["link_id"]?.string == a.linkId else {
            bump("link_preview_ack_ignored"); return
        }
        switch PreviewAck.parse(f) {
        case .hint(let h, let ex):
            if ex == 0 { closeLinkRequest(counter: "link_preview_ack_expired"); return }
            var until = a.until
            if let ex { until = min(until, localNow() + ex * 1000) } // tasdiq muddati = min(60, expires_in)
            awaitingLink = (a.linkId, a.challenge, until)
            acctHint = Array(h.utf8)
            linkPhase = .ask
            linkBox.updateLinkRequest(phase: .ask, hint: h, until: until)
            bump("link_preview_hint"); slog("link.preview_hint", "link")
            let g = linkRequestGen
            if ex != nil {
                Task { // qisqartirilgan muddat: hisob oxiri aynan shu paytda o'chadi
                    try? await Task.sleep(nanoseconds: UInt64(max(0, until - self.localNow()) + 50) * 1_000_000)
                    self.expireLinkRequest(gen: g)
                }
            }
        case .closed:
            closeLinkRequest(counter: "link_preview_closed")
        case .noHint:
            linkPhase = .ask; linkBox.updateLinkRequest(phase: .ask, hint: nil)
            bump("link_preview_nohint")
        case .malformed:
            linkPhase = .ask; linkBox.updateLinkRequest(phase: .ask, hint: nil)
            bump("link_preview_malformed")
        }
        publishStatus(force: true)
    }

    /// link_gone/used/expired (yoki expires_in = 0): so'rov yopiladi, tasdiq yo'q, menyuda DK-LINK-2 (Windows `ReasonCodes.LinkBad`).
    func closeLinkRequest(counter: String) {
        wipeHint()
        awaitingLink = nil
        linkRequestGen += 1
        linkBox.setLinkRequest(until: nil)
        bump(counter); slog("link.preview_closed", "link")
        noteLinkRejected("expired")
    }

    /// So'rov muddati o'tsa (`cfg.linkRequestTTLMs`) yo'qoladi, hech narsa yuborilmaydi.

    func expireLinkRequest(gen: Int) {
        guard gen == linkRequestGen, awaitingLink != nil else { return }
        wipeHint()
        awaitingLink = nil
        linkBox.setLinkRequest(until: nil)
        bump("link_request_expired"); slog("link.request_expired", "link")
        publishStatus(force: true)
    }

    /// Menyu: "Tasdiqlash". Faqat shundan keyin `link_claim` (mavjud oqim: App Attest assertion + DSK imzosi) yuboriladi. Muddati o'tgan bo'lsa hech narsa.
    public func approveLink() async {
        guard let a = awaitingLink, linkPhase == .ask else { return } // "tekshirilmoqda" paytida tasdiq yo'q
        wipeHint()
        awaitingLink = nil
        linkRequestGen += 1
        linkBox.setLinkRequest(until: nil)
        if a.until < localNow() { bump("link_request_expired"); publishStatus(force: true); return }
        bump("link_request_approved"); slog("link.approved", "link")
        publishStatus(force: true)
        pendingClaim = (a.linkId, a.challenge, a.until)
        await flushClaim()
    }

    /// Menyu: "Rad etish": so'rov o'chadi, hech narsa yuborilmaydi (server havolani o'zi muddati bilan tugatadi).
    public func rejectLink() {
        guard awaitingLink != nil else { return }
        wipeHint()
        awaitingLink = nil
        linkRequestGen += 1
        linkBox.setLinkRequest(until: nil)
        bump("link_request_rejected"); slog("link.rejected", "link")
        publishStatus(force: true)
    }

    /// 1.1.6 (PROTOCOL "obvote b tegi"): ishonchli manzillar to'plami (hammasi bir server) = halqa (bootstrap, alt_bases, lastGood) + joriy (held)
    /// + imzolangan config `base.url` / `base.next.url` (kutayotgan ko'chish). Windows `TrustedBases` analogi.
    func trustedBases() -> [String] {
        var l = baseCandidates().map(\.url)
        l.append(held.url)
        if let b = config?.base?.object {
            if let u = b["url"]?.string { l.append(u) }
            if let u = b["next"]?.object?["url"]?.string { l.append(u) }
        }
        return l
    }

    /// Havola rad etildi: jim qolmaslik uchun menyuda DK-LINK-1/2 (faqat kod; URL/qiymat yo'q).
    func noteLinkRejected(_ reason: String) {
        let code = LinkReject.code(reason: reason)
        linkBox.noteLinkReject(code, nowMs: localNow())
        slog("link." + code, "link")
        publishStatus(force: true)
    }

    /// Bir vaqtda bitta da'vo (ack yoki 10 s), 3 s da ko'pi bilan bitta.
    func flushClaim() async {
        guard let p = pendingClaim else { return }
        let t = localNow()
        if p.until < t { pendingClaim = nil; bump("claim_expired"); noteLinkRejected("expired"); return }
        guard state == .online || state == .offerShown, let w = ws, config?.linkURLScheme == true else { return }
        if let f = claimInFlight, t - f.at < 10_000 { return }
        if t - lastClaimAt < 3_000 {
            let wait = 3_000 - (t - lastClaimAt)
            Task { try? await Task.sleep(nanoseconds: UInt64(wait) * 1_000_000); await self.flushClaim() }
            return
        }
        guard let reg = st.regNumber else { return }
        pendingClaim = nil
        var token: Int?
        do {
            let ts = now
            let doc = Frames.linkClaimDoc(linkId: p.linkId, challenge: p.challenge, reg: reg, ts: ts)
            let (att, tk) = try await appAttestBlock(label: Labels.linkClaim, doc: doc)
            token = tk
            let f = try Frames.linkClaim(linkId: p.linkId, challenge: p.challenge, reg: reg, ts: ts, signer: signer, appAttest: att)
            claimInFlight = (p.linkId, localNow(), tk); lastClaimAt = localNow()
            try await w.send(try f.canonical())
            bump("link_claim")
        } catch {
            if let token { releaseAssert(token) }
            claimInFlight = nil
            log("link_claim failed: \(error)"); bump("link_claim_error")
        }
    }

    /// macOS: imzolangan xabar uchun App Attest assertion (clientDataHash = SHA-256(M(label, doc))) + navbat tokeni.
    func appAttestBlock(label: String, doc: JSON) async throws -> (JSON, Int) {
        guard let keyStd = st.keyId, let kid = B64U.fromStandard(keyStd) else { throw AttestError.invalidKey }
        let token = await acquireAssert(holdMs: 5000) // link_claim_ack kelganda bo'shatiladi
        do {
            let a = try await attester.generateAssertion(keyStd, clientDataHash: try AppleBinding.messageHash(label: label, doc: doc))
            bump("assertion")
            return (AppleBinding.appAttestBlock(keyIdB64U: kid, assertion: a), token)
        } catch { releaseAssert(token); throw error }
    }

    /// Mahalliy port (LOCAL-PORT §5): challenge'ni DSK (Secure Enclave) bilan imzolaydi + App Attest assertion (APPLE.md §7). Oyna yo'q.
    public func localLink(_ challenge: String) async -> LinkOutcome {
        if case .unsupported(let reason) = state, ["intel", "app_attest", "secure_enclave"].contains(reason) {
            return .noAttestation
        }
        guard state == .online || state == .offerShown, let id = st.deviceId else { return .notReady }
        // ichki cheklov (avval e'lon qilingan, lekin ishlatilmagan edi): daqiqada `linkPerMinute` ta imzo + assertion
        guard linkRate.allow(now: localNow()) else { bump("local_link_rate"); return .rateLimited }
        let ts = now
        let doc = Frames.linkDoc(deviceId: id, challenge: challenge, ts: ts)
        do {
            // sayt imzoni darhol serverga yuboradi: assertion counter'i keyingi hb'dan oldin yetib borishi uchun 3 s ushlab turiladi
            // (ijara o'zi tugaydi; xatoda `assertion` tokenni o'zi bo'shatadi)
            let (a, _) = try await assertion(label: Labels.link, doc: doc, holdMs: 3000)
            let f = try Frames.linkResult(deviceId: id, challenge: challenge, ts: ts, signer: signer, assertion: a)
            bump("local_link")
            return .result(deviceId: id, ts: ts, sig: f["sig"]!.string!, assertion: a)
        } catch { return .notReady }
    }

    /// Serial FIFO navbatga qo'shiladi; navbat egasi bo'lgach `holdMs` gacha ijara oladi va TOKEN qaytaradi
    /// (javob/ack kelganda `releaseAssert(token)`).
    func acquireAssert(holdMs: Int64) async -> Int {
        if !assertHeld { return grantAssert(holdMs: holdMs) }
        // token `releaseAssert` tomonidan berilib continuation orqali keladi (resume va ishga tushish orasida navbat o'zgarishi mumkin)
        return await withCheckedContinuation { (c: CheckedContinuation<Int, Never>) in assertWaiters.append((c, holdMs)) }
    }

    func grantAssert(holdMs: Int64) -> Int {
        assertHeld = true
        assertGen += 1
        let gen = assertGen
        // ijara muddati: bitta uyqu (avval har 25 ms so'rov), tugasa shu token bilan bo'shatiladi (egasi o'zgargan bo'lsa e'tiborsiz)
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(max(1, holdMs)) * 1_000_000)
            await self?.releaseAssert(gen)
        }
        return gen
    }

    /// Faqat joriy ijara egasi (token = assertGen) bo'shatadi; eskirgan token e'tiborsiz.
    func releaseAssert(_ token: Int) {
        guard assertHeld, token == assertGen else { return }
        if assertWaiters.isEmpty { assertHeld = false; assertGen += 1; return }
        let w = assertWaiters.removeFirst()
        let g = grantAssert(holdMs: w.holdMs)
        w.cont.resume(returning: g)
    }

    /// App Attest assertion (b64u CBOR): clientDataHash = SHA-256(M(label, doc)) — DSK imzolagan baytlar bilan bir xil. Xatoda token
    /// shu yerda bo'shatiladi; muvaffaqiyatda token chaqiruvchida (yetkazilgach bo'shatadi yoki ijara tugaydi).
    func assertion(label: String, doc: JSON, holdMs: Int64) async throws -> (String, Int) {
        guard let keyStd = st.keyId else { throw AttestError.invalidKey }
        let token = await acquireAssert(holdMs: holdMs)
        do {
            let a = try await attester.generateAssertion(keyStd, clientDataHash: try AppleBinding.messageHash(label: label, doc: doc))
            bump("assertion")
            return (B64U.encode(a), token)
        } catch { releaseAssert(token); throw error }
    }

    /// APPLE.md §7: "har `assert_every`-chi imzolangan hb". Server (WsSession) hozir `seq % assert_every == 0` bilan talab qiladi, spec matni
    /// imzolangan hb'lar sonini aytadi: ikkalasini qondirish uchun BIRLASHMA (ortiqcha assertion zararsiz: server bor bo'lsa tekshiradi).
    /// `assert_every = 1` (standart) da har imzolangan hb.
    public static func hbNeedsAssertion(seq: Int64, signedCount: Int64, every: Int) -> Bool {
        let e = Int64(max(1, every))
        return seq % e == 0 || signedCount % e == 0
    }

    // MARK: asosiy sikl

    func run() async {
        boot.start(.check, nowMs: localNow())
        let p = probe.posture()
        let pre = Preflight.evaluate(p, attestSupported: attester.isSupported)
        if !pre.ok {
            // Apple Silicon/macOS/Secure Enclave/App Attest yo'q: aniq sabab + DK kod, serverga hech narsa yuborilmaydi, abadiy kutish yo'q
            boot.fail(.check, dk: pre.dk)
            slog("preflight." + pre.reason, "check")
            set(.unsupported(pre.reason))
            return
        }
        boot.complete(.check)
        _ = currentTamper() // ishga tushishda o'z-yaxlitlik/anti-debug bahosi (degrade bo'lsa signal hb'da ketadi)
        if st.quarantined { set(.quarantined); return }
        while !Task.isCancelled && !stopping {
            do {
                if st.deviceId == nil { try await register() } else { boot.complete(.register) }
                let end = try await session()
                // backoff `ready` da nolga qaytadi (wsSession); ready'gacha yopilish = ketma-ket muvaffaqiyatsizlik
                if !reachedReady { reconnectAttempt += 1; peakReconnectAttempt = max(peakReconnectAttempt, reconnectAttempt); bump("pre_ready_close") }
                switch end {
                case .stop(let s): throw Stop.state(s)
                case .switchBase: continue
                case .hbTimeout: set(.offline); noteError("hb_timeout"); try await pause(Backoff.delayMs(attempt: reconnectAttempt))
                case .bye(let ra): set(.offline); try await pause(ra.map { RetryAfter.delayMs(seconds: $0) } ?? 5000)
                case .closed(let code):
                    set(.offline)
                    let srvErr = lastServerError
                    if code == 4400, srvErr == "proto_unsupported" { throw Stop.state(.outdated("proto")) } // server v1 ni o'chirgan (min_version 2)
                    noteError(srvErr ?? (code == 4401 ? "auth_4401" : nil))
                    switch ClosePolicy.action(code: code) {
                    case .reconnect(let ms): try await pause(ms ?? Backoff.delayMs(attempt: reconnectAttempt))
                    case .reconnectOnceAfter(let ms): try await pause(ms)
                    case .resyncTime:
                        // 4401 (imzo/nonce/assertion): GET /time va qayta ulanish; ketma-ket 3 marta = qayta ro'yxat (yangi App Attest kaliti)
                        // 1.1.11 (egasi qarori 2026-12-14): `apple_assertion_invalid` da yangi kalit YO'Q. Server tekshiruvi/kalit mosligi xatosini yangi kalit tuzatmaydi,
                        // faqat kunlik ro'yxat limitini (desktop.rate.register_ek_day) tugatadi. Saqlangan kalit bilan uzoq kutish; "Qayta ulash" bitta WS urinishi.
                        if srvErr == "apple_assertion_invalid" {
                            bump("assertion_invalid_hold"); slog("ws.assertion_invalid", "session")
                            try await pause(cfg.assertionInvalidHoldMs)
                        } else {
                        consecutive4401 += 1
                        if consecutive4401 >= 3 { consecutive4401 = 0; st.deviceId = nil; st.keyId = nil; save(); bump("reregister_4401") }
                        else { try? await syncTime(); try await pause(Backoff.delayMs(attempt: max(consecutive4401, reconnectAttempt))) }
                        }
                    case .reregister: st.deviceId = nil; st.keyId = nil; save() // 4404: attestatsiyalangan kalitni qayta attest qilib bo'lmaydi
                    case .stop(let s): throw Stop.state(s)
                    case .pollConfig:
                        // §5.5 4050: kill-switch (`error desktop_disabled`) = 5 daqiqada config; admin sessiyani uzgan = backoff >= 30 s
                        if srvErr == "desktop_disabled" { set(.disabled); try await pollConfigUntilEnabled() }
                        else { try await pause(max(30_000, Backoff.delayMs(attempt: reconnectAttempt))) }
                    }
                }
            } catch is CancellationError {
                return
            } catch {
                if stopping || Task.isCancelled { return }
                // doimiy holat: Stop yoki istalgan so'rovdan kelgan doimiy server kodi (masalan proto_unsupported, device_revoked)
                var stop: AppState?
                if case Stop.state(let s) = error { stop = s } else if let api = error as? ApiError { stop = mapPermanent(api) }
                if let s = stop {
                    if case .unsupported = s, let stage = boot.snapshot(nowMs: localNow()).current {
                        boot.fail(stage, dk: ReasonCode.dk(s))
                    }
                    set(s)
                    switch s {
                    case .revoked: st.revoked = true; save(); return
                    case .quarantined: st.quarantined = true; save(); return
                    case .disabled: try? await pollConfigUntilEnabled(); continue
                    case .registering, .offline, .starting: continue
                    default: return // unsupported, outdated
                    }
                }
                // 1.1.11: saqlangan App Attest kaliti ishlamaydi (muhit o'zgargan: Dev -> Developer ID, qayta o'rnatish, tiklash): assertion yaratilmaydi,
                // WS hello yuborilmasdan yopiladi va 4401 yo'li hech qachon ishlamaydi. Yangi kalit bilan qayta ro'yxat (yangi attestatsiya).
                // `invalidKey` darhol; boshqa DCError (`dc_*`, masalan unknownSystemFailure) ketma-ket `assertionKeyFailStreak` marta. Apple xizmati vaqtincha
                // (`serverUnavailable`) hech qachon. Chegara: bir jarayonda `assertionKeyResetMax` marta (har ro'yxat server kvotasini yeydi).
                if let ae = error as? AttestError {
                    var unusable = false
                    switch ae {
                    case .invalidKey: noteError("attest_invalid_key"); unusable = true
                    case .other(let c) where c.hasPrefix("dc_"):
                        noteError("attest_" + c); assertKeyFailStreak += 1; unusable = assertKeyFailStreak >= cfg.assertionKeyFailStreak
                    case .serverUnavailable: noteError("attest_unavailable")
                    default: noteError("attest_other")
                    }
                    if unusable, st.deviceId != nil, st.keyId != nil, assertKeyResets < cfg.assertionKeyResetMax {
                        assertKeyResets += 1; assertKeyFailStreak = 0
                        st.deviceId = nil; st.keyId = nil; save()
                        bump("reregister_assert_key"); slog("assert.key_invalid", "session")
                        set(.registering)
                        continue
                    }
                }
                reconnectAttempt += 1
                bump("failure")
                log("loop error: \(error)")
                var ra: Int?
                if let api = error as? ApiError {
                    ra = api.retryAfter
                    noteError(api.code)
                } else if !(error is AttestError) {
                    // E-BASE-5: faqat ulanish xatolari (TLS/pin/tarmoq/taym-aut); server javob bergan xato (ApiError) hisoblanmaydi.
                    // WS upgrade'ga 5xx (`ws_unavailable`) ham server javobi: manzil almashtirish hisobiga qo'shilmaydi (P-19).
                    let code = (error as? TransportError)?.code ?? "network"
                    // cf_edge (520..530) transport xatosi hisoblanadi (§2.4 band 6); ws_unavailable va javob bergan kodsiz 4xx (ws_blocked) — yo'q
                    if code != "ws_unavailable", (error as? TransportError)?.answered != true { failures += 1 }
                    noteError(code)
                    consecutivePinMismatch = code == "pin_mismatch" ? consecutivePinMismatch + 1 : 0
                }
                if error is ApiError { consecutivePinMismatch = 0 } // TLS o'tdi: server javob berdi
                set(st.deviceId == nil ? .registering : .offline)
                // audit2 M1: ketma-ket pin_mismatch — saqlangan base/pinlar (update_pins, ko'chish) yaroqsiz: bootstrap'ga qaytish (URL bir xil bo'lsa ham)
                // 1.1.3: qulf (bootstrapLockSeq) faqat bootstrap HAQIQATAN javob bergach qo'llanadi (`noteAnswered`); bu yerda faqat "kutilmoqda".
                if consecutivePinMismatch >= cfg.pinMismatchResetAfter, held != cfg.bootstrap, !cfg.bootstrapAltBases.contains(where: { $0.url == held.url }) {
                    st.held = cfg.bootstrap; st.pendingLockSeq = config?.seq ?? 0; failures = 0; consecutivePinMismatch = 0; save()
                    bump("pin_reset_bootstrap")
                }
                // PROTOCOL §2.4 band 6: joriy manzilga ketma-ket 2 transport xatosi = halqadagi KEYINGI manzil (bootstrap, alt_bases..., oxirgi ishlagan;
                // oxirgidan keyin yana bootstrap), backoff qayta boshlanadi. Config seq qulfi (pendingLockSeq/bootstrapLockSeq) faqat config'ning ESKI
                // base'iga qaytmaslik uchun: halqani to'xtatmaydi (qulf bootstrap haqiqatan javob bergach qo'llanadi, `noteAnswered`).
                if failures >= BaseRotation.rotateAfter, let nx = BaseRotation.next(after: held, in: baseCandidates()), nx.url != held.url {
                    if nx.url == cfg.bootstrap.url { st.pendingLockSeq = config?.seq ?? 0; bump("fallback_bootstrap") } else { bump("base_rotate") }
                    st.held = nx; failures = 0; reconnectAttempt = 0; save()
                }
                // client-rules.json (V27): backoff (to'liq jitter) + Retry-After [<= 1 soat] + jitter; ro'yxat 4xx = 5 daqiqa pol, `registration_paused` = 15 daq..6 soat
                let backoff = Backoff.delayMs(attempt: reconnectAttempt, capMs: cfg.backoffCapMs, baseMs: cfg.backoffBaseMs)
                let u = Double.random(in: 0..<1)
                var delay = ClientRules.retryAfterWait(backoffMs: backoff, retryAfterS: ra, u: u)
                var pausedHold = false
                if st.deviceId == nil, let api = error as? ApiError {
                    if api.code == "registration_paused" {
                        delay = ClientRules.registrationPausedMs(retryAfterS: api.retryAfter); pausedHold = true
                    } else {
                        // P-17: server HAR register urinishini sanaydi; 4xx rad = kamida cfg.registrationRefusalMinMs (5 daqiqa) + jitter
                        let w = ClientRules.registrationWait(status: api.status, retryAfterS: api.retryAfter, backoffMs: backoff, u: u, floorMs: cfg.registrationRefusalMinMs)
                        if w.floored { bump("registration_refusal_floor") }
                        delay = w.waitMs
                    }
                }
                if let api = error as? ApiError {
                    // audit2 M9: bad_signature tasdiqlari orasida eng kam kutish
                    if api.code == "bad_signature" { delay = max(delay, cfg.badSignatureMinGapMs) }
                    // audit2 M3: HAR server 4xx (429 Retry-After, ro'yxat rad, WS upgrade 4xx): kutish tugaguncha na uyg'onish, na tarmoq signali,
                    // na "Qayta ulash" yangi urinish qilmaydi (har urinish server kvotasini yeydi: TPM/SE 5/kun, IP 10/soat)
                    if (400..<500).contains(api.status) || pausedHold { setHold(localNow() + delay); bump("hold_4xx") }
                }
                if !(error is ApiError) { linkBox.setRetryAt(localNow() + delay); publishStatus(force: true) } // M-C: menyuda "Keyingi urinish: HH:mm"
                try? await pause(delay)
            }
        }
    }

    /// Manzillar halqasi (bootstrap, alt_bases, oxirgi ishlagan base).
    func baseCandidates() -> [BaseTarget] {
        BaseRotation.candidates(bootstrap: cfg.bootstrap, alt: cfg.bootstrapAltBases, lastGood: st.lastGood, prod: cfg.prod, allowHTTP: cfg.allowHTTP)
    }

    /// 1.1.3: joriy base HAQIQATAN javob berdi (imzosi tekshirilgan config yoki WS ready). Oxirgi ishlagan base yangilanadi;
    /// bootstrap javob bergan bo'lsa kutilayotgan E-BASE-5 qulfi qo'llanadi (javobsiz qulf = o'lik qulf edi).
    func noteAnswered() {
        var changed = false
        if st.lastGood != held { st.lastGood = held; changed = true }
        if held.url == cfg.bootstrap.url, let p = st.pendingLockSeq {
            st.bootstrapLockSeq = max(st.bootstrapLockSeq, p); st.pendingLockSeq = nil; changed = true
        }
        if changed { save() }
    }

    /// Uxlash (wake bayrog'i bilan erta uyg'onadi). `wake` boshida tozalanmaydi: kutishdan oldin kelgan "Qayta ulash"/tarmoq signali
    /// yo'qolmasin (avval poyga bor edi), kutish tugagach iste'mol qilinadi.
    func pause(_ ms: Int64) async throws {
        let until = localNow() + ms
        while localNow() < until && !(wake && localNow() >= registrationHoldUntil) {
            try Task.checkCancellation()
            if boot.expire(nowMs: localNow()) != nil { bump("boot_timeout"); slog("boot.timeout", "boot"); publishStatus(force: true) }
            try await Task.sleep(nanoseconds: UInt64(min(cfg.pauseSliceMs, max(1, until - localNow()))) * 1_000_000)
        }
        wake = false
        if localNow() >= registrationHoldUntil { setHold(0) }
    }

    func pollConfigUntilEnabled() async throws {
        while !Task.isCancelled {
            try await pause(300_000)
            if let doc = try? await call("GET", "/api/desktop/v1/config", body: nil, signed: true), let c = try? applyConfig(doc), !c.killSwitch {
                set(.offline); return
            }
        }
    }

    // MARK: HTTP

    func call(_ method: String, _ path: String, body: JSON?, signed: Bool, base: BaseTarget? = nil, retrySkew: Bool = true, bare2xx: Bool = false) async throws -> JSON {
        let data = try body.map { try OBCJ1.bytes($0) } ?? Data()
        var h = ["X-DK-Proto": "1", "X-DK-App": cfg.app.header, "Accept": "application/json"]
        if body != nil { h["Content-Type"] = "application/json; charset=utf-8" }
        var token: Int?
        if signed {
            guard let id = st.deviceId else { throw ApiError(status: 0, code: "device_unknown", retryAfter: nil, details: nil) }
            let ts = now, nonce = SecureRandom.nonce16()
            for (k, v) in try SignedRequest.headers(deviceId: id, method: method, pathWithQuery: path, ts: ts, nonce: nonce, body: data, signer: signer) { h[k] = v }
            // APPLE.md §7: X-DK-Assert (intent'da assertion hujjat ichida, sarlavhada emas: counter tartibi)
            if !path.hasPrefix("/api/desktop/v1/vote/intent/"), let keyStd = st.keyId {
                let tk = await acquireAssert(holdMs: 15_000)
                token = tk
                do {
                    let cdh = try SignedRequest.clientDataHash(deviceId: id, method: method, pathWithQuery: path, ts: ts, nonce: nonce, body: data)
                    h["X-DK-Assert"] = B64U.encode(try await attester.generateAssertion(keyStd, clientDataHash: cdh))
                    bump("assertion")
                } catch { releaseAssert(tk); throw error }
            }
        }
        let t0 = localNow()
        let r: HTTPResponse
        do { r = try await http.send(HTTPRequest(method: method, path: path, headers: h, body: data), base: transportBase(base ?? held)) } catch {
            if let token { releaseAssert(token) }
            throw error
        }
        if let token { releaseAssert(token) }
        let t1 = localNow()
        if base == nil, let s = r.headers["x-dk-server-time"], let srv = Int64(s) { clock.update(serverTime: srv, tSend: t0, tRecv: t1) }
        // PROTOCOL §2.4 band 6: Cloudflare 520..530 (origin/tunnel yo'q) bizning server javobi emas = transport xatosi
        if r.status > 0, BaseRotation.isTransportFailure(status: r.status) { throw TransportError("cf_edge") }
        if BaseRotation.isEdgeUnavailable(status: r.status, headers: r.headers, body: r.body) { throw TransportError("edge_unavailable") } // S9
        let j = try? OBCJ1.parse(r.body)
        if (200...299).contains(r.status), let d = j?["data"] { return d }
        // 1.1.1: /diag serveri 202 ni `data` o'ramisiz qaytaradi: {"stored":true} (DesktopApiController::diag -> api->json)
        if bare2xx, r.status == 202, let j, j["error"] == nil { return j }
        let e = j?["error"]
        let err = ApiError(status: r.status, code: e?["code"]?.string ?? r.headers["x-dk-error"].flatMap { ServerReject.sanitizeCode($0) } ?? "internal_error",
                           retryAfter: (e?["retry_after"]?.int).map { Int($0) } ?? ServerReject.retryAfter(r.headers["retry-after"]), details: e?["details"])
        if err.code == "clock_skew" && retrySkew {
            if let s = err.details?["server_time"]?.int { clock.setOffset(s - localNow()) } else { try await syncTime() }
            return try await call(method, path, body: body, signed: signed, base: base, retrySkew: false, bare2xx: bare2xx)
        }
        throw err
    }

    func syncTime() async throws {
        let t0 = localNow()
        let d = try await call("GET", "/api/desktop/v1/time", body: nil, signed: false)
        if let s = d["server_time"]?.int { clock.update(serverTime: s, tSend: t0, tRecv: localNow()) }
    }

    func versionPath() -> String {
        "/api/desktop/v1/version?platform=\(cfg.app.platform)&arch=\(cfg.app.arch)&channel=\(cfg.app.channel)&v=\(cfg.app.version)"
    }

    /// P-09: tekshirilgan release_doc dan `latest` (x.y.z) va rasmiy yuklash sahifasi. Menyu qatori yangilanadi.
    func noteRelease(_ doc: JSON) {
        let latest = VersionText.sanitizeLatest(doc["latest"]?.string)
        let page = UpdatePage.resolve(downloadPage: doc["download_page"]?.string, heldBase: held.url, bootstrapBase: cfg.bootstrap.url)
        linkBox.lock.lock()
        let changed = linkBox.latestVersion != latest || linkBox.updatePageURL != page
        linkBox.latestVersion = latest
        linkBox.updatePageURL = page
        linkBox.lock.unlock()
        latestCheckedAt = localNow()
        if changed { publishStatus(force: true) }
    }

    /// P-09: ro'yxatdan o'tgan qurilmada `latest` ni kamida soatda bir marta yangilash (GET /version, imzolangan). Xato e'tiborsiz.
    func refreshLatest() async {
        guard localNow() - latestCheckedAt > 3_600_000 else { return }
        latestCheckedAt = localNow()
        guard let doc = try? await call("GET", versionPath(), body: nil, signed: false) else { return }
        let rel = KeyRing(pinned: cfg.relKeys)
        if (try? ReleaseRules.evaluate(doc, platform: cfg.app.platform, arch: cfg.app.arch, version: cfg.app.version, keys: rel, now: now, channel: cfg.app.channel)) != nil { noteRelease(doc) }
    }

    /// 1.1.11: foydalanuvchi "Yangilanishni tekshirish" ni bosdi: GET /version, dk-rel imzosi tekshiriladi, yangi versiya va xavfsiz paket
    /// taklifi (UpdatePackage.offer: https, FAQAT bootstrap hosti, .pkg, sha256, hajm). nil = yangilanish yo'q yoki taklif yaroqsiz.
    /// Xato (tarmoq, imzo) = throw (menyu "tekshirib bo'lmadi" ko'rsatadi). Holatni (outdated va h.k.) O'ZGARTIRMAYDI.
    public func updateOffer() async throws -> UpdateOffer? {
        let doc = try await call("GET", versionPath(), body: nil, signed: false)
        let rel = KeyRing(pinned: cfg.relKeys)
        _ = try ReleaseRules.evaluate(doc, platform: cfg.app.platform, arch: cfg.app.arch, version: cfg.app.version, keys: rel, now: now, channel: cfg.app.channel)
        noteRelease(doc)
        let host = URL(string: cfg.bootstrap.url)?.host?.lowercased()
        return UpdatePackage.offer(from: doc, currentVersion: cfg.app.version, allowedHosts: host.map { [$0] } ?? [])
    }

    /// GET /version: release_doc (dk-rel) bo'yicha o'z versiyasi.
    func checkVersion() async throws {
        let doc: JSON
        do { doc = try await call("GET", versionPath(), body: nil, signed: false) } catch let e as ApiError where e.code == "os_unsupported" {
            throw Stop.state(.unsupported("os_unsupported"))
        }
        let rel = KeyRing(pinned: cfg.relKeys)
        let verdict = try ReleaseRules.evaluate(doc, platform: cfg.app.platform, arch: cfg.app.arch, version: cfg.app.version, keys: rel, now: now, channel: cfg.app.channel)
        noteRelease(doc) // imzo tekshirildi (evaluate): latest + yuklash sahifasi menyu uchun
        switch verdict {
        case .outdated(let v): throw Stop.state(.outdated(v))
        case .blocked(let v): throw Stop.state(.outdated(v))
        case .ok, .updateAvailable: break
        }
    }

    // MARK: inventar

    func refreshInventory() throws {
        let raw = probe.inventoryRaw(sections: config?.inventory ?? [:], nowMs: now)
        var w = try Inventory.toWire(raw)
        if cfg.storeChannel { w = AppleStore.stripIdentifiers(w) } // APPLE.md §4.7: Store'da hech bir *_h maydon yuborilmaydi; fp shu inventardan
        wire = w
        fp = try Inventory.fingerprint(w)
        lastInventoryAt = localNow()
    }

    /// Probe hisoboti + himoya baholash (integrity/anti-debug). Yangi degrade: jurnal + holat kodi (DK-VOTE-1) yangilanadi, crash YO'Q.
    func currentTamper() -> TamperReport {
        let r = probe.tamper()
        if guardian.observe(r) {
            bump("degraded")
            slog(guardian.integrityFailed ? "guard.integrity_fail" : "guard.debugger", "guard")
            publishStatus(force: true)
        }
        return guardian.apply(to: r)
    }

    func tamperJSON() -> JSON { currentTamper().json(extendedFlags: cfg.extendedTamperFlags) }

    func postInventory() async {
        do {
            try refreshInventory()
            guard let w = wire, let f = fp else { return }
            st.invSeq += 1; save()
            let r = try await call("POST", "/api/desktop/v1/inventory", body: ["seq": .int(st.invSeq), "inventory": w, "fp": f.wire], signed: true)
            bump("inventory")
            if r["status"]?.string == "quarantined" { await stopWith(.quarantined) }
        } catch { log("inventory failed: \(error)") }
    }

    // MARK: ro'yxat (SPEC-QOSHIMCHA §3)

    func mapPermanent(_ e: ApiError) -> AppState? { ServerRefusal.permanentState(code: e.code, details: e.details) }

    // MARK: rozilik (PROTOCOL §2.5)

    /// Ommaviy `GET /api/desktop/v1/consent?lang=` (imzosiz; ishonch = TLS/pin, qaror baribir serverda: `register/begin` consent'ni tekshiradi).
    /// Javob `data` o'ramli yoki o'ramsiz bo'lishi mumkin. Yaroqsiz javob = vaqtinchalik xato (ro'yxat boshlanmaydi, backoff).
    func fetchConsent(lang: String) async throws -> ConsentInfo {
        let r = try await http.send(HTTPRequest(method: "GET", path: "/api/desktop/v1/consent?lang=" + lang,
                                                headers: ["X-DK-Proto": "1", "X-DK-App": cfg.app.header, "Accept": "application/json"]), base: transportBase(held))
        if r.status > 0, BaseRotation.isTransportFailure(status: r.status) { throw TransportError("cf_edge") }
        if BaseRotation.isEdgeUnavailable(status: r.status, headers: r.headers, body: r.body) { throw TransportError("edge_unavailable") } // S9
        let j = try? OBCJ1.parse(r.body)
        guard (200...299).contains(r.status), let body = j, let info = ConsentPolicy.parsePublic(body["data"] ?? body, requestedLang: lang) else {
            let e = j?["error"]
            throw ApiError(status: r.status == 0 || (200...299).contains(r.status) ? 502 : r.status, code: e?["code"]?.string ?? "consent_unavailable",
                           retryAfter: ServerReject.retryAfter(r.headers["retry-after"]), details: nil)
        }
        return info
    }

    /// Rozilik so'rovi ochiq turganda foydalanuvchi qarorini kutadi (oyna/menyu: Davom etish / Roziman / Rad etish). Rad = so'rov ochiq qoladi,
    /// ro'yxat/yangilash bo'lmaydi (fail-closed). Qabul = holatda saqlanadi.
    func awaitConsentDecision(_ info: ConsentInfo) async throws {
        linkBox.setConsentRequest(info)
        noteError("consent_required")
        publishStatus(force: true)
        bump("consent_prompt")
        slog("consent.prompt", "consent")
        defer { linkBox.setConsentRequest(nil) }
        while true {
            if Task.isCancelled || stopping { throw CancellationError() }
            if let d = linkBox.takeConsentDecision() {
                if d {
                    st.consent = AcceptedConsent(version: info.version, lang: info.lang, acceptedAt: now)
                    save()
                    bump("consent_accepted")
                    slog("consent.accepted", "consent")
                    noteError(nil)
                    publishStatus(force: true)
                    return
                }
                bump("consent_declined")
                slog("consent.declined", "consent")
            }
            try await Task.sleep(nanoseconds: 200_000_000)
        }
    }

    /// Ro'yxatdan OLDIN: rejim `app_*` bo'lsa joriy versiyaga rozilik (yo'q bo'lsa so'raladi); `register/begin.consent` bloki yoki nil.
    func ensureConsentForRegistration() async throws -> JSON? {
        let info = try await fetchConsent(lang: linkBox.uiLang)
        guard info.mode.needsApp else { return nil }
        if ConsentPolicy.needsPrompt(mode: info.mode, currentVersion: info.version, accepted: st.consent) { try await awaitConsentDecision(info) }
        return ConsentPolicy.beginBlock(mode: info.mode, currentVersion: info.version, accepted: st.consent)
    }

    /// Ro'yxatdan KEYIN: imzolangan config'da `app_*` va versiya qabul qilinganidan boshqa (oshgan) bo'lsa rozilik qayta so'raladi (sessiya uzilmaydi).
    func checkConsentAfterConfig() async {
        guard !consentCheckRunning, st.deviceId != nil, let c = config, c.consentMode.needsApp else { return }
        if let v = c.consentVersion, !ConsentPolicy.needsPrompt(mode: c.consentMode, currentVersion: v, accepted: st.consent) { return }
        consentCheckRunning = true
        defer { consentCheckRunning = false }
        do {
            let info = try await fetchConsent(lang: linkBox.uiLang)
            // config versiyasi ma'lum bo'lsa matn ham shu versiyada bo'lishi shart (aks holda keyingi config'da qayta)
            guard info.mode.needsApp, c.consentVersion == nil || c.consentVersion == info.version,
                  ConsentPolicy.needsPrompt(mode: info.mode, currentVersion: info.version, accepted: st.consent) else { return }
            try await awaitConsentDecision(info)
        } catch { log("consent check failed: \(error)") }
    }

    func register() async throws {
        boot.start(.register, nowMs: localNow())
        set(.registering)
        try await checkVersion()
        try await syncTime()
        try refreshInventory()
        guard let w = wire, let f = fp else { throw Stop.state(.unsupported("inventory")) }
        let isStore = cfg.storeChannel
        // Developer ID: seriya/UUID xeshi shart. Store (APPLE.md §4.7): identifikator YO'Q, o'rniga DeviceCheck.
        let identOpt = isStore ? nil : AppleBinding.identity(wire: w)
        if !isStore, identOpt == nil { throw Stop.state(.unsupported("no_serial")) }
        if isStore {
            if AppleStore.firstIdentifierPath(w) != nil { throw Stop.state(.unsupported("store_identifiers")) }
            guard let dc = deviceCheck, dc.isSupported else { throw Stop.state(.unsupported("devicecheck_unsupported")) }
        }
        let p = probe.posture()
        let block = AppleBinding.beginBlock(dskSPKI: signer.publicKeySPKI, hwModel: p.hwModel, os: p.osVersion, posture: p, channel: isStore ? AppleStore.channel : nil)
        let consentBlock = try await ensureConsentForRegistration()
        var regenerated = false
        while true {
            let keyStd: String
            let keyB64U: String
            if let stored = st.keyId, let wire = AppAttest.wireKeyID(stored) {
                keyStd = stored
                keyB64U = wire
            } else {
                if st.keyId != nil { st.keyId = nil; save() }
                let a = attester
                do { keyStd = try await firstOf(timeoutMs: 30_000) { try await a.generateKey() } } catch is TimeoutError {
                    throw ApiError(status: 503, code: "app_attest_unavailable", retryAfter: 30, details: nil)
                }
                guard let wire = AppAttest.wireKeyID(keyStd) else {
                    throw ApiError(status: 503, code: "app_attest_unavailable", retryAfter: 30, details: nil)
                }
                keyB64U = wire
                st.keyId = keyStd
                save()
            }
            var begin: JSON = ["proto": 1, "install_id": .string(st.installId), "app": cfg.app.json,
                               "attestation": ["kind": "apple_se", "apple_se": block], "inventory": w, "fp": f.wire]
            if let cb = consentBlock { begin = begin.setting("consent", cb) }
            let b: JSON
            do { b = try await call("POST", "/api/desktop/v1/register/begin", body: begin, signed: false) } catch let e as ApiError {
                if let s = mapPermanent(e) { throw Stop.state(s) }
                // E-CONSENT-3: server rozilikni rad etdi (versiya o'zgargan): saqlangan rozilik tashlanadi, keyingi urinishda qayta so'raladi
                if ConsentPolicy.isConsentRefusal(code: e.code, details: e.details) { st.consent = nil; save(); bump("consent_refused") }
                throw e
            }
            guard let rs = b["reg_session"]?.string, let nonce = b["nonce"]?.string else { throw ApiError(status: 0, code: "bad_schema", retryAfter: nil, details: nil) }
            if let s = b["server_time"]?.int { clock.setOffset(s - localNow()) }
            // Store: har ro'yxatda YANGI DeviceCheck tokeni (Apple javob bermasa 30 s dan keyin "vaqtincha mavjud emas", qayta uriniladi)
            var dcToken: Data?
            if isStore, let dc = deviceCheck {
                do { dcToken = try await firstOf(timeoutMs: 30_000) { try await dc.generateToken() } } catch {
                    throw ApiError(status: 503, code: "app_attest_unavailable", retryAfter: 30, details: nil)
                }
            }
            let doc: JSON
            let cdh: Data
            if isStore, let t = dcToken {
                doc = try AppleStore.clientDoc(dskSPKI: signer.publicKeySPKI, hwModel: p.hwModel, wire: w, keyIdB64U: keyB64U, nonce: nonce, os: p.osVersion,
                                               regSession: rs, deviceCheckToken: t)
                cdh = try AppleBinding.clientDataHash(label: Labels.appleAttestStore, doc: doc)
            } else if let ident = identOpt {
                doc = try AppleBinding.clientDoc(dskSPKI: signer.publicKeySPKI, hwModel: p.hwModel, wire: w, keyIdB64U: keyB64U, nonce: nonce, os: p.osVersion,
                                                 regSession: rs, serialHash: ident.serial, uuidHash: ident.uuid)
                cdh = try AppleBinding.clientDataHash(label: Labels.appleAttest, doc: doc)
            } else { throw Stop.state(.unsupported("no_serial")) }
            let att: Data
            do {
                let a = attester
                att = try await firstOf(timeoutMs: 90_000) { try await a.attestKey(keyStd, clientDataHash: cdh) }
            } catch is TimeoutError {
                throw ApiError(status: 503, code: "app_attest_unavailable", retryAfter: 30, details: nil)
            } catch AttestError.serverUnavailable {
                // APPLE.md §4.3: Apple xizmati vaqtincha — keyinroq SHU kalit bilan
                throw ApiError(status: 503, code: "app_attest_unavailable", retryAfter: 30, details: nil)
            } catch where !regenerated {
                // boshqa xato: kalitni tashlab yangisini yaratish (Apple tavsiyasi)
                regenerated = true; st.keyId = nil; save(); bump("attest_key_regenerated"); continue
            }
            // Native Mac signatures may omit appattest-environment. Check the
            // actual attestation before finish, outside the key regeneration loop's catch.
            if let parsed = try? AppAttest.parseAttestation(att), let kidRaw = B64U.decode(keyB64U) {
                let issues = AppAttest.selfCheck(parsed, keyId: kidRaw, clientDataHash: cdh)
                for r in issues { bump("attest_selfcheck_" + r) }
                if cfg.prod, let reason = issues.first ?? AppAttest.distributionError(parsed.authData, store: isStore) {
                    throw Stop.state(.unsupported("apple_attest_invalid:" + reason))
                }
            } else if cfg.prod {
                throw Stop.state(.unsupported("apple_attest_invalid:cbor"))
            }
            let dskSig = try signer.signDoc(Labels.appleDSK, AppleBinding.dskDoc(keyIdB64U: keyB64U, nonce: nonce, regSession: rs))
            let finishBlock: JSON
            if isStore, let t = dcToken {
                finishBlock = AppleStore.finishBlock(attestation: att, keyIdB64U: keyB64U, hwModel: p.hwModel, os: p.osVersion, dskSig: dskSig, deviceCheckToken: t)
            } else if let ident = identOpt {
                finishBlock = ["attestation_b64": .string(B64U.encode(att)), "key_id_b64": .string(keyB64U), "serial_hash": .string(ident.serial),
                               "uuid_hash": .string(ident.uuid), "hw_model": .string(p.hwModel), "os": .string(p.osVersion), "dsk_sig": .string(dskSig)]
            } else { throw Stop.state(.unsupported("no_serial")) }
            let finish: JSON = ["reg_session": .string(rs), "apple_se": finishBlock]
            let r: JSON
            do { r = try await call("POST", "/api/desktop/v1/register/finish", body: finish, signed: false) } catch let e as ApiError {
                if e.code == "apple_attest_invalid" {
                    // MAC-JAVOBLAR-2 §4: kalit tashlanadi (keyingi ishga tushishda yangisi), avtomatik qayta urinish YO'Q (har urinish server kvotasini yeydi):
                    // bundle_version = "Yangilash kerak", boshqa sabab = xato holati (sabab kodi holat qatorida va diagnostikada)
                    st.keyId = nil; save()
                    bump("attest_invalid")
                    slog("register.attest_invalid", "register")
                }
                if let s = mapPermanent(e) { throw Stop.state(s) }
                throw e
            }
            guard let id = r["device_id"]?.string, id.count == 32, let reg = r["reg_number"]?.string, RegNumber.isValid(reg) else {
                throw ApiError(status: 0, code: "bad_schema", retryAfter: nil, details: nil)
            }
            st.deviceId = id; st.regNumber = reg; save()
            linkBox.setDevice(id)
            if let c = r["config"] { _ = try? applyConfig(c) }
            bump("registered")
            boot.complete(.register)
            slog("registered", "register")
            if r["status"]?.string == "quarantined" { throw Stop.state(.quarantined) }
            return
        }
    }

    // MARK: config va base

    @discardableResult
    func applyConfig(_ doc: JSON) throws -> AppConfig {
        let c: AppConfig
        do { c = try ConfigRules.accept(doc, held: config, keys: &keys, now: now, allowHTTPOrigins: cfg.allowHTTPOrigins) } catch let e as DocError where e.code == "seq_conflict" {
            // CRYPTO §8.2: teng seq + boshqa settings = buzilish belgisi: rad + jurnal hodisasi (qiymatlarsiz)
            bump("config_seq_conflict")
            slog("config.seq_conflict", "config")
            throw e
        }
        config = c
        st.configCanonical = c.canonical
        linkBox.lock.lock()
        linkBox.origins = c.localOrigins // bo'sh ro'yxat = hech kim (bootstrap'ga qaytish YO'Q)
        linkBox.localEnabled = c.localEnabled
        linkBox.appConfirmFlag = c.appConfirm
        linkBox.diagFlag = c.diag != nil && sealer.isReady
        linkBox.lock.unlock()
        boot.setTimeouts(c.bootTimeouts)
        save()
        if c.killSwitch { set(.disabled) }
        if c.consentMode.needsApp { Task { await self.checkConsentAfterConfig() } }
        return c
    }

    /// E-BASE-1..4. Ko'chish faqat yangi manzil time+version'ni o'tkazgach (keyingi ulanishda).
    func considerBase() async -> Bool {
        guard let c = config, c.seq > st.bootstrapLockSeq else { return false }
        let pre = BaseURL.decide(sigOK: true, base: c.base, held: held, now: now, prod: cfg.prod, allowHTTP: cfg.allowHTTP) { _ in true }
        switch pre.action {
        case "update_pins": if let t = pre.target, t != held { st.held = t; save() }; return false
        case "switch":
            guard let t = pre.target else { return false }
            let ok = await probeBase(t)
            let d = BaseURL.decide(sigOK: true, base: c.base, held: held, now: now, prod: cfg.prod, allowHTTP: cfg.allowHTTP) { _ in ok }
            if d.action == "switch", let nt = d.target { st.held = nt; failures = 0; save(); bump("base_switch"); nextBaseProbeAt = 0; return true }
            nextBaseProbeAt = localNow() + cfg.baseProbeRetryMs
            bump("base_probe_failed")
            return false
        default: return false
        }
    }

    func probeBase(_ t: BaseTarget) async -> Bool {
        do {
            _ = try await call("GET", "/api/desktop/v1/time", body: nil, signed: false, base: t)
            _ = try await call("GET", versionPath(), body: nil, signed: false, base: t)
            return true
        } catch { return false }
    }

    // MARK: WebSocket sessiyasi (PROTOCOL §5)

    func session() async throws -> SessionEnd {
        boot.start(.connect, nowMs: localNow())
        guard let id = st.deviceId else { throw Stop.state(.registering) }
        if config == nil, let c = st.configCanonical, let doc = try? OBCJ1.parse(c) { _ = try? applyConfig(doc) }
        if config == nil || (config?.expiresAt ?? 0) <= now {
            do { _ = try applyConfig(try await call("GET", "/api/desktop/v1/config", body: nil, signed: true)); consecutiveBadSignature = 0; noteAnswered() } catch let e as ApiError {
                if let s = mapPermanent(e) { throw Stop.state(s) }
                if e.code == "device_unknown" { st.deviceId = nil; save() }
                if e.code == "bad_signature" {
                    // audit2 M9: bitta bad_signature (soat og'ishi, uzilgan so'rov, server tomoni tasodifi) ro'yxatni o'chirmasin: ketma-ket
                    // `badSignatureConfirmations` marta tasdiqlangach (har biri kamida `badSignatureMinGapMs` oraliqda, 4xx hold bilan)
                    consecutiveBadSignature += 1
                    if consecutiveBadSignature >= cfg.badSignatureConfirmations { consecutiveBadSignature = 0; st.deviceId = nil; save(); bump("reregister_bad_signature") }
                    else { bump("bad_signature_unconfirmed"); try? await syncTime() }
                }
                throw e
            }
        }
        if config?.killSwitch == true { throw Stop.state(.disabled) }
        if await considerBase() { return .switchBase }
        await refreshLatest()
        if wire == nil || localNow() - lastInventoryAt > Int64(config?.inventoryIntervalS ?? 86400) * 1000 { await postInventory() }

        let t0 = localNow()
        reachedReady = false
        baseSwitchedInSession = false
        lastServerError = nil
        let conn = try await wsc.connect(base: transportBase(held), headers: ["X-DK-Proto": "1", "X-DK-App": cfg.app.header])
        ws = conn
        defer { ws = nil; currentOffer = nil }
        // Ulanish HAR chiqish yo'lida yopiladi (audit 2026-11-28: ready'gacha `.closed`, taym-aut va xato yo'llarida yopilmay qolardi:
        // Mac'da URLSession + delegate har qayta ulanishda oqib qolardi). `close` idempotent.
        let end: SessionEnd
        do { end = try await wsSession(conn, deviceId: id, t0: t0) } catch {
            await conn.close(1000)
            releaseSessionAsserts()
            throw error
        }
        await conn.close(1000)
        releaseSessionAsserts()
        if baseSwitchedInSession { baseSwitchedInSession = false; return .switchBase } // hbLoop sinovi o'tdi: yangi manzilga darhol
        return end
    }

    /// 1.1.7 (M5): jonli sessiyada kutayotgan base ko'chishini (config `base` / `base.next.not_before` muddati) fonda qayta sinash. Sinov hb'ni to'smaydi.
    func kickBaseProbe() {
        guard !baseProbeInFlight, config?.base != nil, localNow() >= nextBaseProbeAt else { return }
        baseProbeInFlight = true
        Task {
            let sw = await self.considerBase()
            self.baseProbeInFlight = false
            if !sw { if self.nextBaseProbeAt == 0 { self.nextBaseProbeAt = self.localNow() + self.cfg.baseProbeRetryMs } }
            else { self.baseSwitchedInSession = true; await self.ws?.close(1000) }
        }
    }

    /// Sessiyaga tegishli assertion ijaralari (faqat o'zimizniki: token bilan).
    func releaseSessionAsserts() {
        if let t = helloAssertToken { releaseAssert(t); helloAssertToken = nil }
        if let t = hbAssertToken { releaseAssert(t); hbAssertToken = nil }
        if let c = claimInFlight { releaseAssert(c.token); claimInFlight = nil }
    }

    func wsSession(_ conn: WSConnection, deviceId id: String, t0: Int64) async throws -> SessionEnd {
        let first = try await withTimeout(ms: 10_000, { await conn.receive() })
        if case .closed(let code) = first {
            // challenge'gacha close freymisiz uzilish (1006): TLS/pin/proksi/WS bloklangan = ulanish xatosi (E-BASE-5 hisobiga)
            if code == 1006 {
                // upgrade'ga 5xx (server qayta yig'ilmoqda, 502/503) = server band (DK-SRV-2), "bloklangan" (DK-NET-5) emas (P-19)
                if let st = conn.upgradeFailureStatus {
                    if st > 0, BaseRotation.isTransportFailure(status: st) { throw TransportError("cf_edge") } // Cloudflare "origin/tunnel yo'q": transport xatosi (§2.4 band 6)
                    if st >= 500 { throw TransportError("ws_unavailable") }
                    if st == 407 { throw TransportError("proxy_auth") } // proksi autentifikatsiyasi (P-02), DK-NET-3
                    if (400..<500).contains(st) {
                        // client-rules.json `ws_upgrade_reject` (V27): 429 va to'g'ri `X-DK-Error` li 4xx = server qarori (ApiError: manzil almashtirish
                        // hisobiga KIRMAYDI, Retry-After hurmat qilinadi); kodsiz/noto'g'ri kodli 4xx = server qarori emas: `ws_blocked` (DK-NET-5).
                        let h = conn.upgradeFailureHeaders
                        let r = ClientRules.wsUpgradeReject(status: st, xDkError: h["x-dk-error"], retryAfter: h["retry-after"])
                        if r.fail == "ws_blocked" { throw TransportError("ws_blocked", answered: true) }
                        if r.action == "reregister" { self.st.deviceId = nil; self.st.keyId = nil; save() } // device_unknown: attestatsiyalangan kalit qayta ishlatilmaydi
                        throw ApiError(status: st, code: r.fail, retryAfter: r.retryAfterS > 0 ? r.retryAfterS : nil, details: nil)
                    }
                }
                throw TransportError("ws_blocked")
            }
            return .closed(code)
        }
        guard case .text(let ct) = first, let ch = try? OBCJ1.parse(ct) else { await conn.close(1002); return .closed(4400) }
        if ch["t"] == "error" {
            // server challenge o'rniga darhol rad etdi (masalan kill-switch: error desktop_disabled + 4050)
            lastServerError = ch["code"]?.string
            let next = try? await withTimeout(ms: 2000, { await conn.receive() })
            if case .closed(let c)? = next { return .closed(c) }
            return .closed(ErrorCatalog.entry(lastServerError ?? "").ws ?? 4400)
        }
        guard ch["t"] == "challenge", let n = ch["n"]?.string else { await conn.close(1002); return .closed(4400) }
        if let s = ch["server_time"]?.int { clock.update(serverTime: s, tSend: t0, tRecv: localNow()) }
        challenge = n
        let hdoc = Frames.helloDoc(deviceId: id, app: cfg.app, cfgSeq: config?.seq ?? 0, n: n, ts: now, localPort: (linkBox.enabled ? localPort : nil),
                                tamper: tamperJSON())
        let (ha, htk) = try await assertion(label: Labels.hello, doc: hdoc, holdMs: 10_000) // `ready` kelganda bo'shatiladi
        helloAssertToken = htk
        let hello = try Frames.signed(hdoc, label: Labels.hello, signer: signer, assertion: ha)
        try await conn.send(try hello.canonical())
        var ready: JSON?
        while ready == nil {
            let ev = try await withTimeout(ms: 10_000, { await conn.receive() })
            switch ev {
            case .closed(let code): return .closed(code)
            case .text(let t):
                guard let f = try? OBCJ1.parse(t) else { continue }
                if f["t"] == "ready" {
                    ready = f
                    if let t = helloAssertToken { releaseAssert(t); helloAssertToken = nil }
                } else if f["t"] == "error" {
                    lastServerError = f["code"]?.string
                } else if let end = await handle(f, conn) { return end }
            }
        }
        guard let r = ready, let nn = r["n_next"]?.string else { await conn.close(1002); return .closed(4400) }
        nNext = nn
        hbS = Int(r["hb_s"]?.int ?? 15)
        hbSeq = 0
        signedHb = 0
        lastAck = localNow()
        failures = 0
        consecutivePinMismatch = 0
        consecutive4401 = 0
        linkBox.setRetryAt(0)
        noteAnswered()
        reachedReady = true
        assertKeyFailStreak = 0
        reconnectAttempt = 0
        boot.complete(.connect)
        set(.online)
        bump("ready")
        claimInFlight = nil
        await flushClaim()
        await sendPreviewIfPossible() // sessiya yo'q paytida kelgan havola: ready'dan keyin (hali "tekshirilmoqda" bo'lsa)

        return await withTaskGroup(of: SessionEnd.self) { g -> SessionEnd in
            g.addTask { await self.readLoop(conn) }
            g.addTask { await self.hbLoop(conn) }
            let e = await g.next() ?? .closed(1006)
            await conn.close(1000)
            g.cancelAll()
            return e
        }
    }

    func readLoop(_ conn: WSConnection) async -> SessionEnd {
        while true {
            switch await conn.receive() {
            case .closed(let code): return .closed(code)
            case .text(let t):
                guard let f = try? OBCJ1.parse(t) else { continue }
                if let end = await handle(f, conn) { return end }
            }
        }
    }

    /// §2.7.5: imzolangan config muddati tugashidan (< 3 soat) OLDIN yangilanadi; xato = keyingi tekshiruvda qayta (sessiya uzilmaydi).
    func refreshConfigAhead() async {
        guard !configRefreshing, st.deviceId != nil else { return }
        configRefreshing = true
        defer { configRefreshing = false }
        do {
            _ = try applyConfig(try await call("GET", "/api/desktop/v1/config", body: nil, signed: true))
            noteAnswered()
            bump("config_refresh_ahead")
        } catch {
            bump("config_refresh_failed")
            log("config refresh failed: \(error)")
        }
    }

    func hbLoop(_ conn: WSConnection) async -> SessionEnd {
        while !Task.isCancelled {
            do { try await Task.sleep(nanoseconds: UInt64(Backoff.heartbeatMs(hbS: hbS)) * 1_000_000) } catch { return .closed(1000) }
            if localNow() - lastAck > Int64(2 * hbS) * 1000 { return .hbTimeout }
            kickBaseProbe()
            if localNow() - lastConfigCheck >= cfg.configRefreshCheckMs, let c = config {
                lastConfigCheck = localNow()
                if ClientRules.configNeedsRefresh(now: now, expiresAt: c.expiresAt) { Task { await self.refreshConfigAhead() } }
            }
            guard let id = st.deviceId else { return .closed(1000) }
            if fp == nil || localNow() - lastInventoryAt > Int64(config?.inventoryIntervalS ?? 86400) * 1000 {
                let before = fp?.fpAll
                try? refreshInventory()
                if fp?.fpAll != before { Task { await self.postInventory() } }
            }
            hbSeq += 1
            let every = Int64(config?.hbSignEvery ?? 1)
            let sign = every <= 1 || hbSeq % every == 0
            do {
                let d = Frames.hbDoc(deviceId: id, seq: hbSeq, n: nNext, ts: now, state: currentOffer != nil ? "offer_shown" : "idle",
                                     fpAll: fp?.fpAll ?? String(repeating: "0", count: 64), tamper: tamperJSON())
                var a: String?
                if sign {
                    signedHb += 1
                    // APPLE.md §7 + server WsSession: `hbNeedsAssertion` (ikkala talqin birlashmasi); hb_ack kelganda bo'shatiladi
                    if Engine.hbNeedsAssertion(seq: hbSeq, signedCount: signedHb, every: config?.appleAssertEvery ?? 1) {
                        if let old = hbAssertToken { releaseAssert(old); hbAssertToken = nil }
                        let (s, tk) = try await assertion(label: Labels.hb, doc: d, holdMs: Int64(2 * hbS) * 1000)
                        a = s
                        hbAssertToken = tk
                    }
                }
                let f = sign ? try Frames.signed(d, label: Labels.hb, signer: signer, assertion: a) : d
                do { try await conn.send(try f.canonical()) } catch {
                    if let t = hbAssertToken { releaseAssert(t); hbAssertToken = nil }
                    throw error
                }
                bump("hb")
            } catch { return .closed(1006) }
        }
        return .closed(1000)
    }

    func stopWith(_ s: AppState) async {
        set(s)
        if case .quarantined = s { st.quarantined = true; save() }
        if let w = ws { await w.close(1000) }
    }

    /// Server freymlari (§5.4). nil = davom etish.
    func handle(_ f: JSON, _ conn: WSConnection) async -> SessionEnd? {
        guard let t = f["t"]?.string, let id = st.deviceId else { return nil }
        switch t {
        case "hb_ack":
            guard let n = f["n_next"]?.string else { return nil }
            nNext = n
            lastAck = localNow()
            // faqat shu hb'ning assertion ijarasi (boshqa yo'lning ijarasiga tegilmaydi)
            if let t = hbAssertToken { releaseAssert(t); hbAssertToken = nil }
            let vbBefore = voteBlockedUntil
            if let vb = f["vote_block"], let u = vb["until"]?.int {
                setVoteBlock(until: u, signals: vb["signals"]?.array?.compactMap { $0.string } ?? [])
            } else { setVoteBlock(until: nil, signals: []) }
            if vbBefore != voteBlockedUntil { publishStatus(force: false) }
            // proto_warn {v1_sunset}: e'tiborsiz qoldirilmaydi — menyuda ko'rsatiladi (yo'q bo'lsa tozalanadi)
            let sunset = f["proto_warn"]?["v1_sunset"]?.int.flatMap { $0 > 0 ? $0 : nil }
            if linkBox.setProtoSunset(sunset) { if sunset != nil { slog("proto.warn", "ws") }; publishStatus(force: true) }
        case "vote_offer":
            guard let doc = f["offer"] else { return nil }
            Task { await self.handleOffer(doc) }
        case "offer_cancel":
            if f["offer_id"]?.string == currentOffer { currentOffer = nil; if state == .offerShown { set(.online) } }
        case "config":
            if let doc = f["config"] {
                if (try? applyConfig(doc)) != nil, config?.killSwitch == true { return .stop(.disabled) }
                if await considerBase() { return .switchBase }
            }
        case "revoke":
            guard let doc = f["revoke"], let reason = try? RevokeRules.accept(doc, deviceId: id, challenge: challenge, keys: keys, now: now) else {
                bump("revoke_rejected"); return nil
            }
            switch reason {
            case "quarantined": return .stop(.quarantined)
            case "kill_switch": return .stop(.disabled)
            default: return .stop(.revoked)
            }
        case "update_required":
            // 1.1.11: server bizdan yangi bo'lmagan min_version yuborsa (siyosat ortga qaytgan/eskirgan kadr) app_outdated QILINMAYDI.
            // min_version yo'q yoki yaroqsiz = eski xatti-harakat (fail-closed: yangilash talab etiladi).
            if !UpdatePackage.updateRequiredApplies(minVersion: f["min_version"]?.string, own: cfg.app.version) { break }
            return .stop(.outdated(f["min_version"]?.string ?? "min"))
        case "inventory_request":
            Task { await self.postInventory() }
        case "bye":
            return .bye((f["retry_after_s"]?.int).map { Int($0) })
        case "link_preview_ack":
            onPreviewAck(f)
        case "link_claim_ack":
            let r = f["result"]?.string ?? "?"
            lastLinkResult = r == "linked" ? r : "failed:" + (f["code"]?.string ?? "?") + (f["reason"]?.string.map { "/" + $0 } ?? "")
            if let c = claimInFlight, c.linkId == f["link_id"]?.string { claimInFlight = nil; releaseAssert(c.token) }
            bump("link_claim_ack_" + r)
            Task { await self.flushClaim() }
        case "error":
            // server yopishdan oldin yuboradi: yopish kodi bilan birga qaror uchun (4050 kill-switch / admin, 4400 proto_unsupported)
            lastServerError = f["code"]?.string
            log("server error \(f["code"]?.string ?? "?")")
        default:
            break // noma'lum t e'tiborsiz (oldinga moslik)
        }
        return nil
    }

    /// audit2 M5: tarmoq xatosi yoki 5xx da XUDDI SHU tana (bir xil imzo/assertion) offer muddati ichida qayta yuboriladi (PROTOCOL §4 r.12: bir xil intent
    /// qayta = oldingi natija; takror ovoz yaratmaydi). 4xx (server qarori) va offer bekor qilinganda qayta yuborilmaydi.
    func sendIntent(_ offer: Offer, _ body: JSON) async throws -> JSON {
        var retries = 0
        while true {
            do { return try await call("POST", offer.intentURL, body: body, signed: true) } catch {
                // client-rules.json `intent_retry`: status 0 (tarmoq) yoki 5xx, offer muddati ichida va bekor qilinmagan; 4xx (429 ham) hech qachon
                let status = error is TransportError ? 0 : ((error as? ApiError)?.status ?? -1)
                guard let wait = ClientRules.intentRetry(status: status, retriesDone: retries, now: now, offerExpires: offer.expiresAt,
                                                         cancelled: currentOffer != offer.offerId, delays: cfg.intentRetryDelaysMs) else { throw error }
                retries += 1
                bump("intent_retry")
                try? await Task.sleep(nanoseconds: UInt64(max(1, wait)) * 1_000_000)
            }
        }
    }

    /// M8: "Diagnostikani saqlash" — qisqa JSON (holat, DK kod, versiya, soat og'ishi, oxirgi xato kodlari, sanagichlar). Qurilma/hisob/reg_number,
    /// kalit, manzil, pin YO'Q. Serverga yuborilmaydi: faqat foydalanuvchi tanlagan faylga yoziladi (ObMac).
    public func diagnosticsJSON() -> String {
        let p = probe.posture()
        let t = localNow()
        let errs: [JSON] = recentErrors.map { ["code": .string($0.code), "age_s": .int(max(0, (t - $0.at) / 1000))] }
        var counters = [String: JSON]()
        for (k, v) in stats where OBCJ1.keyOK(k) { counters[k] = .int(Int64(v)) }
        var d: [String: JSON] = ["schema": 1, "app_version": .string(cfg.app.version), "channel": .string(cfg.app.channel), "platform": .string(cfg.app.platform),
                                 "arch": .string(cfg.app.arch), "os": .string(p.osVersion), "state": .string(state.code), "dk": .string(lastDK),
                                 "clock_offset_ms": .int(clock.offsetMs), "registered": .bool(st.deviceId != nil), "reached_ready": .bool(reachedReady),
                                 "hold_remaining_s": .int(max(0, (registrationHoldUntil - t + 999) / 1000)), "app_confirm": .bool(config?.appConfirm ?? false),
                                 "base_is_bootstrap": .bool(held.url == cfg.bootstrap.url), "generated_unix_s": .int(t / 1000)]
        if !errs.isEmpty { d["last_errors"] = .array(errs) }
        if !counters.isEmpty { d["counters"] = .object(counters) }
        if let cr = linkBox.lastCallerReject() {
            let ageS = max(0, (Int64(Date().timeIntervalSince1970 * 1000) - cr.atMs) / 1000)
            d["last_caller_reject"] = .object(["code": .string(cr.code), "age_s": .int(ageS), "count": .int(Int64(cr.count))])
        }
        return (try? OBCJ1.encode(.object(d))) ?? "{}"
    }

    /// 1.1.0: spec ob-docs/spec/desktop-diag-endpoint.md §4 ochiq matni (gzip'dan oldin): {v, app, ts, log[{t,lvl,ev,d}], counters, chain_ok}.
    /// Faqat xotiradagi MAC-zanjirli jurnal (kod/bosqich/vaqt); device_id, reg_number, kalit, manzil, pin, imzo YO'Q. `device_hint` yuborilmaydi.
    func diagnosticsPlaintext() -> Data {
        let t = localNow()
        var logArr: [JSON] = []
        var chainOK = true
        if let sl = secureLog {
            let snap = sl.snapshot()
            chainOK = SecureLog.verify(snap) == .ok
            for e in snap.trimmed(keepLast: 96).entries {
                let lvl = e.code.hasPrefix("err.") || e.code.hasPrefix("guard.") || e.code.hasPrefix("preflight.") || e.code == "boot.timeout" ? "warn" : "info"
                var o: [String: JSON] = ["t": .int(e.tMs / 1000), "lvl": .string(lvl), "ev": .string(e.code)]
                if !e.stage.isEmpty { o["d"] = .object(["stage": .string(e.stage)]) }
                logArr.append(.object(o))
            }
        }
        var counters = [String: JSON]()
        for (k, v) in stats where OBCJ1.keyOK(k) { counters[k] = .int(Int64(v)) }
        counters["last_dk_code"] = .string(lastDK)
        let doc: JSON = .object(["v": 1,
                                 "app": .object(["os": "macos", "arch": .string(cfg.app.arch), "version": .string(cfg.app.version), "channel": .string(cfg.app.channel)]),
                                 "ts": .int(t / 1000), "log": .array(logArr), "counters": .object(counters), "chain_ok": .bool(chainOK)])
        return (try? OBCJ1.bytes(doc)) ?? Data("{}".utf8)
    }

    /// 1.1.0: "Diagnostikani yuborish": gzip(JSON) -> X25519+HKDF+AES-256-GCM konvert -> imzolangan POST /api/desktop/v1/diag (202).
    /// config'da `diag_pubkey`/`diag_kid` yo'q bo'lsa `.unavailable` (menyu bandi yashirin). 409 `diag_kid_unknown` = config yangilanib BIR marta qayta yuboriladi.
    /// Mahalliy fayl YO'Q ("hech kim ololmasin").
    public func sendDiagnostics() async -> DiagResult {
        guard config?.diag != nil, sealer.isReady else { return .unavailable }
        guard let id = st.deviceId else { return .notRegistered }
        let t = localNow()
        if t < diagHoldUntil { return .rateLimited(waitS: Int((diagHoldUntil - t + 999) / 1000)) }
        if t - lastDiagAt < DiagLimits.minIntervalMs { return .rateLimited(waitS: Int((DiagLimits.minIntervalMs - (t - lastDiagAt) + 999) / 1000)) }
        var refreshed = false
        while true {
            guard let d = config?.diag else { return .unavailable }
            do {
                let env = try sealer.seal(plaintext: Gzip.wrap(diagnosticsPlaintext()), settings: d, deviceId: id)
                lastDiagAt = t
                _ = try await call("POST", "/api/desktop/v1/diag", body: env, signed: true, bare2xx: true)
                bump("diag_sent"); slog("diag.sent", "diag")
                return .sent
            } catch let e as ApiError {
                if e.status == 409 && e.code == "diag_kid_unknown" && !refreshed {
                    refreshed = true
                    if let c = try? await call("GET", "/api/desktop/v1/config", body: nil, signed: true) { _ = try? applyConfig(c) }
                    continue
                }
                if e.status == 404 || e.status == 501 { lastDiagAt = 0; return .unavailable }
                // 429: server 5/soat -> Retry-After (yo'q bo'lsa 1 soat) gacha hold. 503 (diag_unconfigured)/413 (payload_too_large): sokin "yuborib bo'lmadi",
                // qayta urinilmaydi (1 soat hold; config/kalit yoki hajm o'zgarishi kutiladi). 400/409(2-marta): oddiy xato (12 daqiqa interval).
                if e.status == 429 { let w = max(1, e.retryAfter ?? 3600); diagHoldUntil = t + Int64(w) * 1000; return .rateLimited(waitS: w) }
                if e.status == 503 || e.status == 413 { diagHoldUntil = t + DiagLimits.holdMs; return .failed(e.code) }
                return .failed(e.code)
            } catch { return .failed("error") }
        }
    }

    /// vote_offer -> intent (DSK=SE imzosi + App Attest assertion), oynasiz (egasi qarori: tasdiq saytda).
    func handleOffer(_ doc: JSON) async {
        guard let id = st.deviceId, st.keyId != nil else { return }
        let offer: Offer
        do { offer = try OfferRules.accept(doc, deviceId: id, keys: keys, now: now) } catch { bump("offer_rejected"); log("offer rejected: \(error)"); return }
        _ = currentTamper()
        if guardian.degraded {
            // himoya buzilgan (integrity/debugger): ovoz IMZOLANMAYDI; presence/hb davom etadi, signal serverga ketadi. Crash yo'q.
            bump("intent_blocked_degraded"); slog("vote.blocked_degraded", "vote")
            return
        }
        currentOffer = offer.offerId
        set(.offerShown)
        defer { if currentOffer == offer.offerId { currentOffer = nil }; if state == .offerShown { set(.online) } }
        do {
            let intent = Frames.intentDoc(offer: offer, ts: now, approve: true, fpAll: fp?.fpAll ?? "", appVersion: cfg.app.version, tamper: tamperJSON())
            // APPLE.md §7: intent'da `sig` (ES256 DSK), so'rovda yuqori darajada `assertion` (TPM quote o'rnida), ikkalasi M("ob.dk.vote.v1", intent - sig - assertion) ustida
            let (a, tk) = try await assertion(label: Labels.vote, doc: intent, holdMs: 15_000)
            let r: JSON
            do {
                // vote-intent.json#/$defs/request = {intent, assertion}: assertion YUQORI darajada; intent_doc additionalProperties:false (server 422 bad_schema)
                let body: JSON = ["intent": try Frames.signed(intent, label: Labels.vote, signer: signer), "assertion": .string(a)]
                r = try await sendIntent(offer, body)
            } catch { releaseAssert(tk); throw error }
            releaseAssert(tk)
            bump(r["status"]?.string == "accepted" ? "intent_accepted" : "intent_other")
        } catch let e as ApiError {
            bump("intent_" + e.code)
            if e.code == "tamper_blocked" {
                // 403 tamper_blocked: details.signals (nomlar), details.until (ms). until yo'q bo'lsa qisqa blok (hb_ack to'g'rilaydi).
                setVoteBlock(until: e.details?["until"]?.int ?? now + 60_000, signals: e.details?["signals"]?.array?.compactMap { $0.string } ?? [])
                publishStatus(force: false)
            }
            if e.code == "offer_mismatch", e.details?["reason"]?.string == "inventory_stale" { await postInventory() }
            if let s = mapPermanent(e), s == .revoked || s == .quarantined { await stopWith(s) }
        } catch AttestError.invalidKey {
            // App Attest kaliti yo'qolgan (tiklash): qayta ro'yxat (o'sha mac_id = o'sha device_id)
            st.keyId = nil; st.deviceId = nil; save()
            bump("attest_key_lost")
            if let w = ws { await w.close(1000) }
        } catch {
            bump("intent_error"); log("intent failed: \(error)")
        }
    }
}
