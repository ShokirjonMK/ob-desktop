// macOS audit-2 2026-11-30 regressiya testlari (ob-docs/hisobot/2026-11-30-desktop-macos-audit2.md, topilmalar M1..M11).
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

func testPin(_ s: String) -> String { "sha256/" + B64U.encode(Hash.sha256(s)) }

/// HTTP: so'rovni yozib oladi, `rule` bo'yicha buzadi yoki mock gateway'ga uzatadi (base har doim gw.base; yozilgan `base` Engine bergani).
final class FlakyHTTP: HTTPTransport, @unchecked Sendable {
    enum Action { case pass, fail(String), status(Int, String, [String: String]) }
    let gw: MockGateway
    let lock = NSLock()
    var seen: [(path: String, base: BaseTarget)] = []
    var rule: @Sendable (HTTPRequest, Int) -> Action
    var counts: [String: Int] = [:]
    init(_ gw: MockGateway, rule: @escaping @Sendable (HTTPRequest, Int) -> Action = { _, _ in .pass }) { self.gw = gw; self.rule = rule }
    func calls(_ prefix: String) -> Int { lock.withLock { seen.filter { $0.path.hasPrefix(prefix) }.count } }
    func send(_ request: HTTPRequest, base: BaseTarget) async throws -> HTTPResponse {
        let n = lock.withLock { () -> Int in
            seen.append((request.path, base))
            let key = request.path.split(separator: "?").first.map(String.init) ?? request.path
            counts[key, default: 0] += 1
            return counts[key]!
        }
        switch rule(request, n) {
        case .pass: return try await PosixHTTP().send(request, base: gw.base)
        case .fail(let code): throw TransportError(code)
        case .status(let st, let code, let headers):
            let body = (try? OBCJ1.bytes(["error": ["code": .string(code), "message": .string(code)]])) ?? Data()
            return HTTPResponse(status: st, headers: headers, body: body)
        }
    }
}

final class RecordingWS: WSConnector, @unchecked Sendable {
    let lock = NSLock()
    var bases: [BaseTarget] = []
    let gw: MockGateway
    init(_ gw: MockGateway) { self.gw = gw }
    func connect(base: BaseTarget, headers: [String: String]) async throws -> WSConnection {
        lock.withLock { bases.append(base) }
        return try await PosixWSConnector().connect(base: gw.base, headers: headers)
    }
}

final class RejectingConnection: WSConnection, @unchecked Sendable {
    let status: Int, headers: [String: String]
    init(status: Int, headers: [String: String]) { self.status = status; self.headers = headers }
    func send(_ text: String) async throws {}
    func receive() async -> WSEvent { .closed(1006) }
    func close(_ code: Int) async {}
    var upgradeFailureStatus: Int? { status }
    var upgradeFailureHeaders: [String: String] { headers }
}

final class RejectingConnector: WSConnector, @unchecked Sendable {
    let status: Int, headers: [String: String]
    let lock = NSLock()
    var connects = 0
    init(status: Int, headers: [String: String]) { self.status = status; self.headers = headers }
    func connect(base: BaseTarget, headers h: [String: String]) async throws -> WSConnection {
        lock.withLock { connects += 1 }
        return RejectingConnection(status: status, headers: headers)
    }
}

final class Audit2UnitTests: XCTestCase {
    // M1: pin to'plami = saqlangan UNION build (bir xil host) UNION config tls_pins (bir xil host)
    func testEffectivePinSetIsUnion() {
        let a = testPin("A"), b = testPin("B"), c = testPin("C"), d = testPin("D"), e = testPin("E"), f = testPin("F")
        let boot = BaseTarget(url: "https://ob.test", pins: [a, b])
        // update_pins saqlangan to'plamni almashtirdi (A, B yo'q): build pinlari baribir bor
        let held = BaseTarget(url: "https://ob.test", pins: [c, d])
        let eff = BaseURL.effective(held: held, bootstrap: boot, configPins: [e, f, "bad pin", c])
        XCTAssertEqual(Set(eff.pins), Set([a, b, c, d, e, f]))
        XCTAssertEqual(eff.pins.count, 6, "takror/yaroqsiz pinlar chiqarib tashlanadi")
        XCTAssertEqual(eff.url, held.url)
        // boshqa host (ko'chish): bootstrap/config pinlari QO'SHILMAYDI
        let other = BaseTarget(url: "https://new.ob.test", pins: [c, d])
        XCTAssertEqual(Set(BaseURL.effective(held: other, bootstrap: boot, configPins: [e, f]).pins), Set([c, d]))
        // dev http: o'zgarishsiz
        let http = BaseTarget(url: "http://127.0.0.1:9", pins: [])
        XCTAssertEqual(BaseURL.effective(held: http, bootstrap: http, configPins: [e, f]), http)
    }

    // M4
    func testRetryAfterCapAndJitter() {
        XCTAssertEqual(RetryAfter.delayMs(seconds: 86_400, random: 0), 3_600_000)
        XCTAssertEqual(RetryAfter.delayMs(seconds: 86_400, random: 1), 4_320_000)
        XCTAssertEqual(RetryAfter.delayMs(seconds: 60, random: 0), 60_000)
        XCTAssertEqual(RetryAfter.delayMs(seconds: 60, random: 0.5), 66_000)
        XCTAssertEqual(RetryAfter.delayMs(seconds: -5, random: 1), 0)
        XCTAssertEqual(Backoff.delayMs(attempt: 0, retryAfterS: 86_400, random: 0, retryJitter: 0), 3_600_000)
        for _ in 0..<50 {
            let d = Backoff.delayMs(attempt: 3, retryAfterS: 86_400)
            XCTAssertTrue((3_600_000...4_320_000).contains(d), "\(d)")
        }
    }

    // M2: sarlavhalar
    func testServerRejectHeaders() {
        XCTAssertEqual(ServerReject.sanitizeCode("proto_unsupported"), "proto_unsupported")
        XCTAssertEqual(ServerReject.sanitizeCode(" rate_limited "), "rate_limited")
        XCTAssertNil(ServerReject.sanitizeCode("<script>"))
        XCTAssertNil(ServerReject.sanitizeCode("Bad-Code"))
        XCTAssertNil(ServerReject.sanitizeCode(String(repeating: "a", count: 60)))
        XCTAssertEqual(ServerReject.retryAfter("60"), 60)
        XCTAssertEqual(ServerReject.retryAfter(" 7 "), 7)
        XCTAssertEqual(ServerReject.retryAfter("-3"), 0)
        XCTAssertNil(ServerReject.retryAfter("Wed, 21 Oct 2026 07:28:00 GMT"))
        XCTAssertNil(ServerReject.retryAfter(nil))
    }

    // M3: menyu qatori
    func testHoldTextLine() {
        XCTAssertNil(HoldText.line(lang: "uz", remainingMs: 0))
        XCTAssertEqual(HoldText.line(lang: "en", remainingMs: 272_000), "Retry in: 4:32")
        XCTAssertEqual(HoldText.line(lang: "uz", remainingMs: 1), "Keyingi urinish: 0:01")
        XCTAssertEqual(HoldText.line(lang: "ru", remainingMs: 3_725_000), "Повтор через: 1:02:05")
        for l in StatusText.languages {
            XCTAssertFalse(StatusText.text("retry_in", lang: l).isEmpty)
            XCTAssertNotEqual(StatusText.text("diag_send", lang: l), "diag_save")
        }
    }

    // M7: Safari yagona Apple platforma ruxsati; WebKit Networking/WebContent (har qanday ilovaning WKWebView'i) rad
    func testWebKitProcessesDenied() {
        func caller(_ id: String) -> LocalCaller {
            LocalCaller(pid: 4321, uid: 501, path: "/System/x", code: CodeIdentity(valid: true, applePlatform: true, identifier: id))
        }
        XCTAssertTrue(CallerPolicy.decide(caller("com.apple.Safari"), ownUID: 501).ok)
        for id in ["com.apple.WebKit.Networking", "com.apple.WebKit.WebContent", "com.apple.WebKit.GPU"] {
            XCTAssertEqual(CallerPolicy.decide(caller(id), ownUID: 501).reason, "caller_not_browser", id)
        }
    }

    // M10
    func testListenerRestartBackoff() {
        XCTAssertEqual(ListenerBackoff.delayS(attempt: 0), 1)
        XCTAssertEqual(ListenerBackoff.delayS(attempt: 1), 2)
        XCTAssertEqual(ListenerBackoff.delayS(attempt: 5), 32)
        XCTAssertEqual(ListenerBackoff.delayS(attempt: 6), 60)
        XCTAssertEqual(ListenerBackoff.delayS(attempt: 99), 60)
        XCTAssertEqual(ListenerBackoff.delayS(attempt: -3), 1)
    }

    // M11: app_confirm config'dan o'qiladi (yo'q = false)
    func testAppConfirmParsedFromConfig() throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        var keys = KeyRing(pinned: [gw.srvKid: gw.srvPublic])
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        XCTAssertFalse(try ConfigRules.accept(gw.configDoc(), held: nil, keys: &keys, now: now).appConfirm)
        gw.appConfirm = true
        XCTAssertTrue(try ConfigRules.accept(gw.configDoc(), held: nil, keys: &keys, now: now).appConfirm)
        gw.appConfirm = false
        XCTAssertFalse(try ConfigRules.accept(gw.configDoc(), held: nil, keys: &keys, now: now).appConfirm)
    }
}

final class Audit2E2ETests: XCTestCase {
    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    func config(_ gw: MockGateway, bootstrap: BaseTarget? = nil, _ tweak: (inout EngineConfig) -> Void = { _ in }) -> EngineConfig {
        var c = EngineConfig(app: AppInfo(version: "1.0.1", build: "audit2"), bootstrap: bootstrap ?? gw.base, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                             srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                             extendedTamperFlags: false)
        tweak(&c)
        return c
    }

    func engine(_ gw: MockGateway, http: HTTPTransport? = nil, ws: WSConnector? = nil, store: MemoryStore = MemoryStore(), bootstrap: BaseTarget? = nil,
                attester: any AppAttester = FakeAttester(), signer: SoftwareSigner = SoftwareSigner(), _ tweak: (inout EngineConfig) -> Void = { _ in }) -> Engine {
        Engine(config: config(gw, bootstrap: bootstrap, tweak), http: http ?? PosixHTTP(), ws: ws ?? PosixWSConnector(), attester: attester,
               probe: FakeProbe(), store: store, signer: signer)
    }

    // M1: saqlangan to'plam bootstrap pinlarini yo'qotgan bo'lsa ham transport ularni oladi; config tls_pins qo'shiladi
    func testTransportUsesPinUnionEvenAfterUpdatePins() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let a = testPin("A"), b = testPin("B"), c = testPin("C"), d = testPin("D")
        let boot = BaseTarget(url: "https://ob.test", pins: [a, b])
        let store = MemoryStore()
        var seeded = PersistedState(installId: SecureRandom.nonce16())
        seeded.held = BaseTarget(url: "https://ob.test", pins: [c, d]) // update_pins natijasi: A, B yo'q
        store.save(seeded)
        let http = FlakyHTTP(gw), ws = RecordingWS(gw)
        let e = engine(gw, http: http, ws: ws, store: store, bootstrap: boot)
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        for s in http.lock.withLock({ http.seen }) {
            XCTAssertTrue(Set([a, b, c, d]).isSubset(of: Set(s.base.pins)), "\(s.path) \(s.base.pins)")
        }
        let wsBase = try XCTUnwrap(ws.lock.withLock { ws.bases.last })
        XCTAssertTrue(Set([a, b, c, d, testPin("p1"), testPin("p2")]).isSubset(of: Set(wsBase.pins)), "WS: config tls_pins qo'shilmagan: \(wsBase.pins.count)")
        await e.shutdown()
    }

    // M1: ketma-ket pin_mismatch — saqlangan base bootstrap'ga qaytariladi (URL bir xil bo'lsa ham: pinlar)
    func testConsecutivePinMismatchResetsToBootstrap() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let boot = BaseTarget(url: "https://ob.test", pins: [testPin("A"), testPin("B")])
        let store = MemoryStore()
        var seeded = PersistedState(installId: SecureRandom.nonce16())
        seeded.held = BaseTarget(url: "https://ob.test", pins: [testPin("C"), testPin("D")])
        store.save(seeded)
        let http = FlakyHTTP(gw) { _, _ in .fail("pin_mismatch") }
        let e = engine(gw, http: http, store: store, bootstrap: boot)
        await e.start()
        await waitUntil(30, "pin reset") { await e.stats["pin_reset_bootstrap"] ?? 0 >= 1 }
        let h = await e.held
        XCTAssertEqual(h, boot)
        XCTAssertEqual(store.load()?.held, boot, "Keychain holati ham qaytarildi")
        let streak = await e.consecutivePinMismatch
        XCTAssertEqual(streak, 0)
        await e.shutdown()
    }

    // M2 + M3: WS upgrade 429 (Retry-After) = server javobi: manzil almashtirish hisobiga kirmaydi; kutish tugaguncha nudge/reconnect urinmaydi
    func testWs429HoldsAndDoesNotCountAsNetworkFailure() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let conn = RejectingConnector(status: 429, headers: ["retry-after": "3"])
        let e = engine(gw, ws: conn)
        await e.start()
        await waitUntil(15, "rate_limited") { await e.lastError == "rate_limited" }
        let failures = await e.failures
        XCTAssertEqual(failures, 0, "4xx tarmoq xatosi emas")
        XCTAssertEqual(e.linkBox.currentStatus.dk, "DK-SRV-2")
        let remaining = e.linkBox.holdRemainingMs()
        XCTAssertGreaterThan(remaining, 1500, "Retry-After hold qilinishi kerak: \(remaining)")
        XCTAssertLessThanOrEqual(remaining, 3_700, "jitter bilan ham chegaradan oshmaydi")
        let c0 = conn.lock.withLock { conn.connects }
        // uyg'onish, tarmoq o'zgarishi va qo'lda "Qayta ulash" hold'ni uzmaydi
        for _ in 0..<3 {
            await e.nudge()
            await e.reconnect(manual: false)
            await e.reconnect()
            try await Task.sleep(nanoseconds: 300_000_000)
        }
        XCTAssertEqual(conn.lock.withLock { conn.connects }, c0, "hold davomida yangi urinish bo'lmasligi kerak")
        // hold tugagach o'zi qayta urinadi
        await waitUntil(10, "retry after hold") { conn.lock.withLock { conn.connects } > c0 }
        await e.shutdown()
    }

    // M2: ketma-ket 400 (X-DK-Error yo'q) ham bootstrap'ga qaytarmaydi / failures oshmaydi
    func testRepeated400DoesNotFallBackToBootstrap() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let conn = RejectingConnector(status: 400, headers: ["retry-after": "1"])
        let store = MemoryStore()
        var seeded = PersistedState(installId: SecureRandom.nonce16())
        seeded.held = BaseTarget(url: gw.base.url + "/x", pins: []) // bootstrap'dan boshqa saqlangan manzil
        store.save(seeded)
        let e = engine(gw, http: FlakyHTTP(gw), ws: conn, store: store)
        await e.start()
        await waitUntil(25, "3 attempts") { conn.lock.withLock { conn.connects } >= 3 }
        let failures = await e.failures
        XCTAssertEqual(failures, 0)
        let fb = await e.stats["fallback_bootstrap"]
        XCTAssertNil(fb, "4xx manzil almashtirish hisobiga qo'shilmaydi")
        let h = await e.held
        XCTAssertEqual(h.url, gw.base.url + "/x")
        // PROTOCOL §2.7.4 / client-rules.json: kodsiz 4xx (429 emas) = `ws_blocked` (DK-NET-5), oddiy backoff (4xx hold yo'q)
        let le = await e.lastError
        XCTAssertEqual(le, "ws_blocked")
        XCTAssertEqual(e.linkBox.currentStatus.dk, "DK-NET-5")
        await e.shutdown()
    }

    // M2: X-DK-Error: proto_unsupported (tana bo'sh) = "Yangilash kerak", qayta urinish yo'q
    func testWsProtoUnsupportedHeaderMeansOutdated() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let conn = RejectingConnector(status: 400, headers: ["x-dk-error": "proto_unsupported"])
        let e = engine(gw, ws: conn)
        await e.start()
        await waitUntil(15, "outdated") { await e.state == .outdated("proto") }
        try await Task.sleep(nanoseconds: 800_000_000)
        XCTAssertEqual(conn.lock.withLock { conn.connects }, 1)
        await e.shutdown()
    }

    // M3 (REST): 429 + Retry-After ro'yxatda ham hold qiladi
    func testRestRetryAfterHoldBlocksManualAndSystemRetries() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let http = FlakyHTTP(gw) { r, n in r.path.hasPrefix("/api/desktop/v1/register/begin") && n == 1 ? .status(429, "rate_limited", ["retry-after": "3"]) : .pass }
        let e = engine(gw, http: http) { $0.registrationRefusalMinMs = 0 }
        await e.start()
        await waitUntil(10, "first 429") { http.calls("/api/desktop/v1/register/begin") >= 1 }
        await waitUntil(5, "hold set") { e.linkBox.holdRemainingMs() > 0 }
        for _ in 0..<3 { await e.nudge(); await e.reconnect(manual: false); await e.reconnect(); try await Task.sleep(nanoseconds: 250_000_000) }
        XCTAssertEqual(http.calls("/api/desktop/v1/register/begin"), 1)
        await waitUntil(15, "online after hold") { await e.state == .online }
        XCTAssertEqual(e.linkBox.holdRemainingMs(), 0)
        await e.shutdown()
    }

    // M5: tarmoq xatosida bir xil intent qayta yuboriladi (2-3 marta), keyin qabul qilinadi
    func testIntentResentAfterNetworkError() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let http = FlakyHTTP(gw) { r, n in r.path.hasPrefix("/api/desktop/v1/vote/intent/") && n <= 2 ? .fail("network") : .pass }
        let e = engine(gw, http: http) { $0.intentRetryDelaysMs = [100, 100] }
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        gw.sendOffer(deviceId: gw.connectedDevices.first!)
        await waitUntil(15, "intent accepted") { await e.stats["intent_accepted"] == 1 }
        XCTAssertEqual(gw.intents.count, 1)
        let retries = await e.stats["intent_retry"]
        XCTAssertEqual(retries, 2)
        XCTAssertTrue(gw.passed("intent_assertion") && gw.passed("intent_sig"))
        await e.shutdown()
    }

    // M5: 4xx (server qarori) qayta yuborilmaydi; urinishlar soni chegaralangan
    func testIntentNotResentOn4xxAndBounded() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let http = FlakyHTTP(gw) { r, _ in r.path.hasPrefix("/api/desktop/v1/vote/intent/") ? .status(409, "offer_used", [:]) : .pass }
        let e = engine(gw, http: http) { $0.intentRetryDelaysMs = [50, 50] }
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        gw.sendOffer(deviceId: gw.connectedDevices.first!)
        await waitUntil(10, "4xx handled") { await e.stats["intent_offer_used"] == 1 }
        XCTAssertEqual(http.calls("/api/desktop/v1/vote/intent/"), 1)
        await e.shutdown()

        let gw2 = try MockGateway()
        defer { gw2.stop() }
        let http2 = FlakyHTTP(gw2) { r, _ in r.path.hasPrefix("/api/desktop/v1/vote/intent/") ? .fail("network") : .pass }
        let e2 = engine(gw2, http: http2) { $0.intentRetryDelaysMs = [50, 50] }
        await e2.start()
        await waitUntil(20, "online2") { await e2.state == .online }
        gw2.sendOffer(deviceId: gw2.connectedDevices.first!)
        await waitUntil(10, "gave up") { await e2.stats["intent_error"] == 1 }
        XCTAssertEqual(http2.calls("/api/desktop/v1/vote/intent/"), 3, "jami 3 urinish (cfg.intentMaxAttempts)")
        await e2.shutdown()
    }

    // M6: Revoked doimiy emas — qo'lda "Qayta ulash" bitta qayta tekshirishga ruxsat; tizim signali (uyg'onish) tiriltirmaydi
    func testRevokedManualRecheck() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let store = MemoryStore()
        let e = engine(gw, store: store)
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        gw.sendRevoke(deviceId: gw.connectedDevices.first!)
        await waitUntil(10, "revoked") { await e.state == .revoked }
        XCTAssertEqual(store.load()?.revoked, true, "holat Keychain'da")
        await e.reconnect(manual: false) // uyqudan uyg'onish
        try await Task.sleep(nanoseconds: 400_000_000)
        let s1 = await e.state
        XCTAssertEqual(s1, .revoked)
        await e.reconnect() // menyu
        await waitUntil(20, "online after manual recheck") { await e.state == .online }
        XCTAssertEqual(store.load()?.revoked, false)
        // yana bekor qilindi: 30 s ichida ikkinchi qo'lda bosish baribir qayta tekshirmaydi (kvota/spam)
        gw.sendRevoke(deviceId: gw.connectedDevices.first!)
        await waitUntil(10, "revoked again") { await e.state == .revoked }
        await e.reconnect()
        try await Task.sleep(nanoseconds: 400_000_000)
        let s2 = await e.state
        XCTAssertEqual(s2, .revoked)
        let n = await e.stats["revoked_recheck"]
        XCTAssertEqual(n, 1)
        await e.shutdown()
    }

    // M6: ilova qayta ishga tushganda (Keychain'da revoked) yana qo'lda tekshirish mumkin
    func testRevokedPersistedThenManualRecheckAfterRelaunch() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let store = MemoryStore()
        let att = FakeAttester(), sg = SoftwareSigner()
        let e1 = engine(gw, store: store, attester: att, signer: sg)
        await e1.start()
        await waitUntil(20, "online") { await e1.state == .online }
        gw.sendRevoke(deviceId: gw.connectedDevices.first!)
        await waitUntil(10, "revoked") { await e1.state == .revoked }
        await e1.shutdown()
        try await Task.sleep(nanoseconds: 300_000_000)
        let e2 = engine(gw, store: store, attester: att, signer: sg)
        await e2.start()
        let s0 = await e2.state
        XCTAssertEqual(s0, .revoked)
        await e2.reconnect(manual: false)
        let s1 = await e2.state
        XCTAssertEqual(s1, .revoked)
        await e2.reconnect()
        await waitUntil(20, "online after relaunch recheck") { await e2.state == .online }
        await e2.shutdown()
    }

    // M9: bitta bad_signature ro'yxatni o'chirmaydi; 3 ta ketma-ket tasdiq kerak
    func testSingleBadSignatureDoesNotWipeRegistration() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let store = MemoryStore()
        let att = FakeAttester(), sg = SoftwareSigner()
        let e1 = engine(gw, store: store, attester: att, signer: sg)
        await e1.start()
        await waitUntil(20, "online") { await e1.state == .online }
        await e1.shutdown()
        try await Task.sleep(nanoseconds: 300_000_000)
        var st = try XCTUnwrap(store.load())
        let id = try XCTUnwrap(st.deviceId)
        st.configCanonical = nil // keyingi ishga tushishda GET /config chaqiriladi
        store.save(st)
        let http = FlakyHTTP(gw) { r, n in r.path.hasPrefix("/api/desktop/v1/config") && n <= 2 ? .status(401, "bad_signature", [:]) : .pass }
        let e2 = engine(gw, http: http, store: store, attester: att, signer: sg) { $0.badSignatureMinGapMs = 200 }
        await e2.start()
        await waitUntil(30, "online again") { await e2.state == .online }
        XCTAssertEqual(store.load()?.deviceId, id, "2 ta bad_signature ro'yxatni o'chirmaydi")
        let unconfirmed = await e2.stats["bad_signature_unconfirmed"]
        XCTAssertEqual(unconfirmed, 2)
        let wiped = await e2.stats["reregister_bad_signature"]
        XCTAssertNil(wiped)
        let streak = await e2.consecutiveBadSignature
        XCTAssertEqual(streak, 0, "muvaffaqiyatdan keyin sanagich nolga")
        await e2.shutdown()
    }

    // 1.1.11: apple_assertion_invalid (WS 4401) da qayta-ro'yxat YO'Q: kalit va deviceId saqlanadi, kunlik ro'yxat limiti sarflanmaydi
    func testAssertionInvalidDoesNotReregister() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.assertionInvalid = true
        let store = MemoryStore()
        let e = engine(gw, store: store) { $0.assertionInvalidHoldMs = 600_000; $0.pauseSliceMs = 50 }
        await e.start()
        await waitUntil(30, "hold") { await e.stats["assertion_invalid_hold"] ?? 0 >= 1 }
        let id = try XCTUnwrap(store.load()?.deviceId)
        XCTAssertNotNil(store.load()?.keyId)
        let wiped = await e.stats["reregister_4401"]
        XCTAssertNil(wiped)
        XCTAssertEqual(gw.registerFinishCalls, 1, "faqat birinchi ro'yxat")
        XCTAssertEqual(store.load()?.deviceId, id)
        await e.shutdown()
    }

    // 1.1.11: saqlangan App Attest kaliti yaroqsiz (muhit o'zgargan) => hello yuborilmasdan yopilish sikli emas, yangi kalit bilan qayta ro'yxat
    func testInvalidAssertionKeyReregisters() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let store = MemoryStore()
        let e1 = engine(gw, store: store, attester: FakeAttester())
        await e1.start()
        await waitUntil(20, "online") { await e1.state == .online }
        await e1.shutdown()
        try await Task.sleep(nanoseconds: 300_000_000)
        let oldKey = try XCTUnwrap(store.load()?.keyId)
        let e2 = engine(gw, store: store, attester: FakeAttester()) { $0.registrationRefusalMinMs = 0 }
        await e2.start()
        await waitUntil(40, "reregister") { await e2.stats["reregister_assert_key"] == 1 }
        await waitUntil(20, "online again") { await e2.state == .online }
        XCTAssertNotEqual(store.load()?.keyId, oldKey, "yangi App Attest kaliti")
        XCTAssertEqual(gw.registerFinishCalls, 2)
        await e2.shutdown()
    }

    /// Eski keyId'lar uchun assertion `dc_0` (unknownSystemFailure) beradi; yangi kalitlar ishlaydi (FakeAttester ustida).
    final class DCFailAttester: AppAttester, @unchecked Sendable {
        let inner = FakeAttester()
        let bad: Set<String>
        init(bad: Set<String>) { self.bad = bad }
        var isSupported: Bool { inner.isSupported }
        func generateKey() async throws -> String { try await inner.generateKey() }
        func attestKey(_ k: String, clientDataHash: Data) async throws -> Data { try await inner.attestKey(k, clientDataHash: clientDataHash) }
        func generateAssertion(_ k: String, clientDataHash: Data) async throws -> Data {
            if bad.contains(k) { throw AttestError.other("dc_0") }
            return try await inner.generateAssertion(k, clientDataHash: clientDataHash)
        }
    }

    // 1.1.11: invalidKey emas, boshqa DCError (dc_0) ketma-ket 3 marta => qayta ro'yxat; xato menyuga/diagnostikaga "attest_dc_0" bo'lib chiqadi
    func testRepeatedDCErrorOnAssertionReregisters() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let store = MemoryStore()
        let e1 = engine(gw, store: store, attester: FakeAttester())
        await e1.start()
        await waitUntil(20, "online") { await e1.state == .online }
        await e1.shutdown()
        try await Task.sleep(nanoseconds: 300_000_000)
        let oldKey = try XCTUnwrap(store.load()?.keyId)
        let att = DCFailAttester(bad: [oldKey])
        let e2 = engine(gw, store: store, attester: att) { $0.registrationRefusalMinMs = 0; $0.backoffBaseMs = 20; $0.backoffCapMs = 50 }
        await e2.start()
        await waitUntil(60, "reregister") { await e2.stats["reregister_assert_key"] == 1 }
        await waitUntil(20, "online again") { await e2.state == .online }
        XCTAssertNotEqual(store.load()?.keyId, oldKey)
        await e2.shutdown()
    }

    func testThreeConsecutiveBadSignaturesWipeRegistration() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let store = MemoryStore()
        let att = FakeAttester(), sg = SoftwareSigner()
        let e1 = engine(gw, store: store, attester: att, signer: sg)
        await e1.start()
        await waitUntil(20, "online") { await e1.state == .online }
        await e1.shutdown()
        try await Task.sleep(nanoseconds: 300_000_000)
        var st = try XCTUnwrap(store.load())
        st.configCanonical = nil
        store.save(st)
        let http = FlakyHTTP(gw) { r, n in r.path.hasPrefix("/api/desktop/v1/config") && n <= 3 ? .status(401, "bad_signature", [:]) : .pass }
        let e2 = engine(gw, http: http, store: store, attester: att, signer: sg) { $0.badSignatureMinGapMs = 200; $0.registrationRefusalMinMs = 0 }
        await e2.start()
        await waitUntil(40, "wiped after 3") { await e2.stats["reregister_bad_signature"] == 1 }
        await e2.shutdown()
    }

    // M8 + M11: diagnostika JSON: qisqa, identifikatorsiz; app_confirm holatga yoziladi
    func testDiagnosticsJSONHasNoIdentifiersAndReportsAppConfirm() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.appConfirm = true
        let e = engine(gw)
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        XCTAssertTrue(e.linkBox.appConfirm)
        let id = gw.connectedDevices.first!
        let reg = await e.st.regNumber ?? "-"
        let key = await e.st.keyId ?? "-"
        let text = await e.diagnosticsJSON()
        let j = try OBCJ1.parse(Data(text.utf8))
        XCTAssertEqual(j["state"], "online")
        XCTAssertEqual(j["dk"], "DK-OK-0")
        XCTAssertEqual(j["app_version"], "1.0.1")
        XCTAssertEqual(j["app_confirm"], true)
        XCTAssertEqual(j["registered"], true)
        XCTAssertNotNil(j["clock_offset_ms"]?.int)
        XCTAssertLessThan(text.utf8.count, 2048)
        let install = await e.st.installId
        for secret in [id, reg, key, gw.base.url, "127.0.0.1", install] { XCTAssertFalse(text.contains(secret), "diagnostika sirni oshkor qildi") }
        XCTAssertNil(j["device_id"]); XCTAssertNil(j["reg_number"]); XCTAssertNil(j["pins"])
        await e.shutdown()
    }

    func testDiagnosticsKeepsRecentErrorCodes() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let conn = RejectingConnector(status: 429, headers: ["retry-after": "1"])
        let e = engine(gw, ws: conn)
        await e.start()
        await waitUntil(15, "rate_limited") { await e.lastError == "rate_limited" }
        let j = try OBCJ1.parse(Data(await e.diagnosticsJSON().utf8))
        XCTAssertEqual(j["last_errors"]?.array?.first?["code"], "rate_limited")
        XCTAssertNotNil(j["hold_remaining_s"]?.int)
        await e.shutdown()
    }
}
