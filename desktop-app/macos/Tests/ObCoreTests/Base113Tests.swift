// macOS 1.1.3: E-BASE-5 o'lik qulfi tuzatmasi (M-A), "Serverga ulanib bo'lmadi" menyusi (M-C).
// macOS 1.1.4: M-B spec bo'yicha moslandi (PROTOCOL §2.4 band 6): `alt_bases: [{base_url, tls_pins}]`, halqa, 2 xato, Cloudflare 520..530.
// Hisobot: ob-docs/hisobot/2026-11-30-desktop-macos-113.md, 2026-11-30-desktop-macos-114.md
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

/// Manzil bo'yicha "yetib boriladimi" boshqaruvchi transport: `up` ichidagi base'lar mock gateway'ga uzatiladi, qolgani `network` xatosi.
final class RoutedNet: HTTPTransport, WSConnector, @unchecked Sendable {
    let gw: MockGateway
    let lock = NSLock()
    var up: Set<String> = []
    /// 1.1.4: bu base'lar HTTP javob beradi, lekin Cloudflare status bilan (520..530); WS upgrade ham shu status bilan rad etiladi
    var edgeStatus: [String: Int] = [:]
    /// S9: edge javobi sarlavhalari (masalan `retry-after`)
    var edgeHeaders: [String: [String: String]] = [:]
    var attempts: [String: Int] = [:]
    /// 1.1.9: yuborilgan so'rovlar (method, path, Content-Type, tana bo'shmi) — WAF Content-Type'siz tanani 405 bilan kesadi
    var sent: [(method: String, path: String, contentType: String?, empty: Bool)] = []
    init(_ gw: MockGateway, up: Set<String>) { self.gw = gw; self.up = up }
    func setUp(_ s: Set<String>) { lock.withLock { up = s } }
    func tried(_ url: String) -> Int { lock.withLock { attempts[url] ?? 0 } }
    func reachable(_ b: BaseTarget) -> Bool {
        lock.withLock { attempts[b.url, default: 0] += 1; return up.contains(b.url) }
    }
    func send(_ request: HTTPRequest, base: BaseTarget) async throws -> HTTPResponse {
        if let st = lock.withLock({ edgeStatus[base.url] }) { _ = reachable(base); return HTTPResponse(status: st, headers: lock.withLock { edgeHeaders[base.url] ?? [:] }, body: Data("<html>edge</html>".utf8)) }
        guard reachable(base) else { throw TransportError("network") }
        lock.withLock { sent.append((request.method, request.path, request.headers["Content-Type"], request.body.isEmpty)) }
        return try await PosixHTTP().send(request, base: gw.base)
    }
    func connect(base: BaseTarget, headers: [String: String]) async throws -> WSConnection {
        guard reachable(base) else { throw TransportError("network") }
        return try await PosixWSConnector().connect(base: gw.base, headers: headers)
    }
}

final class Base113UnitTests: XCTestCase {
    let a = testPin("A"), b = testPin("B"), c = testPin("C"), d = testPin("D")

    func testEdgeUnavailableRule() {
        let html = Data("<html>502 Bad Gateway</html>".utf8)
        XCTAssertTrue(BaseRotation.isEdgeUnavailable(status: 502, headers: [:], body: html))
        XCTAssertTrue(BaseRotation.isEdgeUnavailable(status: 504, headers: ["content-type": "text/html"], body: Data()))
        XCTAssertFalse(BaseRotation.isEdgeUnavailable(status: 502, headers: ["retry-after": "30"], body: html))
        XCTAssertFalse(BaseRotation.isEdgeUnavailable(status: 502, headers: ["retry-after": "1"], body: html))
        // tana error.retry_after > 0 ham Retry-After (birinchi manba)
        XCTAssertFalse(BaseRotation.isEdgeUnavailable(status: 504, headers: [:], body: Data(#"{"error":{"code":"maintenance","retry_after":5}}"#.utf8)))
        XCTAssertTrue(BaseRotation.isEdgeUnavailable(status: 502, headers: [:], body: Data(#"{"error":{"code":"x","retry_after":0}}"#.utf8)))
        // HTTP-sana / noto'g'ri qiymat = berilmagan (§2.7)
        XCTAssertTrue(BaseRotation.isEdgeUnavailable(status: 504, headers: ["retry-after": "Fri, 04 Dec 2026 07:00:00 GMT"], body: Data()))
        XCTAssertTrue(BaseRotation.isEdgeUnavailable(status: 502, headers: ["retry-after": "0"], body: Data()))
        for st in [0, 200, 404, 429, 500, 503, 520, 530] { XCTAssertFalse(BaseRotation.isEdgeUnavailable(status: st, headers: [:], body: Data()), "\(st)") }
        // vektor holatlari (base.json transport_failure, retry_after_s)
        for (st, ra, exp) in [(502, 0, true), (504, 0, true), (502, 30, false), (504, 5, false), (503, 30, false), (502, 1, false), (520, 30, true), (503, 0, false)] {
            XCTAssertEqual(BaseRotation.isTransportFailure(status: st, retryAfterS: ra), exp, "\(st)/\(ra)")
        }
        XCTAssertEqual(ReasonCode.dk(.offline, lastError: "edge_unavailable"), "DK-SRV-2")
    }

    func testRotationOrderDedupAndNext() {
        let boot = BaseTarget(url: "https://ob.test", pins: [a, b])
        let pub = BaseTarget(url: "https://pub.ob.test", pins: [c])           // spec: https alt_base uchun >= 1 pin yetarli
        let lan = BaseTarget(url: "http://10.0.0.5:8090", pins: [])
        let tunnel = BaseTarget(url: "https://tun.ob.test", pins: [a, c])
        // prod: http (LAN) va pinsiz https tashlanadi; takror url tashlanadi; tartib = bootstrap, alt..., lastGood
        let prodList = BaseRotation.candidates(bootstrap: boot, alt: [lan, pub, pub, BaseTarget(url: "https://nopin.ob.test", pins: [])],
                                               lastGood: tunnel, prod: true, allowHTTP: false)
        XCTAssertEqual(prodList.map(\.url), ["https://ob.test", "https://pub.ob.test", "https://tun.ob.test"])
        // dev: LAN http ham kiradi
        let devList = BaseRotation.candidates(bootstrap: boot, alt: [lan, pub], lastGood: boot, prod: false, allowHTTP: true)
        XCTAssertEqual(devList.map(\.url), ["https://ob.test", "http://10.0.0.5:8090", "https://pub.ob.test"])
        // halqa: oxirgidan keyin yana bootstrap
        XCTAssertEqual(BaseRotation.next(after: boot, in: prodList)?.url, "https://pub.ob.test")
        XCTAssertEqual(BaseRotation.next(after: pub, in: prodList)?.url, "https://tun.ob.test")
        XCTAssertEqual(BaseRotation.next(after: tunnel, in: prodList)?.url, "https://ob.test")
        // ro'yxatda yo'q (ko'chirilgan) base = bootstrap
        XCTAssertEqual(BaseRotation.next(after: BaseTarget(url: "https://moved.ob.test", pins: [a, b]), in: prodList)?.url, "https://ob.test")
        // bitta nomzod: aylanish yo'q
        XCTAssertNil(BaseRotation.next(after: boot, in: [boot]))
        // eng ko'pi: bootstrap + 4 alt + lastGood
        let many = (1...6).map { BaseTarget(url: "https://a\($0).ob.test", pins: [a]) }
        let full = BaseRotation.candidates(bootstrap: boot, alt: many, lastGood: tunnel, prod: true, allowHTTP: false)
        XCTAssertEqual(full.map(\.url), ["https://ob.test", "https://a1.ob.test", "https://a2.ob.test", "https://a3.ob.test", "https://a4.ob.test", "https://tun.ob.test"])
        XCTAssertEqual(BaseRotation.rotateAfter, 2)
    }

    func testBootstrapAltBasesParse() throws {
        func P(_ s: String, prod: Bool = true) throws -> (primary: BaseTarget, alt: [BaseTarget])? {
            BootstrapList.parse(try OBCJ1.parse(Data(s.utf8)), prod: prod, allowHTTP: !prod)
        }
        let r = try XCTUnwrap(P(#"""
        {"base_url":"https://ob.test","pins":["\#(a)","\#(b)"],"x_unknown":1,
         "alt_bases":[{"base_url":"https://pub.ob.test","tls_pins":["\#(c)"]},{"base_url":"https://ob.test","tls_pins":["\#(c)"]},{"base_url":"https://pub.ob.test","tls_pins":["\#(d)"]}]}
        """#))
        XCTAssertEqual(r.primary, BaseTarget(url: "https://ob.test", pins: [a, b]))
        XCTAssertEqual(r.alt, [BaseTarget(url: "https://pub.ob.test", pins: [c])], "takror (asosiy va avvalgi alt) tashlanadi")
        // alt_bases yo'q = bo'sh
        XCTAssertEqual(try XCTUnwrap(P(#"{"base_url":"https://ob.test","pins":["\#(a)","\#(b)"]}"#)).alt, [])
        // 4 dan ortiq XOM yozuv (spec 3e721c6): butun bootstrap yaroqsiz; aynan 4 ta (takrorlar bilan ham) yaroqli
        let five = (1...5).map { #"{"base_url":"https://a\#($0).ob.test","tls_pins":["\#(a)"]}"# }.joined(separator: ",")
        XCTAssertNil(try P(#"{"base_url":"https://ob.test","pins":["\#(a)","\#(b)"],"alt_bases":[\#(five)]}"#))
        let four = (1...4).map { #"{"base_url":"https://a\#($0).ob.test","tls_pins":["\#(a)"]}"# }.joined(separator: ",")
        XCTAssertEqual(try XCTUnwrap(P(#"{"base_url":"https://ob.test","pins":["\#(a)","\#(b)"],"alt_bases":[\#(four)]}"#)).alt.count, 4)
        // 5 xom yozuv, ulardan biri takror: baribir yaroqsiz (xom son sanaladi)
        XCTAssertNil(try P(#"{"base_url":"https://ob.test","pins":["\#(a)","\#(b)"],"alt_bases":[\#(four),{"base_url":"https://a1.ob.test","tls_pins":["\#(a)"]}]}"#))
        // qat'iy (Windows kabi): pinsiz https, noto'g'ri url, prodda http, noto'g'ri element = bootstrap to'liq emas (nil)
        for bad in [#"{"base_url":"https://pub.ob.test"}"#, #"{"base_url":"https://pub.ob.test","tls_pins":[]}"#, #"{"base_url":"pub.ob.test","tls_pins":["\#(a)"]}"#,
                    #"{"base_url":"http://10.0.0.5:8090"}"#, "5", #"{"nourl":1}"#] {
            XCTAssertNil(try P(#"{"base_url":"https://ob.test","pins":["\#(a)","\#(b)"],"alt_bases":[\#(bad)]}"#), bad)
        }
        // dev: http alt pinsiz ruxsat
        XCTAssertEqual(try XCTUnwrap(P(#"{"base_url":"http://10.0.0.5:8090","alt_bases":[{"base_url":"http://10.0.0.6:8090"}]}"#, prod: false)).alt.map(\.url), ["http://10.0.0.6:8090"])
        // eski 1.1.3 nomlari (`fallbacks`/`bases`) endi hujjatlanmagan: e'tiborsiz
        XCTAssertEqual(try XCTUnwrap(P(#"{"base_url":"https://ob.test","pins":["\#(a)","\#(b)"],"fallbacks":[{"url":"https://x.ob.test","pins":["\#(a)"]}]}"#)).alt, [])
        XCTAssertNil(try P("{}"))
    }

    func testPersistedStateNewFieldsOptional() throws {
        let old = #"{"installId":"abc","bootstrapLockSeq":4}"#
        let s = try JSONDecoder().decode(PersistedState.self, from: Data(old.utf8))
        XCTAssertEqual(s.bootstrapLockSeq, 4)
        XCTAssertNil(s.pendingLockSeq)
        XCTAssertNil(s.lastGood)
        var n = PersistedState(installId: "x")
        n.pendingLockSeq = 9; n.lastGood = BaseTarget(url: "https://t.test", pins: [a, b])
        let back = try JSONDecoder().decode(PersistedState.self, from: JSONEncoder().encode(n))
        XCTAssertEqual(back.pendingLockSeq, 9)
        XCTAssertEqual(back.lastGood?.url, "https://t.test")
    }

    // M-C: 5 tilda "Serverga ulanib bo'lmadi (DK-NET-x)" + "Keyingi urinish: HH:mm"; manzil/IP/kalit yo'q
    func testMenuUnreachableAllLanguages() {
        let tz = TimeZone(secondsFromGMT: 5 * 3600)!
        let now: Int64 = 1_700_000_000_000 // 03:13 (+5)
        let expect = ["uz": "Serverga ulanib bo'lmadi", "oz": "Серверга уланиб бўлмади", "ru": "Не удалось подключиться к серверу",
                      "en": "Cannot reach the server", "kp": "Serverge jalg'anıp bolmadı"]
        for l in StatusText.languages {
            for dk in ["DK-NET-1", "DK-NET-2", "DK-NET-4"] {
                let m = MenuModel.build(state: .offline, dk: dk, reg: nil, lang: l, boot: BootProgress(), holdRemainingMs: 0, nowMs: now, tz: tz, retryRemainingMs: 90_000)
                XCTAssertEqual(m.statusLine, "\(expect[l]!) (\(dk))")
                let h = try? XCTUnwrap(m.holdLine)
                XCTAssertTrue(h?.hasSuffix("03:14") == true, "\(l): \(String(describing: h))")
                XCTAssertFalse(h?.contains("{0}") ?? true)
                for s in [m.statusLine, h ?? ""] {
                    XCTAssertNil(regexMatch("https?://|[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}|sha256/", s), s)
                }
                XCTAssertNotNil(m.nextStep)
            }
            // retry vaqti noma'lum: faqat holat (keyingi urinish qatori yo'q)
            XCTAssertNil(MenuModel.build(state: .offline, dk: "DK-NET-1", reg: nil, lang: l, boot: BootProgress(), holdRemainingMs: 0, nowMs: now, tz: tz).holdLine)
            // DK-NET bo'lmasa o'zgarmaydi; onlayn ham
            XCTAssertTrue(MenuModel.build(state: .offline, dk: "DK-SRV-2", reg: nil, lang: l, boot: BootProgress(), holdRemainingMs: 0, nowMs: now, tz: tz,
                                          retryRemainingMs: 5000).statusLine.hasPrefix(StatusText.text("status", lang: l)))
            XCTAssertEqual(MenuModel.build(state: .online, dk: "DK-OK-0", reg: nil, lang: l, boot: BootProgress(), holdRemainingMs: 0, nowMs: now, tz: tz,
                                           retryRemainingMs: 5000).statusLine, StatusText.statusLine(.online, dk: "DK-OK-0", reg: nil, lang: l))
        }
    }
}

final class Base113E2ETests: XCTestCase {
    let lan = BaseTarget(url: "http://192.0.2.10:8090", pins: [])     // bootstrap (LAN; test: kompyuter LAN'ga yetmaydi)
    let tunnel = BaseTarget(url: "http://192.0.2.20:8090", pins: [])  // ko'chirilgan base (tunnel)
    let pub = BaseTarget(url: "http://192.0.2.30:8090", pins: [])     // bootstrap zaxira ro'yxatidagi ommaviy manzil (dev: http)

    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    func engine(_ gw: MockGateway, net: RoutedNet, store: MemoryStore, alt: [BaseTarget] = []) -> Engine {
        var c = EngineConfig(app: AppInfo(version: "1.1.4", build: "base114"), bootstrap: lan, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                             srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                             extendedTamperFlags: false)
        c.bootstrapAltBases = alt
        c.backoffCapMs = 120; c.backoffBaseMs = 20; c.pauseSliceMs = 20
        return Engine(config: c, http: net, ws: net, attester: FakeAttester(), probe: FakeProbe(), store: store, signer: SoftwareSigner())
    }

    func seeded(held: BaseTarget) -> MemoryStore {
        let store = MemoryStore()
        var s = PersistedState(installId: SecureRandom.nonce16())
        s.held = held
        store.save(s)
        return store
    }

    // M-A: LAN yetib bo'lmaydi + tunnel vaqtincha o'chadi -> tunnel qaytganda ilova O'ZI tiklanadi (avval: o'lik qulf, abadiy oflayn)
    func testLanUnreachableTunnelDownRecoversWhenTunnelReturns() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.baseBlock = ["url": .string(tunnel.url), "pins": []] // server config base = tunnel (E-BASE-1)
        let net = RoutedNet(gw, up: [tunnel.url])
        let store = seeded(held: tunnel)
        let e = engine(gw, net: net, store: store)
        await e.start()
        await waitUntil(20, "online via tunnel") { await e.state == .online }
        XCTAssertEqual(store.load()?.lastGood?.url, tunnel.url, "haqiqatan javob bergan base eslab qolindi")

        // tunnel o'chdi, LAN avvaldan yetib bo'lmaydi
        net.setUp([])
        await e.reconnect()
        await waitUntil(30, "fallback to bootstrap and rotate back") {
            let f = await e.stats["fallback_bootstrap"] ?? 0, r = await e.stats["base_rotate"] ?? 0
            return f >= 1 && r >= 1
        }
        XCTAssertGreaterThan(net.tried(lan.url), 0, "bootstrap'ga urinib ko'rildi")
        let st1 = store.load()
        XCTAssertEqual(st1?.bootstrapLockSeq, 0, "bootstrap javob bermadi: qulf O'RNATILMAGAN")
        XCTAssertNotNil(st1?.pendingLockSeq, "qulf faqat kutilmoqda")
        let dk = e.linkBox.currentStatus.dk
        XCTAssertTrue(dk.hasPrefix("DK-NET-"), dk)
        await waitUntil(5, "retry time published") { e.linkBox.retryRemainingMs() > 0 || net.tried(self.tunnel.url) > 5 }

        // tunnel qaytdi
        net.setUp([tunnel.url])
        await waitUntil(30, "recovered by itself") { await e.state == .online }
        let h = await e.held
        XCTAssertEqual(h.url, tunnel.url)
        await e.shutdown()
    }

    // M-A: bootstrap HAQIQATAN javob bergach qulf qo'llanadi (E-BASE-5 asl ma'nosi saqlanadi)
    func testLockAppliedOnlyWhenBootstrapActuallyAnswers() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.baseBlock = ["url": .string(tunnel.url), "pins": []]
        let net = RoutedNet(gw, up: [tunnel.url])
        let store = seeded(held: tunnel)
        let e = engine(gw, net: net, store: store)
        await e.start()
        await waitUntil(20, "online via tunnel") { await e.state == .online }
        net.setUp([])
        await e.reconnect()
        await waitUntil(30, "fell back to bootstrap") { await e.stats["fallback_bootstrap"] ?? 0 >= 1 }
        XCTAssertEqual(store.load()?.bootstrapLockSeq, 0)
        // LAN qaytdi, tunnel hamon yo'q: bootstrap javob beradi
        net.setUp([lan.url])
        await waitUntil(30, "online via bootstrap") { let h = await e.held; return await e.state == .online && h.url == self.lan.url }
        let st = try XCTUnwrap(store.load())
        XCTAssertGreaterThan(st.bootstrapLockSeq, 0, "bootstrap javob berdi: qulf qo'llandi")
        XCTAssertNil(st.pendingLockSeq)
        XCTAssertEqual(st.lastGood?.url, lan.url)
        await e.shutdown()
    }

    // M-B (1.1.4): bootstrap (LAN) yetib bo'lmaydi, alt_bases dagi ommaviy manzil ishlaydi -> tartib bilan topiladi
    func testFallbackListReachesPublicAddress() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let net = RoutedNet(gw, up: [pub.url])
        let store = seeded(held: lan) // yangi o'rnatish: held = bootstrap
        let e = engine(gw, net: net, store: store, alt: [pub])
        await e.start()
        await waitUntil(30, "online via fallback list") { await e.state == .online }
        let h = await e.held
        XCTAssertEqual(h.url, pub.url)
        XCTAssertGreaterThan(net.tried(lan.url), 0, "avval bootstrap sinaldi")
        let rot = await e.stats["base_rotate"] ?? 0
        XCTAssertGreaterThanOrEqual(rot, 1)
        await e.shutdown()
    }

    // §2.4 band 6: aynan 2 ketma-ket transport xatosidan keyin keyingi manzil (3 emas)
    func testRotatesAfterExactlyTwoTransportFailures() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let net = RoutedNet(gw, up: [pub.url])
        let e = engine(gw, net: net, store: seeded(held: lan), alt: [pub])
        await e.start()
        await waitUntil(20, "rotated to alt") { await e.held.url == self.pub.url }
        XCTAssertEqual(net.tried(lan.url), 2, "bootstrap'ga aynan 2 urinish, keyin keyingi manzil")
        await e.shutdown()
    }

    // §2.4 band 6: Cloudflare 520..530 = transport xatosi (server javobi emas): halqa aylanadi
    func testCloudflare52xCountsAsTransportFailure() async throws {
        for code in [520, 522, 530] {
            let gw = try MockGateway()
            defer { gw.stop() }
            let net = RoutedNet(gw, up: [pub.url])
            net.lock.withLock { net.edgeStatus[lan.url] = code }
            let e = engine(gw, net: net, store: seeded(held: lan), alt: [pub])
            await e.start()
            await waitUntil(20, "rotated from \(code)") { let h = await e.held; return await e.state == .online && h.url == self.pub.url }
            XCTAssertEqual(net.tried(lan.url), 2, "\(code): 2 ta transport xatosi")
            await e.shutdown()
        }
        // 503 (520..530 emas) = server javobi: halqa aylanmaydi (failures hisoblanmaydi)
        let gw = try MockGateway()
        defer { gw.stop() }
        let net = RoutedNet(gw, up: [pub.url])
        net.lock.withLock { net.edgeStatus[lan.url] = 503 }
        let e = engine(gw, net: net, store: seeded(held: lan), alt: [pub])
        await e.start()
        try? await Task.sleep(nanoseconds: 600_000_000)
        let f = await e.failures, h = await e.held
        XCTAssertEqual(f, 0)
        XCTAssertEqual(h.url, lan.url)
        await e.shutdown()
    }

    // 1.1.9: demo perimetri WAF Content-Type'siz tanani 405 bilan kesadi: har POST JSON tanasi va aniq Content-Type bilan ketadi
    func testEveryPostHasJSONContentType() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let net = RoutedNet(gw, up: [lan.url])
        let e = engine(gw, net: net, store: MemoryStore())
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        await e.shutdown()
        let posts = net.lock.withLock { net.sent.filter { $0.method == "POST" } }
        XCTAssertTrue(posts.contains { $0.path.hasSuffix("/register/begin") } && posts.contains { $0.path.hasSuffix("/register/finish") }, "\(posts.map(\.path))")
        for p in posts {
            XCTAssertEqual(p.contentType, "application/json; charset=utf-8", p.path)
            XCTAssertFalse(p.empty, "\(p.path): bo'sh tana")
        }
        // tanasiz so'rov Content-Type olmaydi (GET)
        XCTAssertTrue(net.lock.withLock { net.sent.filter { $0.method == "GET" }.allSatisfy { $0.empty } })
    }

    // S9 (2026-12-04): o'z edge'imiz upstream'siz 502/504 (Retry-After'siz) = transport xatosi -> halqa aylanadi; Retry-After bilan = server javobi
    func testEdge502And504WithoutRetryAfterRotate() async throws {
        for code in [502, 504] {
            let gw = try MockGateway()
            defer { gw.stop() }
            let net = RoutedNet(gw, up: [pub.url])
            net.lock.withLock { net.edgeStatus[lan.url] = code }
            let e = engine(gw, net: net, store: seeded(held: lan), alt: [pub])
            await e.start()
            await waitUntil(20, "rotated from \(code)") { let h = await e.held; return await e.state == .online && h.url == self.pub.url }
            XCTAssertEqual(net.tried(lan.url), 2, "\(code): 2 ta transport xatosi")
            await e.shutdown()
        }
        for (code, headers) in [(502, ["retry-after": "30"]), (504, ["retry-after": "5"])] {
            let gw = try MockGateway()
            defer { gw.stop() }
            let net = RoutedNet(gw, up: [pub.url])
            net.lock.withLock { net.edgeStatus[lan.url] = code; net.edgeHeaders[lan.url] = headers }
            let e = engine(gw, net: net, store: seeded(held: lan), alt: [pub])
            await e.start()
            try? await Task.sleep(nanoseconds: 600_000_000)
            let f = await e.failures, h = await e.held
            XCTAssertEqual(f, 0, "\(code) + Retry-After = server javobi")
            XCTAssertEqual(h.url, lan.url)
            await e.shutdown()
        }
    }

    // §2.4 band 6: config seq qulfi halqani to'xtatmaydi: bootstrap va ko'chirilgan base o'lik, alt ishlaydi -> alt'ga yetib boradi
    func testLockDoesNotStopRing() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.baseBlock = ["url": .string(tunnel.url), "pins": []]
        let net = RoutedNet(gw, up: [tunnel.url])
        let e = engine(gw, net: net, store: seeded(held: tunnel), alt: [pub])
        await e.start()
        await waitUntil(20, "online via tunnel") { await e.state == .online }
        net.setUp([pub.url]) // tunnel va LAN o'ldi, faqat alt
        await e.reconnect()
        await waitUntil(40, "ring reaches alt") { let h = await e.held; return await e.state == .online && h.url == self.pub.url }
        XCTAssertGreaterThan(net.tried(lan.url), 0)
        await e.shutdown()
    }
}
