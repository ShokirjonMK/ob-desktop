// macOS audit 2026-11-28 regressiya testlari (ob-docs/hisobot/2026-11-28-desktop-macos-audit.md, topilmalar A-*).
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

final class AuditTests: XCTestCase {
    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    func engine(_ gw: MockGateway, linkPerMinute: Int = 6, log: StateLog = StateLog()) -> Engine {
        var cfg = EngineConfig(app: AppInfo(version: "1.0.0", build: "audit"), bootstrap: gw.base, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                               srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                               extendedTamperFlags: false)
        cfg.linkPerMinute = linkPerMinute
        return Engine(config: cfg, http: PosixHTTP(), ws: PosixWSConnector(), attester: FakeAttester(), probe: FakeProbe(), store: MemoryStore(),
                      signer: SoftwareSigner(), onState: { log.add($0) })
    }

    // A-1: assertion navbati token bilan; eskirgan/boshqa egasining tokeni ijarani bo'shatmaydi
    func testAssertQueueReleaseIsTokenBound() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let e = engine(gw)
        let a = await e.acquireAssert(holdMs: 60_000)
        let got = TokenBox()
        let waiter = Task { got.set(await e.acquireAssert(holdMs: 60_000)) }
        try? await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertNil(got.value, "navbat band: ikkinchi kutadi")
        await e.releaseAssert(a - 1)        // eskirgan token (masalan hb_ack yoki eski sessiya)
        await e.releaseAssert(a + 7)        // begona token
        try? await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertNil(got.value, "begona token ijarani bo'shatmasligi kerak")
        await e.releaseAssert(a)            // egasi
        await waiter.value
        let b = try XCTUnwrap(got.value)
        XCTAssertNotEqual(a, b)
        await e.releaseAssert(a)            // ikkinchi marta eski token: B ning ijarasi qoladi
        let held = await e.assertHeld
        XCTAssertTrue(held)
        await e.releaseAssert(b)
        let free = await e.assertHeld
        XCTAssertFalse(free)
    }

    // A-1: ijara muddati tugasa navbat o'zi keyingisiga o'tadi
    func testAssertLeaseExpires() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let e = engine(gw)
        _ = await e.acquireAssert(holdMs: 150)
        let t0 = Date()
        let b = await e.acquireAssert(holdMs: 60_000)
        XCTAssertGreaterThan(Date().timeIntervalSince(t0), 0.1)
        await e.releaseAssert(b)
    }

    // A-5: APPLE.md §7 (imzolangan hb soni) va server WsSession (seq) talqinlari birlashmasi
    func testHbNeedsAssertionRule() {
        XCTAssertTrue(Engine.hbNeedsAssertion(seq: 1, signedCount: 1, every: 1))
        // sign_every = 2, assert_every = 2: seq 2,4,6 imzolangan (signedCount 1,2,3); server seq 2 va 6 da ham talab qiladi
        XCTAssertTrue(Engine.hbNeedsAssertion(seq: 2, signedCount: 1, every: 2))
        XCTAssertTrue(Engine.hbNeedsAssertion(seq: 4, signedCount: 2, every: 2))
        XCTAssertTrue(Engine.hbNeedsAssertion(seq: 6, signedCount: 3, every: 2))
        // sign_every = 3, assert_every = 2: seq 3 (count 1) kerak emas, seq 6 (count 2) kerak
        XCTAssertFalse(Engine.hbNeedsAssertion(seq: 3, signedCount: 1, every: 2))
        XCTAssertTrue(Engine.hbNeedsAssertion(seq: 6, signedCount: 2, every: 2))
        XCTAssertTrue(Engine.hbNeedsAssertion(seq: 5, signedCount: 5, every: 0), "every <= 0 = 1")
    }

    // A-5 E2E: server seq qoidasi (sign_every = 2, assert_every = 2, config'da e'lon qilingan) bilan 4401 bo'lmaydi
    func testAssertEveryServerSeqRuleStaysOnline() async throws {
        try await assertEveryScenario(bySeq: true)
    }

    func testAssertEverySpecSignedCountRuleStaysOnline() async throws {
        try await assertEveryScenario(bySeq: false)
    }

    func assertEveryScenario(bySeq: Bool) async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.hbSignEvery = 2
        gw.assertEvery = 2
        gw.assertRuleBySeq = bySeq
        gw.advertiseAssertEvery = true
        let e = engine(gw)
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        await waitUntil(20, "6 hb") { gw.count("ws_hb_chain") >= 6 }
        XCTAssertEqual(gw.failures.map { "\($0.name) \($0.extra)" }, [])
        let ready = await e.stats["ready"]
        XCTAssertEqual(ready, 1, "qayta ulanish (4401) bo'lmasligi kerak")
        XCTAssertEqual(gw.counterReplayRejects, 0)
        await e.shutdown()
    }

    // A-3 + A-4: ready'gacha yopilishlar backoff'ni oshiradi; har sessiya ulanishi yopiladi (oqish yo'q)
    func testPreReadyClosesBackOffAndCloseConnections() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.rejectHelloTimes = 2
        let open0 = PosixWSConnection.openCount
        let e = engine(gw)
        await e.start()
        await waitUntil(25, "online after 2 rejections") { await e.state == .online }
        let peak = await e.peakReconnectAttempt
        XCTAssertEqual(peak, 2, "ketma-ket ready'gacha yopilish backoff urinishini oshirishi kerak")
        let now = await e.reconnectAttempt
        XCTAssertEqual(now, 0, "ready = backoff nolga")
        XCTAssertEqual(gw.wsConnects, 3)
        XCTAssertLessThanOrEqual(PosixWSConnection.openCount - open0, 1, "faqat joriy ulanish ochiq bo'lishi kerak")
        await e.shutdown()
        try? await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertEqual(PosixWSConnection.openCount - open0, 0, "barcha WS ulanishlari yopilgan")
    }

    // A-7: server v1 ni o'chirgan (desktop.protocol.min_version = 2): proto_unsupported = "Yangilash kerak", cheksiz backoff emas
    func testProtoUnsupportedIsOutdated() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.protoUnsupported = true
        let e = engine(gw)
        await e.start()
        await waitUntil(10, "outdated(proto)") { await e.state == .outdated("proto") }
        let st = e.linkBox.currentStatus
        XCTAssertEqual(st.state, "update_required")
        XCTAssertEqual(st.dk, "DK-VER-1")
    }

    // A-8: 4050 + `error desktop_disabled` = DISABLED; error freymisiz 4050 (admin uzdi) = backoff, DISABLED emas
    func test4050DistinguishesKillSwitchFromAdminDisconnect() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let e = engine(gw)
        await e.start()
        await waitUntil(15, "online") { await e.state == .online }
        let id = gw.connectedDevices.first!
        gw.closePeer(deviceId: id, code: 4050)
        await waitUntil(5, "offline") { await e.state == .offline }
        try? await Task.sleep(nanoseconds: 500_000_000)
        let s1 = await e.state
        XCTAssertEqual(s1, .offline, "admin uzishi kill-switch emas")
        await e.shutdown()

        let gw2 = try MockGateway()
        defer { gw2.stop() }
        let e2 = engine(gw2)
        await e2.start()
        await waitUntil(15, "online 2") { await e2.state == .online }
        let id2 = gw2.connectedDevices.first!
        gw2.sendRaw(deviceId: id2, ["t": "error", "code": "desktop_disabled"])
        try? await Task.sleep(nanoseconds: 100_000_000)
        gw2.closePeer(deviceId: id2, code: 4050)
        await waitUntil(5, "disabled") { await e2.state == .disabled }
        let dk = e2.linkBox.currentStatus.dk
        XCTAssertEqual(dk, "DK-SRV-1")
        await e2.shutdown()
    }

    // A-10: mahalliy port imzolari ichki cheklovi (avval `linkRate` ishlatilmagan edi)
    func testLocalLinkRateLimited() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let e = engine(gw, linkPerMinute: 1)
        await e.start()
        await waitUntil(15, "online") { await e.state == .online }
        let first = await e.localLink(gw.linkBegin())
        if case .result = first {} else { XCTFail("birinchi imzo bo'lishi kerak: \(first)") }
        let second = await e.localLink(gw.linkBegin())
        if case .rateLimited = second {} else { XCTFail("ikkinchisi rate_limited bo'lishi kerak: \(second)") }
        await e.shutdown()
    }

    // A-12: LOCAL-PORT §5 `status`, `error.dk`, ulanish umri, RFC 6455 fragment qoidasi
    func testLocalPortStatusLifetimeAndFragments() throws {
        let origin = "https://openbudget.uz"
        func hs() -> Data {
            Data(("GET /ob-local/v1 HTTP/1.1\r\nHost: 127.0.0.1:50123\r\nOrigin: \(origin)\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                  "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: ob-local.v1\r\n\r\n").utf8)
        }
        func msgs(_ o: LocalPortSession.Output) -> [JSON] {
            var out = [JSON]()
            for d in o.send {
                var b = d
                if let f = try? WSCodec.decode(&b, requireMasked: false, maxPayload: 1 << 16), f.opcode == 1, let j = try? OBCJ1.parse(f.payload) { out.append(j) }
            }
            return out
        }
        let cfg = LocalPortConfig(port: 50123, origins: [origin], appVersion: "1.2.3", status: { LocalStatus(state: "offline", dk: "DK-NET-2") })
        // status
        var s = LocalPortSession(config: cfg, now: 0)
        _ = s.feed(hs(), now: 0)
        _ = s.feed(WSCodec.text("{\"proto\":1,\"t\":\"hello\"}", mask: true), now: 1)
        let st = msgs(s.feed(WSCodec.text("{\"t\":\"status\"}", mask: true), now: 2))
        XCTAssertEqual(st.first, ["t": "status", "state": "offline", "dk": "DK-NET-2", "version": "1.2.3"])
        XCTAssertFalse(s.isClosed)
        // not_ready + dk
        _ = s.feed(WSCodec.text("{\"challenge\":\"\(SecureRandom.nonce32())\",\"t\":\"link\"}", mask: true), now: 3)
        let nr = msgs(s.complete(.notReady))
        XCTAssertEqual(nr.first?["code"], "not_ready")
        XCTAssertEqual(nr.first?["dk"], "DK-NET-2")
        // rate_limited outcome
        s = LocalPortSession(config: cfg, now: 0)
        _ = s.feed(hs(), now: 0)
        _ = s.feed(WSCodec.text("{\"proto\":1,\"t\":\"hello\"}", mask: true), now: 1)
        _ = s.feed(WSCodec.text("{\"challenge\":\"\(SecureRandom.nonce32())\",\"t\":\"link\"}", mask: true), now: 2)
        let rl = msgs(s.complete(.rateLimited))
        XCTAssertEqual(rl.first?["code"], "rate_limited")
        XCTAssertNil(rl.first?["dk"])
        // umr: hello'dan keyin ham maxLifetimeMs da yopiladi
        s = LocalPortSession(config: cfg, now: 0)
        _ = s.feed(hs(), now: 0)
        _ = s.feed(WSCodec.text("{\"proto\":1,\"t\":\"hello\"}", mask: true), now: 1)
        XCTAssertFalse(s.tick(now: 59_000).close)
        XCTAssertTrue(s.tick(now: 60_001).close)
        XCTAssertEqual(s.reason, "lifetime")
        // davomsiz continuation freymi = 1002
        s = LocalPortSession(config: cfg, now: 0)
        _ = s.feed(hs(), now: 0)
        let o = s.feed(WSCodec.encode(WSFrame(fin: true, opcode: 0, payload: Data("x".utf8)), mask: true), now: 1)
        XCTAssertTrue(o.close)
        XCTAssertEqual(s.reason, "fragment")
        // tugallanmagan xabar ichida yangi text freymi = 1002
        s = LocalPortSession(config: cfg, now: 0)
        _ = s.feed(hs(), now: 0)
        _ = s.feed(WSCodec.encode(WSFrame(fin: false, opcode: 1, payload: Data("{".utf8)), mask: true), now: 1)
        XCTAssertTrue(s.feed(WSCodec.encode(WSFrame(fin: true, opcode: 1, payload: Data("}".utf8)), mask: true), now: 2).close)
        XCTAssertEqual(s.reason, "fragment")
        // to'g'ri bo'lingan hello o'tadi
        s = LocalPortSession(config: cfg, now: 0)
        _ = s.feed(hs(), now: 0)
        _ = s.feed(WSCodec.encode(WSFrame(fin: false, opcode: 1, payload: Data("{\"proto\":1,".utf8)), mask: true), now: 1)
        let ok = msgs(s.feed(WSCodec.encode(WSFrame(fin: true, opcode: 0, payload: Data("\"t\":\"hello\"}".utf8)), mask: true), now: 2))
        XCTAssertEqual(ok.first?["t"], "hello")
    }

    // A-14: sabab kodlari (docs/14, local-port.json) va 5 tildagi menyu matnlari
    func testReasonCodesAndStatusText() throws {
        let states: [AppState] = [.starting, .registering, .offline, .online, .offerShown, .unsupported("app_attest"), .unsupported("apple_vm"),
                                  .unsupported("bootstrap"), .outdated("1.2.0"), .quarantined, .revoked, .disabled]
        let enumStates: Set<String> = ["starting", "no_tpm", "registering", "unsupported", "connecting", "online", "offline", "revoked", "quarantined",
                                       "update_required", "disabled"]
        for s in states {
            XCTAssertTrue(LocalRules.isReasonCode(ReasonCode.dk(s)), "\(s)")
            XCTAssertTrue(enumStates.contains(ReasonCode.localState(s)), "\(s)")
            for lang in StatusText.languages {
                let line = StatusText.statusLine(s, dk: ReasonCode.dk(s), reg: nil, lang: lang)
                XCTAssertFalse(line.isEmpty)
                XCTAssertNotEqual(StatusText.text(StatusText.key(s), lang: lang), StatusText.key(s), "\(lang) \(s)")
            }
        }
        for lang in StatusText.languages { for k in ["status", "reconnect", "quit"] { XCTAssertNotEqual(StatusText.text(k, lang: lang), k) } }
        XCTAssertEqual(ReasonCode.dk(.online), "DK-OK-0")
        XCTAssertEqual(ReasonCode.dk(.online, voteBlocked: true), "DK-VOTE-1")
        XCTAssertEqual(ReasonCode.dk(.registering, lastError: "registration_paused"), "DK-REG-PAUSED")
        XCTAssertEqual(ReasonCode.dk(.offline, lastError: "pin_mismatch"), "DK-NET-2")
        XCTAssertEqual(ReasonCode.dk(.offline, lastError: "bad_schema"), "DK-APP-1")
        XCTAssertEqual(ReasonCode.dk(.unsupported("apple_vm")), "DK-VM-1")
        XCTAssertEqual(ReasonCode.dk(.unsupported("macos_old")), "DK-OS-1")
        XCTAssertTrue(LocalRules.isReasonCode("DK-REG-PAUSED"))
        XCTAssertFalse(LocalRules.isReasonCode("DK-1-2"))
        XCTAssertEqual(StatusText.language(preferred: ["uz-Cyrl-UZ"]), "oz")
        XCTAssertEqual(StatusText.language(preferred: ["uz-Latn-UZ"]), "uz")
        XCTAssertEqual(StatusText.language(preferred: ["kaa"]), "kp")
        XCTAssertEqual(StatusText.language(preferred: ["de-DE", "ru-RU"]), "ru")
        XCTAssertEqual(StatusText.language(preferred: ["fr"]), "uz")
        XCTAssertEqual(StatusText.statusLine(.online, dk: "DK-OK-0", reg: "AB12", lang: "en"), "Status: Online · AB12")
        XCTAssertEqual(StatusText.statusLine(.offline, dk: "DK-NET-1", reg: nil, lang: "uz"), "Holat: Offline — ulanishni kutyapti (DK-NET-1)")
    }

    // A-13: errors.json (2026-11-27 (6)) yangi kodlari katalogda (spec nusxasi yangilangan)
    func testRegistrationPausedInCatalog() {
        let e = ErrorCatalog.entry("registration_paused")
        XCTAssertEqual(e.http, 503)
        XCTAssertTrue(e.retry)
        XCTAssertEqual(e.action, "wait")
    }
}

final class TokenBox: @unchecked Sendable {
    let lock = NSLock()
    var v: Int?
    func set(_ x: Int) { lock.withLock { v = x } }
    var value: Int? { lock.withLock { v } }
}

final class MacReasonCodeTests: XCTestCase {
    func testMacReasonCodes() {
        XCTAssertEqual(ReasonCode.dk(.unsupported("apple_sip_off")), "DK-MAC-2")
        for r in ["intel", "app_attest", "secure_enclave", "apple_unsupported_hw", "attestation_kind_unsupported", "apple_attest_invalid:nonce"] {
            XCTAssertEqual(ReasonCode.dk(.unsupported(r)), "DK-MAC-1", r)
        }
        XCTAssertEqual(ReasonCode.dk(.unsupported("apple_vm")), "DK-VM-1")
        XCTAssertEqual(ReasonCode.dk(.unsupported("os_too_old")), "DK-OS-1")
    }
}

final class AccountLimitTests: XCTestCase {
    func testDeviceAccountLimit() {
        let e = ErrorCatalog.entry("device_account_limit")
        XCTAssertEqual(e.http, 409); XCTAssertFalse(e.retry); XCTAssertEqual(e.action, "show_limit")
        XCTAssertEqual(ReasonCode.dk(.offline, lastError: "device_account_limit"), "DK-LIM-1")
    }
}
