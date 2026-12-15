// E2E (ObCore darajasi, Linux konteynerda): Engine + POSIX transport + mock gateway + soxta App Attest + mahalliy port.
// Mac'ga xos qism (haqiqiy App Attest, Secure Enclave, IOKit, URLSession, NWListener) bu yerda emas: docs/HISOBOT "faqat Mac'da".
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

final class StateLog: @unchecked Sendable {
    let lock = NSLock()
    var states: [String] = []
    func add(_ s: AppState) { lock.withLock { states.append(s.code) } }
    var all: [String] { lock.withLock { states } }
}

final class E2ETests: XCTestCase {
    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    func makeEngine(_ gw: MockGateway, attester: FakeAttester = FakeAttester(), probe: FakeProbe = FakeProbe(), store: MemoryStore = MemoryStore(),
                    signer: SoftwareSigner = SoftwareSigner(), log: StateLog = StateLog(), deviceCheck: DeviceCheckTokens? = nil) -> Engine {
        var cfg = EngineConfig(app: AppInfo(version: "1.0.0", build: "e2e"), bootstrap: gw.base, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                               srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                               extendedTamperFlags: false)
        cfg.storeChannel = deviceCheck != nil
        return Engine(config: cfg, http: PosixHTTP(), ws: PosixWSConnector(), attester: attester, deviceCheck: deviceCheck, probe: probe, store: store, signer: signer,
                      onState: { log.add($0) })
    }

    func testStoreRegistrationRestartAndVoteIntent() async throws {
        struct TestTokens: DeviceCheckTokens {
            let isSupported = true
            let token = SecureRandom.bytes(32)
            func generateToken() async throws -> Data { token }
        }
        let gateway = try MockGateway()
        defer { gateway.stop() }
        let tokens = TestTokens(), store = MemoryStore()
        let signer = SoftwareSigner(), attester = FakeAttester()
        gateway.expectedStoreToken = tokens.token
        let first = makeEngine(gateway, attester: attester, store: store, signer: signer, deviceCheck: tokens)
        await first.start()
        await waitUntil(12, "Store online") { await first.state == .online }
        if await first.state != .online {
            let state = await first.state
            XCTFail("Store: "+state.code+"; begin=\(gateway.registerBeginCalls), finish=\(gateway.registerFinishCalls), checks=\(gateway.failures.map { $0.name }), stats=\(await first.stats)")
        }
        await first.shutdown()
        let id = try XCTUnwrap(store.load()?.deviceId)
        let second = makeEngine(gateway, attester: attester, store: store, signer: signer, deviceCheck: tokens)
        await second.start()
        await waitUntil(12, "Store restored") { await second.state == .online }
        XCTAssertEqual(gateway.registerFinishCalls, 1)
        XCTAssertNil(gateway.peerLocalPort(id))
        let link = gateway.linkBeginURLScheme()
        await second.handleURL(link.url)
        XCTAssertNil(gateway.claims[link.linkId])
        await approveReady(second)
        await waitUntil(10, "Store link acknowledged") { await second.lastLinkResult == "linked" }
        gateway.sendOffer(deviceId: id)
        await waitUntil(10, "Store test intent accepted") { await second.stats["intent_accepted"] == 1 }
        XCTAssertEqual(gateway.intents.count, 1)
        XCTAssertTrue(gateway.passed("intent_sig") && gateway.passed("intent_assertion"))
        await second.shutdown()
    }

    func testSiteDroppingMacAssertionDoesNotLinkDevice() async throws {
        let gateway = try MockGateway()
        defer { gateway.stop() }
        let engine = makeEngine(gateway)
        await engine.start()
        await waitUntil(20, "online") { await engine.state == .online }
        let challenge = gateway.linkBegin()
        let result = await engine.localLink(challenge)
        await engine.shutdown()
        guard case let .result(id, ts, sig, assertion) = result else {
            return XCTFail("Expected signed link_result")
        }
        XCTAssertNotNil(assertion)
        let (status, body) = gateway.siteLinkFinish([
            "challenge": .string(challenge), "device_id": .string(id), "ts": .int(ts), "sig": .string(sig)
        ])
        XCTAssertEqual(status, 401)
        XCTAssertEqual(body["error"]?["code"], "apple_assertion_invalid")
        XCTAssertEqual(body["error"]?["details"]?["reason"], "missing")
        XCTAssertFalse(gateway.linked.contains(id))
    }

    func testFullFlow() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let log = StateLog()
        let engine = makeEngine(gw, log: log)
        let local = try PosixLocalServer(origins: { engine.linkBox.currentOrigins }, appVersion: "1.0.0", link: { await engine.localLink($0) })
        defer { local.stop() }
        await engine.setLocalPort(local.port)

        // 1.1.7 (M3): imzolangan config kelguncha Origin ro'yxati BO'SH: mahalliy port hech kimga ochiq emas (avval bootstrap origin o'tardi)
        do {
            let c = try SiteClient(port: local.port, origin: "https://openbudget.test")
            XCTAssertEqual(c.status, 403)
            c.close()
        }

        await engine.start()
        await waitUntil(20, "online") { await engine.state == .online }
        let id = gw.connectedDevices.first!
        XCTAssertEqual(gw.peerLocalPort(id), local.port, "hello.local_port")
        await waitUntil(10, "3 heartbeat") { gw.count("ws_hb_chain") >= 3 }

        // LOCAL-PORT: sayt challenge'i -> ilova imzosi -> site/link/finish
        let ch = gw.linkBegin()
        let c = try SiteClient(port: local.port, origin: "https://openbudget.test")
        c.send(["t": "hello", "proto": 1])
        _ = c.nextJSON()
        c.send(["t": "link", "challenge": .string(ch)])
        let lr = c.nextJSON()!
        XCTAssertEqual(lr["t"], "link_result")
        c.close()
        XCTAssertNotNil(lr["assertion"]?.string, "APPLE.md §7: ulash javobida assertion")
        let schema = try MiniSchema.load()
        XCTAssertTrue(schema.valid(lr, def: "link_result", in: "local-port.json"))
        let fin: JSON = ["challenge": .string(ch), "device_id": lr["device_id"]!, "ts": lr["ts"]!, "sig": lr["sig"]!, "assertion": lr["assertion"]!]
        XCTAssertTrue(schema.valid(fin, def: "link_finish_request", in: "site-and-device.json"))
        let resp = try await PosixHTTP().send(HTTPRequest(method: "POST", path: "/api/desktop/v1/site/link/finish", headers: ["X-DK-Proto": "1", "X-DK-App": "macos/arm64/site"],
                                                          body: try OBCJ1.bytes(fin)), base: gw.base)
        XCTAssertEqual(resp.status, 200)
        XCTAssertTrue(gw.passed("site_link_finish"))
        XCTAssertTrue(gw.linked.contains(id))
        // begona Origin / Host -> 403 (E15, E33)
        XCTAssertEqual(try SiteClient(port: local.port, origin: "https://evil.example").status, 403)
        XCTAssertEqual(try SiteClient(port: local.port, origin: "https://openbudget.test", host: "evil.com:\(local.port)").status, 403)

        // url_scheme (Safari): obvote://link -> link_claim (WSS) -> link_claim_ack
        let u = gw.linkBeginURLScheme()
        await engine.handleURL(u.url)
        try? await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertNil(gw.claims[u.linkId], "1.1.7 (M4): tasdiqsiz link_claim yuborilmaydi")
        XCTAssertTrue(engine.linkBox.linkRequestPending())
        await approveReady(engine) // menyu: Tasdiqlash
        await waitUntil(10, "link_claim linked") { gw.claims[u.linkId] == "linked" }
        await waitUntil(5, "ack") { await engine.lastLinkResult == "linked" }
        // takror da'vo: 3 s cheklov va bir martalik link -> link_gone/used
        await engine.handleURL(u.url)
        await approveReady(engine)
        await waitUntil(10, "second claim refused") { gw.claims[u.linkId] == "link_gone" }
        // begona sxema/xost e'tiborsiz
        await engine.handleURL("obvote://pair?code=K7Q4M2XD")
        let st = await engine.stats
        XCTAssertEqual(st["url_ignored_bad_host"], 1)

        // ovoz: vote_offer -> oynasiz intent (DSK imzo + App Attest assertion)
        gw.sendOffer(deviceId: id)
        await waitUntil(10, "intent") { gw.intents.count == 1 }
        XCTAssertTrue(gw.passed("intent_assertion") && gw.passed("intent_sig") && gw.passed("intent_fields"))
        await waitUntil(5, "accepted") { await engine.stats["intent_accepted"] == 1 }
        // soxta (begona kalit) offer rad
        gw.sendForgedOffer(deviceId: id)
        await waitUntil(5, "forged offer rejected") { await engine.stats["offer_rejected"] == 1 }
        XCTAssertEqual(gw.intents.count, 1)
        // inventory_request -> POST /inventory
        gw.sendRaw(deviceId: id, ["t": "inventory_request", "reason": "staff"])
        await waitUntil(5, "inventory") { gw.count("inventory_fp") >= 1 }
        // noma'lum freym e'tiborsiz, ulanish turadi
        gw.sendRaw(deviceId: id, ["t": "future_frame", "x": 1])
        // boshqa kanal challenge'i bilan revoke: e'tiborsiz
        gw.sendRevoke(deviceId: id, wrongChannel: true)
        await waitUntil(5, "revoke rejected") { await engine.stats["revoke_rejected"] == 1 }
        let s1 = await engine.state
        XCTAssertEqual(s1, .online)
        // haqiqiy revoke -> REVOKED, qayta ulanmaydi
        gw.sendRevoke(deviceId: id)
        await waitUntil(5, "revoked") { await engine.state == .revoked }
        // jitter: heartbeat oraliqlari bir xil emas
        let arr = gw.hbArrivals(id)
        if arr.count >= 4 {
            let iv = zip(arr.dropFirst(), arr).map { $0 - $1 }
            XCTAssertGreaterThan((iv.max() ?? 0) - (iv.min() ?? 0), 20, "\(iv)")
        }
        XCTAssertTrue(gw.passed("app_attest_binding") && gw.passed("dsk_sig") && gw.passed("identity_matches_inventory"))
        XCTAssertTrue(gw.passed("ws_hello_assertion") && gw.passed("ws_hb_assertion") && gw.passed("site_link_assertion"))
        XCTAssertTrue(gw.passed("http_assert /api/desktop/v1/inventory"))
        XCTAssertEqual(gw.failures.filter { $0.extra != "link_gone/used" }.map { "\($0.name) \($0.extra)" }, [])
        XCTAssertTrue(log.all.contains("registering") && log.all.contains("online") && log.all.contains("offer"))
        await engine.shutdown()
    }

    func testUnsupportedSendsNothing() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let probe = FakeProbe()
        let engine = makeEngine(gw, attester: FakeAttester(supported: false), probe: probe)
        await engine.start()
        await waitUntil(5, "unsupported") { if case .unsupported = await engine.state { return true }; return false }
        let lo = await engine.localLink(SecureRandom.nonce32())
        XCTAssertEqual(lo.isNoAttestation, true)
        // Intel
        probe.post = Posture(appleSilicon: false, osMajor: 26, vm: false, rosetta: false, sipEnabled: true)
        let e2 = makeEngine(gw, probe: probe)
        await e2.start()
        await waitUntil(5, "intel") { await e2.state == .unsupported("intel") }
        try? await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertEqual(gw.report.count, 0, "serverga hech narsa yuborilmasligi kerak")
    }

    func testServerRejectsAppleSE() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.appleSEAccepted = false // E07: panel desktop.attestation.apple_se = reject
        let engine = makeEngine(gw)
        await engine.start()
        await waitUntil(10, "unsupported by server") { await engine.state == .unsupported("attestation_kind_unsupported") }
        XCTAssertEqual(engine.boot.snapshot(nowMs: 0).status(.register), .failed(dk: "DK-MAC-1"))
    }

    func testReinstallKeepsDeviceAndInvalidKeyRegenerates() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let probe = FakeProbe()
        let e1 = makeEngine(gw, probe: probe)
        await e1.start()
        await waitUntil(15, "online 1") { await e1.state == .online }
        await e1.shutdown()
        let id = gw.deviceIds.first!
        // qayta o'rnatish: yangi ombor, yangi SE kaliti, yangi App Attest kaliti (birinchi urinish invalidKey) — o'sha seriya = o'sha device_id
        let att = FakeAttester()
        att.invalidateNext = true
        let e2 = makeEngine(gw, attester: att, probe: probe)
        // invalidateNext generateKey'dan keyin attestKey'da ishlaydi: kalit yangidan yaratiladi
        await e2.start()
        await waitUntil(15, "online 2") { await e2.state == .online }
        XCTAssertEqual(gw.deviceIds, [id])
        XCTAssertEqual(gw.registrations(id), 2)
        await e2.shutdown()
        XCTAssertEqual(gw.failures.filter { $0.name != "app_attest_binding" }.map { $0.name }, [])
    }

    /// APPLE.md §6.2 #5 / SPEC-QOSHIMCHA §4: 3 parallel yo'ldan (WS hb, REST /inventory, sayt link/finish) assertion yuborilganda
    /// server tomonida counter QAT'IY oshib boradi (yagona serial navbat), replay rad etilmaydi.
    func testAssertionCounterStrictlyIncreasesAcrossPaths() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let engine = makeEngine(gw)
        await engine.start()
        await waitUntil(20, "online") { await engine.state == .online }
        let http = PosixHTTP()
        await withTaskGroup(of: Void.self) { g in
            g.addTask { // sayt yo'li: assertion yaratiladi va darhol site/link/finish ga yuboriladi
                for _ in 0..<2 {
                    let ch = gw.linkBegin()
                    if case .result(let id, let ts, let sig, let a) = await engine.localLink(ch) {
                        let fin: JSON = ["challenge": .string(ch), "device_id": .string(id), "ts": .int(ts), "sig": .string(sig), "assertion": .string(a ?? "")]
                        _ = try? await http.send(HTTPRequest(method: "POST", path: "/api/desktop/v1/site/link/finish", headers: ["X-DK-Proto": "1", "X-DK-App": "macos/arm64/site"],
                                                             body: try OBCJ1.bytes(fin)), base: gw.base)
                    }
                }
            }
            g.addTask { for _ in 0..<3 { await engine.postInventory() } } // REST yo'li
            g.addTask { // WS yo'li (hb): self ni ushlamaslik uchun (Swift 6 sending) kutish shu yerda
                let deadline = Date().addingTimeInterval(15)
                while gw.count("ws_hb_assertion") < 4 && Date() < deadline { try? await Task.sleep(nanoseconds: 100_000_000) }
            }
        }
        let cs = gw.acceptedCounters
        XCTAssertGreaterThanOrEqual(cs.count, 8, "\(cs)")
        XCTAssertEqual(cs, cs.sorted(), "qabul tartibi = counter tartibi")
        XCTAssertEqual(Set(cs).count, cs.count, "takror counter yo'q")
        XCTAssertEqual(zip(cs.dropFirst(), cs).filter { $0 <= $1 }.count, 0)
        XCTAssertEqual(gw.counterReplayRejects, 0, "apple_assertion_replay bo'lmasligi kerak")
        XCTAssertTrue(gw.passed("site_link_assertion") && gw.passed("http_assert /api/desktop/v1/inventory") && gw.passed("ws_hb_assertion"))
        await engine.shutdown()
    }

    func testReconnectAfterServerClose() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let engine = makeEngine(gw)
        await engine.start()
        await waitUntil(15, "online") { await engine.state == .online }
        let id = gw.connectedDevices.first!
        gw.closePeer(deviceId: id, code: 1001)
        await waitUntil(15, "reconnected") { await engine.stats["ready"] ?? 0 >= 2 }
        let s = await engine.state
        XCTAssertEqual(s, .online)
        // karantin: revoke(quarantined) + 4030
        gw.sendRevoke(deviceId: id, reason: "quarantined")
        await waitUntil(5, "quarantined") { await engine.state == .quarantined }
        await engine.shutdown()
    }

    func testUnregisterRevokesAndWipes() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let store = MemoryStore()
        let engine = makeEngine(gw, store: store)
        await engine.start()
        await waitUntil(15, "online") { await engine.state == .online }
        await engine.shutdown()
        let ok = await engine.unregister(reason: "uninstall")
        XCTAssertTrue(ok)
        XCTAssertTrue(gw.passed("revoke_request") && gw.passed("http_assert /api/desktop/v1/revoke"))
        XCTAssertNil(store.load())
    }

    func testURLSchemeDisabledByConfig() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.linkURLScheme = false // settings.link_url_scheme yo'q/false: link_claim yuborilmaydi
        let engine = makeEngine(gw)
        await engine.start()
        await waitUntil(15, "online") { await engine.state == .online }
        let u = gw.linkBeginURLScheme()
        await engine.handleURL(u.url)
        try? await Task.sleep(nanoseconds: 500_000_000)
        XCTAssertNil(gw.claims[u.linkId])
        let st = await engine.stats
        XCTAssertEqual(st["url_ignored_disabled"], 1)
        await engine.shutdown()
    }
}

extension LinkOutcome {
    var isNoAttestation: Bool { if case .noAttestation = self { return true }; return false }
}
