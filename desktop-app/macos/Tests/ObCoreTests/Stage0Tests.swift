// 0-bosqich (MAC-JAVOBLAR 2026-12-02): macOS < 27 / App Attest yo'q = UNSUPPORTED (ro'yxat so'rovi YO'Q), server `apple_os_too_old`,
// har server xato kodi uchun aniq UI holati (holat, DK kodi, "keyingi qadam" matni 5 tilda) va mock gateway bilan E2E.
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

final class UnsupportedGateTests: XCTestCase {
    func testGateBlocksOldOSAndMissingAppAttest() {
        XCTAssertEqual(Preflight.gate(osMajor: 14, attestSupported: false), "macos_old")
        XCTAssertEqual(Preflight.gate(osMajor: 14, attestSupported: true), "macos_old", "isSupported yolg'on true bo'lsa ham OS chegarasi")
        XCTAssertEqual(Preflight.gate(osMajor: 15, attestSupported: false), "app_attest", "macOS 15 qonuniy, App Attest yo'q = fail-closed")
        XCTAssertNil(Preflight.gate(osMajor: 15, attestSupported: true), "egasi qarori: macOS 15.7.4 ishlaydi")
        XCTAssertNil(Preflight.gate(osMajor: 27, attestSupported: true))
        XCTAssertNil(Preflight.gate(osMajor: 28, attestSupported: true))
    }

    /// 1.1.9: isSupported vaqtincha false (9-sinov) -> qisqa qayta urinish; doim false = app_attest; eski OS = kutishsiz rad.
    func testGateRetriesTransientAppAttest() async {
        final class Probe: @unchecked Sendable {
            let lock = NSLock(); var answers: [Bool]; var calls = 0; var slept: [Int] = []
            init(_ a: [Bool]) { answers = a }
            func next() -> Bool { lock.withLock { calls += 1; return answers.isEmpty ? false : answers.removeFirst() } }
            func sleep(_ ms: Int) { lock.withLock { slept.append(ms) } }
        }
        let flaky = Probe([false, true])
        let r1 = await Preflight.gateWithRetry(osMajor: 27, attestSupported: { flaky.next() }, sleep: { flaky.sleep($0) })
        XCTAssertNil(r1)
        XCTAssertEqual(flaky.calls, 2)
        XCTAssertEqual(flaky.slept, [1000])

        let never = Probe([])
        let r2 = await Preflight.gateWithRetry(osMajor: 27, attestSupported: { never.next() }, sleep: { never.sleep($0) })
        XCTAssertEqual(r2, "app_attest")
        XCTAssertEqual(never.calls, 1 + Preflight.attestRetryDelaysMs.count)
        XCTAssertEqual(never.slept.reduce(0, +), 15000, "jami kutish 15 s dan oshmaydi")

        let old = Probe([true])
        let r3 = await Preflight.gateWithRetry(osMajor: 14, attestSupported: { old.next() }, sleep: { old.sleep($0) })
        XCTAssertEqual(r3, "macos_old")
        XCTAssertTrue(old.slept.isEmpty, "eski macOS'da kutish yo'q")

        let ok = Probe([true])
        let r4 = await Preflight.gateWithRetry(osMajor: 27, attestSupported: { ok.next() }, sleep: { ok.sleep($0) })
        XCTAssertNil(r4)
        XCTAssertTrue(ok.slept.isEmpty)
    }

    func testRequiredOSNeverBelow27() {
        XCTAssertEqual(Preflight.requiredOS(.unsupported("macos_old")), "15")
        XCTAssertEqual(Preflight.requiredOS(.unsupported("os_too_old")), "15")
        XCTAssertEqual(Preflight.requiredOS(.unsupported("os_too_old:27.0")), "27.0")
        XCTAssertEqual(Preflight.requiredOS(.unsupported("os_too_old:28.1")), "28.1")
        XCTAssertEqual(Preflight.requiredOS(.unsupported("os_too_old:14.0")), "15", "server qiymati faqat oshira oladi")
        XCTAssertEqual(Preflight.requiredOS(.unsupported("os_too_old:abc")), "15")
        XCTAssertNil(Preflight.requiredOS(.unsupported("app_attest")))
        XCTAssertNil(Preflight.requiredOS(.online))
    }

    func testSanitizeOSVersion() {
        for ok in ["27", "27.0", "27.1.2", "100.0"] { XCTAssertEqual(Preflight.sanitizeOSVersion(ok), ok) }
        for bad in ["", "27.", ".1", "27.0.0.1", "27a", "١٢", "27 ", "<b>", "1234"] { XCTAssertNil(Preflight.sanitizeOSVersion(bad), bad) }
    }

    func testServerOsTooOldMapsToSameStateWithMinOS() {
        let d: JSON = ["min_os": "27.0"]
        XCTAssertEqual(ServerRefusal.permanentState(code: "apple_os_too_old", details: d), .unsupported("os_too_old:27.0"))
        XCTAssertEqual(ServerRefusal.permanentState(code: "apple_os_too_old", details: nil), .unsupported("os_too_old"))
        XCTAssertEqual(ServerRefusal.permanentState(code: "apple_os_too_old", details: ["min_os": "27.0; rm -rf"]), .unsupported("os_too_old"))
    }

    /// Menyu: 5 tilda "macOS N kerak" matni + "macOS'ni yangilash" bandi; mahalliy (macos_old) va server (os_too_old) holati bir xil ko'rinadi.
    func testMenuShowsUpdateLinkInAllLanguages() {
        for (state, ver) in [(AppState.unsupported("macos_old"), "15"), (.unsupported("os_too_old:27.0"), "27.0"), (.unsupported("os_too_old"), "15")] {
            let dk = ReasonCode.dk(state)
            XCTAssertEqual(dk, "DK-OS-1", state.code)
            var texts = Set<String>(), buttons = Set<String>()
            for l in StatusText.languages {
                let m = MenuModel.build(state: state, dk: dk, reg: nil, lang: l, boot: BootProgress(), holdRemainingMs: 0, nowMs: 0)
                XCTAssertTrue(m.osUpdate, "\(state.code) \(l)")
                let t = m.nextStep ?? ""
                XCTAssertTrue(t.contains("macOS \(ver)"), "\(l): \(t)")
                XCTAssertFalse(t.contains("{0}"))
                texts.insert(t)
                let b = StatusText.text("os_update", lang: l)
                XCTAssertFalse(b.isEmpty || b == "os_update", l)
                buttons.insert(b)
            }
            XCTAssertEqual(texts.count, 5)
            XCTAssertEqual(buttons.count, 5)
        }
        // App Attest yo'q (OS yetarli) = qurilma mos emas: yangilash bandi YO'Q
        let m = MenuModel.build(state: .unsupported("app_attest"), dk: ReasonCode.dk(.unsupported("app_attest")), reg: nil, lang: "uz",
                                boot: BootProgress(), holdRemainingMs: 0, nowMs: 0)
        XCTAssertFalse(m.osUpdate)
        XCTAssertFalse(MenuModel.build(state: .online, dk: "DK-OK-0", reg: nil, lang: "uz", boot: BootProgress(), holdRemainingMs: 0, nowMs: 0).osUpdate)
    }
}

/// Har server xato kodi -> (doimiy holat yoki vaqtinchalik), DK kodi, "keyingi qadam" matni 5 tilda (bo'sh/kalit emas).
final class ServerErrorUITests: XCTestCase {
    struct Row { let code: String; let details: JSON?; let state: AppState?; let dk: String }

    static let rows: [Row] = [
        Row(code: "attestation_kind_unsupported", details: nil, state: .unsupported("attestation_kind_unsupported"), dk: "DK-MAC-1"),
        Row(code: "apple_sip_off", details: ["reason": "sip"], state: .unsupported("apple_sip_off"), dk: "DK-MAC-2"),
        Row(code: "apple_vm", details: nil, state: .unsupported("apple_vm"), dk: "DK-VM-1"),
        Row(code: "apple_unsupported_hw", details: ["reason": "intel"], state: .unsupported("apple_unsupported_hw"), dk: "DK-MAC-1"),
        Row(code: "apple_os_too_old", details: ["min_os": "27.0"], state: .unsupported("os_too_old:27.0"), dk: "DK-OS-1"),
        Row(code: "os_unsupported", details: nil, state: .unsupported("os_unsupported"), dk: "DK-OS-1"),
        Row(code: "app_outdated", details: ["min_version": "1.2.0"], state: .outdated("1.2.0"), dk: "DK-VER-1"),
        // vaqtinchalik: ro'yxat davom etadi (registering), kutish/backoff
        Row(code: "rate_limited", details: nil, state: nil, dk: "DK-SRV-2"),
        Row(code: "registry_unavailable", details: nil, state: nil, dk: "DK-SRV-2"),
        Row(code: "apple_assertion_invalid", details: ["reason": "missing"], state: nil, dk: "DK-AUTH-1"),
        Row(code: "apple_assertion_replay", details: nil, state: nil, dk: "DK-AUTH-1"),
    ]

    func testEveryCodeHasStateDkAndText() {
        for r in Self.rows {
            let got = ServerRefusal.permanentState(code: r.code, details: r.details)
            XCTAssertEqual(got, r.state, r.code)
            let shown = got ?? .registering
            let dk = ReasonCode.dk(shown, lastError: got == nil ? r.code : nil)
            XCTAssertEqual(dk, r.dk, r.code)
            XCTAssertNotNil(ErrorCatalog.entry(r.code).action, r.code)
            for l in StatusText.languages {
                let m = MenuModel.build(state: shown, dk: dk, reg: nil, lang: l, boot: BootProgress(), holdRemainingMs: 0, nowMs: 0)
                let t = m.nextStep ?? ""
                XCTAssertFalse(t.isEmpty, "\(r.code) \(l)")
                XCTAssertFalse(t.hasPrefix("next_") || t.contains("{"), "\(r.code) \(l): \(t)")
                XCTAssertFalse(m.statusLine.isEmpty)
            }
        }
    }

    /// apple_attest_invalid (MAC-JAVOBLAR-2 §4): BARCHA sabablar (spec §6.1 + server `key_reused`, `binding`, `identity`, `dsk`, `not_configured`) terminal;
    func testAAGUIDRefusalKeepsOnlyReportedEnvironmentNames() {
        func state(_ reported: String, _ expected: String) -> AppState? {
            ServerRefusal.permanentState(code: "apple_attest_invalid",
                                         details: ["reason": "aaguid", "aaguid": .string(reported), "expected": .string(expected)])
        }
        XCTAssertEqual(state("production", "development"), .unsupported("apple_attest_invalid:aaguid:production:development"))
        XCTAssertEqual(state("sandbox", "unexpected text"), .unsupported("apple_attest_invalid:aaguid:sandbox:unknown"))
        XCTAssertEqual(state("unexpected text", "development"), .unsupported("apple_attest_invalid:aaguid"))
    }

    /// `bundle_version` = "Yangilash kerak" (DK-VER-1, app_outdated UX), qolgani xato holati (DK-MAC-1, `acl` = DK-MAC-2). Qayta urinish sikli yo'q.
    func testAttestInvalidReasonsClassified() throws {
        let v = try Vectors.load("apple.json")
        let specReasons = Set((v["attestation_negative"]?.array ?? []).compactMap { $0["reason"]?.string })
        XCTAssertFalse(specReasons.isEmpty, "apple.json attestation_negative sabablari o'qilmadi")
        let all = specReasons.union(["not_configured", "key_reused", "binding", "identity", "dsk", "x5c", "fmt", "cbor", "bundle_version"])
        for reason in all.sorted() {
            let st = try XCTUnwrap(ServerRefusal.permanentState(code: "apple_attest_invalid", details: ["reason": .string(reason)]), reason)
            let dk = ReasonCode.dk(st)
            if reason == "bundle_version" {
                XCTAssertEqual(st, .outdated("bundle_version"))
                XCTAssertEqual(dk, "DK-VER-1")
            } else {
                XCTAssertEqual(st, .unsupported("apple_attest_invalid:" + reason), reason)
                XCTAssertEqual(dk, reason == "acl" ? "DK-MAC-2" : "DK-MAC-1", reason)
            }
            XCTAssertTrue(st.isTerminal || { if case .outdated = st { return true }; return false }(), reason)
            for l in StatusText.languages { XCTAssertNotNil(NextStep.text(dk: dk, lang: l)) }
        }
        // sabab yo'q yoki yaroqsiz (katta harf, bo'sh joy) — "unknown", holat qatoriga begona matn o'tmaydi
        XCTAssertEqual(ServerRefusal.permanentState(code: "apple_attest_invalid", details: nil), .unsupported("apple_attest_invalid:unknown"))
        XCTAssertEqual(ServerRefusal.permanentState(code: "apple_attest_invalid", details: ["reason": "Bad Reason"]), .unsupported("apple_attest_invalid:unknown"))
    }
}

final class Stage0E2ETests: XCTestCase {
    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    func makeEngine(_ gw: MockGateway, attester: FakeAttester = FakeAttester(), probe: FakeProbe = FakeProbe()) -> Engine {
        var cfg = EngineConfig(app: AppInfo(version: "1.0.0", build: "e2e"), bootstrap: gw.base, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                               srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                               extendedTamperFlags: false)
        cfg.backoffBaseMs = 50
        return Engine(config: cfg, http: PosixHTTP(), ws: PosixWSConnector(), attester: attester, probe: probe, store: MemoryStore(), signer: SoftwareSigner())
    }

    /// macOS 15 (isSupported true bo'lsa ham) va macOS 27 + isSupported false: serverga HECH qanday so'rov ketmaydi.
    func testNoRegistrationRequestBelowFloorOrWithoutAppAttest() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let old = FakeProbe()
        old.post = Posture(appleSilicon: true, osMajor: 14, vm: false, rosetta: false, sipEnabled: true, security: "full", hwModel: "Mac16,12", osVersion: "14.7")
        let e1 = makeEngine(gw, attester: FakeAttester(supported: true), probe: old)
        await e1.start()
        await waitUntil(5, "macos_old") { await e1.state == .unsupported("macos_old") }
        let e2 = makeEngine(gw, attester: FakeAttester(supported: false))
        await e2.start()
        await waitUntil(5, "app_attest") { await e2.state == .unsupported("app_attest") }
        try? await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertEqual(gw.registerBeginCalls, 0)
        XCTAssertEqual(gw.report.count, 0, "serverga hech narsa yuborilmasligi kerak")
        await e1.shutdown(); await e2.shutdown()
    }

    func testServerOsTooOldStopsWithMinOS() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.beginFault = .init(403, "apple_os_too_old", details: ["min_os": "27.0"])
        let e = makeEngine(gw)
        await e.start()
        await waitUntil(10, "os_too_old") { await e.state == .unsupported("os_too_old:27.0") }
        try? await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertEqual(gw.registerBeginCalls, 1, "terminal holat: qayta urinish yo'q")
        await e.shutdown()
    }

    func testPermanentRegistrationCodesStop() async throws {
        let cases: [(MockGateway.Fault, AppState)] = [
            (.init(403, "apple_sip_off", details: ["reason": "sip"]), .unsupported("apple_sip_off")),
            (.init(403, "apple_vm"), .unsupported("apple_vm")),
            (.init(403, "apple_unsupported_hw", details: ["reason": "rosetta"]), .unsupported("apple_unsupported_hw")),
            (.init(403, "os_unsupported"), .unsupported("os_unsupported")),
            (.init(403, "attestation_kind_unsupported"), .unsupported("attestation_kind_unsupported")),
            (.init(426, "app_outdated", details: ["min_version": "1.2.0"]), .outdated("1.2.0")),
        ]
        for (fault, want) in cases {
            let gw = try MockGateway()
            gw.beginFault = fault
            let e = makeEngine(gw)
            await e.start()
            await waitUntil(10, fault.code) { await e.state == want }
            XCTAssertEqual(gw.registerBeginCalls, 1, fault.code)
            await e.shutdown()
            gw.stop()
        }
    }

    /// finish `apple_attest_invalid` (MAC-JAVOBLAR-2 §4): `acl` = DK-MAC-2, `key_reused` = DK-MAC-1, `bundle_version` = "Yangilash kerak";
    /// hammasida kalit tashlanadi va avtomatik qayta urinish YO'Q (bitta begin, bitta finish).
    func testAttestInvalidOnFinish() async throws {
        let cases: [(String, AppState, String)] = [("acl", .unsupported("apple_attest_invalid:acl"), "DK-MAC-2"),
                                                   ("key_reused", .unsupported("apple_attest_invalid:key_reused"), "DK-MAC-1"),
                                                   ("bundle_version", .outdated("bundle_version"), "DK-VER-1")]
        for (reason, want, dk) in cases {
            let gw = try MockGateway()
            gw.finishFault = .init(403, "apple_attest_invalid", details: ["reason": .string(reason)])
            let e = makeEngine(gw)
            await e.start()
            await waitUntil(10, reason) { await e.state == want }
            try? await Task.sleep(nanoseconds: 400_000_000)
            let (s, key) = (await e.state, await e.st.keyId)
            XCTAssertEqual(s, want, reason)
            XCTAssertEqual(ReasonCode.dk(s), dk, reason)
            XCTAssertNil(key, "\(reason): kalit tashlandi")
            XCTAssertEqual(gw.registerBeginCalls, 1, "\(reason): qayta urinish yo'q")
            XCTAssertEqual(gw.registerFinishCalls, 1, reason)
            // S6: imzosiz diagnostika yo'q — menyudan nusxalanadigan sabab (DK + xato kodi + vaqt)
            let lr = e.linkBox.lastReason
            XCTAssertEqual(lr?.dk, dk, reason)
            XCTAssertEqual(lr?.reason, want.code, reason)
            await e.shutdown()
            gw.stop()
        }
    }

    func testManualReconnectRestoresBrowserLinkAfterAttestationRejection() async throws {
        let gateway = try MockGateway()
        defer { gateway.stop() }
        gateway.finishFault = .init(403, "apple_attest_invalid", details: ["reason": "aaguid"])
        let engine = makeEngine(gateway)
        await engine.start()
        await waitUntil(10, "first registration rejected") {
            await engine.state == .unsupported("apple_attest_invalid:aaguid")
        }
        XCTAssertFalse(engine.linkBox.enabled)
        let outcome = await engine.localLink(SecureRandom.nonce32())
        guard case .notReady = outcome else {
            await engine.shutdown()
            return XCTFail("A server refusal must not be reported as missing hardware")
        }
        await engine.reconnect()
        await waitUntil(10, "second registration accepted and socket online") { await engine.state == .online }
        XCTAssertTrue(engine.linkBox.enabled, "A recovered registration must restore the configured browser link")
        await engine.shutdown()
    }

    /// rate_limited (Retry-After) va registry_unavailable: holat `registering`, DK-SRV-2; 4xx = kutish (Retry-After va 5 daqiqalik pol), 5xx = backoff.
    func testTransientRegistrationCodes() async throws {
        do {
            let gw = try MockGateway()
            defer { gw.stop() }
            gw.beginFault = .init(429, "rate_limited", retryAfter: 600)
            let e = makeEngine(gw)
            await e.start()
            await waitUntil(10, "hold") { e.linkBox.holdRemainingMs() > 0 }
            XCTAssertGreaterThanOrEqual(e.linkBox.holdRemainingMs(), 590_000, "Retry-After 600 s hurmat qilinadi")
            let s = await e.state
            XCTAssertEqual(s, .registering)
            let le = await e.lastError
            XCTAssertEqual(ReasonCode.dk(s, lastError: le), "DK-SRV-2")
            XCTAssertEqual(gw.registerBeginCalls, 1, "kutish tugaguncha qayta urinish yo'q")
            await e.shutdown()
        }
        do {
            let gw = try MockGateway()
            defer { gw.stop() }
            gw.beginFault = .init(503, "registry_unavailable")
            let e = makeEngine(gw)
            await e.start()
            await waitUntil(15, "online after 5xx") { await e.state == .online }
            XCTAssertEqual(gw.registerBeginCalls, 2, "5xx: backoff bilan qayta urinish, kutish pol yo'q")
            await e.shutdown()
        }
    }
}

final class SelfCheckBasesTests: XCTestCase {
    let lan = BaseTarget(url: "http://172.28.83.82:8090", pins: [])
    let tunnel = BaseTarget(url: "https://example.trycloudflare.com", pins: ["sha256/AAAA"])

    func testTargetsInRingOrderWithoutDuplicates() {
        let t = SelfCheckBases.targets(bootstrap: lan, alt: [tunnel, lan, tunnel])
        XCTAssertEqual(t.map(\.name), ["base_url", "alt_bases[0]"])
        XCTAssertEqual(t.map(\.base.url), [lan.url, tunnel.url])
    }

    func testTunnelWorksLanDown() {
        let v = SelfCheckBases.evaluate([BaseProbe(name: "base_url", host: "172.28.83.82:8090", tcp: false, http: 0, error: "tcp"),
                                         BaseProbe(name: "alt_bases[0]", host: "example.trycloudflare.com", tcp: true, http: 200, error: nil)])
        XCTAssertEqual(v.reachableVia, "alt_bases[0]")
        XCTAssertEqual(v.blockers, [])
        XCTAssertEqual(v.warnings, ["base_unreachable:base_url"])
    }

    func testAllDownIsBlocker() {
        let v = SelfCheckBases.evaluate([BaseProbe(name: "base_url", host: "h", tcp: false, http: 0, error: "tcp"),
                                         BaseProbe(name: "alt_bases[0]", host: "t", tcp: true, http: 0, error: "pin_mismatch")])
        XCTAssertNil(v.reachableVia)
        XCTAssertEqual(v.blockers, ["server_unreachable"])
        XCTAssertEqual(v.warnings.count, 2)
    }

    func testNon200IsNotReachable() {
        XCTAssertFalse(BaseProbe(name: "base_url", host: "h", tcp: true, http: 502, error: nil).ok)
        XCTAssertEqual(SelfCheckBases.evaluate([BaseProbe(name: "base_url", host: "h", tcp: true, http: 200, error: nil)]).reachableVia, "base_url")
    }
}

/// S6 (MAC-JAVOBLAR-2): nusxalanadigan sabab matni — faqat DK, tozalangan xato kodi, UTC vaqt, versiya.
final class ReasonCopyTests: XCTestCase {
    func testReasonSelection() {
        XCTAssertNil(ReasonCopy.reason(state: .online, dk: "DK-OK-0", lastError: "network"))
        XCTAssertEqual(ReasonCopy.reason(state: .unsupported("apple_attest_invalid:acl"), dk: "DK-MAC-2", lastError: "x"), "unsupported:apple_attest_invalid:acl")
        XCTAssertEqual(ReasonCopy.reason(state: .outdated("bundle_version"), dk: "DK-VER-1", lastError: nil), "outdated:bundle_version")
        XCTAssertEqual(ReasonCopy.reason(state: .registering, dk: "DK-SRV-2", lastError: "rate_limited"), "rate_limited")
        XCTAssertEqual(ReasonCopy.reason(state: .offline, dk: "DK-NET-1", lastError: nil), "offline")
        XCTAssertEqual(ReasonCopy.reason(state: .registering, dk: "DK-APP-1", lastError: "internal:a b/c?d=1\n"), "internal:abcd1")
    }

    func testTextFormatAndSanitize() {
        let t = ReasonCopy.text(dk: "DK-MAC-1", reason: "unsupported:apple_attest_invalid:key_reused", atMs: 1_764_670_500_000, version: "1.1.8", build: "10")
        XCTAssertEqual(t, "DK-MAC-1 · unsupported:apple_attest_invalid:key_reused · 2025-12-02T10:15:00Z · macOS 1.1.8 (10)")
        let bad = ReasonCopy.text(dk: "DK-APP-1", reason: "x\u{202E}y https://h/p?token=s", atMs: 0, version: "1.1.8", build: nil)
        XCTAssertFalse(bad.contains("/") || bad.contains("?") || bad.contains("=") || bad.contains("\u{202E}"), bad)
        XCTAssertEqual(ReasonCopy.sanitize(String(repeating: "a", count: 100)).count, 64)
        for l in StatusText.languages {
            for k in ["reason_copy", "reason_copied"] { XCTAssertNotEqual(StatusText.text(k, lang: l), k, "\(l) \(k)") }
        }
    }
}
