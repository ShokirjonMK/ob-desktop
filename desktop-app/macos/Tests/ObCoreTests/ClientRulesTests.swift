// CONFORMANCE V27: `client-rules.json` ning BARCHA holatlari (caller_windows bundan mustasno: Windows jadvali; macOS qarorlari vektorlanmagan).
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

final class ClientRulesVectorTests: XCTestCase {
    // jitter `u` kasr son: OB-CJ1 (kanonik, kasrsiz) emas, Foundation JSON bilan o'qiladi
    var v: [String: Any] = [:]
    override func setUpWithError() throws {
        let d = try Data(contentsOf: Vectors.root.appendingPathComponent("client-rules.json"))
        v = try XCTUnwrap(JSONSerialization.jsonObject(with: d) as? [String: Any])
    }

    func cases(_ k: String) -> [[String: Any]] { v[k] as? [[String: Any]] ?? [] }
    func int(_ a: Any?) -> Int64 { (a as? NSNumber)?.int64Value ?? 0 }
    func dbl(_ a: Any?) -> Double { (a as? NSNumber)?.doubleValue ?? 0 }
    func optInt(_ a: Any?) -> Int? { (a as? NSNumber).map { $0.intValue } }
    func str(_ a: Any?) -> String? { a as? String }
    func bool(_ a: Any?) -> Bool? { (a as? NSNumber)?.boolValue }

    func testConstantsMatchSpec() {
        let c = v["constants"] as! [String: Any]
        XCTAssertEqual(int(c["refusal_min_ms"]), ClientRules.refusalMinMs)
        XCTAssertEqual(int(c["retry_after_cap_ms"]), ClientRules.retryAfterCapMs)
        XCTAssertEqual(dbl(c["jitter_max"]), ClientRules.jitterMax)
        XCTAssertEqual(int(c["paused_min_ms"]), ClientRules.pausedMinMs)
        XCTAssertEqual(int(c["paused_max_ms"]), ClientRules.pausedMaxMs)
        XCTAssertEqual(int(c["config_refresh_ahead_ms"]), ClientRules.configRefreshAheadMs)
        XCTAssertEqual(int(c["config_refresh_check_ms"]), ClientRules.configRefreshCheckMs)
        XCTAssertEqual((c["intent_retry_delays_ms"] as? [NSNumber])?.map(\.int64Value), ClientRules.intentRetryDelaysMs)
        XCTAssertEqual(RegistrationRefusal.minMs, ClientRules.refusalMinMs)
    }

    func testRegistrationWait() {
        let cs = cases("registration_wait")
        XCTAssertEqual(cs.count, 10)
        for c in cs {
            let i = c["input"] as! [String: Any], e = c["expect"] as! [String: Any]
            let r = ClientRules.registrationWait(status: Int(int(i["status"])), retryAfterS: optInt(i["retry_after_s"]), backoffMs: int(i["backoff_ms"]), u: dbl(i["u"]))
            XCTAssertEqual(r.waitMs, int(e["wait_ms"]), (c["name"] as? String ?? ""))
            XCTAssertEqual(r.hold, bool(e["hold"]), (c["name"] as? String ?? ""))
        }
    }

    func testRegistrationPaused() {
        let cs = cases("registration_paused")
        XCTAssertEqual(cs.count, 7)
        for c in cs { XCTAssertEqual(ClientRules.registrationPausedMs(retryAfterS: optInt(c["retry_after_s"])), int(c["expect_ms"]), "\(c)") }
    }

    func testRetryAfterWait() {
        let cs = cases("retry_after_wait")
        XCTAssertEqual(cs.count, 7)
        for c in cs {
            XCTAssertEqual(ClientRules.retryAfterWait(backoffMs: int(c["backoff_ms"]), retryAfterS: optInt(c["retry_after_s"]), u: dbl(c["u"])), int(c["expect_ms"]), "\(c)")
        }
    }

    func testConfigRefresh() {
        let cs = cases("config_refresh")
        XCTAssertGreaterThanOrEqual(cs.count, 5)
        for c in cs { XCTAssertEqual(ClientRules.configNeedsRefresh(now: int(c["now"]), expiresAt: int(c["expires_at"])), bool(c["refresh"]), "\(c)") }
    }

    func testIntentRetry() {
        let cs = cases("intent_retry")
        XCTAssertEqual(cs.count, 7)
        for c in cs {
            let i = c["input"] as! [String: Any], e = c["expect"] as! [String: Any]
            let d = ClientRules.intentRetry(status: Int(int(i["status"])), retriesDone: Int(int(i["retries_done"])), now: int(i["now"]),
                                            offerExpires: int(i["offer_expires"]), cancelled: bool(i["cancelled"]) ?? false)
            XCTAssertEqual(d != nil, bool(e["retry"]), (c["name"] as? String ?? ""))
            if let want = e["delay_ms"] as? NSNumber { XCTAssertEqual(d, want.int64Value, (c["name"] as? String ?? "")) }
        }
    }

    func testWsUpgradeReject() {
        let cs = cases("ws_upgrade_reject")
        XCTAssertEqual(cs.count, 18)
        for c in cs {
            let i = c["input"] as! [String: Any], e = c["expect"] as! [String: Any]
            let r = ClientRules.wsUpgradeReject(status: Int(int(i["status"])), xDkError: str(i["x_dk_error"]), retryAfter: str(i["retry_after"]))
            let n = (c["name"] as? String ?? "")
            XCTAssertEqual(r.fail, str(e["fail"]), n)
            XCTAssertEqual(r.action, str(e["action"]), n)
            XCTAssertEqual(r.dk, str(e["dk"]), n)
            XCTAssertEqual(Int64(r.retryAfterS), int(e["retry_after_s"]), n)
            // ilovaning holat kodi bilan izchil: ws_blocked/ws_unavailable/rate_limited -> ReasonCode bir xil DK
            if ["ws_blocked", "ws_unavailable", "rate_limited"].contains(r.fail) {
                XCTAssertEqual(ReasonCode.dk(.offline, lastError: r.fail), r.dk, n)
            }
        }
    }
}

/// Engine'ga ulanganini tekshirish (mock gateway): config oldindan yangilanadi, intent kechikishlari va WS upgrade qarori spec bo'yicha.
final class ClientRulesEngineTests: XCTestCase {
    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    func testConfigRefreshedAheadOfExpiryWhileOnline() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.hbS = 1
        gw.configSeqBumpOnGet = true
        var cfg = EngineConfig(app: AppInfo(version: "1.0.0", build: "e2e"), bootstrap: gw.base, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                               srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                               extendedTamperFlags: false)
        cfg.configRefreshCheckMs = 200 // mock config 1 soatda tugaydi (< 3 soat): har tekshiruvda yangilanadi
        let e = Engine(config: cfg, http: PosixHTTP(), ws: PosixWSConnector(), attester: FakeAttester(), probe: FakeProbe(), store: MemoryStore(), signer: SoftwareSigner())
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        await waitUntil(15, "config refreshed ahead") { await e.stats["config_refresh_ahead"] ?? 0 >= 1 }
        let s = await e.state
        XCTAssertEqual(s, .online, "yangilash sessiyani uzmaydi")
        // teng seq + boshqa baytlar (server seq oshirmasa) = rad (CRYPTO §8.2), holat mashinasiga ta'sir yo'q
        gw.configSeqBumpOnGet = false
        let failedBefore = await e.stats["config_refresh_failed"] ?? 0
        await waitUntil(10, "stale_seq rejected") { await e.stats["config_refresh_failed"] ?? 0 > failedBefore }
        let s2 = await e.state
        XCTAssertEqual(s2, .online)
        await e.shutdown()
    }
}
