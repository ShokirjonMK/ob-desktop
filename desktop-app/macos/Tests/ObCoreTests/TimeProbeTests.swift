import XCTest
@testable import ObCore
import ObTestKit

/// 1.1.10: `--selfcheck` /time tekshiruvi faqat status emas, haqiqiy v1 konverti (`data.server_time`) bo'yicha (ObCore.TimeBody).
final class TimeProbeTests: XCTestCase {
    func d(_ s: String) -> Data { Data(s.utf8) }

    func testValidEnvelope() {
        XCTAssertEqual(TimeBody.serverTime(status: 200, body: d(#"{"data":{"server_time":1796386998502}}"#)), 1796386998502)
    }

    func testRejectsNonEnvelope() {
        let html = "<!doctype html><html><body><h1>Tayyorlanmoqda</h1></body></html>"
        let bad: [(Int, String)] = [
            (200, html), (200, ""), (200, "{"), (200, "null"), (200, "[]"), (200, #"{"server_time":1796386998502}"#),
            (200, #"{"data":{}}"#), (200, #"{"data":{"server_time":"1796386998502"}}"#), (200, #"{"data":{"server_time":true}}"#),
            (200, #"{"data":{"server_time":1796386998}}"#), (200, #"{"data":{"server_time":0}}"#), (200, #"{"data":{"server_time":-5}}"#),
            (200, #"{"data":{"server_time":99999999999999}}"#), (200, #"{"data":null}"#),
            (502, #"{"data":{"server_time":1796386998502}}"#), (503, html),
        ]
        for (st, b) in bad { XCTAssertNil(TimeBody.serverTime(status: st, body: d(b)), "\(st) \(b)") }
    }

    func testProbeOkNeedsValidBody() {
        XCTAssertTrue(BaseProbe(name: "base_url", host: "h", tcp: true, http: 200, error: nil).ok)
        XCTAssertFalse(BaseProbe(name: "base_url", host: "h", tcp: true, http: 200, error: "bad_time_body").ok, "200 HTML = OK emas")
        // HTML 200 bergan asosiy baza o'rniga ishlagan zaxira tanlanadi (halqa tartibi saqlanadi)
        let v = SelfCheckBases.evaluate([BaseProbe(name: "base_url", host: "demo", tcp: true, http: 200, error: "bad_time_body"),
                                         BaseProbe(name: "alt_bases[0]", host: "t", tcp: true, http: 200, error: nil)])
        XCTAssertEqual(v.reachableVia, "alt_bases[0]")
        XCTAssertEqual(v.warnings, ["base_unreachable:base_url"])
        let none = SelfCheckBases.evaluate([BaseProbe(name: "base_url", host: "demo", tcp: true, http: 200, error: "bad_time_body")])
        XCTAssertEqual(none.blockers, ["server_unreachable"])
    }

    /// Mock gateway (Engine sinovlari ishlatadigan server) qaytaradigan /time tanasi TimeBody bilan qabul qilinadi.
    func testMockGatewayTimeAccepted() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let r = try await PosixHTTP().send(HTTPRequest(method: "GET", path: "/api/desktop/v1/time",
                                                       headers: ["X-DK-Proto": "1", "Accept": "application/json"]), base: gw.base)
        XCTAssertEqual(r.status, 200)
        XCTAssertNotNil(TimeBody.serverTime(status: r.status, body: r.body))
    }
}
