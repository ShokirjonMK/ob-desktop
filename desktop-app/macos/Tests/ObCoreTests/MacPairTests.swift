import XCTest
@testable import ObCore

private actor PairServer: HTTPTransport {
    var calls = 0
    let change: String
    let key: Data
    var doc: JSON = [:]
    init(_ change: String, _ signer: DeviceSigner) { self.change = change; key = signer.publicKeySPKI }
    func send(_ request: HTTPRequest, base: BaseTarget) async throws -> HTTPResponse {
        calls += 1
        let b = try OBCJ1.parse(request.body)
        let id = B64U.encode(Data(repeating: 5,count: 16))
        let hash = B64U.encode(Data(repeating: 1,count: 32))
        func ok(_ j: JSON) throws -> HTTPResponse { HTTPResponse(status: 200,headers: [:],body: try OBCJ1.bytes(j)) }
        guard request.method == "POST" else { throw MacPair.Failure.invalid }
        if request.path == MacPair.path + "begin" {
            guard b["spki"]?.string == B64U.encode(key), b["code"]?.string == "ABCDE2345678" else { throw MacPair.Failure.invalid }
            doc = ["id":.string(id),"nonce":.string(hash),"tx":.string(hash),"origin":.string(base.url),
                   "exp":1100,"key":.string(Hash.sha256Hex(key)),"purpose":"web_pair"]
            switch change {
            case "expired": doc = doc.setting("exp",1000)
            case "future": doc = doc.setting("exp",1121)
            case "offline": return HTTPResponse(status: 404,headers: [:],body: Data())
            case "", "ack", "fakeSuccess": break
            default: doc = doc.setting(change,"bad")
            }
            return try ok(doc)
        }
        guard request.path == MacPair.path + "finish", b["id"]?.string == id,
              let sig = B64U.decode(b["sig"]?.string ?? ""),
              ES256.verify(spkiDER: key,message: try domainMessage("ob.mac.pair.v1",doc),signature:sig)
        else { throw MacPair.Failure.invalid }
        return try ok(["id":.string(change == "ack" ? "wrong" : id),
                       "state":.string(change == "fakeSuccess" ? "approved" : "awaiting_passkey")])
    }
}
final class MacPairTests: XCTestCase, @unchecked Sendable {
    let base = BaseTarget(url:"https://demo.openbudget.uz",pins:["a","b"])
    func testExchange() async throws {
        let k = SoftwareSigner(), s = PairServer("", k)
        let tag = try await MacPair.exchange(code:"ABCDE2345678",base:base,http:s,signer:k,now:{1000})
        XCTAssertEqual(tag,"AQEBAQEB")
    }
    func testRejectBeforeFinish() async {
        for field in ["id","nonce","tx","key","origin","purpose","extra","expired","future","offline","ack","fakeSuccess"] {
            let k = SoftwareSigner(), s = PairServer(field,k)
            do { _ = try await MacPair.exchange(code:"ABCDE2345678",base:base,http:s,signer:k,now:{1000}); XCTFail(field) } catch {}
            let count = await s.calls
            XCTAssertEqual(count,["ack","fakeSuccess"].contains(field) ? 2 : 1,field)
        }
    }
    func testNoUntrustedRequests() async {
        let k = SoftwareSigner(), s = PairServer("",k)
        for (code,b) in [("bad",base),("ABCDE2345678",BaseTarget(url:"https://evil.test",pins:["a","b"])),("ABCDE2345678",BaseTarget(url:base.url,pins:[]))] {
            do { _ = try await MacPair.exchange(code:code,base:b,http:s,signer:k); XCTFail() } catch {}
        }
        let count = await s.calls
        XCTAssertEqual(count,0)
    }
}

private struct PairStatusHTTP: HTTPTransport {
    let status: Int
    let doc: JSON
    func send(_ r: HTTPRequest, base: BaseTarget) async throws -> HTTPResponse {
        XCTAssertEqual(r.method, "GET")
        XCTAssertEqual(r.path, "/api/desktop/v1/mac-pair/status")
        XCTAssertTrue(r.body.isEmpty)
        return try HTTPResponse(status: status, headers: [:], body: OBCJ1.bytes(doc))
    }
}
extension MacPairTests {
    func testLegacyRoute() async {
        for os in [14,15,16,26,27,28] {
            XCTAssertEqual(MacPair.eligible(os: os, base: base), (15..<27).contains(os))
        }
        XCTAssertFalse(MacPair.eligible(os: 15, base: BaseTarget(url: base.url, pins: ["a","a"])))
        XCTAssertFalse(MacPair.eligible(os: 15, base: BaseTarget(url: "https://evil.test", pins: ["a","b"])))
        let doc: JSON = ["protocol":"ob.mac.pair.v1","enabled":true,"origin":.string(base.url)]
        for (status, data, expected) in [(200, doc, MacPair.Availability.ready), (404, doc, .disabled),
            (200, doc.setting("origin","https://evil.test"), .disabled), (200, doc.setting("enabled",false), .disabled),
            (503, doc, .offline), (200, doc.setting("protocol","v0"), .disabled)] {
            let actual = await MacPair.availability(base: base, http: PairStatusHTTP(status: status, doc: data))
            XCTAssertEqual(actual, expected)
        }
    }
}
