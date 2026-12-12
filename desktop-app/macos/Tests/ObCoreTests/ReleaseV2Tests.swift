import XCTest
@testable import ObCore

/// CRYPTO-v2 §3.4 (kcert, KRL) va §12.2 (yangilanish qarori): spec vektorlari v2-kcert.json va v2-release.json (update).
final class ReleaseV2Tests: XCTestCase {
    private func roots(_ kv: JSON, _ channel: String) -> [RootKey] {
        (kv["roots"]?[channel]?.array ?? []).map { RootKey(kid: $0["kid"]!.string!, pub: B64U.decode($0["pub"]!.string!)!) }
    }

    func testKcertCases() throws {
        let v = try Vectors.load("v2-kcert.json")
        let cases = v["cases"]!.array!
        XCTAssertGreaterThanOrEqual(cases.count, 18)
        for c in cases {
            let name = c["name"]!.string!, ctx = c["ctx"]!, ch = ctx["channel"]!.string!
            let got = KeyCerts.check(c["kcert"]!, channel: ch, roots: roots(v, ch), now: ctx["now"]!.int!,
                                     roles: ctx["role"]!.array!.compactMap { $0.string }, revoked: Set(ctx["revoked"]?.array?.compactMap { $0.string } ?? []))
            XCTAssertEqual(got, c["expect"]!.string!, name)
        }
    }

    func testKrlCases() throws {
        let v = try Vectors.load("v2-kcert.json")
        let cases = v["krl_cases"]!.array!
        XCTAssertGreaterThanOrEqual(cases.count, 5)
        for c in cases {
            let name = c["name"]!.string!, ctx = c["ctx"]!, ch = ctx["channel"]!.string!
            XCTAssertEqual(KeyCerts.checkKRL(c["krl"]!, channel: ch, roots: roots(v, ch), heldSeq: ctx["held_seq"]!.int!), c["expect"]!.string!, name)
        }
    }

    func testKchMatchesManifestReference() throws {
        let v = try Vectors.load("v2-kcert.json"), r = try Vectors.load("v2-release.json")
        let rel = v["kcerts"]!["rel_prod"]!
        XCTAssertEqual(try KeyCerts.kch(rel["kcert"]!), rel["kch"]!.string!)
        XCTAssertEqual(rel["kch"]!.string!, r["manifest"]!["kch"]!.string!)
    }

    func testUpdateCases() throws {
        let kv = try Vectors.load("v2-kcert.json"), rv = try Vectors.load("v2-release.json")
        let cases = rv["update"]!.array!
        XCTAssertGreaterThanOrEqual(cases.count, 11)
        func ref(_ s: String) -> JSON? { kv["kcerts"]?[String(s.split(separator: ".").last!)]?["kcert"] }
        for c in cases {
            let name = c["name"]!.string!, i = c["input"]!
            let inp = UpdateInput(now: i["now"]!.int!, platform: i["platform"]!.string!, arch: i["arch"]!.string!, deviceId: i["device_id"]!.string!,
                                  installed: i["installed"]!.string!, manifest: i["manifest"]!, rollout: i["rollout"]!,
                                  relKcert: ref(i["rel_kcert_ref"]!.string!), rolloutKcert: ref(i["rollout_kcert_ref"]!.string!),
                                  channel: "prod", appChannel: i["manifest"]!["channel"]?.string, roots: roots(kv, "prod"), revoked: [],
                                  fileSha256: i["file_sha256"]?.string, fileSize: i["file_size"]?.int ?? 0, osSigValid: i["os_sig_valid"]?.bool ?? false,
                                  osSigner: i["os_signer"]?.string, buildPins: i["build_pins"]?.array?.compactMap { $0.string } ?? [])
            let d = UpdatePolicy.decide(inp), want = c["expect"]!
            XCTAssertEqual(d.action, want["action"]!.string!, "\(name): \(d.detail)")
            XCTAssertEqual(d.code, want["code"]?.string, name)
        }
    }

    /// §12.2.6: manifest kanali build kanaliga mos bo'lmasa E-UP-1 (zanjir o'tgandan keyin).
    func testManifestChannelMismatch() throws {
        let kv = try Vectors.load("v2-kcert.json"), rv = try Vectors.load("v2-release.json")
        let i = rv["update"]!.array![0]["input"]!
        func decide(_ ac: String?) -> UpdateDecision {
            UpdatePolicy.decide(UpdateInput(now: i["now"]!.int!, platform: "windows", arch: "x64", deviceId: i["device_id"]!.string!, installed: "2.0.0",
                manifest: i["manifest"]!, rollout: i["rollout"]!, relKcert: kv["kcerts"]!["rel_prod"]!["kcert"], rolloutKcert: kv["kcerts"]!["upd_prod"]!["kcert"], channel: "prod",
                appChannel: ac, roots: roots(kv, "prod"), revoked: [], fileSha256: nil, fileSize: 0, osSigValid: false, osSigner: nil, buildPins: []))
        }
        XCTAssertEqual(decide("stable").action, "download")
        let bad = decide("pilot"); XCTAssertEqual(bad.action, "reject"); XCTAssertEqual(bad.code, "E-UP-1"); XCTAssertEqual(bad.detail, "release:channel")
    }
}
