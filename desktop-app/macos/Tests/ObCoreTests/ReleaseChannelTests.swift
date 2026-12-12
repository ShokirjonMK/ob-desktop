import XCTest
import CryptoKit
@testable import ObCore

/// CRYPTO-v2 §12.2.6: manifest kanali ilova kanaliga mos kelmasa E-UP-1 (hujjatda kanal bo'lsa).
final class ReleaseChannelTests: XCTestCase {
    private let key = Curve25519.Signing.PrivateKey()
    private let kid = "dk-rel-test"

    private func signed(_ extra: [String: JSON]) throws -> (JSON, KeyRing) {
        var d: [String: JSON] = ["typ": "dk-release-1", "kid": .string(kid), "platform": "macos", "arch": "arm64", "min_version": "1.0.0", "latest": "1.1.11"]
        for (k, v) in extra { d[k] = v }
        let sig = try key.signature(for: domainMessage("ob.dk.release.v1", .object(d)))
        d["sig"] = .string(B64U.encode(sig))
        return (.object(d), KeyRing(pinned: [kid: B64U.encode(key.publicKey.rawRepresentation)]))
    }

    func testChannelMismatchRejected() throws {
        let (doc, ring) = try signed(["channel": "pilot"])
        XCTAssertThrowsError(try ReleaseRules.evaluate(doc, platform: "macos", arch: "arm64", version: "1.1.10", keys: ring, now: 0, channel: "stable")) {
            XCTAssertEqual(($0 as? DocError)?.code, "E-UP-1")
        }
        XCTAssertNoThrow(try ReleaseRules.evaluate(doc, platform: "macos", arch: "arm64", version: "1.1.10", keys: ring, now: 0, channel: "pilot"))
    }

    func testChannelMatchAndAbsentAccepted() throws {
        let (a, ring) = try signed(["channel": "stable"])
        XCTAssertNoThrow(try ReleaseRules.evaluate(a, platform: "macos", arch: "arm64", version: "1.1.10", keys: ring, now: 0, channel: "stable"))
        let (b, ring2) = try signed([:])   // v1 hujjat: kanal maydoni yo'q
        XCTAssertNoThrow(try ReleaseRules.evaluate(b, platform: "macos", arch: "arm64", version: "1.1.10", keys: ring2, now: 0, channel: "stable"))
    }

    func testNonStringChannelRejected() throws {
        let (doc, ring) = try signed(["channel": .int(1)])
        XCTAssertThrowsError(try ReleaseRules.evaluate(doc, platform: "macos", arch: "arm64", version: "1.1.10", keys: ring, now: 0, channel: "stable")) {
            XCTAssertEqual(($0 as? DocError)?.code, "E-UP-1")
        }
    }
}
