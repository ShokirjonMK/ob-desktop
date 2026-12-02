// macOS 1.1.5: haqiqiy Resources/bootstrap.dev.json (LAN/dev) yadro parseri (BootstrapList.parse) bilan o'qiladi: `alt_bases` (Cloudflare tunnel, 2 SPKI pin).
// Hisobot: ob-docs/hisobot/2026-11-30-desktop-macos-115.md
import Foundation
import XCTest
@testable import ObCore

final class Bootstrap115Tests: XCTestCase {
    static let devFile: URL = {
        var u = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 { u.deleteLastPathComponent() }
        return u.appendingPathComponent("Resources/bootstrap.dev.json")
    }()

    func loadDev() throws -> JSON { try OBCJ1.parse(try Data(contentsOf: Self.devFile)) }

    func testRealDevBootstrapParsesWithAltBases() throws {
        let j = try loadDev()
        // BuildConfig.load(dev: true) dagi qadamlar: parse(prod: false, allowHTTP: true), asosiy base `BaseURL.check` dan o'tadi (http, pinsiz)
        let r = try XCTUnwrap(BootstrapList.parse(j, prod: false, allowHTTP: true), "dev bootstrap yaroqsiz (ilova unsupported:bootstrap bo'lardi)")
        // Manzillar faqat bootstrap faylida (tunnel almashsa: scripts/set_dev_base.py). Test qiymatni emas, qoidani tekshiradi.
        XCTAssertTrue(r.primary.url.hasPrefix("http://"), "dev asosiy base = LAN http")
        XCTAssertEqual(BaseURL.check(r.primary.url, allowed: nil, prod: false, allowHTTP: true), "ok")
        XCTAssertEqual(r.alt.count, 1)
        XCTAssertTrue(r.alt[0].url.hasPrefix("https://"), "tunnel = https")
        XCTAssertGreaterThanOrEqual(BaseURL.validPins(r.alt[0].pins).count, 1, "https alt_bases >= 1 SPKI pin (§2.4 band 6)")
        XCTAssertEqual(BaseURL.validPins(r.alt[0].pins).count, r.alt[0].pins.count, "har pin yaroqli")
        // halqa: [bootstrap(http), tunnel(https, pinli)]
        let ring = BaseRotation.candidates(bootstrap: r.primary, alt: r.alt, lastGood: nil, prod: false, allowHTTP: true)
        XCTAssertEqual(ring.map(\.url), [r.primary.url, r.alt[0].url])
        XCTAssertEqual(BaseRotation.next(after: r.primary, in: ring)?.url, r.alt[0].url)
        // dev http base prodda ishlamaydi (reliz'ga tushib qolmasin), alt_bases (https+pin) esa prod qoidasidan ham o'tadi
        XCTAssertNotEqual(BaseURL.check(r.primary.url, allowed: nil, prod: true, allowHTTP: false), "ok")
        XCTAssertEqual(try XCTUnwrap(BootstrapList.parse(j, prod: true, allowHTTP: false)).alt.count, 1)
    }
}
