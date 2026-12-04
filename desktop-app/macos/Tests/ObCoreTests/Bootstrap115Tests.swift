// macOS 1.1.5: haqiqiy Resources/bootstrap.dev.json yadro parseri (BootstrapList.parse) bilan o'qiladi: `alt_bases` (Cloudflare tunnel, 2 SPKI pin).
// 1.1.9: asosiy base = https://demo.openbudget.uz (Let's Encrypt zanjiri pinlari), LAN http alt_bases oxirida.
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
        // BuildConfig.load(dev: true) dagi qadamlar: parse(prod: false, allowHTTP: true), asosiy base `BaseURL.check` dan o'tadi
        let r = try XCTUnwrap(BootstrapList.parse(j, prod: false, allowHTTP: true), "dev bootstrap yaroqsiz (ilova unsupported:bootstrap bo'lardi)")
        // Manzillar faqat bootstrap faylida (tunnel almashsa: scripts/set_dev_base.py). Test qiymatni emas, qoidani tekshiradi.
        // 1.1.9: asosiy base = demo domen (https, CA zanjiri pinlari), alt_bases = [tunnel (https+pin), LAN (http, faqat dev)]
        XCTAssertTrue(r.primary.url.hasPrefix("https://"), "dev asosiy base = https (demo domen)")
        XCTAssertEqual(BaseURL.check(r.primary.url, allowed: nil, prod: true, allowHTTP: false), "ok", "asosiy base prod qoidasidan ham o'tadi")
        XCTAssertGreaterThanOrEqual(BaseURL.validPins(r.primary.pins).count, 2, "https asosiy base >= 2 SPKI pin (BuildConfig.load)")
        XCTAssertEqual(BaseURL.validPins(r.primary.pins).count, r.primary.pins.count, "har pin yaroqli va noyob")
        XCTAssertEqual(r.alt.count, 2)
        XCTAssertTrue(r.alt[0].url.hasPrefix("https://"), "tunnel = https")
        XCTAssertGreaterThanOrEqual(BaseURL.validPins(r.alt[0].pins).count, 1, "https alt_bases >= 1 SPKI pin (§2.4 band 6)")
        XCTAssertEqual(BaseURL.validPins(r.alt[0].pins).count, r.alt[0].pins.count, "har pin yaroqli")
        XCTAssertTrue(r.alt[1].isHTTP, "LAN zaxira = http (faqat dev)")
        // halqa: [bootstrap(https), tunnel(https, pinli), LAN(http)]
        let ring = BaseRotation.candidates(bootstrap: r.primary, alt: r.alt, lastGood: nil, prod: false, allowHTTP: true)
        XCTAssertEqual(ring.map(\.url), [r.primary.url, r.alt[0].url, r.alt[1].url])
        XCTAssertEqual(BaseRotation.next(after: r.primary, in: ring)?.url, r.alt[0].url)
        XCTAssertEqual(BaseRotation.next(after: r.alt[1], in: ring)?.url, r.primary.url, "oxiridan keyin yana bootstrap")
        // dev fayl reliz'ga tushib qolmasin: prod qoidasida http alt yozuvi = butun bootstrap yaroqsiz
        XCTAssertNil(BootstrapList.parse(j, prod: true, allowHTTP: false))
    }
}
