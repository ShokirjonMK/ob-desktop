// macOS 1.1.5: haqiqiy Resources/bootstrap.*.json yadro parseri (BootstrapList.parse) bilan o'qiladi.
// 1.1.10 (demo bosqichi, egasi qarori): Dev va Store (prod-demo) uchun backend va brauzer Origin FAQAT https://demo.openbudget.uz:
// LAN (http) va tunnel alt_bases olib tashlandi; ikkala fayl prod qoidasidan o'tadi (https + >= 2 SPKI pin). Prodga keyin almashtiriladi.
// Hisobot: ob-docs/hisobot/2026-11-30-desktop-macos-115.md
import Foundation
import XCTest
@testable import ObCore

final class Bootstrap115Tests: XCTestCase {
    static let demo = "https://demo.openbudget.uz"

    static func file(_ name: String) -> URL {
        var u = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 { u.deleteLastPathComponent() }
        return u.appendingPathComponent("Resources/\(name)")
    }

    func testRealBootstrapsAreDemoOnlyAndStrict() throws {
        for name in ["bootstrap.dev.json", "bootstrap.prod-demo.json"] {
            let j = try OBCJ1.parse(try Data(contentsOf: Self.file(name)))
            // BuildConfig.load(dev: false) dagi qoida: http yo'q, https + >= 2 pin. Dev fayl ham shunday (prod kabi qat'iy)
            let r = try XCTUnwrap(BootstrapList.parse(j, prod: true, allowHTTP: false), "\(name): prod qoidasida yaroqsiz")
            XCTAssertEqual(r.primary.url, Self.demo, name)
            XCTAssertEqual(BaseURL.check(r.primary.url, allowed: nil, prod: true, allowHTTP: false), "ok", name)
            XCTAssertGreaterThanOrEqual(BaseURL.validPins(r.primary.pins).count, 2, "\(name): >= 2 SPKI pin")
            XCTAssertEqual(BaseURL.validPins(r.primary.pins).count, r.primary.pins.count, "\(name): har pin yaroqli va noyob")
            XCTAssertTrue(r.alt.isEmpty, "\(name): alt_bases yo'q (LAN/tunnel yo'q)")
            XCTAssertEqual(j["local_origins"]?.array?.compactMap { $0.string }, [Self.demo], "\(name): brauzer Origin faqat demo")
            let ring = BaseRotation.candidates(bootstrap: r.primary, alt: r.alt, lastGood: nil, prod: true, allowHTTP: false)
            XCTAssertEqual(ring.map(\.url), [Self.demo], name)
        }
    }
}
