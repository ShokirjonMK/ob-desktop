import XCTest
@testable import ObCore

final class DSKKeyPolicyTests: XCTestCase {
    func testDecisions() {
        // mavjud kalit ochildi
        XCTAssertEqual(DSKKeyPolicy.decide(loaded: true, keychainStatus: 0), .useLoaded)
        // blob bor, lekin buzilgan/SE ocholmadi: created = true yo'li (yangi kalit)
        XCTAssertEqual(DSKKeyPolicy.decide(loaded: false, keychainStatus: DSKKeyPolicy.statusSuccess), .create)
        // blob yo'q
        XCTAssertEqual(DSKKeyPolicy.decide(loaded: false, keychainStatus: DSKKeyPolicy.statusNotFound), .create)
        // Keychain xatosi (errSecItemNotFound emas): yangi kalit yaratilmaydi
        for st: Int32 in [-25308 /* errSecInteractionNotAllowed */, -25293 /* errSecAuthFailed */, -34018 /* errSecMissingEntitlement */, -108, 1] {
            XCTAssertEqual(DSKKeyPolicy.decide(loaded: false, keychainStatus: st), .keychainUnavailable, "\(st)")
        }
        XCTAssertEqual(DSKKeyPolicy.statusNotFound, -25300)
    }
}
