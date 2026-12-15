import XCTest
@testable import ObCore

/// 1.1.10: menyu "keyingi qadam" matni sababga xos. Server `os_unsupported` = macOS yangilash emas; `store_*` va Store yig'masi = saytdan
/// o'rnatish emas. DK kodlari, `macos_old`/`os_too_old` (voting_os + macOS yangilash bandi) va bootstrap tavsiyasi o'zgarmaydi.
final class MenuReasonTests: XCTestCase {
    func model(_ s: AppState, store: Bool = false, lang: String = "uz") -> MenuModel {
        MenuModel.build(state: s, dk: ReasonCode.dk(s), reg: nil, lang: lang, boot: BootProgress(), holdRemainingMs: 0, nowMs: 0, storeChannel: store)
    }

    func testReconnectAfterTemporaryStartupFailure() {
        for reason in ["keychain_unavailable", "app_attest"] {
            let recovery = StartupRecovery.failure(reason)
            XCTAssertTrue(recovery.canReconnect)
            XCTAssertFalse(recovery.acceptsLink)
        }
        XCTAssertFalse(StartupRecovery.checking.canReconnect)
        XCTAssertFalse(StartupRecovery.failure("store_bundle_id").canReconnect)
        XCTAssertTrue(StartupRecovery.running.acceptsLink)
        for lang in StatusText.languages {
            XCTAssertEqual(model(.unsupported("keychain_unavailable"), lang: lang).nextStep,
                           StatusText.text("next_keychain", lang: lang))
        }
    }

    func testStoreDisabledByServerShowsChannelStatus() {
        let state = ServerRefusal.permanentState(code: "attestation_kind_unsupported", details: ["reason": "store_not_configured"])
        XCTAssertEqual(state, .unsupported("store_not_configured"))
        if let state {
            for lang in StatusText.languages {
                XCTAssertEqual(model(state, store: true, lang: lang).nextStep, StatusText.text("next_store_pending", lang: lang))
            }
        }
    }

    func testOsUnsupportedIsChannelNotMacOSUpdate() {
        for l in StatusText.languages {
            let m = model(.unsupported("os_unsupported"), lang: l)
            XCTAssertEqual(ReasonCode.dk(.unsupported("os_unsupported")), "DK-OS-1")
            XCTAssertEqual(m.nextStep, StatusText.text("next_channel_off", lang: l))
            XCTAssertNotEqual(m.nextStep, StatusText.text("next_os", lang: l))
            XCTAssertFalse(m.osUpdate, "macOS yangilash bandi chiqmaydi: \(l)")
            XCTAssertTrue(m.statusLine.contains("DK-OS-1"))
        }
        XCTAssertTrue(model(.unsupported("os_unsupported")).nextStep!.contains("yordam"))
    }

    func testRegistrationRefusalShowsServerReason() {
        for lang in StatusText.languages {
            for reason in ["attestation_kind_unsupported", "apple_unsupported_hw", "apple_attest_invalid:aaguid"] {
                let menu = model(.unsupported(reason), lang: lang)
                XCTAssertEqual(menu.nextStep, StatusText.text("next_registration_refused", lang: lang) + " (" + reason + ")")
            }
            XCTAssertEqual(model(.unsupported("apple_attest_invalid:acl"), lang: lang).nextStep, StatusText.text("next_sip", lang: lang))
        }
    }

    func testAppAttestUnavailableExplainsVotingRequirement() {
        for lang in StatusText.languages {
            for store in [false, true] {
                let menu = model(.unsupported("app_attest"), store: store, lang: lang)
                XCTAssertEqual(menu.nextStep, StatusText.text("next_app_attest", lang: lang))
                XCTAssertTrue(menu.nextStep?.contains("App Attest") == true)
                XCTAssertFalse(menu.osUpdate)
            }
        }
    }

    func testMacOSOldAndTooOldUnchanged() {
        for l in StatusText.languages {
            for (r, v) in [("macos_old", "15"), ("os_too_old", "15"), ("os_too_old:27.2", "27.2")] {
                let m = model(.unsupported(r), lang: l)
                XCTAssertEqual(ReasonCode.dk(.unsupported(r)), "DK-OS-1")
                XCTAssertEqual(m.nextStep, StatusText.text("voting_os", lang: l).replacingOccurrences(of: "{0}", with: v))
                XCTAssertTrue(m.osUpdate)
            }
        }
    }

    func testStorePendingIsNotSiteReinstall() {
        for l in StatusText.languages {
            for store in [true, false] {
                let m = model(.unsupported("store_identity_pending"), store: store, lang: l)
                XCTAssertEqual(ReasonCode.dk(.unsupported("store_identity_pending")), "DK-CFG-1")
                XCTAssertEqual(m.nextStep, StatusText.text("next_store_pending", lang: l))
                XCTAssertNotEqual(m.nextStep, StatusText.text("next_reinstall", lang: l))
                XCTAssertFalse(m.osUpdate)
            }
        }
    }

    /// Faqat `store_identity_pending` "hali mavjud emas" matnini oladi; `store_bundle_id` (noto'g'ri bundle) boshqa xato: Store'dan qayta o'rnatish.
    func testStoreBundleIdIsReinstallFromStore() {
        for l in StatusText.languages {
            let m = model(.unsupported("store_bundle_id"), store: true, lang: l)
            XCTAssertEqual(ReasonCode.dk(.unsupported("store_bundle_id")), "DK-CFG-1")
            XCTAssertEqual(m.nextStep, StatusText.text("next_store_reinstall", lang: l))
            XCTAssertNotEqual(m.nextStep, StatusText.text("next_store_pending", lang: l))
            XCTAssertNotEqual(m.nextStep, model(.unsupported("store_identity_pending"), store: true, lang: l).nextStep)
            // boshqa noma'lum store_* sababi ham "pending" bilan yashirilmaydi
            XCTAssertNotEqual(model(.unsupported("store_other"), store: true, lang: l).nextStep, StatusText.text("next_store_pending", lang: l))
        }
    }

    func testBootstrapAdviceKeptOnSiteChannel() {
        for l in StatusText.languages {
            XCTAssertEqual(model(.unsupported("bootstrap"), lang: l).nextStep, StatusText.text("next_reinstall", lang: l))
            XCTAssertEqual(model(.unsupported("inventory"), lang: l).nextStep, StatusText.text("next_reinstall", lang: l))
        }
    }

    /// Store yig'masi hech bir holatda saytdan o'rnatishni (next_reinstall) ko'rsatmaydi.
    func testStoreBuildNeverOffersSiteInstall() {
        let states: [AppState] = [.unsupported("bootstrap"), .unsupported("inventory"), .unsupported("no_serial"), .unsupported("tpm_whatever"),
                                  .unsupported("store_identity_pending"), .unsupported("store_bundle_id"), .unsupported("os_unsupported"), .unsupported("macos_old"),
                                  .unsupported("app_attest"), .unsupported("vm_detected"), .outdated("1.2.0"), .revoked, .quarantined, .disabled,
                                  .offline, .registering, .starting]
        for l in StatusText.languages {
            let site = StatusText.text("next_reinstall", lang: l)
            for s in states {
                let m = model(s, store: true, lang: l)
                XCTAssertNotEqual(m.nextStep, site, "\(s) \(l)")
                if NextStep.key(dk: ReasonCode.dk(s)) == "next_reinstall", case .unsupported(let r) = s, r != "store_identity_pending" {
                    XCTAssertEqual(m.nextStep, StatusText.text("next_store_reinstall", lang: l))
                }
            }
        }
    }

    func testNewTextsInAllLanguages() {
        for key in ["next_channel_off", "next_store_pending", "next_store_reinstall", "next_registration_refused"] {
            var seen = Set<String>()
            for l in StatusText.languages {
                let t = StatusText.text(key, lang: l)
                XCTAssertNotEqual(t, key)
                seen.insert(t)
            }
            XCTAssertEqual(seen.count, 5, key)
        }
        // Store matnlarida sayt/.pkg so'zi yo'q
        for l in StatusText.languages {
            for key in ["next_store_pending", "next_store_reinstall"] {
                let t = StatusText.text(key, lang: l).lowercased()
                XCTAssertTrue(t.contains("app store"), "\(key) \(l)")
                for w in ["sayt", "сайт", "site", ".pkg"] { XCTAssertFalse(t.contains(w), "\(key) \(l): \(w)") }
            }
        }
    }
}
