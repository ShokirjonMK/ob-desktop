import XCTest
@testable import ObCore

/// 1.1.10: login item faqat foydalanuvchi roziligi bilan (ObCore.LoginItemPolicy), menyu bandi va 5 tildagi matnlar.
final class LoginItemTests: XCTestCase {
    typealias P = LoginItemPolicy

    func testLaunchNeverRegistersOnItsOwn() {
        for choice in [nil, false, true] as [Bool?] {
            for st in [P.Status.enabled, .notRegistered, .requiresApproval, .notFound] {
                XCTAssertNotEqual(P.onLaunch(choice: choice, status: st), .register, "ishga tushishda o'zi yoqmaydi: \(String(describing: choice)) \(st)")
            }
        }
    }

    func testLaunchWithoutConsentUnregisters() {
        // eski versiya (1.1.9 va oldin) so'ramasdan yoqqan: rozilik yo'q = o'chiriladi
        XCTAssertEqual(P.onLaunch(choice: nil, status: .enabled), .unregister)
        XCTAssertEqual(P.onLaunch(choice: false, status: .enabled), .unregister)
        XCTAssertEqual(P.onLaunch(choice: nil, status: .requiresApproval), .unregister)
        XCTAssertEqual(P.onLaunch(choice: nil, status: .notRegistered), .none)
        XCTAssertEqual(P.onLaunch(choice: false, status: .notFound), .none)
    }

    func testLaunchWithConsentKeepsSystemState() {
        // foydalanuvchi System Settings'da o'chirgan bo'lsa ham ilova qayta yoqmaydi
        for st in [P.Status.enabled, .notRegistered, .requiresApproval, .notFound] { XCTAssertEqual(P.onLaunch(choice: true, status: st), .none) }
    }

    func testToggle() {
        for c in [nil, false, true] as [Bool?] {
            XCTAssertEqual(P.toggle(choice: c, status: .enabled).action, .unregister)
            XCTAssertEqual(P.toggle(choice: c, status: .enabled).choice, false)
            for st in [P.Status.notRegistered, .notFound] {
                XCTAssertEqual(P.toggle(choice: c, status: st).action, .register)
                XCTAssertEqual(P.toggle(choice: c, status: st).choice, true)
            }
        }
    }

    func testToggleCancelsConsentWhileAwaitingApproval() {
        // review: requiresApproval holatida avvalgi rozilikni menyudan bekor qilish mumkin
        XCTAssertEqual(P.toggle(choice: true, status: .requiresApproval).action, .unregister)
        XCTAssertEqual(P.toggle(choice: true, status: .requiresApproval).choice, false)
        // rozilik yo'q (masalan eski versiya yoqqan) = bosish rozilik berish
        XCTAssertEqual(P.toggle(choice: nil, status: .requiresApproval).action, .register)
        XCTAssertEqual(P.toggle(choice: false, status: .requiresApproval).action, .register)
    }

    func testFailuresAreNotSwallowed() {
        XCTAssertEqual(P.savedChoice(after: .register, failed: false), true)
        XCTAssertEqual(P.savedChoice(after: .register, failed: true), false, "register xatosi: rozilik saqlanmaydi")
        XCTAssertEqual(P.savedChoice(after: .unregister, failed: false), false)
        XCTAssertEqual(P.savedChoice(after: .unregister, failed: true), false, "unregister xatosi: rozilik baribir bekor")
        XCTAssertNil(P.savedChoice(after: .none, failed: false))
        // unregister xato bergan va OS hali yoqilgan: keyingi ishga tushishda yana o'chirishga uriniladi
        XCTAssertEqual(P.onLaunch(choice: P.savedChoice(after: .unregister, failed: true), status: .enabled), .unregister)
    }

    func testMenuState() {
        XCTAssertEqual(P.menu(choice: true, status: .enabled).mark, .on)
        XCTAssertEqual(P.menu(choice: nil, status: .enabled).mark, .on, "belgi OS holatini ko'rsatadi")
        XCTAssertEqual(P.menu(choice: true, status: .requiresApproval).mark, .mixed)
        XCTAssertTrue(P.menu(choice: true, status: .requiresApproval).needsApproval)
        XCTAssertFalse(P.menu(choice: nil, status: .requiresApproval).needsApproval)
        XCTAssertEqual(P.menu(choice: false, status: .notRegistered).mark, .off)
        XCTAssertEqual(P.menu(choice: true, status: .notRegistered).mark, .off, "System Settings'da o'chirilgan: belgi yo'q")
    }

    /// Tanlov, OS holati va menyu mosligi: har (tanlov, holat) uchun bosishdan keyin OS holati (muvaffaqiyatli amal modeli) va menyu
    /// belgisi bir-biriga zid emas; ikki marta bosish dastlabki OS holatiga qaytaradi (requiresApproval: rozilik bekor bo'ladi).
    func testChoiceStatusMenuConsistency() {
        func after(_ a: P.Action, _ st: P.Status) -> P.Status {
            switch a { case .register: return .enabled; case .unregister: return .notRegistered; case .none: return st }
        }
        for c in [nil, false, true] as [Bool?] {
            for st in [P.Status.enabled, .notRegistered, .requiresApproval, .notFound] {
                let t = P.toggle(choice: c, status: st)
                let st2 = after(t.action, st)
                let c2 = P.savedChoice(after: t.action, failed: false)
                let m = P.menu(choice: c2, status: st2)
                XCTAssertEqual(m.mark == .on, st2 == .enabled)
                XCTAssertEqual(c2, st2 == .enabled, "tanlov = OS holati: \(String(describing: c)) \(st)")
                XCTAssertEqual(P.onLaunch(choice: c2, status: st2), .none, "bosilgandan keyin ishga tushish holatni o'zgartirmaydi")
                if st == .enabled || st == .notRegistered {
                    let t2 = P.toggle(choice: c2, status: st2)
                    XCTAssertEqual(after(t2.action, st2), st)
                }
            }
        }
    }

    func testTextsInAllLanguages() {
        for key in ["login_item", "login_item_approve", "login_item_failed"] {
            var seen = Set<String>()
            for l in StatusText.languages {
                let t = StatusText.text(key, lang: l)
                XCTAssertNotEqual(t, key, "\(key) \(l)")
                XCTAssertFalse(t.isEmpty)
                seen.insert(t)
            }
            XCTAssertEqual(seen.count, StatusText.languages.count, "\(key): har tilda o'z matni")
        }
        XCTAssertEqual(StatusText.text("login_item", lang: "en"), "Open at login")
    }
}

/// 1.1.10: App Store kanali fail-closed va qat'iy identifikatorlar (AppStoreChannel).
final class AppStoreChannelTests: XCTestCase {
    func testGateOpenAfterServerContract() {
        // APPLE.md §4.7 (2026-12-09): identifikatorsiz kontrakt + DeviceCheck server tomonidan tasdiqlangan, registration_store vektori o'tadi
        XCTAssertTrue(AppStoreChannel.identityContractConfirmed)
        XCTAssertNil(AppStoreChannel.gate(bundleID: "uz.openbudget.desktop"))
        XCTAssertEqual(AppStoreChannel.gate(bundleID: "uz.openbudget.desktop.dev"), "store_bundle_id")
        XCTAssertEqual(AppStoreChannel.gate(bundleID: nil), "store_bundle_id")
        for r in ["store_identity_pending", "store_bundle_id"] {
            let st = AppState.unsupported(r)
            XCTAssertEqual(ReasonCode.dk(st), "DK-CFG-1", "yangi DK kodi to'qilmaydi")
            XCTAssertTrue(st.isTerminal)
        }
    }

    func testStrictIdentifiers() {
        XCTAssertEqual(AppStoreChannel.bundleID, "uz.openbudget.desktop")
        XCTAssertEqual(AppStoreChannel.appID, "6842790469")
        XCTAssertEqual(AppStoreChannel.updateURL, "macappstore://apps.apple.com/app/id6842790469")
        XCTAssertEqual(AppStoreChannel.minOSMajor, 27, "Store yig'masi alohida: LSMinimumSystemVersion 27")
    }

    func testStoreUpdateNeverUsesServerPage() {
        XCTAssertEqual(AppStoreChannel.updatePage(store: true, serverPage: "https://demo.openbudget.uz/download/ObOvoz.pkg"), AppStoreChannel.updateURL)
        XCTAssertEqual(AppStoreChannel.updatePage(store: true, serverPage: nil), AppStoreChannel.updateURL)
        XCTAssertEqual(AppStoreChannel.updatePage(store: false, serverPage: "https://x.uz/d"), "https://x.uz/d")
        XCTAssertNil(AppStoreChannel.updatePage(store: false, serverPage: nil))
    }

    func testStoreUpdateHelp() {
        XCTAssertEqual(AppStoreChannel.updatesURL, "macappstore://showUpdatesPage")
        XCTAssertNotEqual(AppStoreChannel.updatesURL, AppStoreChannel.updateURL, "Version havolasi (mahsulot sahifasi) takrorlanmaydi")
        XCTAssertNil(AppStoreChannel.updateHelp(store: false, lang: "en"), "Developer ID / Dev kanalida yo'q")
        var helps = Set<String>(), opens = Set<String>()
        for l in StatusText.languages {
            guard let h = AppStoreChannel.updateHelp(store: true, lang: l) else { return XCTFail(l) }
            XCTAssertNotEqual(h.help, "store_auto_update", l)
            XCTAssertNotEqual(h.open, "store_open_updates", l)
            XCTAssertTrue(h.help.contains("App Store"), l)
            XCTAssertTrue(h.open.contains("App Store"), l)
            helps.insert(h.help); opens.insert(h.open)
        }
        XCTAssertEqual(helps.count, StatusText.languages.count)
        XCTAssertEqual(opens.count, StatusText.languages.count)
        XCTAssertEqual(AppStoreChannel.updateHelp(store: true, lang: "en")?.help, "Automatic updates: App Store > Settings > Automatic Updates")
    }
}
