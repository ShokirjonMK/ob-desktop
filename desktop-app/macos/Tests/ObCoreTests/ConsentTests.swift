// PROTOCOL §2.5 rozilik rejimlari (MAC-JAVOBLAR-2 §3): consent.json vektori, sof qoidalar va har rejim uchun E2E (site / app_short / app_full / off,
// versiya oshishi, server rad etishi). E-CONSENT-3 / E-CONSENT-4.
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

final class ConsentPolicyTests: XCTestCase {
    /// consent.json: server qoidasi (`register_ok`) bilan bir xil; ilova faqat `register_ok` bo'ladigan blokni yuboradi.
    func testConsentVectors() throws {
        let v = try Vectors.load("consent.json")
        let cases = v["cases"]?.array ?? []
        XCTAssertEqual(cases.count, 16)
        for c in cases {
            let mode = ConsentMode(rawValue: c["mode"]!.string!)!, cur = c["current"]!.string!
            let consent = c["consent"] == .null ? nil : c["consent"]
            XCTAssertEqual(ConsentPolicy.registerOK(mode: mode, current: cur, consent: consent), c["register_ok"]?.bool, "\(c)")
            // ilova: shu rozilik saqlangan bo'lsa nima yuboradi — yuborgan bloki doim server qabul qiladigan bo'lishi shart
            let acc = consent.map { AcceptedConsent(version: $0["version"]!.string!, lang: $0["lang"]!.string!, acceptedAt: 1) }
            let block = ConsentPolicy.beginBlock(mode: mode, currentVersion: cur, accepted: acc)
            if mode.needsApp {
                XCTAssertEqual(block != nil, c["register_ok"]?.bool, "\(c)")
                XCTAssertEqual(ConsentPolicy.needsPrompt(mode: mode, currentVersion: cur, accepted: acc), !(c["register_ok"]?.bool ?? false), "\(c)")
            } else {
                XCTAssertNil(block, "site/off: consent yuborilmaydi")
                XCTAssertFalse(ConsentPolicy.needsPrompt(mode: mode, currentVersion: cur, accepted: acc))
            }
            if let b = block { XCTAssertTrue(ConsentPolicy.registerOK(mode: mode, current: cur, consent: b)) }
        }
    }

    func testSettingsAbsentMeansAppFullAndInvalidIsFailClosed() {
        XCTAssertEqual(ConsentPolicy.fromSettings(nil).mode, .appFull)
        XCTAssertEqual(ConsentPolicy.fromSettings(["mode": "site", "version": "2026-11-27"]).mode, .site)
        XCTAssertEqual(ConsentPolicy.fromSettings(["mode": "site", "version": "2026-11-27"]).version, "2026-11-27")
        XCTAssertEqual(ConsentPolicy.fromSettings(["mode": "nope", "version": "2026-11-27"]).mode, .appFull)
        XCTAssertEqual(ConsentPolicy.fromSettings(["mode": "off", "version": "bad"]).mode, .appFull)
        for ok in ["2026-11-27", "2026-11-27.1", "2026-11-27.123"] { XCTAssertTrue(ConsentPolicy.validVersion(ok), ok) }
        for bad in ["2026-11-27.", "2026-11-27.1234", "26-11-27", "2026-11-27\n", ""] { XCTAssertFalse(ConsentPolicy.validVersion(bad), bad) }
    }

    func testPublicParseAndSanitize() {
        let ok: JSON = ["mode": "app_short", "version": "2026-12-01", "lang": "ru", "short": "Matn\u{202E}xx\u{0007}", "full": ""]
        let i = ConsentPolicy.parsePublic(ok, requestedLang: "ru")
        XCTAssertEqual(i?.mode, .appShort)
        XCTAssertEqual(i?.short, "Matnxx", "yo'nalish va boshqaruv belgilari olib tashlanadi")
        XCTAssertNil(ConsentPolicy.parsePublic(["mode": "app_full", "version": "2026-12-01", "short": "a", "full": ""], requestedLang: "uz"), "app_full matnsiz = yo'q")
        XCTAssertNil(ConsentPolicy.parsePublic(["mode": "x", "version": "2026-12-01"], requestedLang: "uz"))
        XCTAssertEqual(ConsentPolicy.parsePublic(["mode": "site", "version": "2026-12-01", "lang": "xx"], requestedLang: "zz")?.lang, "uz")
        XCTAssertEqual(ConsentPolicy.sanitize(String(repeating: "a", count: 500), max: ConsentPolicy.shortMax).count, 400)
        XCTAssertEqual(ConsentPolicy.sanitize("a\nb\r\tc", max: 10), "a\nbc")
    }

    func testRefusalDetection() {
        XCTAssertTrue(ConsentPolicy.isConsentRefusal(code: "bad_schema", details: ["path": "$.consent"]))
        XCTAssertTrue(ConsentPolicy.isConsentRefusal(code: "bad_schema", details: ["path": "$.consent.version"]))
        XCTAssertFalse(ConsentPolicy.isConsentRefusal(code: "bad_schema", details: ["path": "$.inventory"]))
        XCTAssertFalse(ConsentPolicy.isConsentRefusal(code: "rate_limited", details: ["path": "$.consent"]))
    }

    func testReasonCodeAndTextAllLanguages() {
        XCTAssertEqual(ReasonCode.dk(.registering, lastError: "consent_required"), "DK-CFG-2")
        for l in StatusText.languages {
            for k in ["next_consent", "consent_title", "consent_continue", "consent_agree", "consent_decline", "consent_open", "consent_full_link"] {
                let t = StatusText.text(k, lang: l)
                XCTAssertFalse(t.isEmpty || t == k, "\(l) \(k)")
            }
            XCTAssertEqual(NextStep.key(dk: "DK-CFG-2"), "next_consent")
        }
    }
}

final class ConsentE2ETests: XCTestCase {
    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    func makeEngine(_ gw: MockGateway, store: MemoryStore = MemoryStore()) -> Engine {
        var cfg = EngineConfig(app: AppInfo(version: "1.0.0", build: "e2e"), bootstrap: gw.base, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                               srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                               extendedTamperFlags: false)
        cfg.registrationRefusalMinMs = 0
        cfg.backoffBaseMs = 50
        return Engine(config: cfg, http: PosixHTTP(), ws: PosixWSConnector(), attester: FakeAttester(), probe: FakeProbe(), store: store, signer: SoftwareSigner())
    }

    /// E-CONSENT-4: site va off — oyna yo'q, consent'siz ro'yxat.
    func testSiteAndOffNoPrompt() async throws {
        for mode in ["site", "off"] {
            let gw = try MockGateway()
            gw.consentMode = mode
            let e = makeEngine(gw)
            await e.start()
            await waitUntil(20, "online \(mode)") { await e.state == .online }
            XCTAssertNil(e.linkBox.consentRequest, mode)
            XCTAssertNil(gw.lastBeginConsent, mode)
            XCTAssertTrue(gw.passed("no_consent_field"), mode)
            let prompts = await e.stats["consent_prompt"]
            XCTAssertNil(prompts, mode)
            await e.shutdown()
            gw.stop()
        }
    }

    /// E-CONSENT-3: app_short / app_full — qaror bo'lmaguncha register/begin YUBORILMAYDI; rad = kutishda qoladi; qabul = joriy versiya bilan ro'yxat.
    func testAppModesBlockRegistrationUntilAccepted() async throws {
        for mode in ["app_short", "app_full"] {
            let gw = try MockGateway()
            gw.consentMode = mode
            let store = MemoryStore()
            let e = makeEngine(gw, store: store)
            e.linkBox.uiLang = "ru"
            await e.start()
            await waitUntil(10, "prompt \(mode)") { e.linkBox.consentRequest != nil }
            XCTAssertEqual(e.linkBox.consentRequest?.mode.rawValue, mode)
            XCTAssertFalse(e.linkBox.consentRequest?.short.isEmpty ?? true)
            let le = await e.lastError
            XCTAssertEqual(ReasonCode.dk(.registering, lastError: le), "DK-CFG-2")
            // rad etish: so'rov qoladi, ro'yxat yo'q
            e.linkBox.answerConsent(false)
            try await Task.sleep(nanoseconds: 600_000_000)
            XCTAssertNotNil(e.linkBox.consentRequest, "rad: so'rov ochiq qoladi")
            XCTAssertEqual(gw.registerBeginCalls, 0, "rozilikdan oldin register/begin yo'q")
            // qabul
            e.linkBox.answerConsent(true)
            await waitUntil(20, "online \(mode)") { await e.state == .online }
            XCTAssertNil(e.linkBox.consentRequest)
            XCTAssertTrue(gw.passed("register_consent"), mode)
            XCTAssertEqual(gw.lastBeginConsent?["version"]?.string, gw.consentVersion)
            XCTAssertEqual(gw.lastBeginConsent?["lang"]?.string, "uz", "server javobidagi til (matn tili)")
            XCTAssertEqual(store.load()?.consent?.version, gw.consentVersion)
            await e.shutdown()
            gw.stop()
        }
    }

    /// Saqlangan rozilik joriy versiyada bo'lsa qayta so'ralmaydi; versiya oshsa (ro'yxatdan keyin, config orqali) qayta so'raladi, sessiya uzilmaydi.
    func testVersionBumpReasksWhileOnline() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.consentMode = "app_short"
        gw.hbS = 1
        let store = MemoryStore()
        var seeded = PersistedState(installId: SecureRandom.nonce16())
        seeded.consent = AcceptedConsent(version: gw.consentVersion, lang: "uz", acceptedAt: 1)
        store.save(seeded)
        let e = makeEngine(gw, store: store)
        await e.start()
        await waitUntil(20, "online without prompt") { await e.state == .online }
        let p0 = await e.stats["consent_prompt"]
        XCTAssertNil(p0, "joriy versiyaga rozilik bor: so'ralmaydi")
        XCTAssertEqual(gw.lastBeginConsent?["version"]?.string, gw.consentVersion)
        // panel versiyani oshirdi -> config push (seq oshadi)
        gw.consentVersion = "2026-12-02"
        gw.pushConfig()
        await waitUntil(10, "re-prompt") { e.linkBox.consentRequest?.version == "2026-12-02" }
        let s1 = await e.state
        XCTAssertEqual(s1, .online, "qayta so'rash sessiyani uzmaydi")
        e.linkBox.answerConsent(true)
        // engine avval saqlaydi, so'rovni esa defer'da (keyinroq) tozalaydi: ikkalasini kutamiz (poyga)
        await waitUntil(10, "stored") { store.load()?.consent?.version == "2026-12-02" && e.linkBox.consentRequest == nil }
        XCTAssertNil(e.linkBox.consentRequest)
        await e.shutdown()
    }

    /// Server rozilikni rad etsa (`bad_schema $.consent`: versiya fetch va begin orasida o'zgardi) saqlangan rozilik tashlanadi va qayta so'raladi.
    func testServerConsentRefusalClearsStoredConsent() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.consentMode = "app_full"
        let store = MemoryStore()
        var seeded = PersistedState(installId: SecureRandom.nonce16())
        seeded.consent = AcceptedConsent(version: gw.consentVersion, lang: "uz", acceptedAt: 1)
        store.save(seeded)
        gw.beginFault = .init(422, "bad_schema", details: ["path": "$.consent"])
        let e = makeEngine(gw, store: store)
        await e.start()
        await waitUntil(10, "refused") { await e.stats["consent_refused"] == 1 }
        XCTAssertNil(store.load()?.consent)
        await waitUntil(10, "re-prompt") { e.linkBox.consentRequest != nil }
        e.linkBox.answerConsent(true)
        await waitUntil(20, "online") { await e.state == .online }
        await e.shutdown()
    }
}
