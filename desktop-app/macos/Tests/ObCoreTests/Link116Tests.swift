// macOS 1.1.6: obvote:// `b` tegi ishonchli manzillar to'plami bo'yicha (PROTOCOL "obvote b tegi"), rad etilgan havola jim qolmaydi (DK-LINK-1/2).
// Hisobot: ob-docs/hisobot/2026-12-01-desktop-macos-116.md
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

final class Link116UnitTests: XCTestCase {
    let l = "oFTzRTEyHy0Q9eieNZnqnA", c = "RIisAamEmuGs0N43Mq-eregFMVoI_lyr1u4fB2t5IaQ"
    let lan = "http://192.0.2.10:8090", tunnel = "https://tunnel.example.com", pub = "https://openbudget.uz"
    func url(_ base: String?) -> String { "obvote://link?l=\(l)&c=\(c)" + (base.map { "&b=" + URLScheme.baseTag($0) } ?? "") }

    // spec vektorlari (link.json url_parse): bitta base_url = bitta elementli to'plam; natija avvalgidek
    func testVectorsViaTrustedSet() throws {
        let v = try Vectors.load("link.json")
        var n = 0
        for case_ in v["url_parse"]?.array ?? [] {
            let r = URLScheme.parse(case_["url"]!.string!, trusted: [case_["base_url"]!.string!])
            let e = case_["expect"]!
            if e["action"] == "claim" { XCTAssertEqual(r, .claim(linkId: e["link_id"]!.string!, challenge: e["challenge"]!.string!), case_["name"]!.string!) }
            else { XCTAssertEqual(r, .ignore(e["reason"]!.string!), case_["name"]!.string!) }
            n += 1
        }
        XCTAssertGreaterThanOrEqual(n, 14)
        // eski imzo (bitta base) ham ishlaydi
        let u = v["url"]!
        XCTAssertEqual(URLScheme.parse(u["url"]!.string!, baseURL: u["base_url"]!.string!), .claim(linkId: u["link_id"]!.string!, challenge: u["challenge"]!.string!))
        // vektordagi b: to'plamning ISTALGAN a'zosi (boshqalar noto'g'ri bo'lsa ham)
        XCTAssertEqual(URLScheme.parse(u["url"]!.string!, trusted: [lan, tunnel, u["base_url"]!.string!]), .claim(linkId: u["link_id"]!.string!, challenge: u["challenge"]!.string!))
        XCTAssertEqual(URLScheme.parse(u["url"]!.string!, trusted: [lan, tunnel]), .ignore("base_mismatch"))
    }

    func testAcceptsAnyMemberRejectsOthers() {
        let trusted = [lan, tunnel, pub]
        for b in trusted { XCTAssertEqual(URLScheme.parse(url(b), trusted: trusted), .claim(linkId: l, challenge: c), b) }
        XCTAssertEqual(URLScheme.parse(url("https://evil.example.com"), trusted: trusted), .ignore("base_mismatch"))
        XCTAssertEqual(URLScheme.parse(url("https://tunnel.example.com/"), trusted: trusted), .ignore("base_mismatch"), "kanonik bo'lmagan yozuv mos emas")
        XCTAssertEqual(URLScheme.parse(url(lan), trusted: []), .ignore("base_mismatch"), "bo'sh to'plam")
        XCTAssertEqual(URLScheme.parse(url(nil), trusted: []), .claim(linkId: l, challenge: c), "b yo'q: to'plam tekshirilmaydi")
        // boshqa tekshiruvlar tartibi o'zgarmagan: b dan oldin
        XCTAssertEqual(URLScheme.parse("obvote://link?l=short&c=\(c)&b=zzz", trusted: trusted), .ignore("bad_param"))
        XCTAssertEqual(URLScheme.parse("obvote://link?c=\(c)", trusted: trusted), .ignore("missing_param"))
    }

    func testRejectCodeMapping() {
        XCTAssertEqual(LinkReject.code(reason: "base_mismatch"), "DK-LINK-1")
        for r in ["bad_param", "missing_param", "too_long", "expired", "disabled", "bad_scheme", "bad_host", "dup_param"] {
            XCTAssertEqual(LinkReject.code(reason: r), "DK-LINK-2", r)
        }
    }

    // 5 tilda menyu qatori: matn + kod; URL/IP/xesh/qiymat yo'q
    func testMenuLinkLineAllLanguages() {
        let uzExact = "Ulanish havolasi rad etildi: saytni ilova ulangan manzil orqali oching (DK-LINK-1)"
        var seen = Set<String>()
        for lang in StatusText.languages {
            for code in ["DK-LINK-1", "DK-LINK-2"] {
                let m = MenuModel.build(state: .online, dk: "DK-OK-0", reg: nil, lang: lang, boot: BootProgress(), holdRemainingMs: 0, nowMs: 1_700_000_000_000, linkReject: code)
                let line = try? XCTUnwrap(m.linkLine)
                XCTAssertNotNil(line, "\(lang) \(code)")
                guard let line else { continue }
                XCTAssertTrue(line.hasSuffix("(\(code))"), line)
                XCTAssertNotEqual(line, "dk_link_1 (\(code))")
                XCTAssertFalse(line.contains("dk_link"), "tarjima yo'q: \(lang) \(code)")
                XCTAssertNil(regexMatch("https?://|obvote|[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}|sha256/|[A-Za-z0-9_-]{22}", line), line)
                seen.insert(line)
                // holat qatori o'zgarmaydi
                XCTAssertEqual(m.statusLine, StatusText.statusLine(.online, dk: "DK-OK-0", reg: nil, lang: lang))
            }
        }
        XCTAssertEqual(seen.count, 10, "har til x kod noyob matn")
        XCTAssertEqual(MenuModel.build(state: .online, dk: "DK-OK-0", reg: nil, lang: "uz", boot: BootProgress(), holdRemainingMs: 0, nowMs: 0, linkReject: "DK-LINK-1").linkLine, uzExact)
        XCTAssertEqual(LinkReject.line(code: "DK-LINK-2", lang: "uz"), "Ulanish havolasi yaroqsiz yoki eskirgan: saytda ulanishni qayta boshlang (DK-LINK-2)")
        // kod yo'q yoki noma'lum = qator yo'q
        XCTAssertNil(MenuModel.build(state: .online, dk: "DK-OK-0", reg: nil, lang: "uz", boot: BootProgress(), holdRemainingMs: 0, nowMs: 0).linkLine)
        XCTAssertNil(MenuModel.build(state: .online, dk: "DK-OK-0", reg: nil, lang: "uz", boot: BootProgress(), holdRemainingMs: 0, nowMs: 0, linkReject: "DK-NET-1").linkLine)
        // oflayn/ovoz bloki holatida ham ko'rinadi
        XCTAssertNotNil(MenuModel.build(state: .offline, dk: "DK-NET-1", reg: nil, lang: "ru", boot: BootProgress(), holdRemainingMs: 0, nowMs: 0, linkReject: "DK-LINK-1").linkLine)
    }

    func testLinkBoxRejectExpires() {
        let b = LinkBox()
        XCTAssertNil(b.linkReject(nowMs: 1000))
        b.noteLinkReject("DK-LINK-1", nowMs: 1000)
        XCTAssertEqual(b.linkReject(nowMs: 1000 + LinkReject.showMs - 1), "DK-LINK-1")
        XCTAssertNil(b.linkReject(nowMs: 1000 + LinkReject.showMs))
        XCTAssertEqual(b.linkRejectSeq, 1)
    }
}

final class Link116E2ETests: XCTestCase {
    let lan = BaseTarget(url: "http://192.0.2.10:8090", pins: [])     // bootstrap (LAN)
    let tunnel = BaseTarget(url: "http://192.0.2.20:8090", pins: [])  // joriy (ko'chirilgan) base
    let pub = BaseTarget(url: "http://192.0.2.30:8090", pins: [])     // alt_bases
    let nxt = "http://192.0.2.40:8090"                                // config base.next.url (hali kuchga kirmagan)
    let stranger = "http://192.0.2.99:8090"

    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    func engine(_ gw: MockGateway, net: RoutedNet, store: MemoryStore, alt: [BaseTarget]) -> Engine {
        var c = EngineConfig(app: AppInfo(version: "1.1.6", build: "link116"), bootstrap: lan, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                             srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                             extendedTamperFlags: false)
        c.bootstrapAltBases = alt
        c.backoffCapMs = 120; c.backoffBaseMs = 20; c.pauseSliceMs = 20
        return Engine(config: c, http: net, ws: net, attester: FakeAttester(), probe: FakeProbe(), store: store, signer: SoftwareSigner())
    }

    func seeded(held: BaseTarget) -> MemoryStore {
        let store = MemoryStore()
        var s = PersistedState(installId: SecureRandom.nonce16())
        s.held = held
        store.save(s)
        return store
    }

    /// Server `site/link/begin` o'rniga: mock'dan haqiqiy link_id/challenge, `b` = berilgan base'ning tegi.
    func linkURL(_ gw: MockGateway, b base: String?) -> (linkId: String, url: String) {
        let u = gw.linkBeginURLScheme()
        return (u.linkId, "obvote://link?l=\(u.linkId)&c=\(u.challenge)" + (base.map { "&b=" + URLScheme.baseTag($0) } ?? ""))
    }

    // Jonli xato: LAN bootstrap, ilova tunnelda (held = tunnel), server b = LAN yoki tunnel yoki boshqa a'zo -> hammasi qabul
    func testLinkAcceptedForEveryTrustedMemberWhileLanIsBootstrap() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.baseBlock = ["url": .string(tunnel.url), "pins": [], "next": ["url": .string(nxt), "pins": [], "not_before": .int(4_000_000_000)]]
        let net = RoutedNet(gw, up: [tunnel.url])
        let e = engine(gw, net: net, store: seeded(held: tunnel), alt: [pub])
        await e.start()
        await waitUntil(20, "online via tunnel") { await e.state == .online }
        let h = await e.held
        XCTAssertEqual(h.url, tunnel.url)
        let trusted = Set(await e.trustedBases())
        XCTAssertEqual(trusted, [lan.url, pub.url, tunnel.url, nxt])
        // tunnel (joriy/config base), bootstrap (LAN), alt_bases, config base.next.url
        for (name, b) in [("tunnel", tunnel.url), ("lan bootstrap", lan.url), ("alt_base", pub.url), ("config next", nxt)] {
            let u = linkURL(gw, b: b)
            await e.handleURL(u.url)
            await approveReady(e)
            await waitUntil(12, "claim linked via \(name)") { gw.claims[u.linkId] == "linked" }
        }
        XCTAssertEqual(e.linkBox.linkReject(), nil, "qabul qilingan havolada xato qatori yo'q")
        XCTAssertEqual(e.linkBox.linkRejectSeq, 0)
        let st = await e.stats
        XCTAssertNil(st["url_ignored_base_mismatch"])
        await e.shutdown()
    }

    func testMismatchAndBadLinksAreRejectedVisibly() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let net = RoutedNet(gw, up: [tunnel.url])
        let e = engine(gw, net: net, store: seeded(held: tunnel), alt: [pub])
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        // begona b -> DK-LINK-1, da'vo yuborilmaydi
        let bad = linkURL(gw, b: stranger)
        await e.handleURL(bad.url)
        XCTAssertEqual(e.linkBox.linkReject(), "DK-LINK-1")
        XCTAssertEqual(e.linkBox.linkRejectSeq, 1)
        XCTAssertEqual(e.linkBox.currentStatus.dk, "DK-OK-0", "mahalliy port holati (dk) o'zgarmaydi")
        // yaroqsiz parametr / yetishmaydi / uzun -> DK-LINK-2
        await e.handleURL("obvote://link?l=short&c=x")
        XCTAssertEqual(e.linkBox.linkReject(), "DK-LINK-2")
        await e.handleURL("obvote://link?c=RIisAamEmuGs0N43Mq-eregFMVoI_lyr1u4fB2t5IaQ")
        XCTAssertEqual(e.linkBox.linkRejectSeq, 3)
        await e.handleURL("obvote://link?l=" + String(repeating: "a", count: 300))
        XCTAssertEqual(e.linkBox.linkReject(), "DK-LINK-2")
        XCTAssertEqual(e.linkBox.linkRejectSeq, 4)
        try? await Task.sleep(nanoseconds: 400_000_000)
        XCTAssertNil(gw.claims[bad.linkId], "rad etilgan havola serverga ketmadi")
        let st = await e.stats
        XCTAssertEqual(st["url_ignored_base_mismatch"], 1)
        XCTAssertEqual(st["url_ignored_bad_param"], 1)
        XCTAssertEqual(st["url_ignored_too_long"], 1)
        XCTAssertEqual(st["url_ignored_missing_param"], 1)
        // menyu: oxirgi kod (DK-LINK-2) 5 tilda matn + kod
        for lang in StatusText.languages {
            let m = MenuModel.build(state: .online, dk: e.linkBox.currentStatus.dk, reg: nil, lang: lang, boot: BootProgress(), holdRemainingMs: 0, nowMs: 0,
                                    linkReject: e.linkBox.linkReject())
            XCTAssertEqual(m.linkLine, LinkReject.line(code: "DK-LINK-2", lang: lang))
        }
        // keyin to'g'ri havola ishlaydi
        let ok = linkURL(gw, b: tunnel.url)
        await e.handleURL(ok.url)
        await approveReady(e)
        await waitUntil(12, "valid claim") { gw.claims[ok.linkId] == "linked" }
        await e.shutdown()
    }

    func testUrlSchemeDisabledShowsLink2() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.linkURLScheme = false
        let net = RoutedNet(gw, up: [tunnel.url])
        let e = engine(gw, net: net, store: seeded(held: tunnel), alt: [])
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        let u = linkURL(gw, b: tunnel.url)
        await e.handleURL(u.url)
        XCTAssertEqual(e.linkBox.linkReject(), "DK-LINK-2")
        try? await Task.sleep(nanoseconds: 400_000_000)
        XCTAssertNil(gw.claims[u.linkId])
        let st = await e.stats
        XCTAssertEqual(st["url_ignored_disabled"], 1)
        await e.shutdown()
    }
}
