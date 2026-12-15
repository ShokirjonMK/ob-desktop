// 1.1.8: W5 2-bosqich (link_preview). Spec d0254109 + 87cf280d: PROTOCOL §4.4 MUST'lar, ws-frames.json link_preview(_ack), test-vectors/link.json -> preview.
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

/// Kichik JSON-sxema tekshiruvchisi (faqat spec sxemalari ishlatadigan kalitlar: $ref, type, const, enum, pattern, minimum, maximum, required,
/// properties, additionalProperties:false, oneOf). Noma'lum kalit = xato (sxema o'zgarsa test yiqiladi, jim o'tmaydi).
struct MiniSchema {
    let files: [String: JSON]
    static let known: Set<String> = ["$ref", "type", "const", "enum", "pattern", "minimum", "maximum", "required", "properties", "additionalProperties", "oneOf",
                                     "description", "$schema", "$id", "title", "$defs", "minLength", "maxLength", "items", "minItems", "maxItems", "anyOf", "format"]

    static func load() throws -> MiniSchema {
        let dir = Vectors.root.deletingLastPathComponent().appendingPathComponent("schemas")
        var m: [String: JSON] = [:]
        for n in ["ws-frames.json", "common.json", "local-port.json", "site-and-device.json"] {
            m[n] = try OBCJ1.parse(try Data(contentsOf: dir.appendingPathComponent(n)))
        }
        return MiniSchema(files: m)
    }

    func resolve(_ ref: String, in file: String) -> (JSON, String)? {
        let parts = ref.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let f = parts[0].isEmpty ? file : String(parts[0])
        var cur = files[f]
        for seg in parts[1].split(separator: "/") { cur = cur?[String(seg)] }
        return cur.map { ($0, f) }
    }

    func valid(_ v: JSON, def: String, in file: String = "ws-frames.json") -> Bool {
        guard let (s, f) = resolve("#/$defs/" + def, in: file) else { XCTFail("sxema topilmadi: \(def)"); return false }
        return valid(v, s, f)
    }

    func valid(_ v: JSON, _ s: JSON, _ file: String) -> Bool {
        guard let o = s.object else { return false }
        for k in o.keys where !MiniSchema.known.contains(k) { XCTFail("tekshiruvchi bilmaydigan sxema kaliti: \(k)"); return false }
        if let r = o["$ref"]?.string { guard let (t, f) = resolve(r, in: file) else { return false }; return valid(v, t, f) }
        if let c = o["const"], v != c { return false }
        if let e = o["enum"]?.array, !e.contains(v) { return false }
        switch o["type"]?.string {
        case "object"?: if v.object == nil { return false }
        case "string"?: if v.string == nil { return false }
        case "integer"?: if v.int == nil { return false }
        case nil: break
        default: XCTFail("noma'lum type"); return false
        }
        if let p = o["pattern"]?.string { guard let str = v.string, regexMatch(p, str) != nil else { return false } }
        if let mn = o["minimum"]?.int { guard let i = v.int, i >= mn else { return false } }
        if let mx = o["maximum"]?.int { guard let i = v.int, i <= mx else { return false } }
        if let obj = v.object {
            for r in o["required"]?.array?.compactMap({ $0.string }) ?? [] where obj[r] == nil { return false }
            let props = o["properties"]?.object ?? [:]
            if o["additionalProperties"] == .bool(false), !Set(obj.keys).isSubset(of: Set(props.keys)) { return false }
            for (k, sub) in props { if let x = obj[k], !valid(x, sub, file) { return false } }
        }
        if let one = o["oneOf"]?.array, one.filter({ valid(v, $0, file) }).count != 1 { return false }
        return true
    }
}

final class Link118VectorTests: XCTestCase {
    func testSchemaFramesAreListedInRoot() throws {
        let s = try MiniSchema.load()
        let root = s.files["ws-frames.json"]!["oneOf"]?.array ?? []
        let refs = Set(root.compactMap { $0["$ref"]?.string })
        XCTAssertTrue(refs.contains("#/$defs/link_preview")); XCTAssertTrue(refs.contains("#/$defs/link_preview_ack"))
    }

    func testPreviewVectorsAgainstSchemaAndApp() throws {
        let v = try Vectors.load("link.json")["preview"]!
        let s = try MiniSchema.load()
        // so'rov: sxema bo'yicha yaroqli va ilova AYNAN shu freymni yasaydi
        let req = v["request"]!
        XCTAssertTrue(s.valid(req, def: "link_preview"))
        XCTAssertEqual(try PreviewAck.request(linkId: req["link_id"]!.string!).canonical(), try req.canonical())
        // yaroqli ack'lar: sxema + ilova (hint / closed / noHint) — malformed EMAS
        var kinds: [String] = []
        for a in v["acks_valid"]!.array! {
            XCTAssertTrue(s.valid(a, def: "link_preview_ack"), "(a)")
            switch PreviewAck.parse(a) {
            case .hint(let h, let ex): XCTAssertEqual(h, a["acct_hint"]?.string); XCTAssertEqual(ex, a["expires_in"]?.int); kinds.append("hint")
            case .closed(let e): XCTAssertEqual(e, a["error"]?.string); kinds.append("closed")
            case .noHint: XCTAssertEqual(a["error"], "rate_limited"); kinds.append("nohint")
            case .malformed: XCTFail("yaroqli ack malformed: \(a)")
            }
        }
        XCTAssertEqual(kinds, ["hint", "closed", "nohint"])
        // yaroqsiz freymlar: sxema rad etadi va ilova ack'ni malformed (ko'rsatkichsiz) deb biladi; so'rov freymi esa sxemada yaroqsiz
        var n = 0
        for c in v["invalid"]!.array! {
            let name = c["name"]!.string!, f = c["frame"]!
            if f["t"] == "link_preview" { XCTAssertFalse(s.valid(f, def: "link_preview"), name) } else {
                XCTAssertFalse(s.valid(f, def: "link_preview_ack"), name)
                XCTAssertEqual(PreviewAck.parse(f), .malformed, name)
            }
            n += 1
        }
        XCTAssertGreaterThanOrEqual(n, 7)
    }

    func testParseEdgeCases() {
        let id = "oFTzRTEyHy0Q9eieNZnqnA"
        func ack(_ extra: [String: JSON]) -> JSON { .object(["t": "link_preview_ack", "link_id": .string(id)].merging(extra) { $1 }) }
        XCTAssertEqual(PreviewAck.parse(ack(["acct_hint": "ab12CD"])), .hint("ab12CD", expiresIn: nil))
        XCTAssertEqual(PreviewAck.parse(ack(["acct_hint": "7", "expires_in": 0])), .hint("7", expiresIn: 0))
        XCTAssertEqual(PreviewAck.parse(ack(["acct_hint": "7", "expires_in": 600])), .hint("7", expiresIn: 600))
        for bad: JSON in [ack(["acct_hint": ""]), ack(["acct_hint": "1234567"]), ack(["acct_hint": "12-4"]), ack(["acct_hint": "12\n"]), ack(["acct_hint": "١٢٣٤"]),
                          ack(["acct_hint": .int(1234)]), ack(["acct_hint": "1234", "expires_in": -1]), ack(["acct_hint": "1234", "expires_in": 601]),
                          ack(["acct_hint": "1234", "expires_in": "42"]), ack(["acct_hint": "1234", "error": "link_gone"]), ack([:]), ack(["error": "nope"]),
                          ack(["error": .int(1)]), ack(["acct_hint": "1234", "extra": "x"]), .object(["t": "link_preview_ack", "link_id": "short", "acct_hint": "1"]),
                          .object(["t": "link_preview_ack", "link_id": .string(id + "\n"), "acct_hint": "1"]), .object(["t": "link_preview", "link_id": .string(id), "acct_hint": "1"]),
                          .string("x"), .null] {
            XCTAssertEqual(PreviewAck.parse(bad), .malformed, "\(bad)")
        }
        for e in ["link_gone", "link_used", "link_expired"] { XCTAssertEqual(PreviewAck.parse(ack(["error": .string(e)])), .closed(e)) }
        XCTAssertEqual(PreviewAck.parse(ack(["error": "rate_limited"])), .noHint)
        XCTAssertEqual(PreviewAck.parse(ack(["error": "link_gone", "expires_in": 5])), .closed("link_gone"))
    }

    func testHintIsRedactedWhenPrinted() {
        let h = PreviewAck.hint("Zq7K9x", expiresIn: 5)
        XCTAssertFalse("\(h)".contains("Zq7K9x")); XCTAssertFalse(String(reflecting: h).contains("Zq7K9x")); XCTAssertFalse(String(describing: [h]).contains("Zq7K9x"))
        let v = LinkRequestView(phase: .ask, hint: "Zq7K9x")
        XCTAssertFalse("\(v)".contains("Zq7K9x")); XCTAssertFalse(String(reflecting: v).contains("Zq7K9x"))
    }

    func testMenuTextsFiveLanguages() {
        var seenChecking = Set<String>(), seenAsk = Set<String>()
        for lang in StatusText.languages {
            let c = LinkRequestText.header(lang: lang, view: LinkRequestView(phase: .checking, hint: nil))
            let a = LinkRequestText.header(lang: lang, view: LinkRequestView(phase: .ask, hint: "1234"))
            let plain = LinkRequestText.header(lang: lang, view: LinkRequestView(phase: .ask, hint: nil))
            XCTAssertFalse(c.hasPrefix("link_"), lang); XCTAssertFalse(a.hasPrefix("link_"), lang)
            XCTAssertTrue(a.contains("…1234"), "\(lang): hisob oxiri …1234 ko'rinadi"); XCTAssertFalse(a.contains("{0}"))
            XCTAssertFalse(c.contains("1234")); XCTAssertFalse(plain.contains("…"))
            XCTAssertEqual(plain, LinkRequestText.lines(lang: lang).header, "ko'rsatkichsiz = 1.1.7 matni")
            seenChecking.insert(c); seenAsk.insert(a)
        }
        XCTAssertEqual(seenChecking.count, 5); XCTAssertEqual(seenAsk.count, 5)
        XCTAssertEqual(LinkRequestText.header(lang: "uz", view: LinkRequestView(phase: .ask, hint: "1234")), "Bu kompyuterni hisob …1234 ga ulaysizmi?")
        // hint faqat ask bosqichida LinkBox'dan chiqadi
        let b = LinkBox()
        b.setLinkRequest(until: Int64.max, phase: .checking)
        b.updateLinkRequest(phase: .checking, hint: "1234")
        XCTAssertNil(b.linkRequestView()?.hint, "checking paytida hint ko'rsatilmaydi")
        b.updateLinkRequest(phase: .ask, hint: "1234")
        XCTAssertEqual(b.linkRequestView(), LinkRequestView(phase: .ask, hint: "1234"))
        b.setLinkRequest(until: nil)
        XCTAssertNil(b.linkRequestView()); XCTAssertTrue(b.linkReqHint.isEmpty)
    }
}

final class Link118E2ETests: XCTestCase {
    let lan = BaseTarget(url: "http://192.0.2.10:8090", pins: [])

    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 30_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    func engine(_ gw: MockGateway, store: MemoryStore = MemoryStore(), ttl: Int64 = 60_000, previewWait: Int64 = 2000,
                log: @escaping @Sendable (String) -> Void = { _ in }, secureLog: SecureLog? = nil) -> Engine {
        var c = EngineConfig(app: AppInfo(version: "1.1.8", build: "e2e118"), bootstrap: gw.base, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                             srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                             extendedTamperFlags: false)
        c.backoffCapMs = 120; c.backoffBaseMs = 20; c.pauseSliceMs = 20; c.baseProbeRetryMs = 200; c.linkRequestTTLMs = ttl; c.linkPreviewWaitMs = previewWait
        return Engine(config: c, http: RoutedNet(gw, up: [gw.base.url]), ws: RoutedNet(gw, up: [gw.base.url]), attester: FakeAttester(), probe: FakeProbe(), store: store,
                      signer: SoftwareSigner(), log: log, secureLog: secureLog)
    }

    func online(_ gw: MockGateway, ttl: Int64 = 60_000, previewWait: Int64 = 2000, log: @escaping @Sendable (String) -> Void = { _ in }, secureLog: SecureLog? = nil,
                store: MemoryStore = MemoryStore()) async -> Engine {
        let e = engine(gw, store: store, ttl: ttl, previewWait: previewWait, log: log, secureLog: secureLog)
        await e.start()
        await waitUntil(15, "online") { await e.state == .online }
        return e
    }

    func link(_ gw: MockGateway) -> (linkId: String, url: String) {
        let u = gw.linkBeginURLScheme()
        return (u.linkId, "obvote://link?l=\(u.linkId)&c=\(u.challenge)")
    }

    static func ackFrame(_ lid: String, hint: String? = nil, error: String? = nil, expires: Int64? = nil) -> JSON {
        var f: JSON = ["t": "link_preview_ack", "link_id": .string(lid)]
        if let hint { f = f.setting("acct_hint", .string(hint)) }
        if let error { f = f.setting("error", .string(error)) }
        if let expires { f = f.setting("expires_in", .int(expires)) }
        return f
    }

    func waitAsk(_ e: Engine) async { await waitUntil(8, "ask phase") { e.linkBox.linkRequestView()?.phase == .ask } }

    // MARK: asosiy oqim

    func testHintShownThenApproveClaimsAndWipes() async throws {
        let gw = try MockGateway(); defer { gw.stop() }
        gw.previewMode = .hint("1234", expiresIn: 42)
        let e = await online(gw)
        let a = link(gw)
        let t0 = Int64(Date().timeIntervalSince1970 * 1000)
        await e.handleURL(a.url)
        await waitAsk(e)
        let v = e.linkBox.linkRequestView()
        XCTAssertEqual(v, LinkRequestView(phase: .ask, hint: "1234"))
        XCTAssertEqual(LinkRequestText.header(lang: "ru", view: v!), "Подключить этот компьютер к аккаунту …1234?")
        XCTAssertEqual(gw.previewCounts[a.linkId], 1, "bir link_id ga BITTA so'rov")
        XCTAssertNil(gw.claims[a.linkId], "tasdiqsiz link_claim yo'q")
        // tasdiq muddati = min(60, expires_in): 42 s
        let until = e.linkBox.linkReqUntil
        XCTAssertLessThanOrEqual(until, t0 + 42_000 + 3_000); XCTAssertGreaterThan(until, t0 + 30_000)
        await e.approveLink()
        await waitUntil(10, "claim") { gw.claims[a.linkId] == "linked" }
        XCTAssertNil(e.linkBox.linkRequestView())
        XCTAssertTrue(e.linkBox.linkReqHint.isEmpty, "LinkBox'da hisob oxiri qolmaydi")
        let held = await e.acctHint
        XCTAssertTrue(held.isEmpty, "Engine xotirasidan o'chdi")
        let st = await e.stats
        XCTAssertEqual(st["link_preview"], 1); XCTAssertEqual(st["link_preview_hint"], 1)
        XCTAssertTrue(gw.failures.isEmpty, "\(gw.failures)")
        await e.shutdown()
    }

    func testCheckingPhaseUntilAckThenApprovalOnlyAfter() async throws {
        let gw = try MockGateway(); defer { gw.stop() }
        gw.previewMode = .hint("7788", expiresIn: nil); gw.previewDelayMs = 700
        let e = await online(gw)
        let a = link(gw)
        await e.handleURL(a.url)
        XCTAssertEqual(e.linkBox.linkRequestView(), LinkRequestView(phase: .checking, hint: nil), "ack kelguncha 'tekshirilmoqda'")
        XCTAssertTrue(e.linkBox.linkRequestPending())
        await e.approveLink() // tugma yo'q: tekshirilayotganda tasdiq e'tiborsiz
        try? await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertNil(gw.claims[a.linkId])
        XCTAssertEqual(e.linkBox.linkRequestView()?.phase, .checking, "approve checking'ni tugatmadi")
        await waitAsk(e)
        XCTAssertEqual(e.linkBox.linkRequestView()?.hint, "7788")
        XCTAssertNil(gw.claims[a.linkId])
        // expires_in yo'q = standart 60 s oynasi
        let rem = e.linkBox.linkReqUntil - Int64(Date().timeIntervalSince1970 * 1000)
        XCTAssertGreaterThan(rem, 50_000); XCTAssertLessThanOrEqual(rem, 60_000)
        await e.rejectLink()
        let held = await e.acctHint
        XCTAssertTrue(held.isEmpty); XCTAssertTrue(e.linkBox.linkReqHint.isEmpty); XCTAssertNil(e.linkBox.linkRequestView())
        try? await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertNil(gw.claims[a.linkId], "rad etilgan: yuborilmaydi")
        await e.shutdown()
    }

    // MARK: eski server, xatolar

    func testSilentServerFallsBackToApprovalWithoutHintAfterWait() async throws {
        let gw = try MockGateway(); defer { gw.stop() }
        gw.previewMode = .oldServer
        let e = await online(gw, previewWait: 500)
        let a = link(gw)
        let t0 = Date()
        await e.handleURL(a.url)
        XCTAssertEqual(e.linkBox.linkRequestView()?.phase, .checking)
        await waitAsk(e)
        XCTAssertGreaterThanOrEqual(Date().timeIntervalSince(t0), 0.4, "kutish oynasi")
        XCTAssertEqual(e.linkBox.linkRequestView(), LinkRequestView(phase: .ask, hint: nil), "1-bosqich xulqi: ko'rsatkichsiz")
        XCTAssertEqual(gw.previewCounts[a.linkId], 1, "qayta urinish yo'q")
        // kechikkan javob (kutish tugagandan keyin) e'tiborsiz: menyu ostidan o'zgarmaydi
        gw.sendRaw(deviceId: gw.connectedDevices.first!, Link118E2ETests.ackFrame(a.linkId, hint: "5555", expires: 30))
        try? await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertEqual(e.linkBox.linkRequestView(), LinkRequestView(phase: .ask, hint: nil))
        let held = await e.acctHint
        XCTAssertTrue(held.isEmpty)
        await approveReady(e)
        await waitUntil(10, "claim") { gw.claims[a.linkId] == "linked" }
        let st = await e.stats
        XCTAssertEqual(st["link_preview_timeout"], 1); XCTAssertEqual(st["link_preview_ack_ignored"], 1)
        await e.shutdown()
    }

    func testClosingErrorsEndRequestWithDKLink2() async throws {
        for err in ["link_gone", "link_used", "link_expired"] {
            let gw = try MockGateway(); defer { gw.stop() }
            gw.previewMode = .error(err)
            let e = await online(gw)
            let a = link(gw)
            await e.handleURL(a.url)
            await waitUntil(8, "closed \(err)") { e.linkBox.linkRequestView() == nil }
            XCTAssertEqual(e.linkBox.linkReject(), "DK-LINK-2", err)
            await e.approveLink()
            try? await Task.sleep(nanoseconds: 300_000_000)
            XCTAssertNil(gw.claims[a.linkId], "yopilgan so'rov yuborilmaydi: \(err)")
            let st = await e.stats
            XCTAssertEqual(st["link_preview_closed"], 1)
            await e.shutdown()
        }
    }

    func testRateLimitedMeansNoHintButApprovalAllowed() async throws {
        let gw = try MockGateway(); defer { gw.stop() }
        gw.previewMode = .error("rate_limited")
        let e = await online(gw)
        let a = link(gw)
        await e.handleURL(a.url)
        await waitAsk(e)
        XCTAssertEqual(e.linkBox.linkRequestView(), LinkRequestView(phase: .ask, hint: nil))
        XCTAssertNil(e.linkBox.linkReject())
        await e.approveLink()
        await waitUntil(10, "claim") { gw.claims[a.linkId] == "linked" }
        await e.shutdown()
    }

    func testMalformedAcksAreTreatedAsNoHint() async throws {
        let gw = try MockGateway(); defer { gw.stop() }
        let bad: [@Sendable (String) -> [JSON]] = [
            { l in [["t": "link_preview_ack", "link_id": .string(l), "acct_hint": "12 4"]] },
            { l in [["t": "link_preview_ack", "link_id": .string(l), "acct_hint": "1234567"]] },
            { l in [["t": "link_preview_ack", "link_id": .string(l), "acct_hint": "1234", "error": "link_gone"]] },
            { l in [["t": "link_preview_ack", "link_id": .string(l)]] },
            { l in [["t": "link_preview_ack", "link_id": .string(l), "acct_hint": "1234", "expires_in": 601]] },
            { l in [["t": "link_preview_ack", "link_id": .string(l), "error": "nope"]] },
            { l in [["t": "link_preview_ack", "link_id": .string(l), "acct_hint": .int(1234)]] },
            { l in [["t": "link_preview_ack", "link_id": .string(l), "acct_hint": "1234", "extra": "x"]] },
        ]
        let e = await online(gw)
        for (i, f) in bad.enumerated() {
            gw.previewMode = .custom(f)
            let a = link(gw)
            await e.handleURL(a.url)
            await waitAsk(e)
            XCTAssertEqual(e.linkBox.linkRequestView(), LinkRequestView(phase: .ask, hint: nil), "noto'g'ri ack #\(i): ko'rsatkichsiz")
            await e.rejectLink()
        }
        let st = await e.stats
        XCTAssertEqual(st["link_preview_malformed"], bad.count)
        XCTAssertNil(st["link_preview_hint"])
        await e.shutdown()
    }

    func testExpiresInZeroClosesAndShortWindowWipes() async throws {
        let gw = try MockGateway(); defer { gw.stop() }
        gw.previewMode = .hint("0000", expiresIn: 0)
        let e = await online(gw)
        let a = link(gw)
        await e.handleURL(a.url)
        await waitUntil(8, "closed") { e.linkBox.linkRequestView() == nil }
        XCTAssertEqual(e.linkBox.linkReject(), "DK-LINK-2")
        let h0 = await e.acctHint
        XCTAssertTrue(h0.isEmpty)
        // expires_in = 1: oyna 1 s, so'ng so'rov va hisob oxiri o'chadi (ttl 60 s kutilmaydi)
        gw.previewMode = .hint("4321", expiresIn: 1)
        let b = link(gw)
        await e.handleURL(b.url)
        await waitAsk(e)
        XCTAssertEqual(e.linkBox.linkRequestView()?.hint, "4321")
        await waitUntil(5, "short window gone") { e.linkBox.linkRequestView() == nil }
        await waitUntil(2, "hint wiped after window") { await e.acctHint.isEmpty && e.linkBox.linkReqHint.isEmpty } // taymer until + 50 ms
        await e.approveLink()
        try? await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertNil(gw.claims[b.linkId], "muddati o'tgan: yuborilmaydi")
        let st = await e.stats
        XCTAssertEqual(st["link_request_expired"], 1)
        await e.shutdown()
    }

    // MARK: kechikkan / begona javoblar

    func testAckForDifferentLinkIdIsIgnored() async throws {
        let gw = try MockGateway(); defer { gw.stop() }
        let other = SecureRandom.nonce16()
        gw.previewMode = .custom { lid in [Link118E2ETests.ackFrame(other, hint: "9999", expires: 30), Link118E2ETests.ackFrame(lid, hint: "1234", expires: 30)] }
        let e = await online(gw)
        let a = link(gw)
        await e.handleURL(a.url)
        await waitAsk(e)
        XCTAssertEqual(e.linkBox.linkRequestView()?.hint, "1234", "begona link_id ack'i hisobga olinmadi")
        let st = await e.stats
        XCTAssertEqual(st["link_preview_ack_ignored"], 1)
        // so'ralmagan link_id uchun javob (hech qachon so'ramagan) ham e'tiborsiz
        await e.rejectLink()
        gw.sendRaw(deviceId: gw.connectedDevices.first!, Link118E2ETests.ackFrame(other, hint: "8888"))
        try? await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertNil(e.linkBox.linkRequestView())
        let held = await e.acctHint
        XCTAssertTrue(held.isEmpty)
        await e.shutdown()
    }

    func testLateAckAfterReplacementIsIgnored() async throws {
        let gw = try MockGateway(); defer { gw.stop() }
        let a = link(gw), b = link(gw)
        gw.previewMode = .custom { lid in [Link118E2ETests.ackFrame(lid, hint: lid == a.linkId ? "AAAA" : "BBBB", expires: 30)] }
        gw.previewDelayMs = 600
        let e = await online(gw)
        await e.handleURL(a.url)
        await e.handleURL(b.url) // a ni almashtiradi (a'ning javobi hali kelmagan)
        var sawA = false
        let end = Date().addingTimeInterval(3)
        while Date() < end, e.linkBox.linkRequestView()?.phase != .ask { try? await Task.sleep(nanoseconds: 20_000_000) }
        for _ in 0..<15 { if e.linkBox.linkRequestView()?.hint == "AAAA" { sawA = true }; try? await Task.sleep(nanoseconds: 20_000_000) }
        XCTAssertFalse(sawA, "almashtirilgan so'rovning ack'i hech qachon ko'rinmadi")
        XCTAssertEqual(e.linkBox.linkRequestView()?.hint, "BBBB")
        let st = await e.stats
        XCTAssertEqual(st["link_request_replaced"], 1); XCTAssertEqual(st["link_preview_ack_ignored"], 1)
        await e.approveLink()
        await waitUntil(10, "b claimed") { gw.claims[b.linkId] == "linked" }
        XCTAssertNil(gw.claims[a.linkId])
        await e.shutdown()
    }

    func testLateAckAfterExpiryIsIgnoredAndNothingStays() async throws {
        let gw = try MockGateway(); defer { gw.stop() }
        gw.previewMode = .hint("6666", expiresIn: 30); gw.previewDelayMs = 900
        let e = await online(gw, ttl: 300)
        let a = link(gw)
        await e.handleURL(a.url)
        await waitUntil(5, "expired") { e.linkBox.linkRequestView() == nil }
        try? await Task.sleep(nanoseconds: 1_000_000_000) // kechikkan ack keldi
        XCTAssertNil(e.linkBox.linkRequestView(), "kechikkan ack so'rovni tiriltirmaydi")
        let held = await e.acctHint
        XCTAssertTrue(held.isEmpty); XCTAssertTrue(e.linkBox.linkReqHint.isEmpty)
        let st = await e.stats
        XCTAssertEqual(st["link_preview_ack_ignored"], 1); XCTAssertNil(st["link_preview_hint"])
        await e.approveLink()
        try? await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertNil(gw.claims[a.linkId])
        await e.shutdown()
    }

    func testOnePreviewPerLinkIdNoRetry() async throws {
        let gw = try MockGateway(); defer { gw.stop() }
        gw.previewMode = .silent
        let e = await online(gw, previewWait: 150)
        let a = link(gw)
        await e.handleURL(a.url)
        await waitAsk(e)
        // xuddi shu havola qayta ochiladi: yangi so'rov, lekin link_preview QAYTA yuborilmaydi (ko'rsatkichsiz)
        await e.handleURL(a.url)
        XCTAssertEqual(e.linkBox.linkRequestView(), LinkRequestView(phase: .ask, hint: nil))
        await e.reconnect()
        await waitUntil(15, "online again") { await e.state == .online }
        try? await Task.sleep(nanoseconds: 400_000_000)
        XCTAssertEqual(gw.previewCounts[a.linkId], 1, "bir link_id ga bitta so'rov, qayta ulanishda ham")
        let st = await e.stats
        XCTAssertEqual(st["link_preview_skipped"], 1)
        // yangi link_id alohida so'rov oladi
        let b = link(gw)
        await e.handleURL(b.url)
        await waitUntil(5, "b previewed") { gw.previewCounts[b.linkId] == 1 }
        await e.shutdown()
    }

    // MARK: hisob oxiri hech qayerga yozilmaydi

    func testHintNeverAppearsInLogsDiagStatusStatsOrStore() async throws {
        let secret = "Zq7K9x"
        let gw = try MockGateway(); defer { gw.stop() }
        gw.previewMode = .hint(secret, expiresIn: 40)
        let lines = LineBox()
        let sl = SecureLog()
        let store = MemoryStore()
        let e = await online(gw, log: { lines.add($0) }, secureLog: sl, store: store)
        let a = link(gw)
        await e.handleURL(a.url)
        await waitAsk(e)
        XCTAssertEqual(e.linkBox.linkRequestView()?.hint, secret, "menyu uchun hint bor (faqat shu joyda)")
        func scan(_ when: String) async throws {
            let needle = secret.lowercased()
            for l in lines.all { XCTAssertFalse(l.lowercased().contains(needle), "\(when): log: \(l)") }
            let dj = await e.diagnosticsJSON(), dp = String(decoding: await e.diagnosticsPlaintext(), as: UTF8.self)
            XCTAssertFalse(dj.lowercased().contains(needle), "\(when): diagnostika")
            XCTAssertFalse(dp.lowercased().contains(needle), "\(when): diag konverti ochiq matni")
            XCTAssertTrue(dp.contains("link.preview_hint"), "diagnostikada hodisa kodi bor, qiymati yo'q")
            for en in sl.snapshot().entries { XCTAssertFalse((en.code + en.stage).lowercased().contains(needle), "\(when): xavfsiz jurnal") }
            let status = e.linkBox.currentStatus
            XCTAssertFalse("\(status)".lowercased().contains(needle), "\(when): mahalliy port holati")
            XCTAssertFalse("\(status)".contains("…"))
            let st = await e.stats
            for (k, v) in st { XCTAssertFalse("\(k)=\(v)".lowercased().contains(needle), "\(when): hisoblagich") }
            XCTAssertFalse(String(decoding: try JSONEncoder().encode(store.load()), as: UTF8.self).lowercased().contains(needle), "\(when): diskdagi holat")
            XCTAssertFalse("\(e.linkBox.linkRequestView() as Any)".lowercased().contains(needle), "\(when): menyu surati chop etilganda")
            XCTAssertEqual(SecureLog.verify(sl.snapshot()), .ok)
        }
        try await scan("ko'rsatilgan paytda")
        // mahalliy portga ham chiqmaydi: LocalPort 'status' javobi LinkBox.currentStatus'dan (yuqorida), qo'shimcha maydon yo'q
        await approveReady(e)
        await waitUntil(10, "claim") { gw.claims[a.linkId] == "linked" }
        try await scan("tasdiqdan keyin")
        XCTAssertTrue(gw.failures.isEmpty, "\(gw.failures)")
        // mock serverga ketgan link_claim freymida ham hint yo'q (faqat so'rovlar: previewFrames)
        for f in gw.previewFrames { XCTAssertFalse(try f.canonical().lowercased().contains(secret.lowercased())) }
        await e.shutdown()
    }
}

final class LineBox: @unchecked Sendable {
    let lock = NSLock(); var lines: [String] = []
    func add(_ s: String) { lock.lock(); lines.append(s); lock.unlock() }
    var all: [String] { lock.lock(); defer { lock.unlock() }; return lines }
}
