// 1.1.7 (server xavfsizlik tekshiruvi 2026-12-01): M1 VM-dan ovoz yo'q (inventar), M3 mahalliy port Origin/Host, M4 menyuda ulash tasdig'i, M5 base probe.
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

/// SERVER QOIDASI (test oracle; PHP `InventoryService`/`DeviceGuard`, commit 6717aa82): VM-dan ovoz yo'q.
///  - `virt.hypervisor_bit == true` va `hv_root_partition !== true` = "vm_guest"
///  - `hypervisor_vendor` bo'sh emas va "Microsoft Hv" dan farqli = "vm_hypervisor"
///  - inventar yo'q = rad ("no_inventory")
/// spec'da (`test-vectors/*.json`) VM vektori YO'Q (fingerprint.json faqat `vm_vendor_class: oem`): oracle shu fayldagi qoidaning tarjimasi.
enum ServerVmRule {
    static func verdict(_ wire: JSON?) -> String? {
        guard let w = wire, let virt = w["virt"] else { return "no_inventory" }
        if virt["hypervisor_bit"] == .bool(true), virt["hv_root_partition"] != .bool(true) { return "vm_guest" }
        if let v = virt["hypervisor_vendor"]?.string, !v.isEmpty, v != "Microsoft Hv" { return "vm_hypervisor" }
        return nil
    }
}

final class Security117VmTests: XCTestCase {
    func wire(vm: Bool, rosetta: Bool = false, mutate: ((inout [String: JSON]) -> Void)? = nil) throws -> JSON {
        let p = FakeProbe()
        p.post.vm = vm; p.post.rosetta = rosetta
        var raw = p.inventoryRaw(sections: [:], nowMs: 1_796_000_000_000)
        if let mutate, var o = raw.object { mutate(&o); raw = .object(o) }
        return try Inventory.toWire(raw)
    }

    func testRealAppleSiliconMacIsNotRejected() throws {
        // haqiqiy Mac: kern.hv_vmm_present = 0, vendor "" => server qoidasi bo'yicha rad EMAS
        let w = try wire(vm: false)
        XCTAssertEqual(w["virt"]?["hypervisor_bit"], .bool(false))
        XCTAssertEqual(w["virt"]?["hypervisor_vendor"], .string(""))
        XCTAssertNil(ServerVmRule.verdict(w))
        XCTAssertEqual(w["virt"]?["vm_vendor_class"], "oem")
        // wire'da kanonik ko'rinish: "hypervisor_vendor":"" (null/yo'q emas) va boolean bit
        let c = try w.canonical()
        XCTAssertTrue(c.contains("\"hypervisor_vendor\":\"\""), c)
        XCTAssertTrue(c.contains("\"hypervisor_bit\":false"), c)
        XCTAssertFalse(c.contains("\"hypervisor_vendor\":null"))
        // Rosetta ham VM emas
        XCTAssertNil(ServerVmRule.verdict(try wire(vm: false, rosetta: true)))
    }

    func testVirtualMachineIsReportedTruthfully() throws {
        let w = try wire(vm: true)
        XCTAssertEqual(w["virt"]?["hypervisor_bit"], .bool(true), "hv_vmm_present = 1 -> bit true (yashirilmaydi)")
        XCTAssertEqual(w["virt"]?["hypervisor_vendor"], .string(""))
        XCTAssertEqual(w["virt"]?["vm_vendor_class"], "vm")
        XCTAssertEqual(ServerVmRule.verdict(w), "vm_guest", "server: Mac'da hv_root_partition tushunchasi yo'q => mehmon VM")
    }

    func testVendorIsNeverOmittedOrNull() throws {
        // Mac xom qiymati DOIM matn (virtRaw: ""); xom matn bo'sh/probel/"unknown" bo'lsa wire'da "" (null EMAS)
        for v: JSON in [.string(""), .string("   "), .string("unknown")] {
            let w = try wire(vm: false) { o in
                var virt = o["virt"]!.object!
                virt["hypervisor_vendor"] = v
                o["virt"] = .object(virt)
            }
            XCTAssertEqual(w["virt"]?["hypervisor_vendor"], .string(""), "xom: \(v)")
        }
        // spec vektori (fingerprint.json): xom null -> wire null (toWire o'zgarmagan; Mac xomi hech qachon null emas); server null ni bo'sh deb biladi
        let nul = try wire(vm: false) { o in var v = o["virt"]!.object!; v["hypervisor_vendor"] = .null; o["virt"] = .object(v) }
        XCTAssertEqual(nul["virt"]?["hypervisor_vendor"], .null)
        XCTAssertNil(ServerVmRule.verdict(nul))
        // Inventory.virtRaw yagona quruvchi: MacInventory ham, test mock'i ham shu
        for (bit, model) in [(false, "Mac15,6"), (true, "VirtualMac2,1")] {
            let r = Inventory.virtRaw(hypervisorBit: bit, model: model, remoteSession: false, rosetta: false)
            XCTAssertEqual(r["hypervisor_vendor"], .string(""))
            XCTAssertEqual(r["hypervisor_bit"], .bool(bit))
        }
        // haqiqiy vendor matni o'zgarishsiz o'tadi va server qoidasi uni rad etadi (Microsoft Hv bundan mustasno)
        let apple = try wire(vm: false) { o in var v = o["virt"]!.object!; v["hypervisor_vendor"] = "Apple Virtualization"; o["virt"] = .object(v) }
        XCTAssertEqual(ServerVmRule.verdict(apple), "vm_hypervisor")
    }

    func testFingerprintUnchangedByVendorFix() throws {
        // virt komponenti: "" va null bir xil proyeksiya (fingerprint/drift o'zgarmaydi: eski o'rnatilgan qurilmalarda drift yo'q)
        let w = try wire(vm: false)
        var old = w.object!
        var virt = old["virt"]!.object!; virt["hypervisor_vendor"] = .null; old["virt"] = .object(virt)
        XCTAssertEqual(Inventory.projection("virt", w), Inventory.projection("virt", .object(old)))
    }

    func testMissingInventoryRejectedByServerRuleOracle() {
        XCTAssertEqual(ServerVmRule.verdict(nil), "no_inventory")
    }

    func testMacSourcesUseSysctlAndNeverOmitVendor() throws {
        // Mac qatlami faqat sintaksis tekshiriladi: manba matni bo'yicha (haqiqiy ishlash Mac'da)
        func src(_ p: String) throws -> String {
            let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            return try String(contentsOf: root.appendingPathComponent(p), encoding: .utf8)
        }
        let sys = try src("Sources/ObMac/MacSystem.swift"), inv = try src("Sources/ObMac/MacInventory.swift")
        XCTAssertTrue(sys.contains("sysctlbyname(name"), "Sysctl sysctlbyname orqali")
        XCTAssertTrue(sys.contains("Sysctl.int(\"kern.hv_vmm_present\")"))
        XCTAssertTrue(inv.contains("Inventory.virtRaw(hypervisorBit: p.vm"), "MacInventory yagona virt quruvchisidan foydalanadi")
        XCTAssertFalse(inv.contains("\"hypervisor_vendor\": nil"), "vendor hech qachon nil")
    }
}

final class Security117LocalPortTests: XCTestCase {
    let port = 50123
    let origin = "https://openbudget.uz"

    func req(origin: String?, host: String?, method: String = "GET", extraHeaders: String = "", dupHost: String? = nil) -> Data {
        var s = "\(method) /ob-local/v1 HTTP/1.1\r\n"
        if let host { s += "Host: \(host)\r\n" }
        if let dupHost { s += "Host: \(dupHost)\r\n" }
        if let origin { s += "Origin: \(origin)\r\n" }
        s += "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: ob-local.v1\r\n"
        s += extraHeaders + "\r\n"
        return Data(s.utf8)
    }

    func session(_ origins: [String]? = nil) -> LocalPortSession {
        LocalPortSession(config: LocalPortConfig(port: port, origins: origins ?? [origin, "https://www.openbudget.uz"], appVersion: "1.1.7"), now: 0)
    }

    func code(_ o: LocalPortSession.Output) -> Int {
        guard let f = o.send.first else { return 0 }
        return Int(String(decoding: f.prefix(20), as: UTF8.self).split(separator: " ")[1]) ?? 0
    }

    func assertRefused(_ d: Data, _ what: String, expect: Int = 403, file: StaticString = #filePath, line: UInt = #line) {
        let s = session()
        let o = s.feed(d, now: 0)
        XCTAssertEqual(code(o), expect, what, file: file, line: line)
        XCTAssertTrue(o.close, what, file: file, line: line)
        XCTAssertNotEqual(code(o), 101, what, file: file, line: line)
        let text = String(decoding: o.send.first ?? Data(), as: UTF8.self).lowercased()
        XCTAssertFalse(text.contains("access-control-allow"), "rad etilgan javobda CORS sarlavhasi yo'q: \(what)", file: file, line: line)
    }

    func testAllowedOriginsAndHostsAccepted() {
        for h in ["127.0.0.1:\(port)", "localhost:\(port)", "[::1]:\(port)"] {   // [::1]: LOCAL-PORT §3-2 ruxsat beradi
            XCTAssertEqual(code(session().feed(req(origin: origin, host: h), now: 0)), 101, h)
        }
        XCTAssertEqual(code(session().feed(req(origin: "https://www.openbudget.uz", host: "127.0.0.1:\(port)"), now: 0)), 101)
    }

    func testForeignAndTrickOriginsRefusedOnWSUpgrade() {
        let bad: [String?] = [nil, "null", "NULL", "", "https://evil.com", "https://openbudget.uz.evil.com", "https://openbudget.uz@evil.com",
                              "https://evil.com/https://openbudget.uz", "https://evil.com#https://openbudget.uz", "http://openbudget.uz", "https://OPENBUDGET.UZ",
                              "https://openbudget.uz/", "https://openbudget.uz:443", "https://openbudget.uz:8443", "https://openbudget.uz.", "https://sub.openbudget.uz",
                              "https://openbudget.uz\u{200B}", "https://openbudget.uz%00", "file://", "https://lhr.life", "*"]
        for o in bad { assertRefused(req(origin: o, host: "127.0.0.1:\(port)"), "origin \(o ?? "yo'q")") }
        // takror Origin sarlavhasi (biri yaroqli, biri begona) rad
        assertRefused(req(origin: origin, host: "127.0.0.1:\(port)", extraHeaders: "Origin: https://evil.com\r\n"), "Origin takror")
    }

    func testNullOriginRefusedEvenIfListedAndAllowlistIsStrict() {
        // config ro'yxatida "null"/"*"/yo'l bo'lsa ham o'tmaydi (himoya qatlami)
        for entry in ["null", "*", "https://openbudget.uz/", "HTTPS://OPENBUDGET.UZ", ""] {
            let s = session([entry])
            XCTAssertEqual(code(s.feed(req(origin: entry, host: "127.0.0.1:\(port)"), now: 0)), 403, entry)
        }
        // bo'sh ro'yxat (config hali yo'q yoki serverda hamma olib tashlangan) = hech kim
        XCTAssertEqual(code(session([]).feed(req(origin: origin, host: "127.0.0.1:\(port)"), now: 0)), 403)
        XCTAssertFalse(LocalRules.originAllowed("https://x.test\n", ["https://x.test\n"]))
    }

    func testDnsRebindingHostsRefused() {
        let bad: [String?] = [nil, "", "evil.com:\(port)", "evil.com", "127.0.0.1", "localhost", "127.0.0.1:\(port + 1)", "127.0.0.1:0\(port)", "127.0.0.1:\(port).",
                              "127.0.0.1.evil.com:\(port)", "localhost.evil.com:\(port)", "localhost@evil.com:\(port)", "127.0.0.1@evil.com:\(port)",
                              "evil.com:\(port)@127.0.0.1:\(port)", "127.0.0.1:\(port)@evil.com", "LOCALHOST:\(port)", "Localhost:\(port)", "localhost.:\(port)",
                              "0.0.0.0:\(port)", "127.1:\(port)", "2130706433:\(port)", "[::1]", "[::2]:\(port)", "[0:0:0:0:0:0:0:1]:\(port)", " 127.0.0.1:\(port)x",
                              "127.0.0.1:\(port) ", "127.0.0.1:\(port),evil.com", "127.0.0.1:\(port)/x"]
        for h in bad {
            // sarlavha qiymati chetidagi bo'shliq HTTP OWS sifatida kesiladi (RFC 7230), shu sababli bo'shliqsiz variantlar ham tekshirilgan
            if let h, h.trimmingCharacters(in: .whitespaces) == "127.0.0.1:\(port)" { continue }
            assertRefused(req(origin: origin, host: h), "host \(h ?? "yo'q")")
        }
        // ikki Host sarlavhasi (biri yaroqli) rad
        assertRefused(req(origin: origin, host: "127.0.0.1:\(port)", dupHost: "evil.com"), "Host takror")
    }

    func testPreflightObeysSameRulesAndLeaksNothing() {
        for (o, h) in [("https://evil.com", "127.0.0.1:\(port)"), ("null", "127.0.0.1:\(port)"), (origin, "evil.com:\(port)"), (origin, "127.0.0.1.evil.com:\(port)")] {
            assertRefused(req(origin: o, host: h, method: "OPTIONS"), "preflight \(o) \(h)")
        }
        let ok = session().feed(req(origin: origin, host: "localhost:\(port)", method: "OPTIONS"), now: 0)
        XCTAssertEqual(code(ok), 204)
        let t = String(decoding: ok.send[0], as: UTF8.self)
        XCTAssertTrue(t.contains("Access-Control-Allow-Origin: \(origin)\r\n"))   // aynan o'sha origin (wildcard emas)
        XCTAssertFalse(t.contains("Allow-Origin: *"))
    }

    func testHeaderTrickeryRefused() {
        // sarlavha nomida bo'shliq ("Host : x"), obs-fold (davomi) = 400; ikki talqin hiylasi yo'q
        assertRefused(req(origin: origin, host: nil, extraHeaders: "Host : 127.0.0.1:\(port)\r\n"), "Host : x", expect: 400)
        assertRefused(req(origin: origin, host: "127.0.0.1:\(port)", extraHeaders: "X-A: b\r\n Origin: https://evil.com\r\n"), "obs-fold", expect: 400)
        assertRefused(req(origin: origin, host: "127.0.0.1:\(port)", extraHeaders: "\tOrigin: https://evil.com\r\n"), "tab fold", expect: 400)
        assertRefused(req(origin: origin, host: "127.0.0.1:\(port)", extraHeaders: ": x\r\n"), "bo'sh nom", expect: 400)
    }

    func testRefusedUpgradeNeverReachesWebSocketPhase() {
        let s = session()
        let o = s.feed(req(origin: "https://evil.com", host: "127.0.0.1:\(port)"), now: 0)
        XCTAssertTrue(o.close)
        // rad etilgandan keyin kelgan baytlar hech narsa ishlamaydi
        let more = s.feed(WSCodec.text("{\"proto\":1,\"t\":\"hello\"}", mask: true), now: 1)
        XCTAssertTrue(more.send.isEmpty)
        XCTAssertNil(more.linkChallenge)
    }
}

final class Security117E2ETests: XCTestCase {
    let lan = BaseTarget(url: "http://192.0.2.10:8090", pins: [])
    let tunnel = BaseTarget(url: "http://192.0.2.20:8090", pins: [])

    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    func engine(_ gw: MockGateway, net: RoutedNet, store: MemoryStore = MemoryStore(), bootstrap: BaseTarget? = nil, ttl: Int64 = 60_000) -> Engine {
        var c = EngineConfig(app: AppInfo(version: "1.1.7", build: "sec117"), bootstrap: bootstrap ?? lan, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                             srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                             extendedTamperFlags: false)
        c.backoffCapMs = 120; c.backoffBaseMs = 20; c.pauseSliceMs = 20; c.baseProbeRetryMs = 200; c.linkRequestTTLMs = ttl
        return Engine(config: c, http: net, ws: net, attester: FakeAttester(), probe: FakeProbe(), store: store, signer: SoftwareSigner())
    }

    /// haqiqiy soketga SiteClient: status olinadi va ulanish yopiladi (mahalliy port bir vaqtda 2 ulanishga cheklangan)
    func site(_ port: Int, origin: String?, host: String? = nil, method: String = "GET") throws -> Int {
        let c = try SiteClient(port: port, origin: origin, host: host, method: method)
        defer { c.close() }
        return c.status
    }

    // MARK: M3: Origin faqat imzolangan config'dan (jonli mahalliy port, haqiqiy soket)

    func testOriginComesOnlyFromSignedConfig() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.origins = ["null", "https://good.test", "http://plain.test", "HTTPS://UPPER.TEST", "https://good.test/path", "*", "https://lhr.life"]
        let e = engine(gw, net: RoutedNet(gw, up: [lan.url, gw.base.url]), bootstrap: gw.base)
        XCTAssertEqual(e.linkBox.currentOrigins, [], "config kelguncha bootstrap `local_origins` ruxsat EMAS")
        let local = try PosixLocalServer(origins: { e.linkBox.currentOrigins }, appVersion: "1.1.7", link: { _ in .notReady })
        defer { local.stop() }
        XCTAssertEqual(try site(local.port, origin: "https://openbudget.test"), 403, "config'dan oldin hech kim")
        await e.start()
        await waitUntil(15, "online") { await e.state == .online }
        // config'dagi yaroqli https origin'lar (http/null/katta harf/yo'l/wildcard filtrlanadi): faqat good.test va lhr.life (serverda bo'lsa kiradi)
        XCTAssertEqual(Set(e.linkBox.currentOrigins), ["https://good.test", "https://lhr.life"])
        XCTAssertEqual(try site(local.port, origin: "https://good.test"), 101)
        XCTAssertEqual(try site(local.port, origin: "https://openbudget.test"), 403, "bootstrap origin config'da yo'q = rad")
        XCTAssertEqual(try site(local.port, origin: "null"), 403)
        XCTAssertEqual(try site(local.port, origin: "http://plain.test"), 403)
        XCTAssertEqual(try site(local.port, origin: "https://good.test", host: "127.0.0.1.evil.com:\(local.port)"), 403)
        XCTAssertEqual(try site(local.port, origin: "https://good.test", host: "localhost@evil.com:\(local.port)"), 403)
        XCTAssertEqual(try site(local.port, origin: "https://good.test", host: "localhost:\(local.port)"), 101)
        XCTAssertEqual(try site(local.port, origin: "https://good.test", method: "OPTIONS"), 204)
        XCTAssertEqual(try site(local.port, origin: "https://evil.test", method: "OPTIONS"), 403)
        // server eski origin'ni (lhr.life) olib tashladi: yangi config -> darhol rad (eski ro'yxatga/bootstrap'ga qaytish yo'q)
        gw.origins = ["https://good.test"]
        gw.bumpConfig()
        gw.sendRaw(deviceId: gw.connectedDevices.first!, ["t": "config", "config": gw.configDoc()])
        await waitUntil(15, "config applied") { e.linkBox.currentOrigins == ["https://good.test"] }
        XCTAssertEqual(try site(local.port, origin: "https://lhr.life"), 403)
        gw.origins = []   // server hamma origin'ni olib tashladi: bo'sh = hech kim (bootstrap'ga qaytmaydi)
        gw.bumpConfig()
        gw.sendRaw(deviceId: gw.connectedDevices.first!, ["t": "config", "config": gw.configDoc()])
        await waitUntil(15, "empty origins applied") { e.linkBox.currentOrigins.isEmpty }
        XCTAssertEqual(try site(local.port, origin: "https://good.test"), 403)
        XCTAssertEqual(try site(local.port, origin: "https://openbudget.test"), 403)
        await e.shutdown()
    }

    // MARK: M5

    func testProdRejectsHttpBaseEverywhere() {
        let https = BaseTarget(url: "https://ob.example.com", pins: [testPin("A"), testPin("B")])
        for allowHTTP in [false, true] {   // prod bayrog'i allowHTTP'dan ustun
            XCTAssertEqual(BaseURL.check("http://10.0.0.5:8090", allowed: nil, prod: true, allowHTTP: allowHTTP), "not_https")
            XCTAssertEqual(BaseURL.check("http://ob.example.com", allowed: nil, prod: true, allowHTTP: allowHTTP), "not_https")
            XCTAssertEqual(BaseURL.check("ws://ob.example.com", allowed: nil, prod: true, allowHTTP: allowHTTP), "not_https")
            XCTAssertEqual(BaseURL.check("wss://ob.example.com", allowed: nil, prod: true, allowHTTP: allowHTTP), "not_https")
            let d = BaseURL.decide(sigOK: true, base: ["url": "http://ob.example.com:8080", "pins": []], held: https, now: 0, prod: true, allowHTTP: allowHTTP) { _ in true }
            XCTAssertEqual(d.action, "ignore"); XCTAssertEqual(d.reason, "bad_url")
        }
        // https + 1 pin config'da yetarli emas (>= 2); pinsiz https rad
        for pins in [[], [testPin("A")]] as [[String]] {
            let d = BaseURL.decide(sigOK: true, base: ["url": "https://new.example.com", "pins": .array(pins.map { .string($0) })], held: https, now: 0, prod: true, allowHTTP: false) { _ in true }
            XCTAssertEqual(d.action, "ignore"); XCTAssertEqual(d.reason, "few_pins")
        }
        // bootstrap alt_bases: prodda http yo'q
        let j: JSON = ["base_url": "https://ob.example.com", "alt_bases": [["base_url": "http://10.0.0.6:8090"]]]
        XCTAssertNil(BootstrapList.parse(j, prod: true, allowHTTP: true))
        XCTAssertNil(BootstrapList.parse(["base_url": "http://10.0.0.5:8090"], prod: true, allowHTTP: true) .flatMap { BaseURL.check($0.primary.url, allowed: nil, prod: true, allowHTTP: true) == "ok" ? $0 : nil })
        // dev'da http ruxsat (faqat OB_DEV yig'ma)
        XCTAssertEqual(BaseURL.check("http://10.0.0.5:8090", allowed: nil, prod: false, allowHTTP: true), "ok")
    }

    func testPersistedHttpBaseIsResetInProd() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let boot = BaseTarget(url: "https://ob.example.com", pins: [testPin("A"), testPin("B")])
        let store = MemoryStore()
        var s = PersistedState(installId: SecureRandom.nonce16())
        s.held = BaseTarget(url: "http://10.0.0.5:8090", pins: [])        // Dev yig'madan qolgan holat
        s.lastGood = BaseTarget(url: "https://nopin.example.com", pins: []) // pinsiz https
        store.save(s)
        var c = EngineConfig(app: AppInfo(version: "1.1.7", build: "p"), bootstrap: boot, prod: true, allowHTTP: false, allowHTTPOrigins: false,
                             srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: [], extendedTamperFlags: false)
        c.backoffBaseMs = 20
        let e = Engine(config: c, http: RoutedNet(gw, up: []), ws: RoutedNet(gw, up: []), attester: FakeAttester(), probe: FakeProbe(), store: store, signer: SoftwareSigner())
        let h = await e.held
        XCTAssertEqual(h.url, boot.url)
    }

    // config freymi yangi base e'lon qildi -> DARHOL sinov -> o'tsa darhol qayta ulanish (server bye ~1 s kutilmaydi)
    func testConfigFrameAnnouncesBaseThenImmediateSwitch() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let net = RoutedNet(gw, up: [lan.url, tunnel.url])
        let e = engine(gw, net: net, store: seeded(lan))
        await e.start()
        await waitUntil(20, "online on lan") { await e.state == .online }
        gw.baseBlock = ["url": .string(tunnel.url), "pins": []]
        gw.bumpConfig()
        let id = gw.connectedDevices.first!
        gw.sendRaw(deviceId: id, ["t": "config", "config": gw.configDoc()])
        await waitUntil(10, "switched to tunnel") { await e.held.url == self.tunnel.url }
        gw.sendRaw(deviceId: id, ["t": "bye", "reason": "base_moved", "retry_after_s": 1])  // eski ulanishga drain (agar hali ochiq bo'lsa)
        await waitUntil(15, "online on tunnel") { let on = await e.state == .online; return on && net.tried(self.tunnel.url) > 0 }
        let st = await e.stats
        XCTAssertGreaterThanOrEqual(st["base_switch"] ?? 0, 1)
        await e.shutdown()
    }

    // sinov o'tmadi (tunnel hali yo'q) -> jonli sessiyada qayta sinash; tunnel paydo bo'lishi bilan o'zi ko'chadi
    func testFailedProbeIsRetriedInLiveSessionThenReconnects() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.baseBlock = ["url": .string(tunnel.url), "pins": []]
        let net = RoutedNet(gw, up: [lan.url])
        let e = engine(gw, net: net, store: seeded(lan))
        await e.start()
        await waitUntil(20, "online on lan, probe failed") { let on = await e.state == .online; let f = await e.stats["base_probe_failed"] ?? 0; return on && f >= 1 }
        let h0 = await e.held
        XCTAssertEqual(h0.url, lan.url)
        net.setUp([lan.url, tunnel.url])
        await waitUntil(20, "moved to tunnel by itself") { await e.held.url == self.tunnel.url }
        await waitUntil(20, "online again on tunnel") { await e.state == .online }
        let st = await e.stats
        XCTAssertGreaterThanOrEqual(st["base_switch"] ?? 0, 1)
        await e.shutdown()
    }

    func seeded(_ held: BaseTarget) -> MemoryStore {
        let store = MemoryStore()
        var s = PersistedState(installId: SecureRandom.nonce16())
        s.held = held
        store.save(s)
        return store
    }

    // MARK: M4: tray menyuda tasdiq (oyna yo'q)

    func linkURL(_ gw: MockGateway) -> (linkId: String, url: String) {
        let u = gw.linkBeginURLScheme()
        return (u.linkId, "obvote://link?l=\(u.linkId)&c=\(u.challenge)")
    }

    func testLinkNeedsMenuApproval() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.appConfirm = false  // app_confirm (server sozlamasi) alohida narsa: menyu tasdig'iga ta'sir qilmaydi
        let e = engine(gw, net: RoutedNet(gw, up: [gw.base.url]), bootstrap: gw.base)
        await e.start()
        await waitUntil(15, "online") { await e.state == .online }
        let a = linkURL(gw)
        await e.handleURL(a.url)
        try? await Task.sleep(nanoseconds: 700_000_000)
        XCTAssertNil(gw.claims[a.linkId], "tasdiqsiz link_claim YUBORILMAYDI")
        XCTAssertTrue(e.linkBox.linkRequestPending())
        XCTAssertNil(e.linkBox.linkReject(), "bu rad emas: DK-LINK-1/2 chiqmaydi")
        let st1 = await e.stats
        XCTAssertEqual(st1["link_request"], 1); XCTAssertNil(st1["link_claim"])
        await approveReady(e)
        await waitUntil(10, "claim after approve") { gw.claims[a.linkId] == "linked" }
        XCTAssertFalse(e.linkBox.linkRequestPending())
        // approve ikkinchi marta: hech narsa (so'rov yo'q)
        await approveReady(e)
        // reject: yuborilmaydi
        let b = linkURL(gw)
        await e.handleURL(b.url)
        XCTAssertTrue(e.linkBox.linkRequestPending())
        await e.rejectLink()
        XCTAssertFalse(e.linkBox.linkRequestPending())
        await approveReady(e)
        try? await Task.sleep(nanoseconds: 700_000_000)
        XCTAssertNil(gw.claims[b.linkId], "rad etilgan so'rov yuborilmaydi (approve ham qaytarmaydi)")
        let st2 = await e.stats
        XCTAssertEqual(st2["link_request_rejected"], 1)
        // ikkinchi havola birinchisini ALMASHTIRADI: faqat yangisi yuboriladi
        let c1 = linkURL(gw), c2 = linkURL(gw)
        await e.handleURL(c1.url)
        await e.handleURL(c2.url)
        let st3 = await e.stats
        XCTAssertEqual(st3["link_request_replaced"], 1)
        await approveReady(e)
        await waitUntil(10, "newer link claimed") { gw.claims[c2.linkId] == "linked" }
        XCTAssertNil(gw.claims[c1.linkId])
        await e.shutdown()
    }

    func testLinkRequestExpiresSilently() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let e = engine(gw, net: RoutedNet(gw, up: [gw.base.url]), bootstrap: gw.base, ttl: 400)
        await e.start()
        await waitUntil(15, "online") { await e.state == .online }
        let a = linkURL(gw)
        await e.handleURL(a.url)
        XCTAssertTrue(e.linkBox.linkRequestPending())
        await waitUntil(5, "request gone after ttl") { !e.linkBox.linkRequestPending() }
        await approveReady(e)
        try? await Task.sleep(nanoseconds: 600_000_000)
        XCTAssertNil(gw.claims[a.linkId], "muddati o'tgan so'rov yuborilmaydi")
        let st = await e.stats
        XCTAssertEqual(st["link_request_expired"], 1)
        XCTAssertNil(e.linkBox.linkReject(), "jim yo'qoladi (DK-LINK qatori yo'q)")
        // eski taymer yangi so'rovni o'chirib yubormaydi
        let b = linkURL(gw)
        await e.handleURL(b.url)
        await approveReady(e)
        await waitUntil(10, "claim") { gw.claims[b.linkId] == "linked" }
        await e.shutdown()
    }

    func testRejectedLinksDoNotCreateRequestAndKeepLinkCodes() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let e = engine(gw, net: RoutedNet(gw, up: [gw.base.url]), bootstrap: gw.base)
        await e.start()
        await waitUntil(15, "online") { await e.state == .online }
        let u = gw.linkBeginURLScheme()
        await e.handleURL("obvote://link?l=\(u.linkId)&c=\(u.challenge)&b=" + URLScheme.baseTag("http://192.0.2.99:8090"))
        XCTAssertEqual(e.linkBox.linkReject(), "DK-LINK-1")
        XCTAssertFalse(e.linkBox.linkRequestPending())
        await e.handleURL("obvote://link?l=short&c=x")
        XCTAssertEqual(e.linkBox.linkReject(), "DK-LINK-2")
        XCTAssertFalse(e.linkBox.linkRequestPending())
        XCTAssertEqual(e.linkBox.linkRequestSeq, 0)
        await e.shutdown()
    }

    func testLinkRequestTextsFiveLanguagesNoValues() {
        var seen = Set<String>()
        for lang in StatusText.languages {
            let l = LinkRequestText.lines(lang: lang)
            for t in [l.header, l.approve, l.reject] {
                XCTAssertFalse(t.isEmpty); XCTAssertFalse(t.hasPrefix("link_"), "kalit tarjima qilinmagan: \(lang)")
                XCTAssertFalse(t.lowercased().contains("obvote")); XCTAssertFalse(t.contains("://"))
            }
            seen.insert(l.header)
        }
        XCTAssertEqual(seen.count, 5, "5 til = 5 xil matn")
        XCTAssertEqual(StatusText.languages.count, 5)
    }
}
