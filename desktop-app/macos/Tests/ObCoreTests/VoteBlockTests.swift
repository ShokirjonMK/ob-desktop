// 1.1.2: ovoz bloki matnlari (DK-VOTE-1), menyu modeli, dvigatel (hb_ack vote_block, tamper_blocked), tayyorlik: gzip RFC 1952 mustaqil tekshiruv,
// catalogV1 <-> spec tamper.json client_flags.
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

final class VoteBlockTextTests: XCTestCase {
    let utc = TimeZone(secondsFromGMT: 0)!
    let langs = StatusText.languages

    func testSignalGroups() {
        let cases: [(String, VoteBlockGroup)] = [
            ("remote_control", .remote), ("remote_session", .remote),
            ("automation_tool", .automation), ("injected_input", .automation),
            ("debugger", .debug), ("hook", .debug), ("preload", .debug), ("injected_module", .debug),
            ("integrity_fail", .integrity), ("bin_unknown", .integrity), ("code_sig", .integrity),
            ("browser_debug", .browser),
            ("vote_speed", .speed), ("vote_rhythm", .speed), ("ip_rate", .speed), ("ip_many_devices", .speed),
            ("bin_location", .generic), ("report_missing", .generic), ("unknown_flag", .generic), ("never_heard_of_it", .generic),
        ]
        for (s, g) in cases { XCTAssertEqual(VoteBlockText.group(of: s), g, s) }
    }

    func testEveryGroupHasTextInAllFiveLanguages() {
        for l in langs {
            var seen = Set<String>()
            for g in VoteBlockGroup.allCases {
                let t = VoteBlockText.solution(signals: signalFor(g), lang: l)
                XCTAssertFalse(t.isEmpty, "\(l)/\(g)")
                XCTAssertNotEqual(t, "vb_" + g.rawValue, "tarjima yo'q: \(l)/\(g)")
                seen.insert(t)
            }
            XCTAssertEqual(seen.count, VoteBlockGroup.allCases.count, "\(l): guruh matnlari har xil")
            XCTAssertFalse(VoteBlockText.text("vb_reason", lang: l).isEmpty)
        }
    }

    func signalFor(_ g: VoteBlockGroup) -> [String] {
        switch g {
        case .remote: return ["remote_session"]
        case .automation: return ["automation_tool"]
        case .debug: return ["hook"]
        case .integrity: return ["integrity_fail"]
        case .browser: return ["browser_debug"]
        case .speed: return ["vote_rhythm"]
        case .generic: return ["zzz_future"]
        }
    }

    func testExactUzTexts() {
        XCTAssertEqual(VoteBlockText.solution(signals: ["remote_control"], lang: "uz"), "Masofaviy boshqaruv dasturini yoping.")
        XCTAssertEqual(VoteBlockText.solution(signals: ["injected_input"], lang: "uz"), "Avtomatlashtirish/ekran boshqaruv dasturini yoping.")
        XCTAssertEqual(VoteBlockText.solution(signals: ["preload"], lang: "uz"), "Nosozliklarni tuzatuvchi yoki kod kiritish vositasini yoping va ilovani qayta ishga tushiring.")
        XCTAssertEqual(VoteBlockText.solution(signals: ["integrity_fail"], lang: "uz"), "Ilova fayli o'zgargan: rasmiy saytdan qayta o'rnating.")
        XCTAssertEqual(VoteBlockText.solution(signals: ["browser_debug"], lang: "uz"), "Brauzerni nosozlik rejimisiz oching.")
        XCTAssertEqual(VoteBlockText.solution(signals: ["ip_burst"], lang: "uz"), "Juda tez ovoz: keyinroq urining.")
    }

    /// Signal nomi hech bir tilda foydalanuvchiga ko'rinmaydi (hujumchiga yo'l-yo'riq bermaslik)
    func testNoSignalNameLeaks() {
        let all = ["remote_control", "remote_session", "automation_tool", "injected_input", "debugger", "hook", "preload", "integrity_fail",
                   "browser_debug", "vote_speed", "vote_rhythm", "ip_rate", "bin_unknown", "code_sig", "zzz_future"]
        for l in langs {
            let info = VoteBlockInfo(signals: all, untilLocalMs: 2_000_000)
            let t = VoteBlockText.lines(info: info, nowMs: 1_000_000, lang: l, tz: utc)
            let blob = [t.reason, t.solution, t.wait ?? ""].joined(separator: " ")
            // "debugger" oddiy so'z sifatida inglizcha matnda bor; ichki nomlar (pastki chiziqli) va "hook"/"preload" ko'rinmasin
            for s in all where s.contains("_") || s == "hook" || s == "preload" { XCTAssertFalse(blob.contains(s), "\(l): \(s)") }
            XCTAssertTrue(t.reason.hasSuffix("(DK-VOTE-1)"))
        }
    }

    func testPriorityAndCap() {
        // integrity > debug > remote ...; eng ko'pi 2 ta yechim
        let all = ["vote_speed", "remote_control", "integrity_fail", "debugger"]
        XCTAssertEqual(VoteBlockText.groups(signals: all), [.integrity, .debug, .remote, .speed])
        XCTAssertEqual(VoteBlockText.solution(signals: all, lang: "en"),
                       "The app file has changed: reinstall it from the official site. Close the debugger or code-injection tool and restart the app.")
        // takror signal bitta guruh
        XCTAssertEqual(VoteBlockText.groups(signals: ["remote_control", "remote_session"]), [.remote])
    }

    func testUnknownAndEmptySignalsAreGeneric() {
        for l in langs {
            let g = VoteBlockText.text("vb_generic", lang: l)
            XCTAssertEqual(VoteBlockText.solution(signals: [], lang: l), g)
            XCTAssertEqual(VoteBlockText.solution(signals: ["x_future_signal"], lang: l), g)
            // noma'lum + ma'lum: ma'lum yechim, umumiy qo'shilmaydi
            XCTAssertEqual(VoteBlockText.solution(signals: ["x_future_signal", "remote_control"], lang: l), VoteBlockText.text("vb_remote", lang: l))
        }
    }

    func testHostileSignalStringsIgnored() {
        let junk = ["REMOTE_CONTROL", "remote control", String(repeating: "a", count: 41), "<b>x</b>", "", "ip_\n"]
        XCTAssertEqual(VoteBlockText.sanitize(junk), [])
        XCTAssertEqual(VoteBlockText.groups(signals: junk), [.generic])
        XCTAssertEqual(VoteBlockText.sanitize((0..<40).map { "s\($0)" }).count, 16)
    }

    func testWaitFormatPerLanguage() {
        // until = 1970-01-01 14:35:00 UTC; hozir 4:32 oldin
        let until: Int64 = (14 * 3600 + 35 * 60) * 1000
        let now = until - (4 * 60 + 32) * 1000
        XCTAssertEqual(VoteBlockText.wait(lang: "uz", untilLocalMs: until, nowMs: now, tz: utc), "14:35 gacha (qoldi 4:32)")
        XCTAssertEqual(VoteBlockText.wait(lang: "oz", untilLocalMs: until, nowMs: now, tz: utc), "14:35 гача (қолди 4:32)")
        XCTAssertEqual(VoteBlockText.wait(lang: "ru", untilLocalMs: until, nowMs: now, tz: utc), "до 14:35 (осталось 4:32)")
        XCTAssertEqual(VoteBlockText.wait(lang: "en", untilLocalMs: until, nowMs: now, tz: utc), "until 14:35 (4:32 left)")
        XCTAssertEqual(VoteBlockText.wait(lang: "kp", untilLocalMs: until, nowMs: now, tz: utc), "14:35 ge deyin (4:32 qaldı)")
        // soatdan oshsa h:mm:ss, yuqoriga yaxlitlash
        XCTAssertEqual(VoteBlockText.duration(ms: 3_600_000 + 1), "1:00:01")
        XCTAssertEqual(VoteBlockText.duration(ms: 1), "0:01")
        // vaqt zonasi mahalliy
        let tz5 = TimeZone(secondsFromGMT: 5 * 3600)!
        XCTAssertEqual(VoteBlockText.wait(lang: "uz", untilLocalMs: until, nowMs: now, tz: tz5), "19:35 gacha (qoldi 4:32)")
    }

    func testExpiredUntil() {
        XCTAssertNil(VoteBlockText.wait(lang: "uz", untilLocalMs: 1000, nowMs: 1000, tz: utc))
        XCTAssertNil(VoteBlockText.wait(lang: "uz", untilLocalMs: 1000, nowMs: 5000, tz: utc))
        let l = VoteBlockText.lines(info: VoteBlockInfo(signals: ["remote_control"], untilLocalMs: 1000), nowMs: 5000, lang: "uz", tz: utc)
        XCTAssertNil(l.wait)
        XCTAssertEqual(l.solution, "Masofaviy boshqaruv dasturini yoping.", "yechim saqlanadi, vaqt qatori yo'q")
    }

    func testMenuModelShowsReasonSolutionAndWait() {
        let until: Int64 = (14 * 3600 + 35 * 60) * 1000
        let now = until - 272_000
        let vb = VoteBlockInfo(signals: ["remote_session"], untilLocalMs: until)
        for l in langs {
            let m = MenuModel.build(state: .online, dk: "DK-VOTE-1", reg: nil, lang: l, boot: BootProgress(), holdRemainingMs: 0, nowMs: now, tz: utc, voteBlock: vb)
            XCTAssertTrue(m.statusLine.contains("DK-VOTE-1"), l)
            XCTAssertEqual(m.nextStep, VoteBlockText.text("vb_remote", lang: l))
            XCTAssertEqual(m.holdLine, VoteBlockText.wait(lang: l, untilLocalMs: until, nowMs: now, tz: utc))
        }
        // blok tugagan: yechim bor, vaqt qatori yo'q
        let m2 = MenuModel.build(state: .online, dk: "DK-VOTE-1", reg: nil, lang: "uz", boot: BootProgress(), holdRemainingMs: 0, nowMs: until + 1, tz: utc, voteBlock: vb)
        XCTAssertNil(m2.holdLine)
        XCTAssertEqual(m2.nextStep, VoteBlockText.text("vb_remote", lang: "uz"))
        // ma'lumot yo'q (eski server): oldingi umumiy "keyingi qadam"
        let m3 = MenuModel.build(state: .online, dk: "DK-VOTE-1", reg: nil, lang: "uz", boot: BootProgress(), holdRemainingMs: 0, nowMs: now, tz: utc)
        XCTAssertEqual(m3.nextStep, NextStep.text(dk: "DK-VOTE-1", lang: "uz"))
        // boshqa dk'ga ta'sir qilmaydi
        let m4 = MenuModel.build(state: .online, dk: "DK-OK-0", reg: nil, lang: "uz", boot: BootProgress(), holdRemainingMs: 0, nowMs: now, tz: utc, voteBlock: vb)
        XCTAssertNil(m4.nextStep)
    }
}

final class VoteBlockEngineTests: XCTestCase {
    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end { if await cond() { return }; try? await Task.sleep(nanoseconds: 50_000_000) }
        XCTFail("timeout: \(what)")
    }

    func makeEngine(_ gw: MockGateway) -> Engine {
        let cfg = EngineConfig(app: AppInfo(version: "1.1.2", build: "e2e"), bootstrap: gw.base, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                               srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                               extendedTamperFlags: false)
        return Engine(config: cfg, http: PosixHTTP(), ws: PosixWSConnector(), attester: FakeAttester(), probe: FakeProbe(), store: MemoryStore(), signer: SoftwareSigner())
    }

    func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// hb_ack `vote_block {until, signals}` -> linkBox.voteBlock (signal ro'yxati + mahalliy until), dk = DK-VOTE-1; blok olinganda tozalanadi
    func testHbAckVoteBlockSetsAndClears() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let until = nowMs() + 600_000
        gw.voteBlockDoc = ["until": .int(until), "signals": ["remote_session", "vote_speed"]]
        let e = makeEngine(gw)
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        await waitUntil(40, "vote block shown") { e.linkBox.voteBlock != nil }
        let vb = e.linkBox.voteBlock!
        XCTAssertEqual(vb.signals, ["remote_session", "vote_speed"])
        XCTAssertEqual(Double(vb.untilLocalMs), Double(until), accuracy: 5_000, "server soati ~ mahalliy (mock)")
        let dk = await e.lastDK
        XCTAssertEqual(dk, "DK-VOTE-1")
        let m = MenuModel.build(state: .online, dk: dk, reg: nil, lang: "uz", boot: BootProgress(), holdRemainingMs: 0, nowMs: nowMs(), voteBlock: vb)
        XCTAssertEqual(m.nextStep, "Masofaviy boshqaruv dasturini yoping. Juda tez ovoz: keyinroq urining.")
        XCTAssertNotNil(m.holdLine)
        gw.voteBlockDoc = nil
        await waitUntil(40, "vote block cleared") { e.linkBox.voteBlock == nil }
        await e.shutdown()
    }

    /// 403 tamper_blocked (intent) -> details.signals/until menyuga; qayta yuborilmaydi
    func testIntentTamperBlockedShowsReason() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let e = makeEngine(gw)
        await e.start()
        await waitUntil(20, "online") { await e.state == .online }
        gw.voteBlockDoc = ["until": .int(nowMs() + 300_000), "signals": ["integrity_fail"]]
        gw.sendOffer(deviceId: gw.connectedDevices.first!)
        await waitUntil(20, "tamper_blocked handled") { await e.stats["intent_tamper_blocked"] == 1 }
        let vb = e.linkBox.voteBlock
        XCTAssertEqual(vb?.signals, ["integrity_fail"])
        XCTAssertEqual(gw.count("intent_blocked_by_tamper"), 1, "4xx qayta yuborilmaydi")
        XCTAssertEqual(VoteBlockText.solution(signals: vb?.signals ?? [], lang: "uz"), "Ilova fayli o'zgargan: rasmiy saytdan qayta o'rnating.")
        await e.shutdown()
    }
}

/// Tayyorlik: catalogV1 <-> spec client_flags, gzip RFC 1952 (mustaqil Python tekshiruvi uchun fayllar yoziladi)
final class ReadinessTests: XCTestCase {
    func testCatalogV1MatchesSpecClientFlagsExactly() throws {
        let v = try Vectors.load("tamper.json")
        let spec = Set((v["client_flags"]?.array ?? []).compactMap { $0.string })
        XCTAssertEqual(spec.count, 10)
        XCTAssertEqual(TamperReport.catalogV1, spec)
        XCTAssertTrue(TamperReport.catalogV1.contains("integrity_fail"))
        // integrity_fail hb tamper'ida yuboriladi (eski server unknown_flag qilmasin: v1 katalogida)
        let r = TamperReport(binSHA256: String(repeating: "a", count: 64), codeSig: "valid", signer: nil, flags: ["integrity_fail"], mods: [])
        XCTAssertEqual(r.json(extendedFlags: false)["flags"]?.array?.compactMap { $0.string }, ["integrity_fail"])
        // v1 server tomoni: katalogdagi nom unknown_flag emas
        let res = Anomaly.tamperVerdict(report: r.json(extendedFlags: false), os: "macos", version: "1.1.2", releaseBins: [("macos", "1.1.2", String(repeating: "a", count: 64))],
                                        signers: [], devSigning: "deny", modulesAllowed: [], serverSignals: [], actions: [:])
        XCTAssertEqual(res.signals.map { $0.0 }, ["integrity_fail"])
    }

    /// Ma'lum vektorlar (Python zlib.crc32 / gzip bilan oldindan hisoblangan)
    func testGzipKnownVectors() {
        XCTAssertEqual(Gzip.crc32(Data("123456789".utf8)), 0xCBF43926)
        XCTAssertEqual(Gzip.crc32(Data("The quick brown fox jumps over the lazy dog".utf8)), 0x414FA339)
        XCTAssertEqual(Gzip.crc32(Data()), 0)
        // "hello": 1f8b 08 00 00000000 00 ff | 01 0500 faff | "hello" | crc32=3610a686 (LE: 86a61036) | isize=5
        let g = Gzip.wrap(Data("hello".utf8))
        XCTAssertEqual(g.map { String(format: "%02x", $0) }.joined(), "1f8b08000000000000ff010500faff68656c6c6f86a6103605000000")
    }

    /// Har vektor uchun <i>.gz va <i>.raw yoziladi (OB_GZIP_OUT=<katalog> bo'lsa o'sha yerga, aks holda vaqtinchalik katalogga), so'ng
    /// `scripts/verify_gzip_vectors.py` (Python gzip.decompress) mustaqil tekshiradi. Skip YO'Q (0-bosqich): python3 bo'lmasa test yiqiladi.
    func testWriteGzipVectorsForPython() throws {
        let env = ProcessInfo.processInfo.environment["OB_GZIP_OUT"]
        let dir = env ?? FileManager.default.temporaryDirectory.appendingPathComponent("ob-gzip-\(UUID().uuidString)").path
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { if env == nil { try? FileManager.default.removeItem(atPath: dir) } }
        var rnd = SystemRandomNumberGenerator()
        let sizes = [0, 1, 5, 255, 256, 65534, 65535, 65536, 65537, 131070, 131071, 200_000]
        var vectors: [Data] = sizes.map { n in Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ ($0 >> 8)) }) }
        vectors.append(Data((0..<100_000).map { _ in UInt8.random(in: 0...255, using: &rnd) }))
        vectors.append(Data("Salom, dunyo! Привет, мир! 🌍".utf8))
        // haqiqiy diagnostika matni shakli
        vectors.append(Data(#"{"v":1,"app":"1.1.2","dk":"DK-OK-0","events":["a","b"]}"#.utf8))
        for (i, d) in vectors.enumerated() {
            try Gzip.wrap(d).write(to: URL(fileURLWithPath: dir + "/\(i).gz"))
            try d.write(to: URL(fileURLWithPath: dir + "/\(i).raw"))
        }
        XCTAssertEqual(vectors.count, sizes.count + 3)

        var script = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 { script.deleteLastPathComponent() }
        script.appendPathComponent("scripts/verify_gzip_vectors.py")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        p.arguments = ["python3", "-I", script.path, dir]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = out
        try p.run()
        p.waitUntilExit()
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        XCTAssertEqual(p.terminationStatus, 0, text)
        XCTAssertTrue(text.contains("gzip vektorlari: OK"), text)
    }
}
