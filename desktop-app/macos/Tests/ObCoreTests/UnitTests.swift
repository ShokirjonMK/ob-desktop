// Birlik testlari: mahalliy port (LOCAL-PORT §2-5, E14/E15/E33), WebSocket freymlash, backoff/jitter, yopish kodlari, URL cheklovi.
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

final class UnitTests: XCTestCase {
    let origin = "https://openbudget.uz"

    func handshake(port: Int, origin: String?, host: String? = nil, proto: String = "ob-local.v1", path: String = "/ob-local/v1", method: String = "GET",
                   extra: String = "") -> String {
        var s = "\(method) \(path) HTTP/1.1\r\nHost: \(host ?? "127.0.0.1:\(port)")\r\n"
        if let origin { s += "Origin: \(origin)\r\n" }
        s += "Upgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: \(proto)\r\n\(extra)\r\n"
        return s
    }

    func session() -> LocalPortSession {
        LocalPortSession(config: LocalPortConfig(port: 50123, origins: [origin, "https://www.openbudget.uz"], appVersion: "1.0.0"), now: 0)
    }

    /// feed + (linkChallenge bo'lsa) complete
    func feed(_ s: LocalPortSession, _ d: Data, now: Int64, link: (String) -> LinkOutcome = { _ in .notReady }) -> LocalPortSession.Output {
        var o = s.feed(d, now: now)
        if let ch = o.linkChallenge {
            let c = s.complete(link(ch))
            o.send += c.send; o.close = o.close || c.close
        }
        return o
    }

    func status(_ o: LocalPortSession.Output) -> Int {
        guard let first = o.send.first else { return 0 }
        let line = String(decoding: first.prefix(20), as: UTF8.self)
        return Int(line.split(separator: " ")[1]) ?? 0
    }

    func messages(_ o: LocalPortSession.Output) -> [JSON] {
        var out = [JSON]()
        for d in o.send {
            var b = d
            while let f = try? WSCodec.decode(&b, requireMasked: false, maxPayload: 4096) {
                if f.opcode == 1, let j = try? OBCJ1.parse(f.payload) { out.append(j) }
            }
        }
        return out
    }

    func testHandshakeAccept() {
        let s = session()
        let o = s.feed(Data(handshake(port: 50123, origin: origin).utf8), now: 0)
        XCTAssertEqual(status(o), 101)
        let h = String(decoding: o.send[0], as: UTF8.self)
        XCTAssertTrue(h.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), h) // RFC 6455 §1.3 namunasi
        XCTAssertTrue(h.contains("Sec-WebSocket-Protocol: ob-local.v1"))
        XCTAssertFalse(h.lowercased().contains("permessage-deflate"))
    }

    func testHandshakeRefusals() {
        let cases: [(String, Int)] = [
            (handshake(port: 50123, origin: nil), 403), (handshake(port: 50123, origin: "null"), 403),
            (handshake(port: 50123, origin: "http://openbudget.uz"), 403), (handshake(port: 50123, origin: "https://OPENBUDGET.UZ"), 403),
            (handshake(port: 50123, origin: "https://openbudget.uz.evil.com"), 403), (handshake(port: 50123, origin: origin, host: "evil.com:50123"), 403),
            (handshake(port: 50123, origin: origin, host: "127.0.0.1:50124"), 403), (handshake(port: 50123, origin: origin, proto: "chat"), 403),
            (handshake(port: 50123, origin: origin, path: "/other"), 404), (handshake(port: 50123, origin: origin, method: "POST"), 400),
            (handshake(port: 50123, origin: origin, extra: "Origin: https://evil.com\r\n"), 403),
        ]
        for (req, code) in cases {
            let o = session().feed(Data(req.utf8), now: 0)
            XCTAssertEqual(status(o), code, req)
            XCTAssertTrue(o.close)
        }
    }

    func testPreflight() {
        let ok = session().feed(Data("OPTIONS /ob-local/v1 HTTP/1.1\r\nHost: 127.0.0.1:50123\r\nOrigin: \(origin)\r\nAccess-Control-Request-Private-Network: true\r\n\r\n".utf8), now: 0)
        XCTAssertEqual(status(ok), 204)
        let h = String(decoding: ok.send[0], as: UTF8.self)
        XCTAssertTrue(h.contains("Access-Control-Allow-Origin: \(origin)") && h.contains("Access-Control-Allow-Private-Network: true") && h.contains("Vary: Origin"))
        let bad = session().feed(Data("OPTIONS /ob-local/v1 HTTP/1.1\r\nHost: 127.0.0.1:50123\r\nOrigin: https://evil.com\r\n\r\n".utf8), now: 0)
        XCTAssertEqual(status(bad), 403)
    }

    func testHelloLinkResult() throws {
        let signer = SoftwareSigner()
        let dev = String(repeating: "ab", count: 16)
        let s = session()
        let linkFn: (String) -> LinkOutcome = { ch in
            let f = try! Frames.linkResult(deviceId: dev, challenge: ch, ts: 1_795_651_206_000, signer: signer)
            return .result(deviceId: dev, ts: 1_795_651_206_000, sig: f["sig"]!.string!, assertion: "AAAA")
        }
        _ = s.feed(Data(handshake(port: 50123, origin: origin).utf8), now: 0)
        let h = s.feed(WSCodec.text("{\"proto\":1,\"t\":\"hello\"}", mask: true), now: 10)
        XCTAssertEqual(messages(h).first, ["t": "hello", "app": "ob-desktop", "proto": 1, "version": "1.0.0"])
        let ch = SecureRandom.nonce32()
        let lm: JSON = ["t": "link", "challenge": .string(ch)]
        let l = feed(s, WSCodec.text(try lm.canonical(), mask: true), now: 20, link: linkFn)
        let r = messages(l).first!
        XCTAssertEqual(r["t"], "link_result")
        XCTAssertEqual(r["device_id"]?.string, dev)
        XCTAssertEqual(r["assertion"], "AAAA")
        let m = try domainMessage(Labels.link, Frames.linkDoc(deviceId: dev, challenge: ch, ts: 1_795_651_206_000))
        XCTAssertTrue(ES256.verify(spkiDER: signer.publicKeySPKI, message: m, signature: B64U.decode(r["sig"]!.string!)!))
    }

    func testLocalErrors() throws {
        func run(_ msgs: [String], link: @escaping (String) -> LinkOutcome = { _ in .notReady }) -> [JSON] {
            let s = session()
            _ = s.feed(Data(handshake(port: 50123, origin: origin).utf8), now: 0)
            var out = [JSON]()
            for (i, m) in msgs.enumerated() { out += messages(feed(s, WSCodec.text(m, mask: true), now: Int64(i), link: link)) }
            return out
        }
        let ch = SecureRandom.nonce32()
        XCTAssertEqual(run(["{\"proto\":2,\"t\":\"hello\"}"]).first?["code"], "proto_unsupported")
        XCTAssertEqual(run(["{\"t\":\"link\",\"challenge\":\"\(ch)\"}"]).first?["code"], "bad_message") // hello'siz
        XCTAssertEqual(run(["{\"proto\":1,\"t\":\"hello\"}", "{\"t\":\"link\",\"challenge\":\"\(ch)\"}"]).last?["code"], "not_ready")
        XCTAssertEqual(run(["{\"proto\":1,\"t\":\"hello\"}", "{\"t\":\"link\",\"challenge\":\"\(ch)\"}"], link: { _ in .noAttestation }).last?["code"], "not_ready")
        XCTAssertEqual(run(["{\"proto\":1,\"t\":\"hello\"}", "{\"t\":\"link\",\"challenge\":\"short\"}"]).last?["code"], "bad_message")
        XCTAssertEqual(run(["{\"proto\":1,\"t\":\"hello\"}", "{\"t\":\"vote\"}"]).last?["code"], "bad_message")
        XCTAssertEqual(run(["not json"]).first?["code"], "bad_message")
        // 2 KiB dan katta
        let big = session()
        _ = big.feed(Data(handshake(port: 50123, origin: origin).utf8), now: 0)
        let o = big.feed(WSCodec.text(String(repeating: "x", count: 3000), mask: true), now: 1)
        XCTAssertTrue(o.close)
        // maskasiz mijoz freymi = protokol xatosi
        let um = session()
        _ = um.feed(Data(handshake(port: 50123, origin: origin).utf8), now: 0)
        XCTAssertTrue(um.feed(WSCodec.text("{}", mask: false), now: 1).close)
        // hello 5 s ichida kelmasa
        let slow = session()
        _ = slow.feed(Data(handshake(port: 50123, origin: origin).utf8), now: 0)
        XCTAssertFalse(slow.tick(now: 4000).close)
        XCTAssertTrue(slow.tick(now: 5001).close)
    }

    func testWSCodecRoundtrip() throws {
        for n in [0, 5, 125, 126, 1000, 70000] {
            let p = Data((0..<n).map { UInt8($0 & 0xff) })
            var b = WSCodec.encode(WSFrame(opcode: 2, payload: p), mask: true)
            let f = try WSCodec.decode(&b, requireMasked: true, maxPayload: 1 << 20)
            XCTAssertEqual(f.payload, p)
            XCTAssertTrue(b.isEmpty)
        }
        var partial = WSCodec.text("hello", mask: false).prefix(3)
        XCTAssertThrowsError(try WSCodec.decode(&partial, requireMasked: false, maxPayload: 100)) { XCTAssertEqual($0 as? WSCodec.DecodeError, .needMore) }
        var rsv = Data([0xC1, 0x00]) // RSV1 (siqish) taqiq
        XCTAssertThrowsError(try WSCodec.decode(&rsv, requireMasked: false, maxPayload: 100))
    }

    func testBackoffAndJitter() {
        for a in 0..<10 {
            for r in [0.0, 0.5, 1.0] { XCTAssertLessThanOrEqual(Backoff.delayMs(attempt: a, random: r), 60_000) }
        }
        XCTAssertEqual(Backoff.delayMs(attempt: 0, random: 1), 1000)
        XCTAssertEqual(Backoff.delayMs(attempt: 30, random: 1), 60_000)
        XCTAssertEqual(Backoff.delayMs(attempt: 0, retryAfterS: 30, random: 0.1, retryJitter: 0), 30_000)
        XCTAssertEqual(Backoff.heartbeatMs(hbS: 15, random: 0), 12_000)
        XCTAssertEqual(Backoff.heartbeatMs(hbS: 15, random: 1), 15_000)
        let xs = (0..<200).map { _ in Backoff.heartbeatMs(hbS: 15) }
        XCTAssertTrue(xs.allSatisfy { (12_000...15_000).contains($0) })
        XCTAssertGreaterThan(Set(xs).count, 50) // qat'iy taymer emas (hb_rhythm)
    }

    func testClosePolicy() {
        XCTAssertEqual(ClosePolicy.action(code: 4003), .stop(.revoked))
        XCTAssertEqual(ClosePolicy.action(code: 4030), .stop(.quarantined))
        XCTAssertEqual(ClosePolicy.action(code: 4009), .reconnectOnceAfter(60_000))
        XCTAssertEqual(ClosePolicy.action(code: 4401), .resyncTime)
        XCTAssertEqual(ClosePolicy.action(code: 4404), .reregister)
        XCTAssertEqual(ClosePolicy.action(code: 4050), .pollConfig)
        XCTAssertEqual(ClosePolicy.action(code: 4029, retryAfterS: 7), .reconnect(afterMs: 7000))
        XCTAssertEqual(ClosePolicy.action(code: 4408), .reconnect(afterMs: 0))
        XCTAssertEqual(ClosePolicy.action(code: 1001), .reconnect(afterMs: nil))
        XCTAssertEqual(AppState.online.color, .green)
        XCTAssertEqual(AppState.offline.color, .yellow)
        XCTAssertEqual(AppState.revoked.color, .red)
    }

    func testRateWindowAndTamperBuilder() {
        var r = RateWindow(windowMs: 3000, limit: 1)
        XCTAssertTrue(r.allow(now: 0)); XCTAssertFalse(r.allow(now: 2999)); XCTAssertTrue(r.allow(now: 3000))
        let t = TamperReport(binSHA256: String(repeating: "a", count: 64), codeSig: "valid", flags: ["sip_disabled", "debugger", "remote_session"], mods: ["Evil.dylib", "a.dylib"])
        XCTAssertEqual(t.json(extendedFlags: false)["flags"], ["debugger", "remote_session"]) // taklif qilingan nomlar eski serverga yuborilmaydi
        XCTAssertEqual(t.json(extendedFlags: true)["flags"], ["debugger", "remote_session", "sip_disabled"])
        XCTAssertEqual(t.json(extendedFlags: false)["mods"], ["a.dylib", "evil.dylib"])
        XCTAssertTrue(TamperReport.schemaOK(t.json(extendedFlags: true)))
        XCTAssertNil(TamperReport(binSHA256: String(repeating: "a", count: 64), codeSig: "valid").json(extendedFlags: false)["mods"])
    }

    func testFakeProbeInventoryIsSchemaShaped() throws {
        let p = FakeProbe()
        let w = try Inventory.toWire(p.inventoryRaw(sections: [:], nowMs: 1_795_651_200_000))
        XCTAssertEqual(w["platform"]?["os"], "macos")
        XCTAssertEqual(w["system"]?["serial_h"]?.string, Norm.fieldHash("system.serial", "serial", p.serial))
        XCTAssertEqual(w["firmware"]?["smbios_uuid_h"]?.string, Norm.fieldHash("firmware.smbios_uuid", "uuid", p.uuid))
        XCTAssertEqual(w["peripherals"]?.array?.first?["vid"], "05ac")
        let fp = try Inventory.fingerprint(w)
        XCTAssertEqual(fp.components.count, 22)
        XCTAssertNotNil(fp.components["serial"] ?? nil)
        // bo'lim o'chirilsa kalit yo'q (absent)
        let w2 = try Inventory.toWire(p.inventoryRaw(sections: ["peripherals": false], nowMs: 1))
        XCTAssertNil(w2["peripherals"])
        XCTAssertNoThrow(try w.canonical())
    }
}
