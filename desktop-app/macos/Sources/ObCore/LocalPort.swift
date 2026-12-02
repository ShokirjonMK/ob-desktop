// Mahalliy kanal ws://127.0.0.1:<tasodifiy port>/ob-local/v1 (spec LOCAL-PORT.md): faqat server challenge'ini imzolash.
// Transportdan mustaqil: Mac'da NWListener (ObMac/LocalListener.swift), testda POSIX soket baytlarni shu sessiyaga beradi.
import Foundation

public enum LinkOutcome: Sendable {
    /// `assertion` = App Attest assertion (APPLE.md §7: ulash javobi SHART), b64u CBOR
    case result(deviceId: String, ts: Int64, sig: String, assertion: String?)
    case notReady
    case noAttestation // spec kodi `no_tpm`: bu kompyuterdan ovoz berib bo'lmaydi
    case rateLimited   // ilova ichki cheklovi (daqiqada `linkPerMinute` imzo): spec kodi `rate_limited`
}

/// LOCAL-PORT §5 `status` javobi uchun surat (identifikatorsiz): `state` (local-port.json enum) va `dk` (docs/14).
public struct LocalStatus: Sendable, Equatable {
    public var state: String
    public var dk: String
    public init(state: String, dk: String) { self.state = state; self.dk = dk }
}

public struct LocalPortConfig: Sendable {
    public var port: Int
    public var origins: [String]
    public var appVersion: String
    public var maxMessage = 2048
    public var helloTimeoutMs: Int64 = 5000
    public var msgWindowMs: Int64 = 10_000
    public var msgPerWindow = 10
    /// Bitta ulanishning eng uzoq umri (audit 2026-11-28): ulash oqimi soniyalar oladi; bo'sh turgan ulanish 2 ta o'rinni (§3.4) band qilib
    /// qolmasin (mahalliy jarayon DoS'i).
    public var maxLifetimeMs: Int64 = 60_000
    public var status: @Sendable () -> LocalStatus = { LocalStatus(state: "starting", dk: "DK-RUN-1") }
    /// P-01 (CallerPolicy): nil = chaqiruvchi ruxsat etilgan; aks holda rad sababi (`caller_*`): HTTP 403, imzo yo'q. Transport (LocalListener)
    /// har ulanish uchun `CallerPolicy.decide` natijasini beradi; aniqlab bo'lmasa ham sabab beriladi (fail-closed). Faqat test transport nil qoldiradi.
    public var callerRejection: String? = nil
    public init(port: Int, origins: [String], appVersion: String, status: (@Sendable () -> LocalStatus)? = nil) {
        self.port = port; self.origins = origins; self.appVersion = appVersion
        if let status { self.status = status }
    }
}

/// Bitta TCP ulanish holati. `feed` kirgan baytlarni oladi va yuboriladigan baytlar + yopish belgisini qaytaradi.
public final class LocalPortSession: @unchecked Sendable {
    /// `linkChallenge` != nil: transport `Engine.localLink` ni (asinxron: Secure Enclave + App Attest) chaqirib `complete(_:)` ga beradi.
    public struct Output: Sendable { public var send: [Data] = []; public var close = false; public var linkChallenge: String? = nil }

    enum Phase { case handshake, open, closed }
    let cfg: LocalPortConfig
    var awaitingLink = false
    var phase = Phase.handshake
    var buf = Data()
    var helloed = false
    let openedAt: Int64
    var stamps: [Int64] = []
    var fragments = Data()
    var inMessage = false
    public private(set) var reason: String?

    public init(config: LocalPortConfig, now: Int64) {
        cfg = config; openedAt = now
    }

    /// Imzo natijasi (feed -> linkChallenge dan keyin).
    public func complete(_ outcome: LinkOutcome) -> Output {
        var o = Output()
        guard awaitingLink, phase == .open else { return o }
        awaitingLink = false
        switch outcome {
        case .result(let d, let ts, let sig, let assertion):
            var j: JSON = ["t": "link_result", "device_id": .string(d), "ts": .int(ts), "sig": .string(sig)]
            if let assertion { j = j.setting("assertion", .string(assertion)) }
            sendJSON(j, &o)
        case .notReady: errorAndClose("not_ready", &o, dk: cfg.status().dk)
        case .noAttestation: errorAndClose("no_tpm", &o, dk: cfg.status().dk)
        case .rateLimited: errorAndClose("rate_limited", &o)
        }
        return o
    }

    public var isClosed: Bool { phase == .closed }

    /// 5 s ichida `hello` kelmasa yoki ulanish umri (`maxLifetimeMs`) tugasa yopish (transport vaqti-vaqti bilan chaqiradi).
    public func tick(now: Int64) -> Output {
        var o = Output()
        guard phase != .closed else { return o }
        let why: String? = !helloed && now - openedAt > cfg.helloTimeoutMs ? "hello_timeout"
            : now - openedAt > cfg.maxLifetimeMs ? "lifetime" : nil
        if let why {
            if phase == .open { o.send.append(WSCodec.close(1008, mask: false)) }
            phase = .closed; reason = why; o.close = true
        }
        return o
    }

    public func feed(_ data: Data, now: Int64) -> Output {
        var o = Output()
        guard phase != .closed else { o.close = true; return o }
        buf.append(data)
        if phase == .handshake {
            let head: HTTPHead?
            do { head = try HTTPHead.parse(&buf) } catch { return fail(&o, 400, "bad_http") }
            guard let h = head else { return o }
            handshake(h, &o)
            if phase != .open { return o }
        }
        while phase == .open {
            let f: WSFrame
            do { f = try WSCodec.decode(&buf, requireMasked: true, maxPayload: cfg.maxMessage) } catch WSCodec.DecodeError.needMore { break } catch WSCodec.DecodeError.tooLarge {
                closeWS(&o, 1009, "too_large"); break
            } catch { closeWS(&o, 1002, "protocol"); break }
            switch f.opcode {
            case 8: closeWS(&o, 1000, "peer_close")
            case 9: o.send.append(WSCodec.encode(WSFrame(opcode: 10, payload: f.payload), mask: false))
            case 10: break
            case 1, 0:
                // RFC 6455 §5.4: davomsiz `cont` yoki tugallanmagan xabar ichida yangi `text` = protokol xatosi
                if (f.opcode == 0) != inMessage { closeWS(&o, 1002, "fragment"); break }
                inMessage = !f.fin
                fragments.append(f.payload)
                if fragments.count > cfg.maxMessage { closeWS(&o, 1009, "too_large"); break }
                if f.fin {
                    let msg = fragments; fragments = Data()
                    message(msg, now: now, &o)
                }
            default: closeWS(&o, 1003, "binary")
            }
        }
        return o
    }

    func fail(_ o: inout Output, _ status: Int, _ why: String) -> Output {
        o.send.append(HTTPWire.response(status))
        o.close = true; phase = .closed; reason = why
        return o
    }

    func closeWS(_ o: inout Output, _ code: Int, _ why: String) {
        o.send.append(WSCodec.close(code, mask: false)); o.close = true; phase = .closed; reason = why
    }

    func sendJSON(_ j: JSON, _ o: inout Output) {
        if let t = try? j.canonical() { o.send.append(WSCodec.text(t, mask: false)) }
    }

    /// `dk` faqat `not_ready` / `no_tpm` bilan (LOCAL-PORT §5, 2026-11-27 (6)).
    func errorAndClose(_ code: String, _ o: inout Output, dk: String? = nil) {
        var j: JSON = ["t": "error", "code": .string(code)]
        if let dk, LocalRules.isReasonCode(dk) { j = j.setting("dk", .string(dk)) }
        sendJSON(j, &o)
        closeWS(&o, 1008, code)
    }

    func handshake(_ h: HTTPHead, _ o: inout Output) {
        if let why = cfg.callerRejection { _ = fail(&o, 403, why); return }
        let origin = h.header("origin")
        let originOK = (h.headerCounts["origin"] ?? 0) == 1 && LocalRules.originAllowed(origin, cfg.origins)
        let hostOK = (h.headerCounts["host"] ?? 0) == 1 && LocalRules.hostAllowed(h.header("host"), port: cfg.port)
        let pathOnly = h.target.split(separator: "?", maxSplits: 1).first.map(String.init) ?? ""
        if h.method == "OPTIONS" {
            // PNA/LNA preflight (LOCAL-PORT §4)
            guard pathOnly == "/ob-local/v1" || pathOnly.hasPrefix("/ob-local/v1/") else { _ = fail(&o, 404, "path"); return }
            guard originOK, hostOK else { _ = fail(&o, 403, originOK ? "bad_host" : "bad_origin"); return }
            o.send.append(HTTPWire.response(204, headers: [("Access-Control-Allow-Origin", origin!), ("Access-Control-Allow-Private-Network", "true"),
                                                          ("Access-Control-Allow-Methods", "GET"), ("Vary", "Origin")]))
            o.close = true; phase = .closed; reason = "preflight"
            return
        }
        guard h.method == "GET" else { _ = fail(&o, 400, "method"); return }
        guard pathOnly == "/ob-local/v1" else { _ = fail(&o, 404, "path"); return }
        guard originOK else { _ = fail(&o, 403, "bad_origin"); return }
        guard hostOK else { _ = fail(&o, 403, "bad_host"); return }
        guard HTTPHead.tokens(h.header("upgrade")).contains("websocket"), HTTPHead.tokens(h.header("connection")).contains("upgrade"),
              h.header("sec-websocket-version") == "13", let key = h.header("sec-websocket-key"),
              Data(base64Encoded: key)?.count == 16 else { _ = fail(&o, 400, "bad_upgrade"); return }
        guard HTTPHead.tokens(h.header("sec-websocket-protocol")).contains("ob-local.v1") else { _ = fail(&o, 403, "subprotocol"); return }
        // permessage-deflate va boshqa kengaytmalar qabul qilinmaydi (javobda yo'q)
        o.send.append(HTTPWire.response(101, headers: [("Upgrade", "websocket"), ("Connection", "Upgrade"),
                                                      ("Sec-WebSocket-Accept", WSCodec.acceptKey(key)), ("Sec-WebSocket-Protocol", "ob-local.v1")]))
        phase = .open
    }

    func message(_ data: Data, now: Int64, _ o: inout Output) {
        stamps = stamps.filter { now - $0 < cfg.msgWindowMs } + [now]
        if stamps.count > cfg.msgPerWindow { errorAndClose("rate_limited", &o); return }
        guard let j = try? OBCJ1.parse(data), let t = j["t"]?.string else { errorAndClose("bad_message", &o); return }
        if !helloed {
            guard t == "hello" else { errorAndClose("bad_message", &o); return }
            guard j["proto"] == 1 else { errorAndClose("proto_unsupported", &o); return }
            guard j.object?.count == 2 else { errorAndClose("bad_message", &o); return }
            helloed = true
            sendJSON(["t": "hello", "app": "ob-desktop", "proto": 1, "version": .string(cfg.appVersion)], &o)
            return
        }
        if t == "status" {
            // LOCAL-PORT §5 (2026-11-27 (6)): holat + sabab kodi; qurilma identifikatori, port, hisob YO'Q
            guard j.object?.count == 1 else { errorAndClose("bad_message", &o); return }
            let st = cfg.status()
            sendJSON(["t": "status", "state": .string(st.state), "dk": .string(LocalRules.isReasonCode(st.dk) ? st.dk : "DK-APP-1"),
                      "version": .string(cfg.appVersion)], &o)
            return
        }
        guard t == "link", !awaitingLink, let ch = j["challenge"]?.string, j.object?.count == 2, Frames.isNonce32(ch) else { errorAndClose("bad_message", &o); return }
        awaitingLink = true
        o.linkChallenge = ch
    }
}

/// Bir vaqtda ko'pi bilan 2 ulanish (LOCAL-PORT §3.4).
public final class LocalPortGate: @unchecked Sendable {
    let lock = NSLock()
    var active = 0
    public let max: Int
    public init(max: Int = 2) { self.max = max }
    public func enter() -> Bool { lock.lock(); defer { lock.unlock() }; if active >= max { return false }; active += 1; return true }
    public func leave() { lock.lock(); active = Swift.max(0, active - 1); lock.unlock() }
}
