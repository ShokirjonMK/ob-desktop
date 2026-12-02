// FAQAT TEST: mahalliy port (LOCAL-PORT) ning POSIX transporti — ObCore.LocalPortSession ni haqiqiy soketda sinash uchun.
// Mac ilovasida xuddi shu sessiya NWListener ustida ishlaydi (ObMac/LocalListener.swift).
import Foundation
import ObCore
#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

final class OutcomeBox: @unchecked Sendable { var value: LinkOutcome? }

public final class PosixLocalServer: @unchecked Sendable {
    public let port: Int
    let fd: Int32
    let gate = LocalPortGate(max: 2)

    public init(origins: @escaping @Sendable () -> [String], appVersion: String, status: (@Sendable () -> LocalStatus)? = nil,
                link: @escaping @Sendable (String) async -> LinkOutcome) throws {
        (fd, port) = try Net.listen()
        let lfd = fd, p = port, g = gate
        Net.thread {
            while true {
                let c = Net.accept(lfd)
                if c < 0 { return }
                guard g.enter() else { Net.shutdownAndClose(c); continue }
                Net.thread {
                    defer { g.leave(); Net.shutdownAndClose(c) }
                    var tv = timeval(tv_sec: 0, tv_usec: 200_000)
                    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                    let now = { Int64(Date().timeIntervalSince1970 * 1000) }
                    let s = LocalPortSession(config: LocalPortConfig(port: p, origins: origins(), appVersion: appVersion, status: status), now: now())
                    while !s.isClosed {
                        var buf = [UInt8](repeating: 0, count: 4096)
                        let n = recv(c, &buf, buf.count, 0)
                        var out: LocalPortSession.Output
                        if n > 0 { out = s.feed(Data(buf[0..<n]), now: now()) } else if n == 0 { return } else { out = s.tick(now: now()) }
                        for d in out.send { Net.write(c, d) }
                        if out.close { return }
                        if let ch = out.linkChallenge {
                            // asinxron imzo (Engine actor): oqim natijani kutadi
                            let box = OutcomeBox()
                            let sem = DispatchSemaphore(value: 0)
                            Task { box.value = await link(ch); sem.signal() }
                            sem.wait()
                            out = s.complete(box.value ?? .notReady)
                            for d in out.send { Net.write(c, d) }
                            if out.close { return }
                        }
                    }
                }
            }
        }
    }

    public func stop() { Net.shutdownAndClose(fd) }
}

/// FAQAT TEST: brauzer (sayt JS) o'rnida mahalliy portga ulanuvchi mijoz.
public final class SiteClient: @unchecked Sendable {
    let fd: Int32
    var buf = Data()
    public private(set) var status = 0

    public init(port: Int, origin: String?, host: String? = nil, subprotocol: String = "ob-local.v1", path: String = "/ob-local/v1", method: String = "GET") throws {
        fd = try Net.connect(host: "127.0.0.1", port: port)
        var tv = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var s = "\(method) \(path) HTTP/1.1\r\nHost: \(host ?? "127.0.0.1:\(port)")\r\n"
        if let origin { s += "Origin: \(origin)\r\n" }
        if method == "GET" {
            s += "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: \(SecureRandom.bytes(16).base64EncodedString())\r\n"
            s += "Sec-WebSocket-Protocol: \(subprotocol)\r\n"
        } else { s += "Access-Control-Request-Method: GET\r\nAccess-Control-Request-Private-Network: true\r\n" }
        s += "\r\n"
        Net.write(fd, Data(s.utf8))
        while true {
            if let (st, _) = ResponseHead.parse(&buf) { status = st; break }
            guard let d = Net.read(fd) else { break }
            buf.append(d)
        }
    }

    public var responseHeadersRaw: String { String(decoding: buf, as: UTF8.self) }

    public func send(_ j: JSON) { if let t = try? j.canonical() { Net.write(fd, WSCodec.text(t, mask: true)) } }
    public func sendRaw(_ d: Data) { Net.write(fd, d) }

    /// Keyingi matn xabari yoki yopish kodi.
    public func next() -> WSEvent {
        while true {
            do {
                let f = try WSCodec.decode(&buf, requireMasked: false, maxPayload: 1 << 16)
                if f.opcode == 1 { return .text(String(decoding: f.payload, as: UTF8.self)) }
                if f.opcode == 8 { return .closed(WSCodec.closeCode(f.payload)) }
            } catch WSCodec.DecodeError.needMore {
                guard let d = Net.read(fd) else { return .closed(1006) }
                buf.append(d)
            } catch { return .closed(1002) }
        }
    }

    public func nextJSON() -> JSON? { if case .text(let t) = next() { return try? OBCJ1.parse(t) }; return nil }
    public func close() { Net.shutdownAndClose(fd) }
}
