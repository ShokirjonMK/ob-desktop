// FAQAT TEST: ObCore transport interfeyslarining POSIX amalga oshirilishi (faqat http:// / ws:// — mock gateway uchun).
// Mac ilovasida URLSession / URLSessionWebSocketTask ishlatiladi (ObMac/Network.swift).
import Foundation
import ObCore

public enum ResponseHead {
    /// "HTTP/1.1 <status> <reason>\r\n" + sarlavhalar. nil = to'liq emas.
    public static func parse(_ buf: inout Data) -> (Int, [String: String])? {
        guard let r = buf.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        let text = String(decoding: buf[buf.startIndex..<r.lowerBound], as: UTF8.self)
        buf.removeSubrange(buf.startIndex..<r.upperBound)
        var lines = text.components(separatedBy: "\r\n")
        let first = lines.removeFirst().split(separator: " ")
        guard first.count >= 2, let status = Int(first[1]) else { return (0, [:]) }
        var h = [String: String]()
        for l in lines { if let c = l.firstIndex(of: ":") { h[l[..<c].lowercased()] = l[l.index(after: c)...].trimmingCharacters(in: .whitespaces) } }
        return (status, h)
    }
}

func hostPort(_ base: BaseTarget) throws -> (String, Int, String) {
    guard base.url.hasPrefix("http://") else { throw Net.NetError(description: "test transport: only http:// (\(base.url))") }
    let rest = base.url.dropFirst(7)
    let slash = rest.firstIndex(of: "/") ?? rest.endIndex
    let auth = rest[..<slash], prefix = String(rest[slash...])
    let parts = auth.split(separator: ":")
    let host = parts[0] == "localhost" ? "127.0.0.1" : String(parts[0])
    return (host, parts.count > 1 ? Int(parts[1])! : 80, prefix)
}

public struct PosixHTTP: HTTPTransport {
    public init() {}
    public func send(_ request: HTTPRequest, base: BaseTarget) async throws -> HTTPResponse {
        try await Net.offload {
            let (host, port, prefix) = try hostPort(base)
            let fd = try Net.connect(host: host, port: port)
            defer { Net.shutdownAndClose(fd) }
            var s = "\(request.method) \(prefix)\(request.path) HTTP/1.1\r\nHost: \(host):\(port)\r\nConnection: close\r\nContent-Length: \(request.body.count)\r\n"
            for (k, v) in request.headers.sorted(by: { $0.key < $1.key }) { s += "\(k): \(v)\r\n" }
            s += "\r\n"
            var d = Data(s.utf8); d.append(request.body)
            guard Net.write(fd, d) else { throw Net.NetError(description: "write") }
            let rd = SocketReader(fd: fd)
            var head: (Int, [String: String])?
            while head == nil { head = ResponseHead.parse(&rd.buf); if head == nil && !rd.fill() { throw Net.NetError(description: "eof") } }
            let (status, h) = head!
            let len = Int(h["content-length"] ?? "0") ?? 0
            guard let body = rd.readBody(length: len) else { throw Net.NetError(description: "body") }
            return HTTPResponse(status: status, headers: h, body: body)
        }
    }
}

public final class PosixWSConnection: WSConnection, @unchecked Sendable {
    let fd: Int32
    let queue = AsyncQueue<WSEvent>()
    let lock = NSLock()
    var closed = false
    /// audit 2026-11-28: ochiq (close() chaqirilmagan) ulanishlar soni — Engine har sessiya oxirida yopishini tekshirish uchun
    static let openLock = NSLock()
    nonisolated(unsafe) static var openCountStore = 0
    public static var openCount: Int { openLock.withLock { openCountStore } }

    init(fd: Int32, leftover: Data) {
        self.fd = fd
        Self.openLock.withLock { Self.openCountStore += 1 }
        let q = queue
        Net.thread { [fd] in
            var buf = leftover
            var frag = Data()
            func emit(_ e: WSEvent) { let sem = DispatchSemaphore(value: 0); Task { await q.push(e); sem.signal() }; sem.wait() }
            loop: while true {
                do {
                    let f = try WSCodec.decode(&buf, requireMasked: false, maxPayload: 1 << 20)
                    switch f.opcode {
                    case 1, 0:
                        frag.append(f.payload)
                        if f.fin { emit(.text(String(decoding: frag, as: UTF8.self))); frag = Data() }
                    case 8: emit(.closed(WSCodec.closeCode(f.payload))); break loop
                    case 9: Net.write(fd, WSCodec.encode(WSFrame(opcode: 10, payload: f.payload), mask: true))
                    default: break
                    }
                    continue
                } catch WSCodec.DecodeError.needMore {
                    guard let d = Net.read(fd) else { emit(.closed(1006)); break loop }
                    buf.append(d)
                } catch { emit(.closed(1002)); break loop }
            }
            Task { await q.finish() }
        }
    }

    public func send(_ text: String) async throws {
        let ok = lock.withLock { !closed && Net.write(fd, WSCodec.text(text, mask: true)) }
        guard ok else { throw Net.NetError(description: "ws send") }
    }

    public func receive() async -> WSEvent { await queue.next() ?? .closed(1006) }

    public func close(_ code: Int) async {
        lock.withLock {
            if closed { return }
            closed = true
            Self.openLock.withLock { Self.openCountStore -= 1 }
            Net.write(fd, WSCodec.close(code, mask: true))
            Net.shutdownAndClose(fd)
        }
    }
}

public struct PosixWSConnector: WSConnector {
    public init() {}
    public func connect(base: BaseTarget, headers: [String: String]) async throws -> WSConnection {
        let (fd, left) = try await Net.offload { () -> (Int32, Data) in
            let (host, port, prefix) = try hostPort(base)
            let fd = try Net.connect(host: host, port: port)
            let key = SecureRandom.bytes(16).base64EncodedString()
            var s = "GET \(prefix)/api/desktop/v1/ws HTTP/1.1\r\nHost: \(host):\(port)\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            s += "Sec-WebSocket-Key: \(key)\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: ob-dk.v1\r\n"
            for (k, v) in headers.sorted(by: { $0.key < $1.key }) { s += "\(k): \(v)\r\n" }
            s += "\r\n"
            guard Net.write(fd, Data(s.utf8)) else { Net.shutdownAndClose(fd); throw Net.NetError(description: "ws write") }
            let rd = SocketReader(fd: fd)
            var head: (Int, [String: String])?
            while head == nil { head = ResponseHead.parse(&rd.buf); if head == nil && !rd.fill() { Net.shutdownAndClose(fd); throw Net.NetError(description: "ws eof") } }
            guard head!.0 == 101, head!.1["sec-websocket-accept"] == WSCodec.acceptKey(key), head!.1["sec-websocket-protocol"] == "ob-dk.v1" else {
                Net.shutdownAndClose(fd)
                if head!.0 >= 500 { throw TransportError("ws_unavailable") } // Mac'da URLSession: WSConnection.upgradeFailureStatus (ObMac)
                throw Net.NetError(description: "ws handshake \(head!.0)")
            }
            return (fd, rd.buf)
        }
        return PosixWSConnection(fd: fd, leftover: left)
    }
}
