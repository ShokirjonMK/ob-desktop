// FAQAT TEST: bloklovchi POSIX TCP soketlar (Linux Glibc / macOS Darwin). Ilovaga kirmaydi.
import Foundation
import ObCore
#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

public enum Net {
    public struct NetError: Error, CustomStringConvertible { public let description: String }

    #if canImport(Glibc)
    static let streamType = Int32(SOCK_STREAM.rawValue)
    #else
    static let streamType = SOCK_STREAM
    #endif

    /// 127.0.0.1:port (0 = OS tanlaydi). Natija: (fd, haqiqiy port).
    public static func listen(port: UInt16 = 0) throws -> (Int32, Int) {
        let fd = socket(AF_INET, streamType, 0)
        guard fd >= 0 else { throw NetError(description: "socket") }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        guard rc == 0 else { close(fd); throw NetError(description: "bind") }
        guard Glibc_listen(fd, 64) == 0 else { close(fd); throw NetError(description: "listen") }
        var out = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &out) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
        return (fd, Int(UInt16(bigEndian: out.sin_port)))
    }

    static func Glibc_listen(_ fd: Int32, _ n: Int32) -> Int32 {
        #if canImport(Glibc)
        return Glibc.listen(fd, n)
        #else
        return Darwin.listen(fd, n)
        #endif
    }

    public static func accept(_ fd: Int32) -> Int32 {
        #if canImport(Glibc)
        return Glibc.accept(fd, nil, nil)
        #else
        return Darwin.accept(fd, nil, nil)
        #endif
    }

    public static func connect(host: String, port: Int) throws -> Int32 {
        let fd = socket(AF_INET, streamType, 0)
        guard fd >= 0 else { throw NetError(description: "socket") }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr.s_addr = inet_addr(host)
        let rc = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sp -> Int32 in
                #if canImport(Glibc)
                return Glibc.connect(fd, sp, socklen_t(MemoryLayout<sockaddr_in>.size))
                #else
                return Darwin.connect(fd, sp, socklen_t(MemoryLayout<sockaddr_in>.size))
                #endif
            }
        }
        guard rc == 0 else { close(fd); throw NetError(description: "connect \(host):\(port)") }
        return fd
    }

    /// nil = EOF / xato.
    public static func read(_ fd: Int32, max: Int = 65536) -> Data? {
        var buf = [UInt8](repeating: 0, count: max)
        let n = recv(fd, &buf, max, 0)
        if n <= 0 { return nil }
        return Data(buf[0..<n])
    }

    @discardableResult
    public static func write(_ fd: Int32, _ d: Data) -> Bool {
        var off = 0
        let bytes = [UInt8](d)
        while off < bytes.count {
            #if canImport(Glibc)
            let n = bytes[off...].withUnsafeBytes { send(fd, $0.baseAddress, $0.count, Int32(MSG_NOSIGNAL)) }
            #else
            let n = bytes[off...].withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
            #endif
            if n <= 0 { return false }
            off += n
        }
        return true
    }

    public static func shutdownAndClose(_ fd: Int32) {
        #if canImport(Glibc)
        _ = shutdown(fd, Int32(SHUT_RDWR))
        #else
        _ = shutdown(fd, SHUT_RDWR)
        #endif
        close(fd)
    }

    public static func ignoreSigpipe() {
        signal(SIGPIPE, SIG_IGN)
    }

    /// Bloklovchi ishni alohida oqimda bajaradi (Swift concurrency hovuzini bloklamaslik uchun).
    public static func offload<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<T, Error>) in
            let t = Thread { do { c.resume(returning: try work()) } catch { c.resume(throwing: error) } }
            t.stackSize = 1 << 20
            t.start()
        }
    }

    public static func thread(_ body: @escaping @Sendable () -> Void) {
        let t = Thread(block: body)
        t.stackSize = 1 << 20
        t.start()
    }
}

/// Soketdan HTTP javob/so'rov o'qish yordamchisi (Content-Length bilan).
public final class SocketReader: @unchecked Sendable {
    public let fd: Int32
    public var buf = Data()
    public init(fd: Int32) { self.fd = fd }

    public func fill() -> Bool {
        guard let d = Net.read(fd) else { return false }
        buf.append(d)
        return true
    }

    public func readHead() -> HTTPHead? {
        while true {
            do { if let h = try HTTPHead.parse(&buf) { return h } } catch { return nil }
            if !fill() { return nil }
        }
    }

    /// Javob boshi: "HTTP/1.1 200 OK" — HTTPHead.parse so'rov qatori formatida o'qiydi (method=HTTP/1.1, target=status).
    public func readBody(length: Int) -> Data? {
        while buf.count < length { if !fill() { return nil } }
        let b = buf.prefix(length)
        buf.removeFirst(length)
        return Data(b)
    }
}
