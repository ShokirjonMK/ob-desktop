// RFC 6455 freymlash (matn, ping/pong, close; siqish YO'Q) va HTTP/1.1 handshake yordamchilari.
// Mahalliy port serveri (LocalPort.swift) va test transporti/mock gateway shu koddan foydalanadi.
// Mac'da server bilan aloqa URLSessionWebSocketTask orqali (freymlash tizimda).
import Foundation

public enum WSOpcode: UInt8, Sendable { case cont = 0, text = 1, binary = 2, close = 8, ping = 9, pong = 10 }

public struct WSFrame: Sendable, Equatable {
    public var fin: Bool
    public var opcode: UInt8
    public var payload: Data
    public init(fin: Bool = true, opcode: UInt8, payload: Data) { self.fin = fin; self.opcode = opcode; self.payload = payload }
}

public enum WSCodec {
    public static let guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    public static func acceptKey(_ key: String) -> String { Hash.sha1(Data((key + guid).utf8)).base64EncodedString() }

    /// Freymni kodlaydi. Mijoz freymlari SHART maskalangan, server freymlari maskasiz.
    public static func encode(_ f: WSFrame, mask: Bool) -> Data {
        var out = Data()
        out.append((f.fin ? 0x80 : 0) | (f.opcode & 0x0f))
        let n = f.payload.count
        let m: UInt8 = mask ? 0x80 : 0
        if n < 126 { out.append(m | UInt8(n)) } else if n <= 0xffff { out.append(m | 126); out.append(UInt8(n >> 8)); out.append(UInt8(n & 0xff)) } else {
            out.append(m | 127)
            for i in stride(from: 56, through: 0, by: -8) { out.append(UInt8((UInt64(n) >> UInt64(i)) & 0xff)) }
        }
        if mask {
            let key = SecureRandom.bytes(4)
            out.append(key)
            var p = f.payload
            for i in 0..<p.count { p[p.startIndex + i] ^= key[i & 3] }
            out.append(p)
        } else { out.append(f.payload) }
        return out
    }

    public static func text(_ s: String, mask: Bool) -> Data { encode(WSFrame(opcode: 1, payload: Data(s.utf8)), mask: mask) }

    public static func close(_ code: Int, mask: Bool) -> Data {
        encode(WSFrame(opcode: 8, payload: Data([UInt8((code >> 8) & 0xff), UInt8(code & 0xff)])), mask: mask)
    }

    public enum DecodeError: Error, Equatable { case needMore, tooLarge, protocolError }

    /// Buferdan bitta freym. `requireMasked` = server tomonida (mijoz maskasiz yuborsa protokol xatosi).
    public static func decode(_ buf: inout Data, requireMasked: Bool, maxPayload: Int) throws -> WSFrame {
        let b = [UInt8](buf.prefix(14))
        guard b.count >= 2 else { throw DecodeError.needMore }
        if b[0] & 0x70 != 0 { throw DecodeError.protocolError } // RSV (siqish yo'q)
        let fin = b[0] & 0x80 != 0, op = b[0] & 0x0f, masked = b[1] & 0x80 != 0
        if requireMasked != masked { throw DecodeError.protocolError }
        var len = UInt64(b[1] & 0x7f), p = 2
        if len == 126 { guard b.count >= 4 else { throw DecodeError.needMore }; len = UInt64(b[2]) << 8 | UInt64(b[3]); p = 4 } else if len == 127 {
            guard b.count >= 10 else { throw DecodeError.needMore }
            len = 0
            for i in 2..<10 { len = len << 8 | UInt64(b[i]) }
            p = 10
        }
        if len > UInt64(maxPayload) { throw DecodeError.tooLarge }
        let total = p + (masked ? 4 : 0) + Int(len)
        guard buf.count >= total else { throw DecodeError.needMore }
        let all = [UInt8](buf.prefix(total))
        var payload = [UInt8](all[(p + (masked ? 4 : 0))...])
        if masked {
            let key = Array(all[p..<p + 4])
            for i in 0..<payload.count { payload[i] ^= key[i & 3] }
        }
        buf.removeFirst(total)
        if op >= 8 && (!fin || len > 125) { throw DecodeError.protocolError }
        return WSFrame(fin: fin, opcode: op, payload: Data(payload))
    }

    public static func closeCode(_ payload: Data) -> Int {
        payload.count >= 2 ? Int(payload[payload.startIndex]) << 8 | Int(payload[payload.startIndex + 1]) : 1005
    }
}

/// Minimal HTTP/1.1 so'rov boshi (handshake uchun).
public struct HTTPHead: Sendable {
    public var method: String
    public var target: String
    public var headers: [String: String] // kichik harfli nomlar; takror sarlavha = ", " bilan birlashtiriladi
    public var headerCounts: [String: Int]

    public func header(_ n: String) -> String? { headers[n.lowercased()] }

    /// `\r\n\r\n` gacha. nil = hali to'liq emas; throw = buzuq.
    public static func parse(_ buf: inout Data, maxBytes: Int = 8192) throws -> HTTPHead? {
        guard let r = buf.range(of: Data("\r\n\r\n".utf8)) else {
            if buf.count > maxBytes { throw WSCodec.DecodeError.tooLarge }
            return nil
        }
        let headData = buf[buf.startIndex..<r.lowerBound]
        buf.removeSubrange(buf.startIndex..<r.upperBound)
        guard let text = String(data: headData, encoding: .utf8) else { throw WSCodec.DecodeError.protocolError }
        var lines = text.components(separatedBy: "\r\n")
        let reqLine = lines.removeFirst().split(separator: " ", omittingEmptySubsequences: false)
        guard reqLine.count == 3, reqLine[2].hasPrefix("HTTP/1.") else { throw WSCodec.DecodeError.protocolError }
        var h = [String: String](), counts = [String: Int]()
        for l in lines where !l.isEmpty {
            // 1.1.7 (RFC 7230 §3.2.4): obs-fold (qator bo'shliq/tab bilan boshlanadi) va nom ichida bo'shliq ("Host : x") = rad: sarlavha
            // yashirish/ikki talqin (Origin/Host) hiylasi yo'q.
            if l.first == " " || l.first == "\t" { throw WSCodec.DecodeError.protocolError }
            guard let c = l.firstIndex(of: ":") else { throw WSCodec.DecodeError.protocolError }
            if l[..<c].contains(where: { $0 == " " || $0 == "\t" }) || c == l.startIndex { throw WSCodec.DecodeError.protocolError }
            // OWS = faqat bo'shliq va tab (RFC 7230 §3.2.3); Unicode bo'shliqlar (U+200B va h.k.) qiymatning bir qismi bo'lib qoladi
            let ows = CharacterSet(charactersIn: " \t")
            let k = l[..<c].trimmingCharacters(in: ows).lowercased()
            let v = l[l.index(after: c)...].trimmingCharacters(in: ows)
            h[k] = h[k].map { $0 + ", " + v } ?? v
            counts[k, default: 0] += 1
        }
        return HTTPHead(method: String(reqLine[0]), target: String(reqLine[1]), headers: h, headerCounts: counts)
    }

    public static func tokens(_ v: String?) -> [String] {
        (v ?? "").split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
    }
}

public enum HTTPWire {
    public static let reasons = [101: "Switching Protocols", 200: "OK", 201: "Created", 204: "No Content", 400: "Bad Request", 401: "Unauthorized",
                                 403: "Forbidden", 404: "Not Found", 409: "Conflict", 410: "Gone", 422: "Unprocessable Entity",
                                 426: "Upgrade Required", 429: "Too Many Requests", 500: "Internal Server Error", 503: "Service Unavailable"]

    public static func response(_ status: Int, headers: [(String, String)] = [], body: Data = Data()) -> Data {
        var s = "HTTP/1.1 \(status) \(reasons[status] ?? "Status")\r\n"
        for (k, v) in headers { s += "\(k): \(v)\r\n" }
        if status != 101 { s += "Content-Length: \(body.count)\r\nConnection: close\r\n" }
        s += "\r\n"
        var d = Data(s.utf8)
        d.append(body)
        return d
    }
}
