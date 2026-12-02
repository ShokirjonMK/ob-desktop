// OB-CJ1 kanonik JSON (spec CRYPTO.md §2) va qat'iy JSON parser (takror kalit, float, -0 aniqlanadi).
// Swift'ning JSONSerialization/JSONEncoder'i "/" ni escape qiladi va kalitlarni Unicode tartibida saralaydi: o'z yozuvchimiz SHART.
import Foundation

public indirect enum JSON: Sendable, Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case string(String)
    case array([JSON])
    case object([String: JSON])
}

public struct CanonError: Error, Equatable, CustomStringConvertible, Sendable {
    public let code: String
    public init(_ code: String) { self.code = code }
    public var description: String { "canon:\(code)" }
}

public enum OBCJ1 {
    public static let maxSafe: Int64 = 9_007_199_254_740_991
    public static let maxDepth = 16

    static func keyOK(_ k: String) -> Bool {
        let u = Array(k.utf8)
        guard (1...64).contains(u.count), (0x61...0x7a).contains(u[0]) else { return false }
        for c in u.dropFirst() where !((0x61...0x7a).contains(c) || (0x30...0x39).contains(c) || c == 0x5f) { return false }
        return true
    }

    static func checkString(_ s: String) throws {
        for sc in s.unicodeScalars {
            let v = sc.value
            if v < 0x20 || v == 0x7f || v == 0x2028 || v == 0x2029 { throw CanonError("bad_char") }
        }
    }

    /// OB-CJ1 kanonik matn (bo'shliqsiz, kalitlar bayt tartibida, faqat `"` va `\` escape).
    public static func encode(_ v: JSON) throws -> String {
        var out = ""
        try enc(v, 1, &out)
        return out
    }

    public static func bytes(_ v: JSON) throws -> Data { Data(try encode(v).utf8) }

    private static func enc(_ v: JSON, _ depth: Int, _ out: inout String) throws {
        switch v {
        case .null: out += "null"
        case .bool(let b): out += b ? "true" : "false"
        case .int(let i):
            if i > maxSafe || i < -maxSafe { throw CanonError("int_range") }
            out += String(i)
        case .string(let s):
            try checkString(s)
            out += "\""
            for ch in s.unicodeScalars {
                if ch == "\"" { out += "\\\"" } else if ch == "\\" { out += "\\\\" } else { out.unicodeScalars.append(ch) }
            }
            out += "\""
        case .array(let a):
            if depth > maxDepth { throw CanonError("too_deep") }
            out += "["
            for (i, x) in a.enumerated() {
                if i > 0 { out += "," }
                try enc(x, depth + 1, &out)
            }
            out += "]"
        case .object(let o):
            if depth > maxDepth { throw CanonError("too_deep") }
            if o.isEmpty { throw CanonError("empty_object") }
            for k in o.keys where !keyOK(k) { throw CanonError("bad_key") }
            let keys = o.keys.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
            out += "{"
            for (i, k) in keys.enumerated() {
                if i > 0 { out += "," }
                out += "\"" + k + "\":"
                try enc(o[k]!, depth + 1, &out)
            }
            out += "}"
        }
    }

    // MARK: strict parser (gen_vectors.mjs parseStrict bilan bir xil)

    public static func parse(_ text: String) throws -> JSON { try parse(Data(text.utf8)) }

    public static func parse(_ data: Data) throws -> JSON {
        var p = Parser(b: [UInt8](data))
        let v = try p.value()
        p.ws()
        if p.i != p.b.count { throw CanonError("syntax") }
        return v
    }

    struct Parser {
        let b: [UInt8]
        var i = 0
        init(b: [UInt8]) { self.b = b }

        mutating func ws() { while i < b.count, b[i] == 0x20 || b[i] == 0x09 || b[i] == 0x0a || b[i] == 0x0d { i += 1 } }

        func fail(_ c: String = "syntax") -> CanonError { CanonError(c) }

        mutating func hex4() throws -> UInt32 {
            guard i + 4 <= b.count else { throw fail() }
            var v: UInt32 = 0
            for k in 0..<4 {
                let c = b[i + k]
                let d: UInt32
                switch c {
                case 0x30...0x39: d = UInt32(c - 0x30)
                case 0x41...0x46: d = UInt32(c - 0x41 + 10)
                case 0x61...0x66: d = UInt32(c - 0x61 + 10)
                default: throw fail()
                }
                v = v << 4 | d
            }
            i += 4
            return v
        }

        mutating func str() throws -> String {
            i += 1
            var out = [UInt8]()
            var scalars = String.UnicodeScalarView()
            func flush() throws {
                if !out.isEmpty {
                    guard let s = String(bytes: out, encoding: .utf8) else { throw CanonError("bad_unicode") }
                    scalars.append(contentsOf: s.unicodeScalars)
                    out.removeAll()
                }
            }
            while true {
                guard i < b.count else { throw fail() }
                let c = b[i]; i += 1
                if c == 0x22 { try flush(); return String(scalars) }
                if c == 0x5c {
                    guard i < b.count else { throw fail() }
                    let e = b[i]; i += 1
                    switch e {
                    case 0x22: out.append(0x22)
                    case 0x5c: out.append(0x5c)
                    case 0x2f: out.append(0x2f)
                    case 0x62: out.append(0x08)
                    case 0x66: out.append(0x0c)
                    case 0x6e: out.append(0x0a)
                    case 0x72: out.append(0x0d)
                    case 0x74: out.append(0x09)
                    case 0x75:
                        try flush()
                        let u = try hex4()
                        if (0xD800...0xDBFF).contains(u) {
                            // juft bo'lmagan surrogat: bad_unicode (JS'da canon bosqichida, natija bir xil)
                            guard i + 6 <= b.count, b[i] == 0x5c, b[i + 1] == 0x75 else { throw CanonError("bad_unicode") }
                            i += 2
                            let lo = try hex4()
                            guard (0xDC00...0xDFFF).contains(lo) else { throw CanonError("bad_unicode") }
                            let cp = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
                            scalars.append(Unicode.Scalar(cp)!)
                        } else if (0xDC00...0xDFFF).contains(u) {
                            throw CanonError("bad_unicode")
                        } else {
                            scalars.append(Unicode.Scalar(u)!)
                        }
                    default: throw fail()
                    }
                } else {
                    if c < 0x20 { throw fail() }
                    out.append(c)
                }
            }
        }

        mutating func num() throws -> JSON {
            let start = i
            if i < b.count, b[i] == 0x2d { i += 1 }
            guard i < b.count, (0x30...0x39).contains(b[i]) else { throw fail() }
            if b[i] == 0x30 { i += 1 } else { while i < b.count, (0x30...0x39).contains(b[i]) { i += 1 } }
            var isFloat = false
            if i < b.count, b[i] == 0x2e {
                let save = i; i += 1
                if i < b.count, (0x30...0x39).contains(b[i]) {
                    while i < b.count, (0x30...0x39).contains(b[i]) { i += 1 }
                    isFloat = true
                } else { i = save }
            }
            if i < b.count, b[i] == 0x65 || b[i] == 0x45 {
                let save = i; i += 1
                if i < b.count, b[i] == 0x2b || b[i] == 0x2d { i += 1 }
                if i < b.count, (0x30...0x39).contains(b[i]) {
                    while i < b.count, (0x30...0x39).contains(b[i]) { i += 1 }
                    isFloat = true
                } else { i = save }
            }
            if isFloat { throw fail("float") }
            let tok = String(decoding: b[start..<i], as: UTF8.self)
            if tok == "-0" { throw fail("neg_zero") }
            let digits = tok.hasPrefix("-") ? tok.count - 1 : tok.count
            guard digits <= 16, let v = Int64(tok), v <= maxSafe, v >= -maxSafe else { throw fail("int_range") }
            return .int(v)
        }

        mutating func lit(_ s: String) -> Bool {
            let u = Array(s.utf8)
            guard i + u.count <= b.count, Array(b[i..<i + u.count]) == u else { return false }
            i += u.count
            return true
        }

        mutating func value() throws -> JSON {
            ws()
            guard i < b.count else { throw fail() }
            let c = b[i]
            if c == 0x7b {
                i += 1
                var o = [String: JSON]()
                ws()
                if i < b.count, b[i] == 0x7d { i += 1; return .object(o) }
                while true {
                    ws()
                    guard i < b.count, b[i] == 0x22 else { throw fail() }
                    let k = try str()
                    if o[k] != nil { throw fail("dup_key") }
                    ws()
                    guard i < b.count, b[i] == 0x3a else { throw fail() }
                    i += 1
                    o[k] = try value()
                    ws()
                    if i < b.count, b[i] == 0x2c { i += 1; continue }
                    if i < b.count, b[i] == 0x7d { i += 1; return .object(o) }
                    throw fail()
                }
            }
            if c == 0x5b {
                i += 1
                var a = [JSON]()
                ws()
                if i < b.count, b[i] == 0x5d { i += 1; return .array(a) }
                while true {
                    a.append(try value())
                    ws()
                    if i < b.count, b[i] == 0x2c { i += 1; continue }
                    if i < b.count, b[i] == 0x5d { i += 1; return .array(a) }
                    throw fail()
                }
            }
            if c == 0x22 { return .string(try str()) }
            if lit("true") { return .bool(true) }
            if lit("false") { return .bool(false) }
            if lit("null") { return .null }
            if c == 0x2d || (0x30...0x39).contains(c) { return try num() }
            throw fail()
        }
    }
}

// MARK: qulay kirish

public extension JSON {
    subscript(_ k: String) -> JSON? {
        if case .object(let o) = self { return o[k] }
        return nil
    }
    var string: String? { if case .string(let s) = self { return s }; return nil }
    var int: Int64? { if case .int(let i) = self { return i }; return nil }
    var bool: Bool? { if case .bool(let b) = self { return b }; return nil }
    var array: [JSON]? { if case .array(let a) = self { return a }; return nil }
    var object: [String: JSON]? { if case .object(let o) = self { return o }; return nil }
    var isNull: Bool { if case .null = self { return true }; return false }

    /// Obyektdan bitta kalitni olib tashlaydi (imzo `sig` siz hujjat uchun).
    func removing(_ k: String) -> JSON {
        guard case .object(var o) = self else { return self }
        o.removeValue(forKey: k)
        return .object(o)
    }
    func setting(_ k: String, _ v: JSON?) -> JSON {
        guard case .object(var o) = self else { return self }
        o[k] = v
        return .object(o)
    }
    func canonical() throws -> String { try OBCJ1.encode(self) }
}

extension JSON: ExpressibleByStringLiteral, ExpressibleByIntegerLiteral, ExpressibleByBooleanLiteral,
    ExpressibleByArrayLiteral, ExpressibleByDictionaryLiteral, ExpressibleByNilLiteral {
    public init(stringLiteral value: String) { self = .string(value) }
    public init(integerLiteral value: Int64) { self = .int(value) }
    public init(booleanLiteral value: Bool) { self = .bool(value) }
    public init(arrayLiteral elements: JSON...) { self = .array(elements) }
    public init(dictionaryLiteral elements: (String, JSON)...) {
        var o = [String: JSON]()
        for (k, v) in elements { o[k] = v }
        self = .object(o)
    }
    public init(nilLiteral: ()) { self = .null }
}

public extension JSON {
    static func str(_ s: String?) -> JSON { s.map { .string($0) } ?? .null }
    static func num(_ i: Int?) -> JSON { i.map { .int(Int64($0)) } ?? .null }
    static func num64(_ i: Int64?) -> JSON { i.map { .int($0) } ?? .null }
    static func flag(_ b: Bool?) -> JSON { b.map { .bool($0) } ?? .null }
}
