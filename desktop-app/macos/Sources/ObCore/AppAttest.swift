// Qat'iy CBOR dekoder (apple.json -> cbor) va App Attest obyektlarini tahlil qilish (attestation, authenticatorData, assertion).
// Ilova o'z attestatsiyasini yuborishdan oldin tekshiradi (aclBlob = macOS full security, counter 0, key_id) — diagnostika va posture signali.
// Asosiy tekshiruv SERVERDA (Apple Root CA zanjiri, RP ID, kategoriya; spec APPLE.md). Mock gateway assertion tekshiruvini shu koddan oladi.
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public indirect enum CBOR: Equatable, Sendable {
    case int(Int64)
    case bytes(Data)
    case text(String)
    case array([CBOR])
    case map([(CBOR, CBOR)])
    case bool(Bool)
    case null

    public static func == (a: CBOR, b: CBOR) -> Bool {
        switch (a, b) {
        case (.int(let x), .int(let y)): return x == y
        case (.bytes(let x), .bytes(let y)): return x == y
        case (.text(let x), .text(let y)): return x == y
        case (.array(let x), .array(let y)): return x == y
        case (.map(let x), .map(let y)): return x.count == y.count && zip(x, y).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
        case (.bool(let x), .bool(let y)): return x == y
        case (.null, .null): return true
        default: return false
        }
    }

    public subscript(_ k: String) -> CBOR? {
        if case .map(let m) = self { return m.first { $0.0 == .text(k) }?.1 }
        return nil
    }
    public subscript(int k: Int64) -> CBOR? {
        if case .map(let m) = self { return m.first { $0.0 == .int(k) }?.1 }
        return nil
    }
    public var bytes: Data? { if case .bytes(let d) = self { return d }; return nil }
    public var text: String? { if case .text(let s) = self { return s }; return nil }
}

public struct CBORError: Error, Equatable, Sendable { public let code: String; public init(_ c: String) { code = c } }

public enum CBORDecoder {
    public static let maxDepth = 8, maxItems = 256, maxTotalItems = 4096, maxBytes = 65536

    /// Butun buferni bitta element sifatida (ortiqcha bayt = `trailing`).
    public static func decode(_ d: Data) throws -> CBOR {
        if d.count > maxBytes { throw CBORError("too_large") }
        var p = P(b: [UInt8](d))
        let v = try p.item(1)
        if p.i != p.b.count { throw CBORError("trailing") }
        return v
    }

    /// Bufer boshidan bitta element; iste'mol qilingan bayt soni bilan (authData ichidagi COSE kalit uchun).
    public static func decodePrefix(_ d: Data) throws -> (CBOR, Int) {
        var p = P(b: [UInt8](d))
        let v = try p.item(1)
        return (v, p.i)
    }

    struct P {
        let b: [UInt8]
        var i = 0
        var total = 0

        mutating func byte() throws -> UInt8 {
            guard i < b.count else { throw CBORError("truncated") }
            defer { i += 1 }
            return b[i]
        }

        mutating func arg(_ ai: UInt8) throws -> UInt64 {
            switch ai {
            case 0...23: return UInt64(ai)
            case 24, 25, 26, 27:
                let n = 1 << Int(ai - 24)
                guard i + n <= b.count else { throw CBORError("truncated") }
                var v: UInt64 = 0
                for k in 0..<n { v = v << 8 | UInt64(b[i + k]) }
                i += n
                return v
            case 28, 29, 30: throw CBORError("reserved")
            default: throw CBORError("indefinite")
            }
        }

        mutating func take(_ n: UInt64) throws -> [UInt8] {
            guard n <= UInt64(b.count - i) else { throw CBORError("truncated") }
            defer { i += Int(n) }
            return Array(b[i..<i + Int(n)])
        }

        mutating func item(_ depth: Int) throws -> CBOR {
            if depth > maxDepth { throw CBORError("too_deep") }
            total += 1
            if total > maxTotalItems { throw CBORError("too_large") }
            let ib = try byte()
            let major = ib >> 5, ai = ib & 0x1f
            switch major {
            case 0:
                let v = try arg(ai)
                guard v <= UInt64(Int64.max) else { throw CBORError("int_range") }
                return .int(Int64(v))
            case 1:
                let v = try arg(ai)
                guard v <= UInt64(Int64.max) else { throw CBORError("int_range") }
                return .int(-1 - Int64(v))
            case 2: return .bytes(Data(try take(try arg(ai))))
            case 3:
                let raw = try take(try arg(ai))
                guard let s = String(bytes: raw, encoding: .utf8), Array(s.utf8) == raw else { throw CBORError("bad_utf8") }
                return .text(s)
            case 4:
                let n = try arg(ai)
                guard n <= UInt64(maxItems) else { throw CBORError("too_large") }
                var a = [CBOR]()
                for _ in 0..<n { a.append(try item(depth + 1)) }
                return .array(a)
            case 5:
                let n = try arg(ai)
                guard n <= UInt64(maxItems) else { throw CBORError("too_large") }
                var m = [(CBOR, CBOR)]()
                for _ in 0..<n {
                    let k = try item(depth + 1)
                    switch k { case .int, .text: break; default: throw CBORError("bad_key") }
                    if m.contains(where: { $0.0 == k }) { throw CBORError("dup_key") }
                    m.append((k, try item(depth + 1)))
                }
                return .map(m)
            case 6: throw CBORError("tag")
            default:
                switch ai {
                case 20: return .bool(false)
                case 21: return .bool(true)
                case 22: return .null
                case 25, 26, 27: throw CBORError("float")
                case 31: throw CBORError("indefinite")
                case 28, 29, 30: throw CBORError("reserved")
                default: throw CBORError("simple")
                }
            }
        }
    }
}

/// Minimal DER o'quvchi (X.509 kengaytmalarini topish uchun).
enum DER {
    struct Node { let tag: UInt8; let content: [UInt8]; let start: Int; let end: Int }

    static func read(_ b: [UInt8], _ at: Int) -> Node? {
        var i = at
        guard i + 2 <= b.count else { return nil }
        let tag = b[i]; i += 1
        var len = Int(b[i]); i += 1
        if len & 0x80 != 0 {
            let n = len & 0x7f
            guard n >= 1, n <= 4, i + n <= b.count else { return nil }
            len = 0
            for _ in 0..<n { len = len << 8 | Int(b[i]); i += 1 }
        }
        guard i + len <= b.count else { return nil }
        return Node(tag: tag, content: Array(b[i..<i + len]), start: at, end: i + len)
    }

    static func children(_ b: [UInt8]) -> [Node] {
        var out = [Node](), i = 0
        while i < b.count, let n = read(b, i) { out.append(n); i = n.end }
        return out
    }

    static func oid(_ s: String) -> [UInt8] {
        let p = s.split(separator: ".").map { UInt64($0)! }
        var out: [UInt8] = [UInt8(p[0] * 40 + p[1])]
        for v in p.dropFirst(2) {
            var x = v, tmp: [UInt8] = [UInt8(x & 0x7f)]
            x >>= 7
            while x > 0 { tmp.insert(UInt8(x & 0x7f) | 0x80, at: 0); x >>= 7 }
            out += tmp
        }
        return out
    }

    /// Sertifikat -> {OID (DER) -> extnValue ichidagi baytlar}
    static func extensions(_ cert: [UInt8]) -> [[UInt8]: [UInt8]] {
        guard let c = read(cert, 0), let tbs = children(c.content).first else { return [:] }
        var out = [[UInt8]: [UInt8]]()
        for f in children(tbs.content) where f.tag == 0xa3 {
            guard let seq = children(f.content).first else { continue }
            for e in children(seq.content) {
                let parts = children(e.content)
                guard let o = parts.first, o.tag == 0x06, let v = parts.last, v.tag == 0x04 else { continue }
                out[o.content] = v.content
            }
        }
        return out
    }
}

public enum AppAttest {
    /// Apple supplies the SHA-256 credential identifier in standard Base64.
    public static func wireKeyID(_ standard: String) -> String? {
        guard let raw = Data(base64Encoded: standard), raw.count == 32 else { return nil }
        return B64U.encode(raw)
    }

    public static let oidNonce = "1.2.840.113635.100.8.2"
    public static let oidACL = "1.2.840.113635.100.8.6"
    /// macOS 27+ App Attest kalit siyosati: SIP + Full Security (apple.json constants.acl_macos_full_b64)
    public static let aclMacOSFull = Data(base64Encoded: "MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB")!
    public static let aaguidProduction = Data("appattest".utf8) + Data(count: 7)
    public static let aaguidDevelopment = Data("appattestdevelop".utf8)
    public static let aaguidSandbox = Data("appattestsandbox".utf8)

    public struct AuthData: Sendable {
        public let rpIdHash: Data
        public let flags: UInt8
        public let counter: UInt32
        public let aaguid: Data?
        public let credentialId: Data?
        public let publicPoint: Data? // 0x04 || x || y
        public let bundleVersion: String?
        public let validationCategory: UInt32?
        public var environment: String? {
            guard let a = aaguid else { return nil }
            switch a {
            case AppAttest.aaguidProduction: return "production"
            case AppAttest.aaguidDevelopment, AppAttest.aaguidSandbox: return "development"
            default: return "unknown"
            }
        }
    }

    public static func parseAuthData(_ d: Data) throws -> AuthData {
        let b = [UInt8](d)
        guard b.count >= 37 else { throw CBORError("auth_data") }
        let rp = Data(b[0..<32]), flags = b[32]
        let counter = UInt32(b[33]) << 24 | UInt32(b[34]) << 16 | UInt32(b[35]) << 8 | UInt32(b[36])
        guard flags & 0x40 != 0, b.count >= 55 else {
            return AuthData(rpIdHash: rp, flags: flags, counter: counter, aaguid: nil, credentialId: nil, publicPoint: nil, bundleVersion: nil, validationCategory: nil)
        }
        let aaguid = Data(b[37..<53])
        let credLen = Int(b[53]) << 8 | Int(b[54])
        guard b.count >= 55 + credLen else { throw CBORError("auth_data") }
        let credId = Data(b[55..<55 + credLen])
        let (cose, used) = try CBORDecoder.decodePrefix(Data(b[(55 + credLen)...]))
        var point: Data?
        if let x = cose[int: -2]?.bytes, let y = cose[int: -3]?.bytes, x.count == 32, y.count == 32 { point = Data([4]) + x + y }
        var bundle: String?, cat: UInt32?
        let restStart = 55 + credLen + used
        if restStart < b.count {
            let ext = try CBORDecoder.decode(Data(b[restStart...]))
            bundle = ext["apple_bundle_version_01"]?.text
            if let c = ext["apple_validation_category_01"]?.bytes, c.count == 4 {
                cat = UInt32(c[c.startIndex]) | UInt32(c[c.startIndex + 1]) << 8 | UInt32(c[c.startIndex + 2]) << 16 | UInt32(c[c.startIndex + 3]) << 24
            } else if case .int(let n)? = ext["apple_validation_category_01"] {
                cat = UInt32(exactly: n)
            }
        }
        return AuthData(rpIdHash: rp, flags: flags, counter: counter, aaguid: aaguid, credentialId: credId, publicPoint: point, bundleVersion: bundle, validationCategory: cat)
    }

    /// Local consistency only. The server verifies Apple's chain and decides
    /// which Store categories (including TestFlight) are currently allowed.
    static func distributionError(_ auth: AuthData, store: Bool) -> String? {
        guard auth.aaguid == aaguidProduction else { return "aaguid" }
        let appID = UpdatePackage.teamID + ".uz.openbudget.desktop"
        guard auth.rpIdHash == Hash.sha256(Data(appID.utf8)) else { return "rp_id" }
        guard let category = auth.validationCategory,
              store ? (category == 4 || category == 2) : category == 6 else { return "category" }
        return nil
    }

    public struct Attestation: Sendable {
        public let fmt: String
        public let authData: AuthData
        public let rawAuthData: Data
        public let leaf: Data
        public let intermediates: [Data]
        public let nonce: Data?
        public let acl: Data?
        public var keyId: Data? { authData.publicPoint.map { Hash.sha256($0) } }
        public var aclIsMacOSFull: Bool { acl == AppAttest.aclMacOSFull }
    }

    public static func parseAttestation(_ d: Data) throws -> Attestation {
        let o = try CBORDecoder.decode(d)
        guard let fmt = o["fmt"]?.text, let ad = o["authData"]?.bytes, case .array(let x5c)? = o["attStmt"]?["x5c"],
              let leaf = x5c.first?.bytes else { throw CBORError("attestation") }
        let exts = DER.extensions([UInt8](leaf))
        var nonce: Data?, acl: Data?
        if let v = exts[DER.oid(oidNonce)], let s = DER.read(v, 0), let t = DER.children(s.content).first, t.tag == 0xa1,
           let oct = DER.children(t.content).first, oct.tag == 0x04 { nonce = Data(oct.content) }
        if let v = exts[DER.oid(oidACL)], let s = DER.read(v, 0), let t = DER.children(s.content).first, t.tag == 0xa3,
           let oct = DER.children(t.content).first, oct.tag == 0x04 { acl = Data(oct.content) }
        return Attestation(fmt: fmt, authData: try parseAuthData(ad), rawAuthData: ad, leaf: leaf,
                           intermediates: x5c.dropFirst().compactMap { $0.bytes }, nonce: nonce, acl: acl)
    }

    /// Ilova tomonidagi o'z-tekshiruv (yuborishdan oldin): nonce = SHA-256(authData || clientDataHash), counter 0, key_id mos.
    public static func selfCheck(_ a: Attestation, keyId: Data, clientDataHash: Data) -> [String] {
        var bad = [String]()
        if a.fmt != "apple-appattest" { bad.append("fmt") }
        if a.nonce != Hash.sha256(a.rawAuthData + clientDataHash) { bad.append("nonce") }
        if a.authData.counter != 0 { bad.append("counter") }
        if a.keyId != keyId || a.authData.credentialId != keyId { bad.append("key_id") }
        if !a.aclIsMacOSFull { bad.append("acl") }
        return bad
    }

    public struct AssertionResult: Equatable, Sendable { public let ok: Bool; public let error: String?; public let reason: String?; public let counter: UInt32? }

    /// App Attest assertion tekshiruvi (server SHART; mock va vektor testlari). appId = "<TeamID>.<bundle/imzo id>".
    public static func verifyAssertion(_ d: Data, clientDataHash: Data, publicKeySPKI: Data, appId: String, previousCounter: UInt32) -> AssertionResult {
        func bad(_ e: String, _ r: String) -> AssertionResult { AssertionResult(ok: false, error: e, reason: r, counter: nil) }
        guard let o = try? CBORDecoder.decode(d), case .map = o, let sig = o["signature"]?.bytes, let ad = o["authenticatorData"]?.bytes, ad.count >= 37 else {
            return bad("apple_assertion_invalid", "cbor")
        }
        let nonce = Hash.sha256(ad + clientDataHash)
        guard let k = try? P256.Signing.PublicKey(derRepresentation: publicKeySPKI), let s = try? P256.Signing.ECDSASignature(derRepresentation: sig),
              k.isValidSignature(s, for: nonce) else { return bad("apple_assertion_invalid", "signature") }
        let b = [UInt8](ad)
        guard Data(b[0..<32]) == Hash.sha256(Data(appId.utf8)) else { return bad("apple_assertion_invalid", "rp_id") }
        let c = UInt32(b[33]) << 24 | UInt32(b[34]) << 16 | UInt32(b[35]) << 8 | UInt32(b[36])
        guard c > previousCounter else { return bad("apple_assertion_replay", "counter") }
        return AssertionResult(ok: true, error: nil, reason: nil, counter: c)
    }

    /// PEM "PUBLIC KEY" -> SPKI DER
    public static func spki(fromPEM pem: String) -> Data? {
        let body = pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        return Data(base64Encoded: body)
    }
}
