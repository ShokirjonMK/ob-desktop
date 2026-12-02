// 1.1.1: KAT (server DiagCrypto.php bilan umumiy vektor) testda tasdiqlangan; /diag 202 javobi o'ramsiz {"stored":true}; 429/503/413 hold. device_id = matn (UTF-8), bayt emas.
// 1.1.0 (P3): "Diagnostikani yuborish". Konvert kontrakti SERVER belgilagan: ob-docs/spec/desktop-diag-endpoint.md (aynan shunga amal qilinadi, ixtiro yo'q).
//   POST /api/desktop/v1/diag, imzolangan device so'rovi, tana {v, kid, epk, nonce, ct}, 256 KiB, 202 {"stored":true}; 5/soat qurilma.
//   ss  = X25519(epk_priv, server_diag_pub)
//   key = HKDF-SHA256(ikm = ss, salt = epk (xom 32 bayt), info = "ob.desktop.diag.v1", L = 32)
//   aad = v(1 bayt) || kid(UTF-8) || device_id(UTF-8);  ct = AES-256-GCM(key, nonce12, gzip(JSON), aad) || tag16
// Ochiq matn = gzip(JSON): PII/token/nonce/imzo/hisob/tashabbus/xom-IP YO'Q (ring-log faqat kod/bosqich/vaqt). Diskka hech narsa yozilmaydi.
// Rost cheklov: konvert faqat "yo'lda va serverda" maxfiylikni beradi; jarayon xotirasi dump qilinishi mumkin.
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Imzolangan config'dagi diagnostika sozlamasi (kalit nomlari server kontraktidan: `diag_pubkey`, `diag_kid`).
public struct DiagSettings: Sendable, Equatable {
    public var kid: String
    public var pubkey: Data // X25519 raw (32 bayt)
    public init(kid: String, pubkey: Data) { self.kid = kid; self.pubkey = pubkey }

    /// Yaroqsiz (uzunlik/alifbo) = nil.
    static func parse(_ s: [String: JSON]) -> DiagSettings? {
        guard let kid = s["diag_kid"]?.string, regexMatch("^[A-Za-z0-9_.-]{1,64}$", kid) != nil,
              let pk = s["diag_pubkey"]?.string.flatMap(B64U.decode), pk.count == 32 else { return nil }
        return DiagSettings(kid: kid, pubkey: pk)
    }
}

public enum DiagError: Error, Equatable, Sendable { case badKey, badEnvelope, tooLarge }

/// Shifrlash interfeysi (test uchun almashtiriladi).
public protocol DiagSealer: Sendable {
    var isReady: Bool { get }
    /// `plaintext` = gzip(JSON). Natija: so'rov tanasi `{v, kid, epk, nonce, ct}`.
    func seal(plaintext: Data, settings: DiagSettings, deviceId: String) throws -> JSON
}

public struct HybridDiagSealer: DiagSealer {
    public init() {}
    public var isReady: Bool { true }
    public func seal(plaintext: Data, settings: DiagSettings, deviceId: String) throws -> JSON {
        try DiagEnvelope.seal(plaintext: plaintext, kid: settings.kid, serverPublic: settings.pubkey, deviceId: deviceId)
    }
}

public enum DiagEnvelope {
    public static let version: UInt8 = 1
    public static let info = Data("ob.desktop.diag.v1".utf8)

    public static func aad(kid: String, deviceId: String) -> Data {
        var a = Data([version])
        a.append(Data(kid.utf8)); a.append(Data(deviceId.utf8))
        return a
    }

    static func key(shared: SharedSecret, epk: Data) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: epk, sharedInfo: info, outputByteCount: 32)
    }

    /// `ephemeral`/`nonce` faqat test uchun (aniq vektor); aks holda har yuborishda yangi efemer juftlik va tasodifiy nonce.
    public static func seal(plaintext: Data, kid: String, serverPublic: Data, deviceId: String,
                            ephemeral: Curve25519.KeyAgreement.PrivateKey? = nil, nonce: Data? = nil) throws -> JSON {
        guard serverPublic.count == 32, let spub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverPublic) else { throw DiagError.badKey }
        let eph = ephemeral ?? Curve25519.KeyAgreement.PrivateKey()
        let epk = eph.publicKey.rawRepresentation
        guard let ss = try? eph.sharedSecretFromKeyAgreement(with: spub) else { throw DiagError.badKey }
        let n = try AES.GCM.Nonce(data: nonce ?? SecureRandom.bytes(12))
        let box = try AES.GCM.seal(plaintext, using: key(shared: ss, epk: epk), nonce: n, authenticating: aad(kid: kid, deviceId: deviceId))
        let body: JSON = ["v": .int(Int64(version)), "kid": .string(kid), "epk": .string(B64U.encode(epk)),
                          "nonce": .string(B64U.encode(Data(n))), "ct": .string(B64U.encode(box.ciphertext + box.tag))]
        guard try OBCJ1.bytes(body).count <= DiagLimits.maxBytes else { throw DiagError.tooLarge }
        return body
    }

    /// Server tomoni (ma'lumotnoma va test): konvertni ochadi. Xato = `badEnvelope` (AAD/tag/kalit mos emas).
    public static func open(_ env: JSON, serverPrivate: Curve25519.KeyAgreement.PrivateKey, deviceId: String) throws -> Data {
        guard env["v"] == 1, let kid = env["kid"]?.string, let epk = env["epk"]?.string.flatMap(B64U.decode), epk.count == 32,
              let nb = env["nonce"]?.string.flatMap(B64U.decode), nb.count == 12, let ct = env["ct"]?.string.flatMap(B64U.decode), ct.count >= 16,
              let pub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: epk),
              let ss = try? serverPrivate.sharedSecretFromKeyAgreement(with: pub),
              let n = try? AES.GCM.Nonce(data: nb),
              let box = try? AES.GCM.SealedBox(nonce: n, ciphertext: ct.prefix(ct.count - 16), tag: ct.suffix(16)),
              let pt = try? AES.GCM.open(box, using: key(shared: ss, epk: epk), authenticating: aad(kid: kid, deviceId: deviceId))
        else { throw DiagError.badEnvelope }
        return pt
    }
}

/// gzip (RFC 1952) konteyneri, "stored" (siqilmagan) deflate bloklari bilan: har qanday gzip dekoderi ochadi; Foundation'da gzip yo'q,
/// platforma kutubxonasiga (Compression/zlib) bog'lanmaslik uchun. Ochiq matn kichik (ring-log ~10 KiB), siqish shart emas.
public enum Gzip {
    static let table: [UInt32] = (0..<256).map { i -> UInt32 in
        var c = UInt32(i)
        for _ in 0..<8 { c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1 }
        return c
    }

    public static func crc32(_ d: Data) -> UInt32 {
        var c: UInt32 = 0xFFFFFFFF
        for b in d { c = table[Int((c ^ UInt32(b)) & 0xFF)] ^ (c >> 8) }
        return c ^ 0xFFFFFFFF
    }

    static func le32(_ v: UInt32) -> [UInt8] { [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)] }

    public static func wrap(_ d: Data) -> Data {
        var out = Data([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]) // MTIME = 0 (vaqt belgisi yo'q), OS = unknown
        if d.isEmpty { out.append(contentsOf: [1, 0, 0, 0xff, 0xff]) }
        var i = 0
        while i < d.count {
            let n = min(65535, d.count - i)
            let final: UInt8 = i + n >= d.count ? 1 : 0
            out.append(contentsOf: [final, UInt8(n & 0xFF), UInt8(n >> 8), UInt8(~n & 0xFF), UInt8((~n >> 8) & 0xFF)])
            out.append(d[(d.startIndex + i)..<(d.startIndex + i + n)])
            i += n
        }
        out.append(contentsOf: le32(crc32(d)))
        out.append(contentsOf: le32(UInt32(truncatingIfNeeded: d.count)))
        return out
    }

    /// Faqat shu `wrap` ishlab chiqargan (stored) oqim uchun (test/ma'lumotnoma); CRC va uzunlik tekshiriladi.
    public static func unwrapStored(_ g: Data) -> Data? {
        let b = [UInt8](g)
        guard b.count >= 18, b[0] == 0x1f, b[1] == 0x8b, b[2] == 8, b[3] == 0 else { return nil }
        var i = 10
        var out = Data()
        while true {
            guard i + 5 <= b.count - 8 else { return nil }
            let final = b[i] & 1, t = (b[i] >> 1) & 3
            guard t == 0 else { return nil }
            let n = Int(b[i + 1]) | Int(b[i + 2]) << 8, nn = Int(b[i + 3]) | Int(b[i + 4]) << 8
            guard n == (~nn & 0xFFFF), i + 5 + n <= b.count - 8 else { return nil }
            out.append(contentsOf: b[(i + 5)..<(i + 5 + n)])
            i += 5 + n
            if final == 1 { break }
        }
        guard i == b.count - 8 else { return nil }
        let crc = UInt32(b[i]) | UInt32(b[i + 1]) << 8 | UInt32(b[i + 2]) << 16 | UInt32(b[i + 3]) << 24
        return crc == crc32(out) ? out : nil
    }
}

public enum DiagResult: Equatable, Sendable {
    case sent
    /// config'da kalit yo'q yoki server endpoint'i yo'q (404/501)
    case unavailable
    case notRegistered
    case rateLimited(waitS: Int)
    case failed(String)
}

public enum DiagLimits {
    public static let maxBytes = 256 * 1024
    /// Server: 5/soat/qurilma; mahalliy chegara shundan ehtiyotroq (12 daqiqa = 5/soat)
    public static let minIntervalMs: Int64 = 12 * 60_000
    /// 1.1.1: 503/413 dan keyin qayta urinmaslik muddati (server rate oynasi bilan bir xil: 1 soat)
    public static let holdMs: Int64 = 3_600_000
}
