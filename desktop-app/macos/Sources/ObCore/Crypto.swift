// Kriptografiya qatlami: macOS'da CryptoKit (tizimda, ilova hajmiga qo'shilmaydi), Linux testlarida swift-crypto (bir xil API).
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum Hash {
    public static func sha256(_ d: Data) -> Data { Data(SHA256.hash(data: d)) }
    public static func sha256(_ s: String) -> Data { sha256(Data(s.utf8)) }
    public static func sha256Hex(_ d: Data) -> String { Hex.encode(sha256(d)) }
    public static func sha1(_ d: Data) -> Data { Data(Insecure.SHA1.hash(data: d)) }
    public static func hmacSHA256(key: Data, _ msg: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: msg, using: SymmetricKey(data: key)))
    }
}

/// Domen ajratilgan xabar: M(label, doc) = UTF8(label) || 0x00 || UTF8(OB-CJ1(doc))  (CRYPTO.md §2.4).
public func domainMessage(_ label: String, _ doc: JSON) throws -> Data {
    var m = Data(label.utf8)
    m.append(0)
    m.append(try OBCJ1.bytes(doc))
    return m
}

public enum Ed25519 {
    /// Server hujjatlari (config, revoke, offer, release) imzosi tekshiruvi.
    public static func verify(publicRaw: Data, message: Data, signature: Data) -> Bool {
        guard publicRaw.count == 32, signature.count == 64,
              let k = try? Curve25519.Signing.PublicKey(rawRepresentation: publicRaw) else { return false }
        return k.isValidSignature(signature, for: message)
    }
}

/// ES256: ECDSA P-256 / SHA-256, imzo = xom r||s (64 bayt), kalit = SPKI DER. Mac'da kalit Secure Enclave'da (ObMac).
public enum ES256 {
    public static func verify(spkiDER: Data, message: Data, signature: Data) -> Bool {
        guard signature.count == 64,
              let k = try? P256.Signing.PublicKey(derRepresentation: spkiDER),
              let s = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
        return k.isValidSignature(s, for: message)
    }
}

/// Qurilma imzo kaliti (TPM DSK o'rnida). Mac: Secure Enclave P-256; test/mock: dasturiy P-256.
public protocol DeviceSigner: Sendable {
    /// "es256"
    var algorithm: String { get }
    /// SPKI DER (P-256)
    var publicKeySPKI: Data { get }
    /// xom r||s, 64 bayt
    func sign(_ message: Data) throws -> Data
}

public extension DeviceSigner {
    /// b64u(ES256(M(label, doc))) — `doc` imzosiz hujjat.
    func signDoc(_ label: String, _ doc: JSON) throws -> String {
        B64U.encode(try sign(try domainMessage(label, doc)))
    }
    var keyHash: String { Hash.sha256Hex(publicKeySPKI) }
}

/// FAQAT TEST va mock: dasturiy P-256 kalit. Ilovada ishlatilmaydi (Mac'da SecureEnclaveSigner).
public struct SoftwareSigner: DeviceSigner {
    let raw: Data
    public let publicKeySPKI: Data
    public init() { self.init(key: P256.Signing.PrivateKey()) }
    public init(raw: Data) throws { self.init(key: try P256.Signing.PrivateKey(rawRepresentation: raw)) }
    init(key: P256.Signing.PrivateKey) { raw = key.rawRepresentation; publicKeySPKI = key.publicKey.derRepresentation }
    var key: P256.Signing.PrivateKey { try! P256.Signing.PrivateKey(rawRepresentation: raw) }
    public var algorithm: String { "es256" }
    public var rawPrivate: Data { raw }
    public func sign(_ message: Data) throws -> Data { try key.signature(for: message).rawRepresentation }
    /// DER ECDSA (App Attest assertion formati: SHA-256(message) imzolanadi)
    public func signDER(_ message: Data) throws -> Data { try key.signature(for: message).derRepresentation }
}
