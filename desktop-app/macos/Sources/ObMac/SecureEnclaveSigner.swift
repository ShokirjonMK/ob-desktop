// Qurilma imzo kaliti (DSK) = Secure Enclave P-256 (CryptoKit). Kalit SE'dan chiqmaydi; `dataRepresentation` faqat shu Mac'ning
// SE'ida ochiladigan shifrlangan blob — data-protection Keychain'da saqlanadi (APPLE.md §4.1 #4).
// Manba: https://developer.apple.com/documentation/cryptokit/secureenclave/p256/signing/privatekey
#if os(macOS)
import CryptoKit
import Foundation
import ObCore
import Security

public struct SecureEnclaveSigner: DeviceSigner {
    let blob: Data
    public let publicKeySPKI: Data
    public var algorithm: String { "es256" }

    static let keychainAccount = "dsk-se-p256"

    init(blob: Data) throws {
        let k = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
        self.blob = blob
        publicKeySPKI = k.publicKey.derRepresentation
    }

    /// Faqat mavjud kalitni ochadi (yangisini YARATMAYDI): `--uninstall` va diagnostika uchun.
    public static func load(store: KeychainStore) -> SecureEnclaveSigner? {
        guard SecureEnclave.isAvailable, let blob = store.read(account: keychainAccount) else { return nil }
        return try? SecureEnclaveSigner(blob: blob)
    }

    /// Mavjud kalitni ochadi yoki yangisini yaratadi. Ekran qulflangan paytda ham heartbeat imzolanishi kerak:
    /// AfterFirstUnlockThisDeviceOnly + privateKeyUsage (biometriya/parol so'ralmaydi — egasi qarori: tasdiq oynasi yo'q).
    /// `created = true`: yangi DSK (blob yo'q yoki SE uni ocholmadi: SE tiklangan / boshqa Mac'dan ko'chirilgan Keychain) — chaqiruvchi
    /// eski ro'yxatni (device_id, App Attest keyId) tashlashi kerak, aks holda server eski DSK bilan `bad_signature` (4401 x3) beradi.
    public static func loadOrCreate(store: KeychainStore) throws -> (signer: SecureEnclaveSigner, created: Bool) {
        guard SecureEnclave.isAvailable else { throw AttestError.unsupported }

        // Qaror ObCore.DSKKeyPolicy: Keychain vaqtincha yopiq bo'lsa YANGI kalit yaratmaymiz (eski DSK yo'qolib, qayta ro'yxat kerak bo'lardi);
        // blob yo'q yoki SE uni ocholmadi (buzilgan/ko'chirilgan) bo'lsa yangi kalit.
        let r = store.readStatus(account: keychainAccount)
        if let blob = r.data, let signer = try? SecureEnclaveSigner(blob: blob) { return (signer, false) }
        if DSKKeyPolicy.decide(loaded: false, keychainStatus: r.status) == .keychainUnavailable { throw AttestError.other("keychain_unavailable") }
        var err: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &err) else {
            throw AttestError.other("access_control")
        }
        let k = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: ac)
        guard store.write(account: keychainAccount, data: k.dataRepresentation) else { throw AttestError.other("keychain_write") }
        return (try SecureEnclaveSigner(blob: k.dataRepresentation), true)
    }

    /// ES256: xom r||s (64 bayt). CryptoKit `signature(for: Data)` SHA-256 ni o'zi hisoblaydi.
    public func sign(_ message: Data) throws -> Data {
        let k = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
        return try k.signature(for: message).rawRepresentation
    }

    /// Qayta o'rnatish / "reset": eski SE kalitini unutish (yangi DSK = qayta ro'yxat, o'sha device_id).
    public static func forget(store: KeychainStore) { store.delete(account: keychainAccount) }
}
#endif
