// Mahalliy holat: data-protection Keychain (kSecUseDataProtectionKeychain, faqat shu qurilma). Keychain o'zi shifrlaydi;
// boshqa ilova/foydalanuvchi o'qiy olmaydi (access group = TeamID.bundle). Log fayli yo'q. Haqiqat manbai baribir server.
// Manba: https://developer.apple.com/documentation/security/ksecusedataprotectionkeychain
#if os(macOS)
import Foundation
import ObCore
import Security

public final class KeychainStore: StateStore, @unchecked Sendable {
    let service: String
    let lock = NSLock()

    public init(service: String = "uz.openbudget.ObOvoz") { self.service = service }

    func base(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account,
         kSecUseDataProtectionKeychain as String: true]
    }

    public func read(account: String) -> Data? {
        lock.lock(); defer { lock.unlock() }
        var q = base(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess else { return nil }
        return out as? Data
    }

    /// 1.1.0 (upgrade-in-place): o'qish natijasi OSStatus bilan. `errSecItemNotFound` = haqiqatan yo'q; boshqa xato (qulflangan Keychain,
    /// vaqtincha kirish yo'q) = "noma'lum": chaqiruvchi YANGI kalit yaratib eskisini ustidan yozib YUBORMASligi kerak.
    public func readStatus(account: String) -> (data: Data?, status: OSStatus) {
        lock.lock(); defer { lock.unlock() }
        var q = base(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        return (st == errSecSuccess ? out as? Data : nil, st)
    }

    /// true = yozildi. Natija tekshiriladi (avval e'tiborsiz edi: yozilmagan holat jim yo'qolardi). Yangilashda ham `ThisDeviceOnly`
    /// va iCloud sinxronsiz atributlari majburiy qo'yiladi (eski/begona atributli yozuv qolmasin).
    @discardableResult
    public func write(account: String, data: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let q = base(account)
        let upd: [String: Any] = [kSecValueData as String: data,
                                  kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let st = SecItemUpdate(q as CFDictionary, upd as CFDictionary)
        if st == errSecSuccess { return true }
        guard st == errSecItemNotFound else { Log.write("keychain update \(st)"); return false }
        var add = q
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecAttrSynchronizable as String] = false
        let a = SecItemAdd(add as CFDictionary, nil)
        if a != errSecSuccess { Log.write("keychain add \(a)") }
        return a == errSecSuccess
    }

    public func delete(account: String) {
        lock.lock(); defer { lock.unlock() }
        SecItemDelete(base(account) as CFDictionary)
    }

    // MARK: StateStore

    public func load() -> PersistedState? {
        guard let d = read(account: "state") else { return nil }
        return try? JSONDecoder().decode(PersistedState.self, from: d)
    }

    public func save(_ s: PersistedState) {
        if let d = try? JSONEncoder().encode(s) { write(account: "state", data: d) }
    }

    public func wipe() {
        delete(account: "state")
        SecureEnclaveSigner.forget(store: self)
    }
}
#endif
