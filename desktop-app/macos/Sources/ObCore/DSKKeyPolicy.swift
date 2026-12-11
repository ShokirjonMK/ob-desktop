// Qurilma imzo kaliti (DSK) yaratish qarori (sof mantiq; Secure Enclave va Keychain chaqiruvlari ObMac da).
// Maqsad: eski DSK Keychain vaqtincha yopiq bo'lgani uchun yo'qolmasin, lekin Secure Enclave blob'ni ocholmasa (buzilgan/boshqa Mac'dan
// ko'chirilgan/SE tiklangan) abadiy "unsupported" bo'lib qolmasin: yangi kalit yaratiladi.
import Foundation

public enum DSKKeyPolicy {
    public enum Decision: Equatable, Sendable {
        case useLoaded          // mavjud blob SE'da ochildi
        case create             // yangi DSK (blob yo'q, buzilgan yoki SE ocholmadi): chaqiruvchi eski ro'yxatni tashlaydi
        case keychainUnavailable // Keychain vaqtincha o'qilmadi: yangi kalit YARATILMAYDI (qayta uriniladi)
    }

    /// `errSecSuccess`
    public static let statusSuccess: Int32 = 0
    /// `errSecItemNotFound`
    public static let statusNotFound: Int32 = -25300

    /// `loaded`: blob o'qildi VA SE uni ochdi. `keychainStatus`: SecItemCopyMatching natijasi.
    public static func decide(loaded: Bool, keychainStatus: Int32) -> Decision {
        if loaded { return .useLoaded }
        // blob bor (success) lekin ochilmadi = buzilgan/ko'chirilgan: yangi kalit; blob yo'q (not found): yangi kalit; boshqa xato: Keychain yopiq
        return keychainStatus == statusSuccess || keychainStatus == statusNotFound ? .create : .keychainUnavailable
    }
}
