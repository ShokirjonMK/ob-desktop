// 1.1.10: Mac App Store kanali (project.yml `AppStore` konfiguratsiyasi, OB_MAS). Developer ID / Dev yo'llari bundan foydalanmaydi.
// Joriy protokolda qurilma identifikatsiyasi seriya/UUID xeshiga tayanadi (APPLE.md §4: serial_hash, uuid_hash, reg_input) va inventar
// apparat seriyalari/MAC xeshlarini yuboradi. App Store bilan mosligi va o'rnini bosuvchi kontrakt server bilan KELISHILMAGAN
// (docs/APP-STORE.md §3). Shu sababli Store yig'masi fail-closed: ishga tushishda ro'yxat, inventar, App Attest, Secure Enclave kaliti
// YARATILMAYDI va serverga hech narsa yuborilmaydi; holat "Mos emas" (DK-CFG-1). Ochish faqat server tasdig'i + spec yangilanishi bilan.
import Foundation

public enum AppStoreChannel {
    /// Store yozuvi bilan qat'iy bog'langan identifikator (App Store Connect yozuvi, App ID, App Attest RP ID = <TeamID>.<shu>)
    public static let bundleID = "uz.openbudget.desktop"
    /// App Store Connect Apple ID (egasi bergan, ochiq identifikator)
    public static let appID = "6842790469"
    /// "Yangilash" Store sahifasiga (tashqi .pkg yuklash sahifasiga emas)
    public static let updateURL = "macappstore://apps.apple.com/app/id6842790469"
    /// Mac App Store "Updates" sahifasi (Apple'ning qat'iy URL sxemasi). Yangilashni faqat App Store qiladi: ilovada yuklovchi/updater YO'Q.
    /// Mahsulot sahifasi (updateURL) "Versiya" qatorida, yangi versiya ma'lum bo'lganda; bu band esa doim Store'ning o'z yangilanishlar ro'yxatini ochadi.
    public static let updatesURL = "macappstore://showUpdatesPage"
    /// Store yig'masi minimal macOS: App Attest faqat 27+ da (Preflight.minimumVotingOSMajor); project.yml AppStore MACOSX_DEPLOYMENT_TARGET bilan bir xil
    public static let minOSMajor = 27
    /// Server bilan fingerprintsiz identifikatsiya kontrakti kelishilmaguncha false. O'zgartirish = server tasdig'i + spec + bu yerda + test.
    public static let identityContractConfirmed = false

    /// Store yig'masida dvigateldan OLDIN. nil = davom etish; aks holda `unsupported(<sabab>)`.
    public static func gate(bundleID: String?) -> String? {
        guard bundleID == Self.bundleID else { return "store_bundle_id" }
        return identityContractConfirmed ? nil : "store_identity_pending"
    }

    /// Menyu "yangilash" havolasi: Store kanalida faqat Store sahifasi; boshqa kanalda server bergan rasmiy sahifa (UpdatePage).
    public static func updatePage(store: Bool, serverPage: String?) -> String? { store ? updateURL : serverPage }

    /// Store menyusi: avtomatik yangilash yordami (o'chirilgan qator) va App Store yangilanishlarini ochish bandi. Boshqa kanalda nil.
    public static func updateHelp(store: Bool, lang: String) -> (help: String, open: String)? {
        store ? (StatusText.text("store_auto_update", lang: lang), StatusText.text("store_open_updates", lang: lang)) : nil
    }
}
