// 1.1.10: Mac App Store kanali (project.yml `AppStore` konfiguratsiyasi, OB_MAS). Developer ID / Dev yo'llari bundan foydalanmaydi.
// APPLE.md §4.7 (2026-12-09): Store yig'masi apparat identifikatorini o'qimaydi/yubormaydi (serial/UUID/*_h yo'q); qurilma = attestatsiyadan o'tgan
// App Attest kaliti, qayta o'rnatishni faqat Apple DeviceCheck biladi (apple_se.channel = "store"). Kontrakt server bilan kelishilgan va
// test-vectors/apple.json `registration_store` bo'yicha tekshiriladi. Bundle ID noto'g'ri bo'lsa yig'ma yopiq (store_bundle_id).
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
    /// Server bilan identifikatorsiz identifikatsiya kontrakti (APPLE.md §4.7) kelishilgan va vektor testi o'tadi. Server tomonida `desktop.apple.store`
    /// hozircha reject bo'lishi mumkin: u holda ro'yxat `attestation_kind_unsupported/store_not_configured` = "Mos emas" holatini oladi.
    public static let identityContractConfirmed = true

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
