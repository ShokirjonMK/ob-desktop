// 1.1.10: login item (SMAppService.mainApp) FAQAT foydalanuvchi roziligi bilan: menyudagi "Kompyuter yoqilganda ishga tushirish" bandi.
// Avval ilova har ishga tushishda o'zi register qilardi (so'rovsiz). App Store Review Guidelines 2.4.5(iii): ilova kirishda avtomatik
// ishga tushishni foydalanuvchi roziligisiz yoqmaydi. Sof qoida (platformadan mustaqil, testlanadi); SMAppService chaqiruvi ObMac.LoginItem da.
import Foundation

public enum LoginItemPolicy {
    /// UserDefaults kaliti (domen: uz.openbudget.desktop). true = foydalanuvchi menyuda yoqqan; false/yo'q = rozilik yo'q.
    public static let defaultsKey = "login_item"

    /// SMAppService.Status ning platformadan mustaqil nusxasi.
    public enum Status: Equatable, Sendable { case enabled, notRegistered, requiresApproval, notFound }

    public enum Action: Equatable, Sendable { case none, register, unregister }

    /// Ishga tushishda: rozilik yo'q bo'lsa (eski versiya so'ramasdan yoqqan bo'lsa ham) ro'yxatdan chiqariladi. Rozilik bor bo'lsa
    /// HECH NIMA qilinmaydi: foydalanuvchi System Settings'da o'chirgan bo'lsa, ilova uni qayta yoqmaydi (faqat menyu orqali).
    public static func onLaunch(choice: Bool?, status: Status) -> Action {
        guard choice != true else { return .none }
        return status == .enabled || status == .requiresApproval ? .unregister : .none
    }

    /// Menyu bandi bosilganda. Yoqilgan YOKI foydalanuvchi yoqib, macOS ruxsat kutayotgan (`requiresApproval`) bo'lsa: rozilik bekor
    /// qilinadi (o'chiriladi). Aks holda yoqiladi. Qaytaradi: amal va (muvaffaqiyatli bo'lsa) saqlanadigan tanlov.
    public static func toggle(choice: Bool?, status: Status) -> (action: Action, choice: Bool) {
        status == .enabled || (status == .requiresApproval && choice == true) ? (.unregister, false) : (.register, true)
    }

    /// register/unregister natijasidan keyin saqlanadigan tanlov. Xato jim yutilmaydi (menyuda `login_item_failed`), lekin:
    /// register xatosi = rozilik saqlanmaydi (false); unregister xatosi = rozilik baribir bekor (false), keyingi ishga tushishda
    /// `onLaunch` yana o'chirishga urinadi.
    public static func savedChoice(after action: Action, failed: Bool) -> Bool? {
        switch action {
        case .register: return !failed
        case .unregister: return false
        case .none: return nil
        }
    }

    /// Menyu: belgi faqat tizimda haqiqatan yoqilgan bo'lsa (`on`); foydalanuvchi yoqqan, lekin macOS ruxsat kutayotgan bo'lsa `mixed`
    /// va izoh qatori (bosilsa Login Items). Bandni yana bosish rozilikni bekor qiladi.
    public enum Mark: Equatable, Sendable { case on, off, mixed }

    public static func menu(choice: Bool?, status: Status) -> (mark: Mark, needsApproval: Bool) {
        if status == .enabled { return (.on, false) }
        if choice == true && status == .requiresApproval { return (.mixed, true) }
        return (.off, false)
    }
}
