// P-01 (paritet 1.0.4, Windows W-01 `CallerPolicy.Decide` analogi): mahalliy portga ulangan jarayon FAQAT tanilgan brauzer bo'lsa
// challenge imzolanadi. Aniqlab bo'lmasa, imzosi yaroqsiz bo'lsa, boshqa foydalanuvchi jarayoni bo'lsa, begona imzolovchi bo'lsa = RAD
// (fail-closed). `Origin` sarlavhasini soxtalashtirgan mahalliy zararli dastur shu tekshiruvdan o'tmaydi.
// Aniqlash (PID, yo'l, imzo) platformaga xos: ObMac/CallerVerifier.swift (`LocalCallerVerifier`); bu fayl sof mantiq (Linux'da testlanadi).
//
// Team ID manbalari (2026-11-30, ikkinchi manba — appcatalog.cloud kod-imzo talablari, `certificate leaf[subject.OU]`):
//   Google Chrome  com.google.Chrome          EQHXZ8M8AV   https://appcatalog.cloud/apps/google-chrome
//   Firefox        org.mozilla.firefox        43AQ936H96   https://appcatalog.cloud/apps/firefox
//   Microsoft Edge com.microsoft.edgemac      UBF8T346G9   https://appcatalog.cloud/apps/microsoft-edge
//   Brave          com.brave.Browser          KL8N8XSYF4   https://appcatalog.cloud/apps/brave (+ brave-ios build config)
//   Opera          com.operasoftware.Opera    A2P9LX4JPN   https://appcatalog.cloud/apps/opera
//   Vivaldi        com.vivaldi.Vivaldi        4XF3XNRN6Y   https://appcatalog.cloud/apps/vivaldi
//   Arc            company.thebrowser.Browser S6N382Y83G   https://appcatalog.cloud/apps/arc
//   Yandex Browser ru.yandex.desktop.yandex-browser 477EAT77S3  real paket (2026-12-17): browser.yandex.com rasmiy DMG 26.11.3.958,
//                  `codesign -dv --verbose=4` + `spctl`: "Developer ID Application: Yandex, LLC (477EAT77S3)", Notarized; yordamchilar `.helper`, `.helper.renderer`
// Safari: Apple platforma binary'si (`anchor apple`), Team ID yo'q.
// DIQQAT: hammasi real Mac'da `codesign -dv --verbose=4 <ilova>` bilan qayta tasdiqlanishi SHART (ob-docs/hisobot/2026-11-30-desktop-macos-paritet.md).
import Foundation

/// Ishlayotgan jarayonning kod imzosi (platforma qatlami `SecCodeCheckValidity` + `SecCodeCopySigningInformation` dan to'ldiradi).
public struct CodeIdentity: Sendable, Equatable {
    /// Dinamik kod imzosi yaroqli (buzilmagan) va Apple ildiziga zanjir (`anchor apple generic`).
    public var valid: Bool
    /// Apple'ning o'z platforma binary'si (`anchor apple`): Safari.
    public var applePlatform: Bool
    public var teamID: String?
    /// Imzodagi identifikator (CFBundleIdentifier / signing identifier).
    public var identifier: String?
    public init(valid: Bool, applePlatform: Bool = false, teamID: String? = nil, identifier: String? = nil) {
        self.valid = valid; self.applePlatform = applePlatform; self.teamID = teamID; self.identifier = identifier
    }
}

public struct LocalCaller: Sendable, Equatable {
    public var pid: Int32
    public var uid: UInt32
    public var path: String?
    public var code: CodeIdentity?
    /// Jarayon buyruq qatori argumentlari (KERN_PROCARGS2, platforma qatlami). nil = tekshirilmagan (faqat unit testlarda); platforma
    /// qatlami o'qiy olmasa chaqiruvchini umuman qaytarmaydi (fail-closed, `caller_unknown`).
    public var args: [String]?
    public init(pid: Int32, uid: UInt32, path: String?, code: CodeIdentity?, args: [String]? = nil) {
        self.pid = pid; self.uid = uid; self.path = path; self.code = code; self.args = args
    }
}

/// Platforma qatlami: TCP ulanishning narigi uchidagi jarayonni aniqlaydi. Aniqlab bo'lmasa nil (= rad).
public protocol LocalCallerVerifier: Sendable {
    /// `clientPort` = mijoz (brauzer) mahalliy porti, `serverPort` = bizning tinglovchi port (ikkalasi 127.0.0.1).
    func identify(clientPort: Int, serverPort: Int) -> LocalCaller?
}

public enum CallerPolicy {
    public struct Browser: Sendable, Equatable {
        public let name: String
        public let teamID: String
        /// Signing identifier shu prefikslardan biriga teng yoki `prefiks.` bilan boshlanishi kerak (brauzer yordamchi jarayonlari
        /// `com.google.Chrome.helper` kabi). Bir xil Team ID dagi BOSHQA ilova (masalan Google Drive) o'tmaydi.
        public let identifierPrefixes: [String]
    }

    /// Ro'yxat ataylab kichik, kodda (panel/config emas): yangi brauzer = yangi reliz (Windows bilan bir xil qaror).
    public static let browsers: [Browser] = [
        Browser(name: "Google Chrome", teamID: "EQHXZ8M8AV", identifierPrefixes: ["com.google.Chrome"]),
        Browser(name: "Firefox", teamID: "43AQ936H96", identifierPrefixes: ["org.mozilla"]),
        Browser(name: "Microsoft Edge", teamID: "UBF8T346G9", identifierPrefixes: ["com.microsoft.edgemac"]),
        Browser(name: "Brave", teamID: "KL8N8XSYF4", identifierPrefixes: ["com.brave.Browser"]),
        Browser(name: "Opera", teamID: "A2P9LX4JPN", identifierPrefixes: ["com.operasoftware.Opera"]),
        Browser(name: "Vivaldi", teamID: "4XF3XNRN6Y", identifierPrefixes: ["com.vivaldi.Vivaldi"]),
        Browser(name: "Arc", teamID: "S6N382Y83G", identifierPrefixes: ["company.thebrowser.Browser"]),
        Browser(name: "Yandex Browser", teamID: "477EAT77S3", identifierPrefixes: ["ru.yandex.desktop.yandex-browser"]),
    ]

    /// Apple platforma binary identifikatorlari: FAQAT Safari. `com.apple.WebKit.Networking` / `.WebContent` (audit2 M7, 2026-11-30) OLIB TASHLANDI:
    /// bu jarayonlar tizimdagi HAR QANDAY ilovaning WKWebView'iga xizmat qiladi (istalgan mahalliy ilova `baseURL = ruxsat etilgan origin` bilan
    /// HTML yuklab, Networking jarayoni orqali challenge imzolatishi mumkin edi), va Networking'dan chaqiruvchi ilovani ishonchli ajratib bo'lmaydi
    /// ("responsible process" faqat maxfiy API). Safari baribir mahalliy portdan foydalanmaydi (https sahifadan ws://127.0.0.1 bloklanadi): u `obvote://link`
    /// (url_scheme) orqali ulanadi, shuning uchun yo'qotish yo'q.
    public static let appleIdentifiers: Set<String> = ["com.apple.Safari"]

    public struct Decision: Sendable, Equatable {
        public let ok: Bool
        /// `ok` yoki rad sababi (jurnal uchun, PII yo'q): caller_unknown, caller_system, caller_uid, caller_image, caller_unsigned,
        /// caller_signer, caller_not_browser, caller_identifier, caller_browser_debug.
        public let reason: String
        public static let allow = Decision(ok: true, reason: "ok")
        static func deny(_ r: String) -> Decision { Decision(ok: false, reason: r) }
    }

    /// TAMPER §3 `browser_debug`: brauzer `--remote-debugging-port` / `--remote-debugging-pipe` / `--enable-automation` / `--marionette` bilan ishga tushgan (sahifa nazorati CDP orqali).
    public static func hasRemoteDebugging(_ args: [String]) -> Bool {
        args.contains { a in
            let l = a.lowercased()
            return ["--remote-debugging-port", "--remote-debugging-pipe", "-remote-debugging-port", "-remote-debugging-pipe", "--remote-debugging-address",
                     "--enable-automation", "--marionette", "-marionette"]
                .contains { l == $0 || l.hasPrefix($0 + "=") }
        }
    }

    /// `sysctl KERN_PROCARGS2` buferi: int32 argc, bajarish yo'li (NUL), NUL to'ldirgich, argc ta argument (NUL bilan ajratilgan).
    /// Noto'g'ri/kesilgan bufer = nil.
    public static func parseProcArgs(_ b: [UInt8]) -> [String]? {
        guard b.count > 4 else { return nil }
        let argc = Int(b[0]) | Int(b[1]) << 8 | Int(b[2]) << 16 | Int(b[3]) << 24
        guard argc >= 0, argc <= 4096 else { return nil }
        var i = 4
        while i < b.count, b[i] != 0 { i += 1 }          // exec_path
        while i < b.count, b[i] == 0 { i += 1 }          // to'ldirgich
        var out: [String] = []
        while out.count < argc {
            guard i < b.count else { return nil }
            var j = i
            while j < b.count, b[j] != 0 { j += 1 }
            out.append(String(decoding: b[i..<j], as: UTF8.self))
            i = j + 1
        }
        return out
    }

    static func idMatches(_ id: String, _ prefix: String) -> Bool { id == prefix || id.hasPrefix(prefix + ".") }

    public static func decide(_ c: LocalCaller?, ownUID: UInt32, table: [Browser] = browsers) -> Decision {
        guard let c else { return .deny("caller_unknown") }
        if c.pid <= 1 { return .deny("caller_system") }
        if c.uid != ownUID { return .deny("caller_uid") }
        guard let path = c.path, !path.isEmpty else { return .deny("caller_image") }
        guard let code = c.code, code.valid else { return .deny("caller_unsigned") }
        let id = code.identifier ?? ""
        if code.applePlatform { return appleIdentifiers.contains(id) ? .allow : .deny("caller_not_browser") }
        guard let team = code.teamID, !team.isEmpty else { return .deny("caller_signer") }
        let sameTeam = table.filter { $0.teamID == team }
        if sameTeam.isEmpty { return .deny("caller_signer") }
        if id.isEmpty || !sameTeam.contains(where: { b in b.identifierPrefixes.contains { idMatches(id, $0) } }) { return .deny("caller_identifier") }
        if let args = c.args, hasRemoteDebugging(args) { return .deny("caller_browser_debug") }
        return .allow
    }
}
