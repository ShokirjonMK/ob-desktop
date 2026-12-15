// Menyu satri (egasi qarori): belgi (rangi = holat) va menyu: Holat, Versiya, Til, Ilova haqida, Kirishda ishga tushirish (1.1.10), Qayta ulash, Chiqish (paritet 1.0.7/1.0.8). Oyna, tasdiq,
// bildirishnoma YO'Q — holat saytda ko'rsatiladi (istisno: rozilik oynasi faqat panel `app_short`/`app_full` rejimida, ConsentWindow). Dock'da yo'q (LSUIElement = YES).
// Matnlar 5 tilda (uz/oz/ru/en/kp, OS tili bo'yicha; ObCore.StatusText), holat qatorida barqaror sabab kodi (docs/14: "Holat: ... (DK-NET-2)").
// Manbalar: https://developer.apple.com/documentation/appkit/nsstatusitem ; https://developer.apple.com/documentation/servicemanagement/smappservice
#if os(macOS)
import AppKit
import ObCore
import ServiceManagement

@MainActor
public final class StatusMenu: NSObject, NSMenuDelegate {
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    /// P-10: foydalanuvchi tanlovi (UserDefaults `lang`), bo'lmasa OS tili. Tanlov faqat shu foydalanuvchi uchun, serverga yuborilmaydi.
    var lang = LanguageChoice.resolve(saved: UserDefaults.standard.string(forKey: LanguageChoice.defaultsKey), preferred: Locale.preferredLanguages)
    let stateItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    let versionItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    let languageItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    let aboutItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    /// 1.1.10: "Kompyuter yoqilganda ishga tushirish" (belgi = tizimda yoqilgan) va macOS ruxsat kutayotgan bo'lsa Login Items'ga olib boruvchi qator
    let loginItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    let loginApproveItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    var loginFailedUntil = Date.distantPast
    /// audit2 M3: server 4xx dan keyingi kutish ("Keyingi urinish: 4:32"); blok bo'lmasa yashirin. Menyu ochilganda yangilanadi.
    let holdItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    /// 1.1.0: "Diagnostikani yuborish" (shifrlangan, serverga). Mahalliy fayl YO'Q. Server sxemasi/endpoint tayyor bo'lmaguncha YASHIRIN.
    let diagItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    /// 1.1.0: bosqich qatorlari (✓ 1/3 Qurilma tekshiruvi ...) va "keyingi qadam" matni: oyna emas, o'chirilgan menyu qatorlari
    let bootItems: [NSMenuItem] = (0..<3).map { _ in NSMenuItem(title: "", action: nil, keyEquivalent: "") }
    let nextItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    /// S6 (MAC-JAVOBLAR-2): "Sabab kodini nusxalash" — DK kodi, xato kodi, UTC vaqt, versiya (ObCore.ReasonCopy; identifikator/kalit YO'Q). Onlayn = yashirin.
    let reasonItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    let lastReason: () -> (dk: String, reason: String, atMs: Int64)?
    var reasonCopiedUntil = Date.distantPast
    /// 0-bosqich (2026-12-02): macOS < 27 yoki server `apple_os_too_old`: "macOS'ni yangilash" -> System Settings > Software Update (oyna yo'q, tizim sozlamasi ochiladi)
    let osUpdateItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    /// hb_ack.proto_warn: "Ilovani yangilang: ... sanadan keyin ishlamaydi" (bosilsa rasmiy yangilash sahifasi, bo'lsa)
    let protoWarnItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    let protoSunset: () -> Int64?
    /// PROTOCOL §2.5: kutilayotgan rozilik (app_short/app_full) — "Rozilik matnini ochish"
    let consentItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    let consentPending: () -> Bool
    let onConsentOpen: () -> Void
    let onLanguage: (String) -> Void
    let onCheckUpdate: () -> Void
    let linkItem = NSMenuItem(title: "", action: nil, keyEquivalent: "") // 1.1.6: rad etilgan obvote havolasi (DK-LINK-1/2)
    /// 1.1.7 (M4): obvote:// ulash so'rovi tasdig'i — FAQAT menyu bandlari (oyna/dialog/bildirishnoma yo'q): sarlavha (o'chirilgan), Tasdiqlash, Rad etish
    let linkReqItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    let linkApproveItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    let linkRejectItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    var diagFeedbackUntil = Date.distantPast
    let reconnectItem = NSMenuItem(title: "", action: nil, keyEquivalent: "r")
    let quitItem = NSMenuItem(title: "", action: nil, keyEquivalent: "q")
    var langItems: [NSMenuItem] = []
    let onReconnect: () -> Void
    let onQuit: () -> Void
    let holdRemainingMs: () -> Int64
    let retryRemainingMs: () -> Int64
    let voteBlock: () -> VoteBlockInfo?
    let linkReject: () -> String?
    let linkRequest: () -> LinkRequestView?
    let onLinkApprove: () -> Void
    let onLinkReject: () -> Void
    let onDiagnostics: () -> Void
    let bootProvider: () -> BootProgress
    let diagAvailable: () -> Bool
    let appVersion: String
    let siteHost: String?
    var last: (state: AppState, dk: String, reg: String?) = (.starting, ReasonCode.dk(.starting), nil)
    var latest: String?
    var updatePage: String?
    /// 1.1.10: faqat Store kanalida: avtomatik yangilash yordami (o'chirilgan qator) va App Store "Updates" sahifasini ochish (AppStoreChannel.updatesURL)
    let storeUpdateHelpItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    let storeUpdatesItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    /// 1.1.11: faqat Store'dan tashqari kanal: "Yangilanishni tekshirish" (Store'da yangilashni App Store qiladi)
    let updateCheckItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    /// E-UP-* (yuklangan paket tasdiqlanmadi): o'chirilgan qator, faqat kod + matn
    let updateErrorItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    var updateVersion: String?
    public private(set) var updateErrorCode: String?
    /// 1.1.10: App Store kanali: "yangilash" faqat Store sahifasiga (AppStoreChannel.updateURL), server bergan tashqi .pkg sahifasiga emas
    let storeChannel: Bool

    public init(appVersion: String, siteHost: String?, onReconnect: @escaping () -> Void, onQuit: @escaping () -> Void,
                holdRemainingMs: @escaping () -> Int64 = { 0 }, onDiagnostics: @escaping () -> Void = {},
                bootProvider: @escaping () -> BootProgress = { BootProgress() }, diagAvailable: @escaping () -> Bool = { false },
                voteBlock: @escaping () -> VoteBlockInfo? = { nil }, retryRemainingMs: @escaping () -> Int64 = { 0 },
                linkReject: @escaping () -> String? = { nil }, linkRequest: @escaping () -> LinkRequestView? = { nil },
                onLinkApprove: @escaping () -> Void = {}, onLinkReject: @escaping () -> Void = {}, protoSunset: @escaping () -> Int64? = { nil },
                consentPending: @escaping () -> Bool = { false }, onConsentOpen: @escaping () -> Void = {}, onLanguage: @escaping (String) -> Void = { _ in },
                lastReason: @escaping () -> (dk: String, reason: String, atMs: Int64)? = { nil }, storeChannel: Bool = false,
                onCheckUpdate: @escaping () -> Void = {}) {
        self.onCheckUpdate = onCheckUpdate
        self.storeChannel = storeChannel
        self.lastReason = lastReason
        self.protoSunset = protoSunset
        self.consentPending = consentPending
        self.onConsentOpen = onConsentOpen
        self.onLanguage = onLanguage
        self.voteBlock = voteBlock
        self.linkReject = linkReject
        self.linkRequest = linkRequest
        self.onLinkApprove = onLinkApprove
        self.onLinkReject = onLinkReject
        self.retryRemainingMs = retryRemainingMs
        self.holdRemainingMs = holdRemainingMs
        self.bootProvider = bootProvider
        self.diagAvailable = diagAvailable
        self.onDiagnostics = onDiagnostics
        self.appVersion = appVersion
        self.siteHost = siteHost
        self.onReconnect = onReconnect
        self.onQuit = onQuit
        super.init()
        let menu = NSMenu()
        stateItem.isEnabled = false
        menu.addItem(stateItem)
        holdItem.isEnabled = false
        holdItem.isHidden = true
        menu.addItem(holdItem)
        for b in bootItems { b.isEnabled = false; b.isHidden = true; menu.addItem(b) }
        nextItem.isEnabled = false
        nextItem.isHidden = true
        menu.addItem(nextItem)
        reasonItem.target = self
        reasonItem.action = #selector(copyReason)
        reasonItem.isHidden = true
        menu.addItem(reasonItem)
        osUpdateItem.target = self
        osUpdateItem.action = #selector(openSoftwareUpdate)
        osUpdateItem.isHidden = true
        menu.addItem(osUpdateItem)
        protoWarnItem.target = self
        protoWarnItem.isHidden = true
        menu.addItem(protoWarnItem)
        consentItem.target = self
        consentItem.action = #selector(openConsent)
        consentItem.isHidden = true
        menu.addItem(consentItem)
        linkItem.isEnabled = false
        linkItem.isHidden = true
        menu.addItem(linkItem)
        linkReqItem.isEnabled = false
        linkReqItem.isHidden = true
        menu.addItem(linkReqItem)
        linkApproveItem.target = self
        linkApproveItem.action = #selector(approveLinkRequest)
        linkApproveItem.isHidden = true
        menu.addItem(linkApproveItem)
        linkRejectItem.target = self
        linkRejectItem.action = #selector(rejectLinkRequest)
        linkRejectItem.isHidden = true
        menu.addItem(linkRejectItem)
        // P-09: "Versiya: 1.0.6 - oxirgi versiya | yangi versiya bor: X | yangilash majburiy (X)"; yangi/majburiy bo'lsa bosilsa rasmiy sahifa ochiladi
        versionItem.target = self
        menu.addItem(versionItem)
        storeUpdateHelpItem.isEnabled = false
        storeUpdateHelpItem.isHidden = !storeChannel
        menu.addItem(storeUpdateHelpItem)
        storeUpdatesItem.target = self
        storeUpdatesItem.action = #selector(openStoreUpdates)
        storeUpdatesItem.isHidden = !storeChannel
        menu.addItem(storeUpdatesItem)
        updateCheckItem.target = self
        updateCheckItem.action = #selector(checkForUpdate)
        updateCheckItem.isHidden = storeChannel
        menu.addItem(updateCheckItem)
        updateErrorItem.isEnabled = false
        updateErrorItem.isHidden = true
        menu.addItem(updateErrorItem)
        menu.addItem(.separator())
        // P-10: Til submenyusi (5 til, belgi) va "Ilova haqida" (o'chirilgan qatorlar)
        let langMenu = NSMenu()
        for code in StatusText.languages {
            let it = NSMenuItem(title: LanguageChoice.names[code] ?? code, action: #selector(pickLanguage(_:)), keyEquivalent: "")
            it.target = self
            it.representedObject = code
            langMenu.addItem(it)
            langItems.append(it)
        }
        languageItem.submenu = langMenu
        menu.addItem(languageItem)
        aboutItem.submenu = NSMenu()
        menu.addItem(aboutItem)
        loginItem.target = self
        loginItem.action = #selector(toggleLoginItem)
        menu.addItem(loginItem)
        loginApproveItem.target = self
        loginApproveItem.action = #selector(openLoginItems)
        loginApproveItem.isHidden = true
        menu.addItem(loginApproveItem)
        menu.addItem(.separator())
        diagItem.target = self
        diagItem.action = #selector(sendDiagnostics)
        diagItem.isHidden = true
        menu.addItem(diagItem)
        reconnectItem.target = self
        reconnectItem.action = #selector(reconnect)
        menu.addItem(reconnectItem)
        quitItem.target = self
        quitItem.action = #selector(quit)
        menu.addItem(quitItem)
        menu.delegate = self
        item.menu = menu
        item.autosaveName = "uz.openbudget.obovoz.statusitem" // P-12: foydalanuvchi sudragan joyi saqlanadi
        retitle()
        update(.starting, dk: ReasonCode.dk(.starting), reg: nil)
    }

    public func setReconnectAvailable(_ available: Bool) {
        reconnectItem.action = available ? #selector(reconnect) : nil
        reconnectItem.isEnabled = available
    }

    @objc func reconnect() { onReconnect() }
    @objc func toggleLoginItem() {
        loginFailedUntil = LoginItem.toggle() ? .distantPast : Date().addingTimeInterval(8)
        render()
    }
    @objc func openLoginItems() { SMAppService.openSystemSettingsLoginItems() }
    @objc func openConsent() { onConsentOpen() }
    @objc func copyReason() {
        guard let r = lastReason() else { return }
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(ReasonCopy.text(dk: r.dk, reason: r.reason, atMs: r.atMs, version: appVersion, build: build), forType: .string)
        reasonCopiedUntil = Date().addingTimeInterval(5)
    }
    public var language: String { lang }
    @objc func approveLinkRequest() { onLinkApprove() }
    @objc func rejectLinkRequest() { onLinkReject() }
    @objc func sendDiagnostics() { onDiagnostics() }

    public func menuWillOpen(_ menu: NSMenu) { render() }

    /// Natija xabari (oyna emas): "Diagnostika yuborildi" va h.k. `seconds` davomida menyu bandi sarlavhasida turadi.
    public func diagFeedback(_ key: String, seconds: TimeInterval = 8) {
        diagItem.title = StatusText.text(key, lang: lang)
        diagFeedbackUntil = Date().addingTimeInterval(seconds)
    }

    /// Menyu qatorlarini ObCore.MenuModel (sof, testlangan) bo'yicha qayta chizadi. Menyu ochilganda va holat o'zgarganda chaqiriladi.
    func render() {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        let m = MenuModel.build(state: last.state, dk: last.dk, reg: last.reg, lang: lang, boot: bootProvider(), holdRemainingMs: holdRemainingMs(), nowMs: nowMs,
                                voteBlock: voteBlock(), retryRemainingMs: retryRemainingMs(), linkReject: linkReject(), protoSunsetMs: protoSunset(),
                                storeChannel: storeChannel)
        stateItem.title = m.statusLine
        if let t = m.holdLine { holdItem.title = t; holdItem.isHidden = false } else { holdItem.isHidden = true }
        for (i, it) in bootItems.enumerated() {
            if i < m.bootLines.count { it.title = m.bootLines[i]; it.isHidden = false } else { it.isHidden = true }
        }
        if let n = m.nextStep { nextItem.title = "→ " + n; nextItem.isHidden = false } else { nextItem.isHidden = true }
        reasonItem.title = StatusText.text(Date() < reasonCopiedUntil ? "reason_copied" : "reason_copy", lang: lang)
        reasonItem.isHidden = lastReason() == nil
        osUpdateItem.title = StatusText.text("os_update", lang: lang)
        osUpdateItem.isHidden = !m.osUpdate
        if let p = m.protoWarnLine {
            protoWarnItem.title = "⚠ " + p
            protoWarnItem.action = updatePage != nil ? #selector(openUpdatePage) : nil
            protoWarnItem.isEnabled = updatePage != nil
            protoWarnItem.isHidden = false
        } else { protoWarnItem.isHidden = true }
        consentItem.title = "⚠ " + StatusText.text("consent_open", lang: lang)
        consentItem.isHidden = !consentPending()
        // 1.1.6: havola rad etilsa jim qolmaymiz: menyuda "<matn> (DK-LINK-x)" (oyna/bildirishnoma yo'q, egasi qarori) + belgi izohi
        if let l = m.linkLine { linkItem.title = "⚠ " + l; linkItem.isHidden = false } else { linkItem.isHidden = true }
        item.button?.toolTip = m.linkLine ?? "Open Budget"
        // 1.1.7 (M4): kutayotgan ulash so'rovi: menyu bandlari + menyu satri belgisida "!" (oyna yo'q); muddati o'tsa yoki hal bo'lsa yo'qoladi
        // 1.1.8 (W5 2-bosqich): "checking" = "tekshirilmoqda" (tugmalarsiz); "ask" = Tasdiqlash/Rad etish, server hisob oxirini bergan bo'lsa
        // "Bu kompyuterni hisob …1234 ga ulaysizmi?". Hisob oxiri faqat shu yerda (menyu bandi) va so'rov yopilganda matn bo'shatiladi.
        let view = linkRequest()
        let pending = view != nil
        let lr = LinkRequestText.lines(lang: lang)
        let asking = view?.phase == .ask
        linkReqItem.title = view.map { "⚠ " + LinkRequestText.header(lang: lang, view: $0) } ?? ""
        linkApproveItem.title = asking ? "✓ " + lr.approve : ""; linkRejectItem.title = asking ? "✕ " + lr.reject : ""
        linkReqItem.isHidden = !pending; linkApproveItem.isHidden = !asking; linkRejectItem.isHidden = !asking
        item.button?.title = pending ? "!" : ""
        item.button?.imagePosition = pending ? .imageLeft : .imageOnly
        if let view { item.button?.toolTip = LinkRequestText.header(lang: lang, view: view) }
        let li = LoginItemPolicy.menu(choice: LoginItem.choice, status: LoginItem.status)
        loginItem.state = li.mark == .on ? .on : (li.mark == .mixed ? .mixed : .off)
        loginItem.title = StatusText.text(Date() < loginFailedUntil ? "login_item_failed" : "login_item", lang: lang)
        loginApproveItem.title = "⚠ " + StatusText.text("login_item_approve", lang: lang)
        loginApproveItem.isHidden = !li.needsApproval
        diagItem.isHidden = !diagAvailable()
        if Date() >= diagFeedbackUntil { diagItem.title = StatusText.text("diag_send", lang: lang) }
        item.button?.setAccessibilityLabel("Open Budget: " + m.statusLine)
    }
    @objc func quit() { onQuit() }

    @objc func pickLanguage(_ sender: NSMenuItem) {
        guard let code = LanguageChoice.sanitize(sender.representedObject as? String) else { return }
        UserDefaults.standard.set(code, forKey: LanguageChoice.defaultsKey)
        lang = code
        onLanguage(code)
        retitle()
        update(last.state, dk: last.dk, reg: last.reg, latest: latest, updatePage: updatePage)
    }

    /// Faqat Apple'ning qat'iy tizim sozlamasi URL'i (tashqi ma'lumotdan yasalmaydi).
    static let softwareUpdateURL = URL(string: "x-apple.systempreferences:com.apple.Software-Update-Settings.extension")!

    @objc func openSoftwareUpdate() { NSWorkspace.shared.open(Self.softwareUpdateURL) }

    /// Faqat Store kanali va faqat qat'iy Apple URL'i (tashqi ma'lumotdan yasalmaydi)
    /// Fon tekshiruv natijasi (bosh oqim): yangi versiya bor (nil = yo'q) va oxirgi E-UP-* xatosi (nil = yo'q). Faqat menyu qatorlari; o'rnatish foydalanuvchi tasdig'i bilan.
    public func setUpdate(version: String?, errorCode: String?) {
        updateVersion = version.flatMap { VersionText.sanitizeLatest($0) }
        updateErrorCode = errorCode.flatMap { $0.hasPrefix("E-UP-") && $0.count <= 8 ? $0 : nil }
        retitleUpdate()
    }

    func retitleUpdate() {
        guard !storeChannel else { return }
        updateCheckItem.title = updateVersion.map { StatusText.text("update_available_item", lang: lang).replacingOccurrences(of: "{0}", with: $0) } ?? StatusText.text("update_check", lang: lang)
        updateErrorItem.isHidden = updateErrorCode == nil
        if let c = updateErrorCode { updateErrorItem.title = StatusText.text("update_rejected", lang: lang).replacingOccurrences(of: "{0}", with: c) }
    }

    @objc func checkForUpdate() {
        guard !storeChannel else { return }
        onCheckUpdate()
    }

    @objc func openStoreUpdates() {
        guard storeChannel, let url = URL(string: AppStoreChannel.updatesURL) else { return }
        NSWorkspace.shared.open(url)
    }

    @objc func openUpdatePage() {
        // App Store kanali: faqat qat'iy Store havolasi. Boshqa kanal: faqat https/http va ilova bergan rasmiy sahifa (ObCore.UpdatePage host
        // tekshiruvi); boshqa ilovaga (brauzerdan boshqa) uzatilmaydi
        if storeChannel {
            if let url = URL(string: AppStoreChannel.updateURL) { NSWorkspace.shared.open(url) }
            return
        }
        guard let u = updatePage, let url = URL(string: u), url.scheme == "https" || url.scheme == "http" else { return }
        NSWorkspace.shared.open(url)
    }

    /// Til o'zgarganda barcha qo'zg'almas matnlar.
    func retitle() {
        languageItem.title = StatusText.text("language", lang: lang)
        aboutItem.title = StatusText.text("about", lang: lang)
        loginItem.title = StatusText.text("login_item", lang: lang)
        reconnectItem.title = StatusText.text("reconnect", lang: lang)
        diagItem.title = StatusText.text("diag_send", lang: lang)
        quitItem.title = StatusText.text("quit", lang: lang)
        retitleUpdate()
        if let h = AppStoreChannel.updateHelp(store: storeChannel, lang: lang) { storeUpdateHelpItem.title = h.help; storeUpdatesItem.title = h.open }
        for it in langItems { it.state = (it.representedObject as? String) == lang ? .on : .off }
        if let m = aboutItem.submenu {
            m.removeAllItems()
            for line in AboutText.lines(lang: lang, version: appVersion, siteHost: siteHost) {
                let it = NSMenuItem(title: line, action: nil, keyEquivalent: "")
                it.isEnabled = false
                m.addItem(it)
            }
        }
    }

    /// Qisqa holat so'zi + sabab kodi (onlayn holatda kodsiz) + reg_number (ma'lum bo'lsa) + versiya qatori. Boshqa matn yo'q.
    public func update(_ s: AppState, dk: String, reg: String?, latest: String? = nil, updatePage: String? = nil) {
        #if OB_DEV
        if CommandLine.arguments.contains("--connection-check") {
            let state = ReasonCode.localState(s)
            var reason = "-"
            if case .unsupported(let value) = s { reason = ReasonCopy.sanitize(value) }
            let registered = reg != nil
            let line = "OB_CONNECTION \(state) \(ReasonCopy.sanitize(dk)) \(registered) \(reason)\n"
            FileHandle.standardOutput.write(Data(line.utf8))
        }
        #endif
        last = (s, dk, reg)
        self.latest = latest
        self.updatePage = AppStoreChannel.updatePage(store: storeChannel, serverPage: updatePage)
        render()
        var required = false
        if case .outdated = s { required = true }
        versionItem.title = VersionText.line(lang: lang, current: appVersion, latest: latest, updateRequired: required)
        let newer = required || (latest.flatMap { try? Version.compare($0, appVersion) }.map { $0 > 0 } ?? false)
        let canOpen = newer && self.updatePage != nil
        versionItem.action = canOpen ? #selector(openUpdatePage) : nil
        versionItem.isEnabled = canOpen
        item.button?.image = Self.dot(s.color)
    }

    static func dot(_ c: StatusColor) -> NSImage {
        let color: NSColor
        switch c {
        case .green: color = .systemGreen
        case .yellow: color = .systemYellow
        case .red: color = .systemRed
        case .gray: color = .systemGray
        }
        let img = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { r in
            // tashqi halqa (shablon emas: rang = holat)
            NSColor.labelColor.withAlphaComponent(0.55).setStroke()
            let ring = NSBezierPath(ovalIn: r.insetBy(dx: 2.5, dy: 2.5))
            ring.lineWidth = 1.2
            ring.stroke()
            color.setFill()
            NSBezierPath(ovalIn: r.insetBy(dx: 5, dy: 5)).fill()
            return true
        }
        img.isTemplate = false
        return img
    }
}

public enum LoginItem {
    /// Kirishda ishga tushish (alohida LaunchAgent YO'Q: App Attest faqat to'liq ilova jarayonida, 09 §3 M8).
    /// 1.1.10: FAQAT foydalanuvchi roziligi bilan (menyu bandi, ObCore.LoginItemPolicy). Ishga tushishda rozilik yo'q bo'lsa o'chiriladi.
    public static var status: LoginItemPolicy.Status {
        switch SMAppService.mainApp.status {
        case .enabled: return .enabled
        case .requiresApproval: return .requiresApproval
        case .notFound: return .notFound
        default: return .notRegistered
        }
    }

    public static var choice: Bool? { UserDefaults.standard.object(forKey: LoginItemPolicy.defaultsKey) as? Bool }

    public static func applyOnLaunch() {
        if LoginItemPolicy.onLaunch(choice: choice, status: status) == .unregister { disable() }
    }

    /// Menyudan: yoqish/o'chirish (ObCore.LoginItemPolicy). Xato jim yutilmaydi: qaytariladi (menyuda `login_item_failed`) va dev jurnaliga.
    /// Yoqilgach macOS ruxsat so'rasa Login Items sozlamasi ochiladi (oyna emas, tizim sozlamasi).
    @discardableResult
    public static func toggle() -> Bool {
        let t = LoginItemPolicy.toggle(choice: choice, status: status)
        var failed = false
        do {
            switch t.action {
            case .register: try SMAppService.mainApp.register()
            case .unregister: try SMAppService.mainApp.unregister()
            case .none: break
            }
        } catch {
            failed = true
            Log.write("login_item \(t.action) xato: \((error as NSError).domain) \((error as NSError).code)")
        }
        if let c = LoginItemPolicy.savedChoice(after: t.action, failed: failed) { UserDefaults.standard.set(c, forKey: LoginItemPolicy.defaultsKey) }
        if t.action == .register, !failed, status == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
        return !failed
    }

    /// Ishga tushishda yoki `--uninstall` da. Xato faqat jurnalga (keyingi ishga tushishda `onLaunch` qayta urinadi).
    public static func disable() {
        do { try SMAppService.mainApp.unregister() } catch { Log.write("login_item unregister xato: \((error as NSError).code)") }
    }
}

#endif
