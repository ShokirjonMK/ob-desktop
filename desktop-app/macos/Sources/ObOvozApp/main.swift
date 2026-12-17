// ObOvoz.app kirish nuqtasi: menyu satri ilovasi (LSUIElement), login item (rozilik bilan), URL sxemasi obvote://, dvigatel.
// Oyna, rozilik, ovoz tasdig'i, bildirishnoma YO'Q (egasi qarori). Bitta nusxa (LSMultipleInstancesProhibited + tekshiruv).
#if os(macOS)
import AppKit
import CoreServices // kInternetEventClass, kAEGetURL, keyDirectObject (Apple Events)
import ObCore
import ObMac
import UniformTypeIdentifiers

#if OB_DEV
let obDevBuild = true
#else
let obDevBuild = false
#endif
#if OB_MAS
let obMasBuild = true // 1.1.10: Mac App Store yig'masi (sandbox, Store yangilaydi, Apple qayta imzolaydi); protokol Release bilan bir xil
#else
let obMasBuild = false
#endif
#if DEBUG
let obDebugBuild = true // faqat Debug (Apple Development imzosi): code_sig talabi Developer ID'siz
#else
let obDebugBuild = false
#endif

/// Bir marta true qaytaradigan bayroq (mahalliy tinglovchi qayta ishga tushganda dvigatelni ikkinchi marta `start` qilmaslik uchun).
final class OnceFlag: @unchecked Sendable {
    let lock = NSLock()
    var done = false
    func first() -> Bool { lock.withLock { if done { return false }; done = true; return true } }
}

/// onStatus yopilishi Engine yaratilishidan oldin tuziladi: LinkBox keyin ulanadi (P-09).
final class LinkBoxRef: @unchecked Sendable { var box: LinkBox? }

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    var engine: Engine?
    var menu: StatusMenu?
    var consentWindow: ConsentWindow?
    #if !OB_MAS
    var local: LocalListener?
    #endif
    var events: SystemEvents?
    var pendingURLs: [String] = []
    /// 1.1.0: himoya (release: enforced; OB_DEV/Debug: o'chirilgan), xotiradagi MAC-zanjirli jurnal (diskka yozilmaydi), bosqichlar, App Nap
    let guardian = SecurityGuard(enforced: !obDevBuild)
    let secureLog = SecureLog()
    let bootTracker = BootTracker()
    let power = PowerActivity()
    var tamperProbe: TamperProbe?
    var keychainRetries = 0
    private var startup: StartupRecovery = .checking {
        didSet {
            menu?.setReconnectAvailable(startup.canReconnect)
            if !startup.acceptsLink { pendingURLs.removeAll() }
        }
    }

    private func reconnect() {
        switch startup {
        case .running:
            Task { await engine?.reconnect() }
        case .retry:
            guard let menu else { return }
            keychainRetries = 0
            startChecks(bcOpt: BuildConfig.load(dev: obDevBuild), menu: menu)
        case .checking, .blocked: break
        }
    }


    func applicationWillFinishLaunching(_ notification: Notification) {
        // obvote:// erta keladi (ilova URL orqali ishga tushganda): kAEGetURL (LOCAL-PORT §8.3 / APPLE.md). Bu handler NSApplication'ning
        // standart kAEGetURL ishlovchisini almashtiradi: URL faqat shu yerga keladi (application(_:open:) chaqirilmaydi).
        NSAppleEventManager.shared().setEventHandler(self, andSelector: #selector(handleGetURL(_:withReply:)),
                                                     forEventClass: AEEventClass(kInternetEventClass), andEventID: AEEventID(kAEGetURL))
    }

    /// P-14 (paritet 1.0.11/1.0.13): bitta nusxa, "eng yangi ishga tushgan g'olib" (ObCore.InstancePolicy). Yangilangan nusxa eskisini o'zi
    /// to'xtatadi (Launch Services ikkinchi nusxani ochmaydi, lekin pkg postinstall `pkill` + `open` yoki qo'lda `open -n` bo'lishi mumkin);
    /// o'zimdan keyin ishga tushgan nusxa bo'lsa o'zim chiqaman. Teng vaqtda PID tartibi.
    /// Qaytaradi: true = o'zim chiqaman.
    static func resolveInstances() -> Bool {
        let me = NSRunningApplication.current
        guard let id = Bundle.main.bundleIdentifier else { return false }
        func ms(_ a: NSRunningApplication) -> Int64 { Int64((a.launchDate ?? .distantPast).timeIntervalSince1970 * 1000) }
        let mine = InstancePolicy.Inst(pid: me.processIdentifier, startMs: ms(me))
        let others = NSRunningApplication.runningApplications(withBundleIdentifier: id).filter { $0.processIdentifier != me.processIdentifier && !$0.isTerminated }
        let d = InstancePolicy.decide(me: mine, others: others.map { InstancePolicy.Inst(pid: $0.processIdentifier, startMs: ms($0)) })
        if d.exitSelf { return true }
        for o in others where d.terminate.contains(o.processIdentifier) {
            o.terminate()
            // 5 s ichida chiqmasa majburan (eski kod qotib qolgan bo'lishi mumkin)
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) { if !o.isTerminated { o.forceTerminate() } }
        }
        return false
    }

    /// P-14 ExitIfStale: diskdagi paket versiyasi (pkg yangilashdan keyin) ishlayotgan nusxanikidan farq qilsa 60 s oralig'ida tekshirib o'zi chiqadi
    /// va yangi nusxani ishga tushiradi (login item KeepAlive'siz). Disk o'qilmasa chiqilmaydi.
    var staleTimer: Timer?
    func startStaleWatch(version: String) {
        let plist = Bundle.main.bundleURL.appendingPathComponent("Contents/Info.plist")
        let t = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            let onDisk = (NSDictionary(contentsOf: plist)?["CFBundleShortVersionString"]) as? String
            guard StalePolicy.isStale(running: version, onDisk: onDisk) else { return }
            let path = Bundle.main.bundlePath
            // 3 s dan keyin (biz chiqqach) yangi nusxa; yo'l qat'iy (o'z bundle yo'li), qobiq argumentlari alohida
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/bin/sh")
            p.arguments = ["-c", "sleep 3; /usr/bin/open -g -a \"$1\"", "sh", path]
            try? p.run()
            MainActor.assumeIsolated { self?.quit() }
        }
        t.tolerance = 10
        staleTimer = t
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        // anti-debug: kuzatilayotgan bo'lsa PT_DENY_ATTACH chaqirilmaydi (yadro jarayonni o'ldirardi): signal + degrade (ObCore.AntiDebugPolicy)
        let plan = AntiDebugPolicy.startupPlan(traced: TamperProbe.isTraced(), enforced: !obDevBuild)
        if plan.denyAttach { TamperProbe.denyDebuggerAttach() }
        if plan.signal { guardian.noteStartupDebugger() }
        if Self.resolveInstances() { NSApp.terminate(nil); return }

        if obDevBuild { Log.enabled = true }
        let bcOpt = BuildConfig.load(dev: obDevBuild)
        let m = StatusMenu(appVersion: bcOpt?.engine.app.version ?? (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""),
                           siteHost: bcOpt.flatMap { URL(string: $0.engine.bootstrap.url)?.host },
                           onReconnect: { [weak self] in self?.reconnect() },
                           onQuit: { [weak self] in self?.quit() },
                           holdRemainingMs: { [weak self] in self?.engine?.linkBox.holdRemainingMs() ?? 0 },
                           onDiagnostics: { [weak self] in self?.sendDiagnostics() },
                           bootProvider: { [bt = bootTracker] in bt.snapshot(nowMs: Int64(Date().timeIntervalSince1970 * 1000)) },
                           diagAvailable: { [weak self] in self?.engine?.linkBox.diagAvailable ?? false },
                           voteBlock: { [weak self] in self?.engine?.linkBox.voteBlock },
                           retryRemainingMs: { [weak self] in self?.engine?.linkBox.retryRemainingMs() ?? 0 },
                           linkReject: { [weak self] in self?.engine?.linkBox.linkReject() },
                           linkRequest: { [weak self] in self?.engine?.linkBox.linkRequestView() },
                           onLinkApprove: { [weak self] in Task { await self?.engine?.approveLink() } },
                           onLinkReject: { [weak self] in Task { await self?.engine?.rejectLink() } },
                           protoSunset: { [weak self] in self?.engine?.linkBox.protoSunset },
                           consentPending: { [weak self] in self?.engine?.linkBox.consentRequest != nil },
                           onConsentOpen: { [weak self] in self?.showConsent(force: true) },
                           onLanguage: { [weak self] l in self?.engine?.linkBox.uiLang = l },
                           lastReason: { [weak self] in self?.engine?.linkBox.lastReason }, storeChannel: obMasBuild,
                           onCheckUpdate: { [weak self] in self?.checkForUpdate() })
        menu = m
        LoginItem.applyOnLaunch() // 1.1.10: faqat rozilik bilan (menyu bandi); rozilik yo'q = o'chiriladi
        if let bc = bcOpt {
            startUpdateWatch()
            if !obMasBuild { startStaleWatch(version: bc.engine.app.version) }
        }
        startChecks(bcOpt: bcOpt, menu: m)
    }

    private func startChecks(bcOpt: BuildConfig?, menu m: StatusMenu) {
        guard engine == nil else { return }
        startup = .checking
        bootTracker.start(.check, nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        m.update(.starting, dk: ReasonCode.dk(.starting), reg: nil)
        // App Store yig'masi darvozasi (ObCore.AppStoreChannel): bundle ID noto'g'ri bo'lsa (yoki identityContractConfirmed qaytarib false qilinsa)
        // dvigatel, Secure Enclave kaliti, App Attest, inventar va ro'yxat YO'Q. APPLE.md §4.7 kontrakti tasdiqlangan (true): darvoza ochiq.
        if obMasBuild, let r = AppStoreChannel.gate(bundleID: Bundle.main.bundleIdentifier) {
            startup = .blocked
            let st = AppState.unsupported(r)
            m.update(st, dk: ReasonCode.dk(st), reg: nil)
            return
        }
        guard let bc = bcOpt else { startup = .blocked; m.update(.unsupported("bootstrap"), dk: "DK-CFG-1", reg: nil); return }
        // macOS < Preflight.minimumVotingOSMajor (15) yoki App Attest yo'q: Secure Enclave kaliti yaratilmaydi, ro'yxat so'rovi YUBORILMAYDI (APPLE.md §4.1 band 1).
        // 1.1.9: isSupported vaqtincha false bo'lsa qisqa qayta urinish (Preflight.gateWithRetry), keyin ham false = unsupported.
        let osMajor = ProcessInfo.processInfo.operatingSystemVersion.majorVersion
        Task { @MainActor [weak self] in
            let reason = await Preflight.gateWithRetry(osMajor: osMajor, attestSupported: { AppAttestService().isSupported },
                                                       sleep: { try? await Task.sleep(nanoseconds: UInt64($0) * 1_000_000) })
            guard let self, self.startup == .checking else { return }
            if let reason {
                self.startup = .failure(reason)
                let state = AppState.unsupported(reason)
                let dk = ReasonCode.dk(state)
                self.bootTracker.fail(.check, dk: dk)
                m.update(state, dk: dk, reg: nil)
                return
            }
            self.bootEngine(bc: bc, menu: m)
        }
    }

    /// Dvigatelni ishga tushiradi. Keychain vaqtincha yopiq bo'lsa (yangilashdan/qayta yuklashdan keyin) 15 s da qayta uriniladi (8 marta):
    /// YANGI Secure Enclave kaliti yaratilmaydi (eski DSK va ro'yxat saqlanadi).
    func bootEngine(bc: BuildConfig, menu m: StatusMenu) {
        guard startup == .checking, engine == nil else { return }
        let store = KeychainStore()
        let signer: DeviceSigner
        bootTracker.start(.check, nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        do {
            let (s, created) = try SecureEnclaveSigner.loadOrCreate(store: store)
            signer = s
            if created, var st = store.load(), st.deviceId != nil || st.keyId != nil {
                // yangi DSK: eski ro'yxat (serverda eski DSK) yaroqsiz — darhol qayta ro'yxat (o'sha device_id), 4401 x3 kutilmaydi
                st.deviceId = nil; st.keyId = nil; st.regNumber = nil
                store.save(st)
            }
        } catch {
            let retryable: Bool
            switch error {
            case AttestError.other("keychain_unavailable"), AttestError.other("keychain_write"): retryable = true
            default: retryable = false
            }
            if retryable, keychainRetries < 8 {
                keychainRetries += 1
                DispatchQueue.main.asyncAfter(deadline: .now() + 15) { [weak self] in self?.bootEngine(bc: bc, menu: m) }
                m.update(.starting, dk: ReasonCode.dk(.starting), reg: nil)
                return
            }
            startup = retryable ? .retry : .blocked
            let u = AppState.unsupported(retryable ? "keychain_unavailable" : "secure_enclave")
            bootTracker.fail(.check, dk: ReasonCode.dk(u))
            m.update(u, dk: ReasonCode.dk(u), reg: nil)
            return
        }
        let policy = BuildPolicy(allowHTTP: bc.dev)
        let boxRef = LinkBoxRef()
        let tp = TamperProbe(teamID: bc.teamID, developerIDOnly: !obDebugBuild, appStore: obMasBuild)
        tamperProbe = tp
        DispatchQueue.global(qos: .utility).async { tp.warmUp() } // binar xeshi + imzo tekshiruvi oldindan (tez birinchi hb)
        let probe = MacPlatform(tamperProbe: tp, readsHardwareIds: !obMasBuild)
        let pw = power
        var ec = bc.engine
        ec.storeChannel = obMasBuild // APPLE.md §4.7
        let e = Engine(config: ec, http: MacHTTP(policy: policy), ws: MacWSConnector(policy: policy), attester: AppAttestService(),
                       deviceCheck: obMasBuild ? DeviceCheckService() : nil, probe: probe, store: store, signer: signer, log: { Log.write($0) },
                       onStatus: { [weak self] s, dk in
                           pw.update(s)
                           let reg = store.load()?.regNumber
                           // P-09: versiya qatori uchun imzolangan release_doc.latest va rasmiy sahifa (LinkBox'dan)
                           let lb = boxRef.box
                           Task { @MainActor [weak self] in
                               m.update(s, dk: dk, reg: reg, latest: lb?.latest, updatePage: lb?.updatePage)
                               self?.showConsent(force: false)
                           }
                       }, boot: bootTracker, guardian: guardian, secureLog: secureLog)
        engine = e
        startup = .running
        boxRef.box = e.linkBox
        e.linkBox.uiLang = m.language
        let ev = SystemEvents(engine: e)
        ev.start()
        events = ev
        #if OB_MAS
        Task { await e.start() }
        #else
        let l = LocalListener(engine: e, appVersion: bc.engine.app.version)
        local = l
        let started = OnceFlag()
        l.start { port in
            Task {
                await e.setLocalPort(port)
                if started.first() { await e.start() }
                else if port != nil { await e.reconnect(manual: false) } // M10: tinglovchi qayta ishga tushdi, port o'zgardi: hello'dagi local_port yangilanadi
            }
        }
        #endif
        let urls = pendingURLs
        pendingURLs = []
        for u in urls { Task { await e.handleURL(u) } }
    }

    /// macOS 10.13+: URL sxemasi (kAEGetURL ishlovchisi o'rnatilmagan holat uchun zaxira)
    func application(_ application: NSApplication, open urls: [URL]) {
        for u in urls { route(u.absoluteString) }
    }

    @objc func handleGetURL(_ event: NSAppleEventDescriptor, withReply reply: NSAppleEventDescriptor) {
        if let s = event.paramDescriptor(forKeyword: AEKeyword(keyDirectObject))?.stringValue { route(s) }
    }

    func route(_ s: String) {
        // oyna ochilmaydi, fokus olinmaydi (LSUIElement), brauzerga hech narsa qaytmaydi; uzunlik/format ObCore.URLScheme da (<= 256)
        guard startup.acceptsLink, s.utf8.count <= 256 else { return }
        if let e = engine { Task { await e.handleURL(s) } } else if pendingURLs.count < 1 { pendingURLs = [s] } else { pendingURLs[0] = s }
    }

    /// "Diagnostikani yuborish": shifrlangan, serverga (Engine.sendDiagnostics). Mahalliy fayl YO'Q (egasi: "hech kim ololmasin"; qaror asosi README/hisobotda).
    /// Natija oyna emas, menyu bandi sarlavhasida. Server sxemasi kelmaguncha band yashirin (linkBox.diagAvailable = false).
    func sendDiagnostics() {
        guard let e = engine else { return }
        menu?.diagFeedback("diag_sending", seconds: 30)
        Task {
            let r = await e.sendDiagnostics()
            await MainActor.run {
                switch r {
                case .sent: self.menu?.diagFeedback("diag_sent")
                case .rateLimited: self.menu?.diagFeedback("diag_wait")
                default: self.menu?.diagFeedback("diag_failed")
                }
            }
        }
    }

    /// PROTOCOL §2.5: `app_short`/`app_full` so'rovi paydo bo'lsa oyna (bir marta; menyudan qayta ochiladi), yo'qolsa yopiladi.
    func showConsent(force: Bool) {
        guard let e = engine else { return }
        guard let info = e.linkBox.consentRequest else { consentWindow?.requestGone(); return }
        if consentWindow == nil { consentWindow = ConsentWindow(answer: { [weak e] a in e?.linkBox.answerConsent(a) }) }
        consentWindow?.show(info, lang: menu?.language ?? "uz", force: force)
    }

    // MARK: 1.1.11 yangilanishni tekshirish (Store'dan tashqari kanal). Privileged helper YO'Q: o'rnatishni macOS Installer bajaradi.
    var updating = false
    var updateTimer: Timer?
    /// Fon rejimida tekshirish: ishga tushgandan 60 s keyin va har 1 soatda. FAQAT menyu qatori ("Yangi versiya bor — Yangilash"); yuklash
    /// va o'rnatish faqat foydalanuvchi bosganda. Xato = jim (tarmoq); E-UP-* faqat yuklangan paket rad etilganda ko'rsatiladi.
    func startUpdateWatch() {
        guard !obMasBuild else { return }
        func tick() {
            guard let e = engine, !updating else { return }
            Task { @MainActor in
                // 1.1.12: bootstrap `update` yoqilgan bo'lsa v2 (dk-release-2 + rollout), aks holda v1 /version
                if await e.updateV2Enabled { await e.reportPendingUpdate() }
                let v: String? = await e.updateV2Enabled ? (try? await e.updateOfferV2())?.version : (try? await e.updateOffer())?.version
                self.menu?.setUpdate(version: v, errorCode: self.menu?.updateErrorCode)
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 60) { [weak self] in
            tick()
            let t = Timer.scheduledTimer(withTimeInterval: 3600, repeats: true) { _ in Task { @MainActor in tick() } }
            t.tolerance = 60
            self?.updateTimer = t
        }
    }
    func checkForUpdate() {
        guard !obMasBuild, !updating, let e = engine else { return }
        updating = true
        let lang = menu?.language ?? "uz"
        func t(_ k: String, _ a: String? = nil) -> String { StatusText.text(k, lang: lang).replacingOccurrences(of: "{0}", with: a ?? "") }
        func alert(_ msg: String, ok: String? = nil, cancel: String? = nil) -> Bool {
            let a = NSAlert(); a.messageText = "Open Budget Ovoz"; a.informativeText = msg
            a.addButton(withTitle: ok ?? "OK"); if let cancel { a.addButton(withTitle: cancel) }
            NSApp.activate(ignoringOtherApps: true)
            return a.runModal() == .alertFirstButtonReturn
        }
        Task { @MainActor in
            defer { self.updating = false }
            if await e.updateV2Enabled {
                let o2: UpdateOfferV2?
                do { o2 = try await e.updateOfferV2() } catch let r as UpdateRejection {
                    self.menu?.setUpdate(version: nil, errorCode: r.code); _ = alert(t("update_rejected", r.code)); return
                } catch { _ = alert(t("update_check_failed")); return }
                guard let o2 else { _ = alert(t("update_none")); return }
                guard alert(t("update_found", o2.version), ok: t("update_download"), cancel: t("update_cancel")) else {
                    await e.reportUpdate(version: o2.version, result: "postponed", code: nil); return
                }
                switch await UpdateInstaller.downloadAndVerifyV2(engine: e, offer: o2) {
                case .success(let file):
                    guard UpdateInstaller.stillMatches(file, sha256: o2.sha256) else {
                        await e.reportUpdate(version: o2.version, result: "rejected", code: "E-UP-2")
                        self.menu?.setUpdate(version: o2.version, errorCode: "E-UP-2"); _ = alert(t("update_rejected", "E-UP-2")); return
                    }
                    self.menu?.setUpdate(version: o2.version, errorCode: nil)
                    await e.markUpdatePending(o2.version)
                    NSWorkspace.shared.open(file)
                    _ = alert(t("update_installer_opened"))
                case .failure(let r): self.menu?.setUpdate(version: o2.version, errorCode: r.code); _ = alert(t("update_rejected", r.code))
                }
                return
            }
            let offer: UpdateOffer?
            do { offer = try await e.updateOffer() } catch { _ = alert(t("update_check_failed")); return }
            guard let offer else { _ = alert(t("update_none")); return }
            guard alert(t("update_found", offer.version), ok: t("update_download"), cancel: t("update_cancel")) else { return }
            switch await UpdateInstaller.downloadAndVerify(offer) {
            case .success(let file):
                guard UpdateInstaller.stillMatches(file, sha256: offer.sha256) else {
                    self.menu?.setUpdate(version: offer.version, errorCode: "E-UP-2"); _ = alert(t("update_rejected", "E-UP-2")); return
                }
                self.menu?.setUpdate(version: offer.version, errorCode: nil)
                NSWorkspace.shared.open(file)   // macOS Installer: administrator so'rovini o'zi chiqaradi; postinstall ilovani qayta ochadi
                _ = alert(t("update_installer_opened"))
            case .failure(let r): self.menu?.setUpdate(version: offer.version, errorCode: r.rawValue); _ = alert(t("update_rejected", r.rawValue))
            }
        }
    }

    func quit() {
        startup = .blocked
        secureLog.clear()
        let e = engine
        #if !OB_MAS
        local?.stop()
        #endif
        events?.stop()
        Task {
            await e?.shutdown()
            await MainActor.run { NSApp.terminate(nil) }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

// `ObOvoz --selfcheck[=attest]`: qurilma imkoniyatlari bitta JSON (xomsiz); FAQAT OB_DEV yig'mada (SelfCheck.swift), release'da yo'q.
#if OB_DEV
if CommandLine.arguments.contains(where: { $0 == "--selfcheck" || $0 == "--selfcheck=attest" }) {
    SelfCheck.run(deep: CommandLine.arguments.contains("--selfcheck=attest"))
}
#endif

// 1.1.10: App Store yig'masida YO'Q: Store'da installer/uninstall.sh yo'q va dvigatel ishlamaydi; umumiy Keychain wipe, revoke va
// login item o'chirish Store kanalidan chaqirilmasin (ilovani o'chirishni macOS o'zi qiladi).
#if !OB_MAS
// `ObOvoz --uninstall` (installer/uninstall.sh, konsol foydalanuvchisi nomidan, asosiy nusxa to'xtatilgach): serverga revoke,
// login item va Keychain tozalanadi. Yangi SE kaliti YARATILMAYDI (avval loadOrCreate edi).
if CommandLine.arguments.contains("--uninstall") {
    LoginItem.disable()
    let store = KeychainStore()
    if let bc = BuildConfig.load(dev: obDevBuild), let signer = SecureEnclaveSigner.load(store: store), store.load()?.deviceId != nil {
        let policy = BuildPolicy(allowHTTP: bc.dev)
        let e = Engine(config: bc.engine, http: MacHTTP(policy: policy), ws: MacWSConnector(policy: policy), attester: AppAttestService(),
                       probe: MacPlatform(tamperProbe: TamperProbe(teamID: bc.teamID, developerIDOnly: !obDebugBuild)), store: store, signer: signer)
        let sem = DispatchSemaphore(value: 0)
        Task.detached { _ = await e.unregister(reason: "uninstall"); sem.signal() }
        _ = sem.wait(timeout: .now() + 15)
    }
    store.wipe()
    exit(0)
}
#endif

MainActor.assumeIsolated {
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.delegate = delegate
    app.setActivationPolicy(.accessory)
    withExtendedLifetime(delegate) { app.run() }
}
#endif
