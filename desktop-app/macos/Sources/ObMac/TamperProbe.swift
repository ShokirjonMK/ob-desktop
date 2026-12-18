// Buzishga qarshi signallar (spec TAMPER.md; ilova faqat kuzatadi va xabar beradi, qaror serverda) va jarayon himoyasi.
// macOS usullari (SPEC-QOSHIMCHA §4 jadvali):
//   debugger        sysctl KERN_PROC_PID -> kinfo_proc.kp_proc.p_flag & P_TRACED (Apple QA1361)
//   preload         DYLD_INSERT_LIBRARIES / DYLD_LIBRARY_PATH / DYLD_FRAMEWORK_PATH muhit o'zgaruvchilari
//   remote_session  SSH_CONNECTION/SSH_CLIENT/SSH_TTY, utmpx (ssh kirishi: masofaviy xostli USER_PROCESS), `netstat` da 22/5900/3283 kiruvchi
//                   ESTABLISHED (ssh, Screen Sharing/VNC/ARD) — qaror ObCore.RemoteSessions.anyRemote (P-05, paritet 1.0.4 W-07)
//   remote_control  jarayonlar: screensharingd (faol Screen Sharing/ARD sessiyasi), ARDAgent ishlayotgan, AnyDesk, TeamViewer, RustDesk ...
//   automation_tool cliclick, Keyboard Maestro Engine, Hammerspoon, BetterTouchTool? (yo'q: keng tarqalgan), pyautogui (python) ...
//   bin_location    bundle /Applications/ObOvoz.app emas yoki joriy foydalanuvchi bundle'ga yoza oladi
//   mods            dyld tasvirlari /System, /usr/lib, /Library/Apple va ilova bundle'idan tashqarida (fayl nomi, kichik harf)
//   code_sig        SecStaticCodeCheckValidity: Developer ID + Team ID talabi; signer = leaf sertifikat DER SHA-256
//   bin_sha256      Contents/MacOS/ObOvoz bajariladigan fayl baytlari SHA-256
// Jarayon himoyasi (release): ptrace(PT_DENY_ATTACH), hardened runtime (codesign --options runtime), library validation.
// AV yolg'on ijobiysini oshiradigan usullar (packer, o'z kodini shifrlash, anti-debug tuzoqlari) TAQIQ (TAMPER §3).
#if os(macOS)
import Darwin
import Foundation
import MachO
import ObCore
import Security

public final class TamperProbe: @unchecked Sendable {
    let teamID: String?
    let lock = NSLock()
    var cachedStatic: (bin: String, sig: String, signer: String?, at: Date)?
    var cachedScan: (flags: Set<String>, mods: Set<String>, at: Date)?
    var cachedRemote: (remote: Bool, at: Date)?

    /// true (Release va Dev yig'ma): imzo talabi = **Developer ID** (Apple Developer ID CA + Developer ID Application leaf + Team ID).
    /// Avval "anchor apple generic" edi: u Apple Development / Mac App Store / boshqa jamoaning Apple sertifikatlarini ham qabul qiladi.
    /// false faqat Debug (Apple Development imzosi) uchun.
    let developerIDOnly: Bool
    /// 1.1.10: Mac App Store yig'masi (OB_MAS). Store'dagi ilovani Apple qayta imzolaydi: Developer ID talabi o'rniga Apple Mac App Store
    /// leaf OID'i (1.2.840.113635.100.6.1.9) yoki TestFlight leaf OID'i (1.2.840.113635.100.6.1.25.1) + imzo identifikatori. Developer ID / Dev yo'llarida false (o'zgarmagan).
    let appStore: Bool

    public init(teamID: String?, developerIDOnly: Bool = true, appStore: Bool = false) {
        self.teamID = teamID?.isEmpty == true ? nil : teamID
        self.developerIDOnly = developerIDOnly
        self.appStore = appStore
    }

    /// Code signing requirement (csreq). Developer ID: oraliq sertifikatda 1.2.840.113635.100.6.2.6, leaf'da 1.2.840.113635.100.6.1.13
    /// (Apple TN3125 / `codesign -d -r-` Developer ID ilovasining designated requirement'i).
    /// App Store: leaf'da Mac App Store OID (Apple qayta imzolagan) va `identifier` (signing identifier = bundle ID). Leaf Apple'niki bo'lgani uchun
    /// `subject.OU = Team ID` qo'shilmaydi [T: Store'dan o'rnatilgan nusxada `codesign -d -r-` bilan M4'da tasdiqlanadi, docs/APP-STORE.md].
    static func requirement(teamID: String?, developerIDOnly: Bool, appStore: Bool = false, identifier: String? = nil) -> String {
        if appStore {
            // 1.1.11 (16): TestFlight nusxasini Apple "TestFlight Beta Distribution" leaf (OID 1.2.840.113635.100.6.1.25.1) bilan imzolaydi.
            // Faqat 6.1.9 talab qilinsa TestFlight = untrusted_root -> integrity_fail -> block_vote (build 15, 2026-12-18). Kanal toifasi serverda.
            var r = "anchor apple generic and (certificate leaf[field.1.2.840.113635.100.6.1.9] exists"
                + " or certificate leaf[field.1.2.840.113635.100.6.1.25.1] exists)"
            if let id = identifier, id.range(of: "^[A-Za-z0-9.-]{1,155}$", options: .regularExpression) != nil { r += " and identifier \"\(id)\"" }
            return r
        }
        var r = "anchor apple generic"
        if developerIDOnly { r += " and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists" }
        if let teamID, teamID.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil { r += " and certificate leaf[subject.OU] = \"\(teamID)\"" }
        return r
    }

    // MARK: jarayon himoyasi

    /// Release'da debugger ulanishini taqiqlaydi (PT_DENY_ATTACH = 31). DEBUG yig'mada chaqirilmaydi.
    public static func denyDebuggerAttach() {
        typealias Ptrace = @convention(c) (Int32, pid_t, UnsafeMutableRawPointer?, Int32) -> Int32
        guard let h = dlopen(nil, RTLD_NOW), let sym = dlsym(h, "ptrace") else { return }
        _ = unsafeBitCast(sym, to: Ptrace.self)(31, 0, nil, 0)
    }

    // MARK: signallar

    /// P_TRACED (Apple QA1361). Ishga tushishda PT_DENY_ATTACH'dan OLDIN chaqiriladi: allaqachon kuzatilayotgan jarayonda PT_DENY_ATTACH
    /// yadro tomonidan jarayonni o'ldiradi (crash) — shuning uchun kuzatilsa chaqirilmaydi (ObCore.AntiDebugPolicy), signal + degrade beriladi.
    public static func isTraced() -> Bool {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }

    public func debuggerAttached() -> Bool { Self.isTraced() }

    /// Og'ir bir martalik ishlarni (binar SHA-256, SecStaticCode/SecCode tekshiruvi) fon oqimida oldindan bajaradi: birinchi hb/offer kechikmaydi.
    public func warmUp() { _ = staticInfo() }

    public func preload() -> Bool {
        let env = ProcessInfo.processInfo.environment
        return ["DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_LIBRARY_PATH"].contains { !(env[$0] ?? "").isEmpty }
    }

    public func remoteSession() -> Bool {
        if let c = lock.withLock({ cachedRemote }), Date().timeIntervalSince(c.at) < 60 { return c.remote } // netstat jarayoni 60 s da bir (idle CPU)
        let env = ProcessInfo.processInfo.environment
        let sshEnv = ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"].contains { env[$0] != nil }
        let r = RemoteSessions.anyRemote(sshEnv: sshEnv, utmpx: Self.utmpxEntries(), user: NSUserName(), netstat: Self.netstatTCP())
        lock.withLock { cachedRemote = (r, Date()) }
        return r
    }

    static func cstr<T>(_ t: T) -> String {
        withUnsafeBytes(of: t) { raw in String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self) }
    }

    /// `who` jadvali (utmpx). USER_PROCESS = 7.
    static func utmpxEntries() -> [UtmpxEntry] {
        var out = [UtmpxEntry]()
        setutxent()
        while let p = getutxent() {
            let e = p.pointee
            out.append(UtmpxEntry(userProcess: Int(e.ut_type) == 7, user: cstr(e.ut_user), line: cstr(e.ut_line), host: cstr(e.ut_host)))
            if out.count >= 512 { break }
        }
        endutxent()
        return out
    }

    /// `/usr/sbin/netstat -an -p tcp` (qat'iy yo'l, argumentlar qat'iy; ildiz huquqi shart emas). Ishlamasa nil (= signal yo'q).
    static func netstatTCP() -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/netstat")
        p.arguments = ["-an", "-p", "tcp"]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return nil }
        let timer = DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + 3, execute: timer)
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        timer.cancel()
        return p.terminationStatus == 0 ? String(decoding: data, as: UTF8.self) : nil
    }

    static let remoteControl: Set<String> = ["screensharingd", "ardagent", "anydesk", "teamviewer", "teamviewer_service", "teamviewer_desktop",
                                             "rustdesk", "splashtop streamer", "srstreamer", "screenconnect", "connectwisecontrol", "vncserver",
                                             "x11vnc", "realvnc", "parsecd", "chrome remote desktop host", "remoting_me2me_host"]
    static let automation: Set<String> = ["cliclick", "keyboard maestro engine", "keyboard maestro", "hammerspoon", "pyautogui", "xdotool",
                                          "automator runner", "macro recorder"]

    /// Jarayon nomlari (sysctl KERN_PROC_ALL, p_comm 16 belgi, kichik harf). Faqat nom, PID/yo'l yuborilmaydi.
    func processNames() -> Set<String> {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0]
        var size = 0
        guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0, size > 0 else { return [] }
        let count = size / MemoryLayout<kinfo_proc>.stride + 16
        var procs = [kinfo_proc](repeating: kinfo_proc(), count: count)
        size = count * MemoryLayout<kinfo_proc>.stride
        guard sysctl(&mib, u_int(mib.count), &procs, &size, nil, 0) == 0 else { return [] }
        let n = size / MemoryLayout<kinfo_proc>.stride
        var out = Set<String>()
        for i in 0..<n {
            var comm = procs[i].kp_proc.p_comm
            let name = withUnsafeBytes(of: &comm) { raw in String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self) }
            let low = name.lowercased()
            // Apple'ning o'z `parsecd` (CoreParsec: Spotlight/Siri, har bir Mac'da) Parsec masofaviy ish stoli emas: yo'li /System/ yoki CoreSimulator ostida bo'lsa o'tkazib yuboriladi.
            // Yo'lni aniqlab bo'lmasa (ruxsat yo'q) nom bo'yicha qoladi (fail-closed).
            if low == "parsecd", Self.isApplePath(pid: procs[i].kp_proc.p_pid) { continue }
            out.insert(low)
        }
        return out
    }

    static func isApplePath(pid: pid_t) -> Bool {
        var buf = [CChar](repeating: 0, count: 4096)
        guard proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 else { return false }
        let path = String(cString: buf)
        return path.hasPrefix("/System/") || path.hasPrefix("/Library/Developer/CoreSimulator/")
    }

    func matches(_ names: Set<String>, _ list: Set<String>) -> Bool {
        // p_comm 16 belgigacha qisqartiriladi: prefiks bo'yicha ham solishtiriladi
        names.contains { n in list.contains(n) || list.contains { $0.hasPrefix(n) && n.count >= 15 } }
    }

    func binLocation() -> Bool {
        let path = Bundle.main.bundleURL.resolvingSymlinksInPath().path
        if path != "/Applications/ObOvoz.app" { return true }
        return FileManager.default.isWritableFile(atPath: path + "/Contents/MacOS")
    }

    func foreignModules() -> Set<String> {
        let bundle = Bundle.main.bundleURL.resolvingSymlinksInPath().path + "/"
        let trusted = ["/System/", "/usr/lib/", "/Library/Apple/", bundle]
        var out = Set<String>()
        for i in 0..<_dyld_image_count() {
            guard let c = _dyld_get_image_name(i) else { continue }
            let p = String(cString: c)
            if i == 0 || trusted.contains(where: { p.hasPrefix($0) }) { continue }
            out.insert((p as NSString).lastPathComponent.lowercased())
        }
        return out
    }

    /// (bin_sha256, code_sig, signer) — ishga tushishda va 1 soatda bir.
    func staticInfo() -> (String, String, String?) {
        if let c = lock.withLock({ cachedStatic }), Date().timeIntervalSince(c.at) < 3600 { return (c.bin, c.sig, c.signer) }
        var bin = String(repeating: "0", count: 64)
        if let exe = Bundle.main.executableURL, let d = try? Data(contentsOf: exe, options: .mappedIfSafe) { bin = Hash.sha256Hex(d) }
        var sig = "error"
        var signer: String?
        var code: SecStaticCode?
        if SecStaticCodeCreateWithPath(Bundle.main.bundleURL as CFURL, [], &code) == errSecSuccess, let code {
            var req: SecRequirement?
            let reqText = Self.requirement(teamID: teamID, developerIDOnly: developerIDOnly, appStore: appStore, identifier: AppStoreChannel.bundleID)
            // talab yaratilmasa (nil) tekshiruv faqat imzo butunligini ko'rardi va "valid" berardi: fail-closed = "error"
            let st: OSStatus = SecRequirementCreateWithString(reqText as CFString, [], &req) == errSecSuccess && req != nil
                ? SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: UInt32(kSecCSCheckAllArchitectures) | UInt32(kSecCSStrictValidate)), req)
                : errSecParam
            switch st {
            case errSecParam: sig = "error"
            case errSecSuccess: sig = "valid"
            case errSecCSUnsigned: sig = "unsigned"
            case errSecCSReqFailed: sig = "untrusted_root" // imzo to'g'ri, lekin Developer ID/Team emas (dev yoki boshqa jamoa)
            default: sig = "invalid"
            }
            // 1.1.0: ishlayotgan jarayonning dinamik imzosi (SecCodeCheckValidity): xotiradagi kod diskdagi imzoga mos kelmasa "invalid".
            // Diskdagi bundle to'g'ri bo'lsa ham jarayon kodi o'zgargan bo'lishi mumkin (hardened runtime CS_KILL bunday sahifani odatda o'ldiradi).
            if sig == "valid", sig_dynamicInvalid(req: req) { sig = "invalid" }
            var info: CFDictionary?
            if SecCodeCopySigningInformation(code, SecCSFlags(rawValue: UInt32(kSecCSSigningInformation)), &info) == errSecSuccess,
               let dict = info as? [String: Any], let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate], let leaf = certs.first {
                signer = Hash.sha256Hex(SecCertificateCopyData(leaf) as Data)
            }
        }
        lock.withLock { cachedStatic = (bin, sig, signer, Date()) }
        return (bin, sig, signer)
    }

    /// true = ishlayotgan jarayon imzosi yaroqsiz. Tekshirib bo'lmasa (SecCodeCopySelf xatosi) false (fail-open: qaror serverda).
    func sig_dynamicInvalid(req: SecRequirement?) -> Bool {
        var me: SecCode?
        guard SecCodeCopySelf([], &me) == errSecSuccess, let me else { return false }
        let st = SecCodeCheckValidity(me, SecCSFlags(rawValue: UInt32(kSecCSCheckAllArchitectures)), req)
        return st == errSecCSSignatureFailed || st == errSecCSReqFailed || st == errSecCSUnsigned || st == errSecCSBadObjectFormat
    }

    public func report() -> TamperReport {
        var flags = Set<String>()
        if debuggerAttached() { flags.insert("debugger") }
        if preload() { flags.insert("preload") }
        if remoteSession() { flags.insert("remote_session") }
        // jarayon/modul skani <= 60 s da bir
        let scan: (Set<String>, Set<String>)
        if let c = lock.withLock({ cachedScan }), Date().timeIntervalSince(c.at) < 60 { scan = (c.flags, c.mods) } else {
            var f = Set<String>()
            let names = processNames()
            if matches(names, Self.remoteControl) { f.insert("remote_control") }
            if matches(names, Self.automation) { f.insert("automation_tool") }
            if binLocation() { f.insert("bin_location") }
            let mods = foreignModules()
            lock.withLock { cachedScan = (f, mods, Date()) }
            scan = (f, mods)
        }
        flags.formUnion(scan.0)
        // SPEC-QOSHIMCHA §4 taklifi (faqat extendedTamperFlags = true bo'lganda yuboriladi)
        let p = MacPosture.current()
        if p.sipEnabled == false { flags.insert("sip_disabled") }
        if p.vm { flags.insert("vm") }
        if p.rosetta { flags.insert("rosetta") }
        let (bin, sig, signer) = staticInfo()
        return TamperReport(binSHA256: bin, codeSig: sig, signer: signer, flags: flags, mods: scan.1)
    }
}
#endif
