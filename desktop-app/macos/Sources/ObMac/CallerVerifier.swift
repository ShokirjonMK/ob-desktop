// P-01 (paritet 1.0.4, W-01): mahalliy portga ulangan jarayonni aniqlaydi: PID (soket jadvali bo'yicha), foydalanuvchi, yo'l va kod imzosi
// (Team ID + identifikator). Qaror ObCore.CallerPolicy.decide da (sof mantiq, Linux'da testlangan). Bu fayl Mac'da KOMPILYATSIYA va REAL
// BRAUZER bilan sinalishi shart (ob-docs/hisobot/2026-11-30-desktop-macos-paritet.md: "faqat Mac'da").
//
// PID: `LOCAL_PEERPID` loopback TCP uchun ishonchsiz (faqat UNIX domen soketlari uchun hujjatlangan), shuning uchun libproc:
// proc_listpids -> proc_pidinfo(PROC_PIDLISTFDS) -> proc_pidfdinfo(PROC_PIDFDSOCKETINFO) va mahalliy port = mijoz porti, masofaviy port =
// bizniki bo'lgan TCP soket. Faqat shu foydalanuvchining jarayonlari ko'rinadi (boshqasiniki EPERM = topilmaydi = rad: fail-closed).
// Qoldiq: PID qayta ishlatilishi (ulanish yopilib PID almashishi) — tekshiruv ulanish ochilgan zahoti bajariladi, oyna millisekundlar.
// Manbalar: https://developer.apple.com/documentation/security/1395137-seccodecopyguestwithattributes ;
//           https://developer.apple.com/documentation/security/1395784-seccodecheckvalidity ;
//           libproc.h / proc_info.h (XNU): PROC_PIDLISTFDS=1, PROC_PIDTBSDINFO=3, PROC_PIDFDSOCKETINFO=3, PROX_FDTYPE_SOCKET=2, SOCKINFO_TCP=2.
#if os(macOS)
import Darwin
import Foundation
import ObCore
import Security

public struct MacCallerVerifier: LocalCallerVerifier {
    public init() {}

    public func identify(clientPort: Int, serverPort: Int) -> LocalCaller? {
        guard let pid = Self.findPID(localPort: clientPort, remotePort: serverPort, excluding: getpid()) else { return nil }
        var bsd = proc_bsdinfo()
        let n = proc_pidinfo(pid, 3 /* PROC_PIDTBSDINFO */, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
        guard n == Int32(MemoryLayout<proc_bsdinfo>.size) else { return nil }
        var pathBuf = [CChar](repeating: 0, count: 4096)
        let pl = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
        let path = pl > 0 ? String(cString: pathBuf) : nil
        let code = Self.codeIdentity(pid: pid)
        // Apple platforma binary'si (Safari) uchun argument shart emas; boshqalarda o'qib bo'lmasa chaqiruvchi rad (fail-closed)
        var args: [String]?
        if code?.applePlatform != true {
            guard let a = Self.processArguments(pid: pid) else { return nil }
            args = a
        }
        return LocalCaller(pid: pid, uid: bsd.pbi_uid, path: path, code: code, args: args)
    }

    /// KERN_PROCARGS2 orqali jarayon argumentlari (o'z foydalanuvchimizning jarayoni uchun ruxsat bor); xato = nil.
    static func processArguments(pid: Int32) -> [String]? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
        var buf = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0 else { return nil }
        return CallerPolicy.parseProcArgs(Array(buf.prefix(size)))
    }

    /// TCP soket (127.0.0.1): mahalliy port `localPort`, masofaviy port `remotePort` bo'lgan jarayon (o'zimizniki — `excluding` — emas).
    static func findPID(localPort: Int, remotePort: Int, excluding me: Int32) -> Int32? {
        let bytes = proc_listpids(1 /* PROC_ALL_PIDS */, 0, nil, 0)
        guard bytes > 0 else { return nil }
        var pids = [Int32](repeating: 0, count: Int(bytes) / MemoryLayout<Int32>.size + 64)
        let got = proc_listpids(1, 0, &pids, Int32(pids.count * MemoryLayout<Int32>.size))
        guard got > 0 else { return nil }
        let count = Int(got) / MemoryLayout<Int32>.size
        for pid in pids.prefix(count) where pid > 1 && pid != me {
            let fdBytes = proc_pidinfo(pid, 1 /* PROC_PIDLISTFDS */, 0, nil, 0)
            guard fdBytes > 0 else { continue }
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(fdBytes) / MemoryLayout<proc_fdinfo>.size + 8)
            let r = proc_pidinfo(pid, 1, 0, &fds, Int32(fds.count * MemoryLayout<proc_fdinfo>.size))
            guard r > 0 else { continue }
            for fd in fds.prefix(Int(r) / MemoryLayout<proc_fdinfo>.size) where fd.proc_fdtype == 2 /* PROX_FDTYPE_SOCKET */ {
                var si = socket_fdinfo()
                let sr = proc_pidfdinfo(pid, fd.proc_fd, 3 /* PROC_PIDFDSOCKETINFO */, &si, Int32(MemoryLayout<socket_fdinfo>.size))
                guard sr == Int32(MemoryLayout<socket_fdinfo>.size), si.psi.soi_kind == 2 /* SOCKINFO_TCP */ else { continue }
                let ini = si.psi.soi_proto.pri_tcp.tcpsi_ini
                // portlar tarmoq tartibida (big-endian) 16 bitda
                let lp = Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_lport)))
                let fp = Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport)))
                if lp == localPort && fp == remotePort { return pid }
            }
        }
        return nil
    }

    /// Ishlayotgan jarayonning DINAMIK kodi: imzo yaroqli + Apple ildizi; Team ID va identifikator.
    static func codeIdentity(pid: Int32) -> CodeIdentity? {
        var guest: SecCode?
        let attrs = [kSecGuestAttributePid as String: Int(pid)] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attrs, SecCSFlags(rawValue: 0), &guest) == errSecSuccess, let code = guest else { return nil }
        func satisfies(_ req: String) -> Bool {
            var r: SecRequirement?
            guard SecRequirementCreateWithString(req as CFString, SecCSFlags(rawValue: 0), &r) == errSecSuccess, let r else { return false }
            return SecCodeCheckValidity(code, SecCSFlags(rawValue: 0), r) == errSecSuccess
        }
        let platform = satisfies("anchor apple")
        let valid = platform || satisfies("anchor apple generic")
        guard valid else { return CodeIdentity(valid: false) }
        var stat: SecStaticCode?
        var team: String?, ident: String?
        if SecCodeCopyStaticCode(code, SecCSFlags(rawValue: 0), &stat) == errSecSuccess, let stat {
            var info: CFDictionary?
            if SecCodeCopySigningInformation(stat, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess, let d = info as? [String: Any] {
                team = d[kSecCodeInfoTeamIdentifier as String] as? String
                ident = d[kSecCodeInfoIdentifier as String] as? String
            }
        }
        return CodeIdentity(valid: true, applePlatform: platform, teamID: team, identifier: ident)
    }
}
#endif
