// `ObOvoz --selfcheck`: Mac'ning haqiqiy qurilma imkoniyatlarini tekshiradi va BITTA qisqa JSON chop etadi.
// FAQAT DEV yig'mada (Debug va Dev konfiguratsiya: SWIFT_ACTIVE_COMPILATION_CONDITIONS = OB_DEV). Release'da bu fayl kompilyatsiya
// bo'lmaydi: prod ikkilikda diagnostika buyrug'i YO'Q (Log.enabled ga o'xshash qoida, CRYPTO §11).
// Maxfiy/xom qiymat chop etilmaydi: serial/UUID faqat "bor-yo'q" va SHA-256 ning birinchi 8 hex belgisi; kalit, token, imzo, IP yo'q.
// Hech narsa o'zgarmaydi: Keychain'ga vaqtinchalik yozuv yoziladi-o'qiladi-o'chiriladi, Secure Enclave kaliti xotirada (saqlanmaydi),
// App Attest kaliti faqat `--selfcheck=attest` bilan yaratiladi (serverga yuborilmaydi).
#if os(macOS) && OB_DEV
import CryptoKit
import DeviceCheck
import Foundation
import Network
import ObCore
import ObMac

enum SelfCheck {
    /// Natijani chop etadi va `exit()` qiladi. Chiqish kodi: 0 = hammasi yaxshi, 2 = ogohlantirish, 1 = ro'yxatdan o'tish imkonsiz.
    static func run(deep: Bool) -> Never {
        var out = [String: Any]()
        var blockers = [String]()
        var warns = [String]()

        // 1) tizim
        let v = ProcessInfo.processInfo.operatingSystemVersion
        out["macos"] = "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
        var u = utsname()
        uname(&u)
        let machine = withUnsafePointer(to: &u.machine) { $0.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) } }
        out["arch"] = machine
        let appleSilicon = (Sysctl.int("hw.optional.arm64") ?? 0) == 1
        out["apple_silicon"] = appleSilicon
        let rosetta = (Sysctl.int("sysctl.proc_translated") ?? 0) == 1
        out["rosetta"] = rosetta
        let model = Sysctl.string("hw.model") ?? ""
        out["hw_model"] = model
        let vm = (Sysctl.int("kern.hv_vmm_present") ?? 0) == 1 || model.hasPrefix("VirtualMac")
        out["vm"] = vm
        let sip = MacPosture.sipEnabled()
        out["sip"] = sip.map { $0 ? "enabled" : "disabled" } ?? "unknown"
        if !appleSilicon { blockers.append("not_apple_silicon") }
        if rosetta { blockers.append("rosetta") }
        if vm { blockers.append("vm") }
        if sip == false { warns.append("sip_disabled") }
        if v.majorVersion < Preflight.minimumVotingOSMajor { warns.append("macos_below_floor") }

        // 2) serial / UUID: faqat bor-yo'q va qisqa xesh (xom qiymat chop etilmaydi)
        func short(_ s: String?) -> String? {
            guard let s = s, !s.isEmpty else { return nil }
            return SHA256.hash(data: Data(s.utf8)).prefix(4).map { String(format: "%02x", $0) }.joined()
        }
        let serialH = short(IOReg.platformProperty("IOPlatformSerialNumber"))
        let uuidH = short(IOReg.platformProperty("IOPlatformUUID"))
        out["serial_present"] = serialH != nil
        out["serial_hash8"] = serialH ?? NSNull()
        out["uuid_present"] = uuidH != nil
        out["uuid_hash8"] = uuidH ?? NSNull()
        if serialH == nil || uuidH == nil { blockers.append("hw_ids_missing") }

        // 3) Secure Enclave: mavjudlik va vaqtinchalik kalit bilan imzo (kalit saqlanmaydi)
        let seAvail = SecureEnclave.isAvailable
        out["secure_enclave"] = seAvail
        var seSign = false
        if seAvail, let k = try? SecureEnclave.P256.Signing.PrivateKey(), let sig = try? k.signature(for: Data("ob-selfcheck".utf8)) {
            seSign = k.publicKey.isValidSignature(sig, for: Data("ob-selfcheck".utf8))
        }
        out["secure_enclave_sign"] = seSign
        if !seAvail || !seSign { blockers.append("secure_enclave") }

        // 4) App Attest
        let attestSupported = DCAppAttestService.shared.isSupported
        out["app_attest_supported"] = attestSupported
        if !attestSupported { blockers.append("app_attest_unsupported") }
        if deep && attestSupported {
            let sem = DispatchSemaphore(value: 0)
            var ok = false
            var code = "-"
            DCAppAttestService.shared.generateKey { keyId, err in
                ok = keyId != nil
                if let err = err { code = "\((err as NSError).domain)_\((err as NSError).code)" }
                sem.signal()
            }
            _ = sem.wait(timeout: .now() + 20)
            out["app_attest_generate_key"] = ok
            if !ok { out["app_attest_error"] = code; blockers.append("app_attest_generate_key") }
        }

        // 5) Keychain (data-protection): yoz, o'qi, o'chir
        let ks = KeychainStore(service: "uz.openbudget.ObOvoz.selfcheck")
        let probe = Data("ob-selfcheck-\(UUID().uuidString)".utf8)
        ks.write(account: "probe", data: probe)
        let rw = ks.read(account: "probe") == probe
        ks.delete(account: "probe")
        let gone = ks.read(account: "probe") == nil
        out["keychain_rw"] = rw && gone
        if !(rw && gone) { blockers.append("keychain") }

        // 6) paket sozlamasi va server aloqasi (bootstrap.json: base_url + alt_bases, har biri TCP + GET /time)
        let bundleID = Bundle.main.bundleIdentifier ?? ""
        out["bundle_id"] = bundleID
        out["bundle_id_ok"] = bundleID == "uz.openbudget.desktop"
        if bundleID != "uz.openbudget.desktop" { warns.append("bundle_id_mismatch") }
        let team = Bundle.main.object(forInfoDictionaryKey: "OBTeamID") as? String
        let teamSet = (team?.isEmpty == false) && team?.hasPrefix("$(") == false
        out["team_id_set"] = teamSet
        if !teamSet { warns.append("team_id_unset") }
        out["app_version"] = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        if let bc = BuildConfig.load(dev: true) {
            // 0-bosqich: BARCHA bazalar (base_url, alt_bases = panel base_url_next tunneli) ketma-ket; HTTP ilovaning o'z transporti bilan (pinlar tekshiriladi)
            let http = MacHTTP(policy: BuildPolicy(allowHTTP: bc.dev))
            var probes = [BaseProbe]()
            for (name, base) in SelfCheckBases.targets(bootstrap: bc.engine.bootstrap, alt: bc.engine.bootstrapAltBases) {
                guard let url = URL(string: base.url), let host = url.host else {
                    probes.append(BaseProbe(name: name, host: "?", tcp: false, http: 0, error: "bad_url")); continue
                }
                let port = UInt16(url.port ?? (url.scheme == "https" ? 443 : 80))
                let tcp = tcpConnect(host: host, port: port, timeout: 5)
                let (code, err) = tcp ? timeProbe(http, base: base, timeout: 10) : (0, "tcp")
                probes.append(BaseProbe(name: name, host: host + (url.port.map { ":\($0)" } ?? ""), tcp: tcp, http: code, error: err))
            }
            out["bases"] = probes.map { p -> [String: Any] in
                var d: [String: Any] = ["name": p.name, "host": p.host, "tcp": p.tcp, "time_http": p.http, "ok": p.ok]
                if let e = p.error { d["error"] = e }
                return d
            }
            let v = SelfCheckBases.evaluate(probes)
            out["server_reachable_via"] = v.reachableVia ?? NSNull()
            blockers += v.blockers
            warns += v.warnings
        } else {
            out["bootstrap"] = "invalid"
            blockers.append("bootstrap")
        }

        // 7) URL sxemasi va menyu satri rejimi (Info.plist)
        let types = Bundle.main.object(forInfoDictionaryKey: "CFBundleURLTypes") as? [[String: Any]] ?? []
        let obvote = types.contains { ($0["CFBundleURLSchemes"] as? [String])?.contains("obvote") == true }
        out["obvote_in_plist"] = obvote
        if !obvote { warns.append("obvote_scheme_missing") }
        out["lsuielement"] = (Bundle.main.object(forInfoDictionaryKey: "LSUIElement") as? Bool) == true

        out["verdict"] = blockers.isEmpty ? (warns.isEmpty ? "ok" : "warn") : "fail"
        out["blockers"] = blockers
        out["warnings"] = warns
        out["selfcheck"] = "ob-selfcheck-marker-mac-1" // >15 bayt: ikkilikda qidiriladigan qator (field-test.sh)
        let data = (try? JSONSerialization.data(withJSONObject: out, options: [.sortedKeys])) ?? Data("{\"verdict\":\"fail\"}".utf8)
        FileHandle.standardOutput.write(data + Data("\n".utf8))
        exit(blockers.isEmpty ? (warns.isEmpty ? 0 : 2) : 1)
    }

    static func tcpConnect(host: String, port: UInt16, timeout: TimeInterval) -> Bool {
        guard let p = NWEndpoint.Port(rawValue: port) else { return false }
        let c = NWConnection(host: NWEndpoint.Host(host), port: p, using: .tcp)
        let sem = DispatchSemaphore(value: 0)
        var ok = false
        c.stateUpdateHandler = { s in
            switch s {
            case .ready: ok = true; sem.signal()
            case .failed, .cancelled: sem.signal()
            default: break
            }
        }
        c.start(queue: DispatchQueue(label: "ob.selfcheck.tcp"))
        let r = sem.wait(timeout: .now() + timeout)
        c.cancel()
        return r == .success && ok
    }

    /// `GET /api/desktop/v1/time` ilova transporti orqali (https: SPKI pinlar, zaxira bazalar alohida). Natija: (HTTP kodi, xato kodi).
    /// 1.1.10: 200 ham tana v1 konverti (`data.server_time`, ObCore.TimeBody) bo'lmasa `bad_time_body` (proksi HTML sahifasi OK emas).
    static func timeProbe(_ http: MacHTTP, base: BaseTarget, timeout: TimeInterval) -> (Int, String?) {
        let sem = DispatchSemaphore(value: 0)
        let box = ResultBox()
        Task {
            do {
                let r = try await http.send(HTTPRequest(method: "GET", path: "/api/desktop/v1/time",
                                                        headers: ["X-DK-Proto": "1", "Accept": "application/json"]), base: base)
                box.set(r.status, r.status == 200 && TimeBody.serverTime(status: r.status, body: r.body) == nil ? "bad_time_body" : nil)
            } catch {
                box.set(0, (error as? TransportError)?.code ?? "network")
            }
            sem.signal()
        }
        guard sem.wait(timeout: .now() + timeout) == .success else { return (0, "timeout") }
        return box.get()
    }

    final class ResultBox: @unchecked Sendable {
        let lock = NSLock(); var code = 0; var err: String?
        func set(_ c: Int, _ e: String?) { lock.lock(); code = c; err = e; lock.unlock() }
        func get() -> (Int, String?) { lock.lock(); defer { lock.unlock() }; return (code, err) }
    }
}
#endif
