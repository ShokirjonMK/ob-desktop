// dk-inv-1 xom inventari (macOS manbalari; spec INVENTORY §3 da macOS ustuni hali yo'q — docs/SPEC-QOSHIMCHA.md §2 jadvali).
// Faqat o'qish, root kerak emas. Xom seriyalar faqat xotirada: ObCore.Inventory.toWire ularni H-xeshga aylantiradi (X-sinf maydon yo'q).
// Manbalar: IOKit (IOPlatformExpertDevice: IOPlatformSerialNumber, IOPlatformUUID), sysctl (hw.model, machdep.cpu.brand_string,
// hw.physicalcpu, hw.logicalcpu, hw.memsize, kern.osversion, kern.osrelease), IOBlockStorageDevice "Device/Protocol Characteristics",
// SystemConfiguration (SCNetworkInterface), CoreGraphics (CGDisplay*), IOUSBHostDevice. [T]: Apple Silicon'da kalit nomlari Mac'da tekshiriladi.
#if os(macOS)
import CoreGraphics
import Darwin
import Foundation
import IOKit
import ObCore
import SystemConfiguration

public final class MacPlatform: PlatformProbe, @unchecked Sendable {
    let tamperProbe: TamperProbe
    /// APPLE.md §4.7 (Store yig'masi): hech bir apparat identifikatori o'qilmaydi (platforma seriya/UUID, disk/USB/displey seriyalari, MAC manzillar).
    let readsHardwareIds: Bool
    public init(tamperProbe: TamperProbe, readsHardwareIds: Bool = true) { self.tamperProbe = tamperProbe; self.readsHardwareIds = readsHardwareIds }

    public func posture() -> Posture { MacPosture.current() }
    public func tamper() -> TamperReport { tamperProbe.report() }

    public func inventoryRaw(sections: [String: Bool], nowMs: Int64) -> JSON {
        let p = MacPosture.current()
        var o: [String: JSON] = ["collected_at": .int(nowMs)]
        o["platform"] = ["os": "macos", "os_name": "macOS", "os_version": .string(p.osVersion), "os_build": .str(Sysctl.string("kern.osversion")),
                         "arch": "arm64", "kernel": .str(Sysctl.string("kern.osrelease").map { "Darwin " + $0 })]
        // TPM yo'q: Secure Enclave + App Attest (attestation.kind = apple_se). Barqaror qiymat (tpm_mfr komponenti o'zgarmaydi).
        o["tpm"] = ["present": false, "manufacturer": nil, "kind": "unknown"]
        o["firmware"] = ["vendor": "Apple Inc.", "version": .str(IOReg.deviceTreeProperty("/chosen", "system-firmware-version")), "date": nil,
                         "uefi": false, "secure_boot": nil, "smbios_uuid": readsHardwareIds ? .str(IOReg.platformProperty("IOPlatformUUID")) : nil]
        let model = p.hwModel
        o["system"] = ["manufacturer": "Apple Inc.", "product": .str(model), "family": nil, "serial": readsHardwareIds ? .str(IOReg.platformProperty("IOPlatformSerialNumber")) : nil,
                       "chassis": .string(chassis(model))]
        o["board"] = ["vendor": "Apple Inc.", "product": .str(IOReg.deviceTreeProperty("/", "target-type")), "version": nil, "serial": nil]
        o["cpu"] = [["vendor": "Apple", "model": .str(Sysctl.string("machdep.cpu.brand_string")), "family": nil, "model_id": nil, "stepping": nil,
                     "cores": .num(Sysctl.int("hw.physicalcpu")), "threads": .num(Sysctl.int("hw.logicalcpu")), "id": nil]]
        o["storage"] = .array(storage())
        // 1.1.7 (server: VM-dan ovoz yo'q): hypervisor_bit = sysctlbyname("kern.hv_vmm_present") (MacSystem.current), vendor DOIM "" (hech qachon nil/yo'q)
        o["virt"] = Inventory.virtRaw(hypervisorBit: p.vm, model: model, remoteSession: tamperProbe.remoteSession(), rosetta: p.rosetta)
        if sections["gpu"] ?? true { o["gpu"] = [] } // Apple Silicon: integratsiyalashgan GPU, PCI ID yo'q
        if sections["ram"] ?? true { o["ram"] = ["total_mb": .num((Sysctl.int("hw.memsize") ?? 0) / 1_048_576)] } // unified, modul yo'q
        if sections["network"] ?? true {
            var net: [String: JSON] = ["adapters": .array(adapters())]
            if sections["lan"] ?? true { net["lan"] = .array(lan()) }
            o["network"] = .object(net)
        }
        if sections["displays"] ?? true { o["displays"] = .array(displays()) }
        if sections["peripherals"] ?? true { o["peripherals"] = .array(usb()) }
        if sections["ids"] ?? true { o["ids"] = ["machine_guid": nil, "machine_id": nil] } // IOPlatformUUID allaqachon firmware.smbios_uuid
        return .object(o)
    }

    func chassis(_ model: String) -> String {
        if model.hasPrefix("MacBook") { return "laptop" }
        // Yangi nomlash (MacNN,N): batareya bor = noutbuk
        var laptop = false
        IOReg.each("AppleSmartBattery") { _ in laptop = true }
        return laptop ? "laptop" : (model.isEmpty ? "unknown" : "desktop")
    }

    func storage() -> [JSON] {
        var out = [JSON]()
        var sysAssigned = false
        IOReg.each("IOBlockStorageDevice") { o in
            let dc = IOReg.prop(o, "Device Characteristics") as? [String: Any] ?? [:]
            let pc = IOReg.prop(o, "Protocol Characteristics") as? [String: Any] ?? [:]
            let bus = pc["Physical Interconnect"] as? String
            let internalDisk = (pc["Physical Interconnect Location"] as? String) == "Internal"
            let isUSB = bus?.uppercased().contains("USB") == true
            var size: Int?
            if let media = IOReg.searchProp(o, "Size") as? NSNumber { size = Int(truncating: media) / 1_000_000_000 }
            let type = isUSB ? "usb" : internalDisk ? "nvme" : "unknown"
            let system = internalDisk && !sysAssigned
            if system { sysAssigned = true }
            out.append(["system": .bool(system), "type": .string(type), "bus": .str(bus), "model": .str(dc["Product Name"] as? String),
                        "size_gb": .num(size), "serial": readsHardwareIds ? .str((dc["Serial Number"] as? String)?.trimmingCharacters(in: .whitespaces)) : nil, "wwn": nil])
        }
        if out.isEmpty { out.append(["system": true, "type": "unknown", "bus": nil, "model": nil, "size_gb": nil, "serial": nil, "wwn": nil]) }
        return Array(out.prefix(32))
    }

    func adapters() -> [JSON] {
        guard let all = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else { return [] }
        let up = readsHardwareIds ? upInterfaces() : [:] // Store: MAC manzillar o'qilmaydi (APPLE.md §4.7)
        var out = [JSON]()
        for i in all {
            guard let bsd = SCNetworkInterfaceGetBSDName(i) as String? else { continue }
            let t = SCNetworkInterfaceGetInterfaceType(i) as String? ?? ""
            let kind: String
            if t == (kSCNetworkInterfaceTypeIEEE80211 as String) { kind = "wifi" }
            else if t == (kSCNetworkInterfaceTypeEthernet as String) { kind = "ethernet" }
            else if t == (kSCNetworkInterfaceTypeBluetooth as String) { kind = "bluetooth" }
            else if t == (kSCNetworkInterfaceTypeWWAN as String) { kind = "cellular" }
            else { kind = "other" }
            let perm = readsHardwareIds ? SCNetworkInterfaceGetHardwareAddressString(i) as String? : nil
            // Wi-Fi "private address" tarmoqqa qarab o'zgaradi: mac_h = joriy, perm_mac_h = apparat (drift uchun net komponenti perm'ni oladi)
            out.append(["kind": .string(kind), "virtual": false, "up": .bool(up[bsd] != nil), "mac": .str(up[bsd] ?? perm), "perm_mac": .str(perm)])
        }
        return Array(out.prefix(32))
    }

    /// getifaddrs AF_LINK: BSD nom -> joriy MAC (IFF_UP).
    func upInterfaces() -> [String: String] {
        var res = [String: String]()
        var ifa: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifa) == 0, let first = ifa else { return res }
        defer { freeifaddrs(ifa) }
        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let c = p {
            let flags = Int32(c.pointee.ifa_flags)
            if let a = c.pointee.ifa_addr, a.pointee.sa_family == UInt8(AF_LINK), flags & IFF_UP != 0 {
                let name = String(cString: c.pointee.ifa_name)
                a.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { dl in
                    let n = Int(dl.pointee.sdl_nlen), alen = Int(dl.pointee.sdl_alen)
                    if alen == 6, let off = MemoryLayout<sockaddr_dl>.offset(of: \sockaddr_dl.sdl_data) {
                        let base = UnsafeRawPointer(dl).advanced(by: off + n)
                        let bytes = (0..<6).map { base.load(fromByteOffset: $0, as: UInt8.self) }
                        res[name] = bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
                    }
                }
            }
            p = c.pointee.ifa_next
        }
        return res
    }

    /// Faqat ichki manzillar (INVENTORY: shlyuz/DNS/SSID TAQIQ).
    func lan() -> [JSON] {
        var out = [JSON]()
        var ifa: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifa) == 0, let first = ifa else { return out }
        defer { freeifaddrs(ifa) }
        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let c = p, out.count < 16 {
            defer { p = c.pointee.ifa_next }
            guard let a = c.pointee.ifa_addr, Int32(c.pointee.ifa_flags) & IFF_LOOPBACK == 0 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let fam = Int32(a.pointee.sa_family)
            guard fam == AF_INET || fam == AF_INET6 else { continue }
            let len = socklen_t(fam == AF_INET ? MemoryLayout<sockaddr_in>.size : MemoryLayout<sockaddr_in6>.size)
            guard getnameinfo(a, len, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            var ip = String(cString: host)
            if let pct = ip.firstIndex(of: "%") { ip = String(ip[..<pct]) }
            var prefix = 0
            if let m = c.pointee.ifa_netmask {
                let bytes: [UInt8] = fam == AF_INET
                    ? m.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { withUnsafeBytes(of: $0.pointee.sin_addr) { Array($0) } }
                    : m.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { withUnsafeBytes(of: $0.pointee.sin6_addr) { Array($0) } }
                prefix = bytes.reduce(0) { $0 + $1.nonzeroBitCount }
            }
            if isInternal(ip) { out.append(["ip": .string(ip.lowercased()), "prefix": .int(Int64(prefix))]) }
        }
        return out
    }

    func isInternal(_ ip: String) -> Bool {
        let p = ip.split(separator: ".").compactMap { Int($0) }
        if p.count == 4 {
            return p[0] == 10 || (p[0] == 172 && (16...31).contains(p[1])) || (p[0] == 192 && p[1] == 168) || (p[0] == 100 && (64...127).contains(p[1]))
                || (p[0] == 169 && p[1] == 254)
        }
        let l = ip.lowercased()
        return l.hasPrefix("fc") || l.hasPrefix("fd") || l.hasPrefix("fe8") || l.hasPrefix("fe9") || l.hasPrefix("fea") || l.hasPrefix("feb")
    }

    func displays() -> [JSON] {
        var n: UInt32 = 0
        guard CGGetOnlineDisplayList(0, nil, &n) == .success, n > 0 else { return [] }
        var ids = [CGDirectDisplayID](repeating: 0, count: Int(n))
        guard CGGetOnlineDisplayList(n, &ids, &n) == .success else { return [] }
        return ids.prefix(min(Int(n), 16)).map { d -> JSON in
            let v = CGDisplayVendorNumber(d), m = CGDisplayModelNumber(d), sn: UInt32 = readsHardwareIds ? CGDisplaySerialNumber(d) : 0
            let mm = CGDisplayScreenSize(d)
            // EISA/PNP: 3 ta 5-bitli harf
            let letters: [UInt32] = [(v >> 10) & 31, (v >> 5) & 31, v & 31]
            let pnp = String(decoding: letters.map { UInt8(64 + $0) }, as: UTF8.self)
            return ["manufacturer": .str(v == 0 ? nil : pnp), "product_code": .string(String(format: "%04x", m & 0xffff)),
                    "size_cm": mm.width > 0 ? JSON.array([.int(Int64(mm.width / 10)), .int(Int64(mm.height / 10))]) : JSON.null,
                    "resolution": .string("\(CGDisplayPixelsWide(d))x\(CGDisplayPixelsHigh(d))"), "internal": .bool(CGDisplayIsBuiltin(d) != 0),
                    "serial": readsHardwareIds ? .str(sn == 0 ? nil : String(sn)) : nil]
        }
    }

    func usb() -> [JSON] {
        var out = [JSON]()
        IOReg.each("IOUSBHostDevice") { o in
            guard out.count < 64, let vid = (IOReg.prop(o, "idVendor") as? NSNumber)?.intValue, let pid = (IOReg.prop(o, "idProduct") as? NSNumber)?.intValue else { return }
            let cls = (IOReg.prop(o, "bDeviceClass") as? NSNumber)?.intValue
            out.append(["bus": "usb", "class": .str(cls.map { String(format: "%02x", $0 & 0xff) }), "vid": .string(String(format: "%04x", vid & 0xffff)),
                        "pid": .string(String(format: "%04x", pid & 0xffff)), "serial": readsHardwareIds ? .str(IOReg.prop(o, "USB Serial Number") as? String) : nil])
        }
        return out
    }
}
#endif
