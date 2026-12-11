// sysctl va IOKit yordamchilari, posture (APPLE.md §4.2: hw_model, os, sip, security, vmm, translated).
// Faqat o'qish; root kerak emas. Manbalar: sysctlbyname(3); IOKit IORegistryEntryCreateCFProperty;
// kern.hv_vmm_present / sysctl.proc_translated (09 §1.1); csr_get_active_config (libsystem, ochiq SDK sarlavhasida yo'q: dlsym) [T].
#if os(macOS)
import CryptoKit
import Darwin
import Foundation
import IOKit
import ObCore

public enum Sysctl {
    public static func int(_ name: String) -> Int? {
        var v: Int64 = 0
        var size = MemoryLayout<Int64>.size
        guard sysctlbyname(name, &v, &size, nil, 0) == 0 else { return nil }
        // 4 baytli qiymatlar (int32) ham shu buferga yoziladi
        if size == 4 { return Int(Int32(truncatingIfNeeded: v)) }
        return Int(v)
    }

    public static func string(_ name: String) -> String? {
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return nil }
        var buf = [CChar](repeating: 0, count: size)
        guard sysctlbyname(name, &buf, &size, nil, 0) == 0 else { return nil }
        return String(cString: buf)
    }
}

public enum IOReg {
    public static func platformProperty(_ key: String) -> String? {
        let svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard svc != 0 else { return nil }
        defer { IOObjectRelease(svc) }
        guard let v = IORegistryEntryCreateCFProperty(svc, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() else { return nil }
        if let s = v as? String { return s }
        if let d = v as? Data { return String(decoding: d.prefix { $0 != 0 }, as: UTF8.self) }
        return nil
    }

    /// IODeviceTree yo'li bo'yicha xususiyat (masalan "/chosen" -> "system-firmware-version", "/" -> "target-type").
    public static func deviceTreeProperty(_ path: String, _ key: String) -> String? {
        let e = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:" + path)
        guard e != 0 else { return nil }
        defer { IOObjectRelease(e) }
        guard let v = IORegistryEntryCreateCFProperty(e, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() else { return nil }
        if let s = v as? String { return s }
        if let d = v as? Data { return String(decoding: d.prefix { $0 != 0 }, as: UTF8.self) }
        return nil
    }

    /// Klass bo'yicha barcha servislar uchun `body`.
    public static func each(_ cls: String, _ body: (io_object_t) -> Void) {
        var it: io_iterator_t = 0
        guard IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching(cls), &it) == KERN_SUCCESS else { return }
        defer { IOObjectRelease(it) }
        var o = IOIteratorNext(it)
        while o != 0 {
            body(o)
            IOObjectRelease(o)
            o = IOIteratorNext(it)
        }
    }

    public static func prop(_ o: io_object_t, _ key: String) -> Any? {
        IORegistryEntryCreateCFProperty(o, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue()
    }

    public static func searchProp(_ o: io_object_t, _ key: String) -> Any? {
        IORegistryEntrySearchCFProperty(o, kIOServicePlane, key as CFString, kCFAllocatorDefault,
                                        IOOptionBits(kIORegistryIterateRecursively | kIORegistryIterateParents))
    }
}

public enum MacPosture {
    typealias CsrGetActiveConfig = @convention(c) (UnsafeMutablePointer<UInt32>) -> Int32

    /// SIP holati: csr_get_active_config == 0 => to'liq yoqiq. O'qib bo'lmasa nil. [T] (ochiq API emas; isbot = aclBlob)
    public static func sipEnabled() -> Bool? {
        guard let h = dlopen(nil, RTLD_NOW), let sym = dlsym(h, "csr_get_active_config") else { return nil }
        let fn = unsafeBitCast(sym, to: CsrGetActiveConfig.self)
        var cfg: UInt32 = 0
        guard fn(&cfg) == 0 else { return nil }
        return cfg == 0
    }

    public static func current() -> Posture {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        let osVersion = v.patchVersion > 0 ? "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)" : "\(v.majorVersion).\(v.minorVersion)"
        let arm = (Sysctl.int("hw.optional.arm64") ?? 0) == 1
        let model = Sysctl.string("hw.model") ?? ""
        let vmm = (Sysctl.int("kern.hv_vmm_present") ?? 0) == 1 || model.hasPrefix("VirtualMac")
        let translated = (Sysctl.int("sysctl.proc_translated") ?? 0) == 1
        let sip = sipEnabled()
        // Startup Security (LocalPolicy) ochiq API orqali o'qilmaydi [T]: SIP o'chiq bo'lsa "permissive" deb belgilanadi,
        // aks holda "full" (isbot baribir App Attest aclBlob = SIP + Full Security, server tekshiradi).
        let security = sip == nil ? "reduced" : (sip == false ? "permissive" : "full") // o'qib bo'lmasa fail-closed (server apple_sip_off)
        return Posture(appleSilicon: arm, osMajor: v.majorVersion, vm: vmm, rosetta: translated, sipEnabled: sip, security: security,
                       hwModel: model, osVersion: osVersion, secureEnclave: SecureEnclave.isAvailable)
    }
}
#endif
