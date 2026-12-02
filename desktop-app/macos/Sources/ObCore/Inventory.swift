// dk-inv-1: normalizatsiya, mijoz xeshi H, raw -> wire, 22 komponent, fingerprint, drift (spec INVENTORY.md; gen_vectors.mjs bilan bir xil).
import Foundation

public enum Norm {
    static let spaceRanges: [ClosedRange<UInt32>] = [0x0000...0x0020, 0x007f...0x00a0, 0x1680...0x1680, 0x2000...0x200a,
                                                     0x2028...0x2029, 0x202f...0x202f, 0x205f...0x205f, 0x3000...0x3000, 0xfeff...0xfeff]
    public static let invalid: Set<String> = [
        "0", "N/A", "NA", "NONE", "NULL", "NIL", "UNKNOWN", "INVALID", "EMPTY", "DEFAULT", "DEFAULT STRING", "NOT APPLICABLE", "NOT AVAILABLE",
        "NOT SPECIFIED", "NOT SETTABLE", "NOT DEFINED", "UNDEFINED", "TBD", "TO BE FILLED", "TO BE FILLED BY O.E.M.", "TO BE FILLED BY OEM",
        "FILL BY OEM", "OEM", "O.E.M.", "OEM DEFAULT", "SYSTEM SERIAL NUMBER", "SYSTEM PRODUCT NAME", "SYSTEM MANUFACTURER", "SYSTEM VERSION",
        "SYSTEM NAME", "BASE BOARD SERIAL NUMBER", "BASEBOARD SERIAL NUMBER", "BASE BOARD PRODUCT NAME", "BASE BOARD MANUFACTURER",
        "CHASSIS SERIAL NUMBER", "CHASSIS MANUFACTURE", "CHASSIS MANUFACTURER", "SERIAL", "SERIAL NUMBER", "SERIALNUMBER", "SN", "S/N",
        "ASSET TAG", "NO ASSET TAG", "ASSET-1234567890", "PLEASE CHANGE ME", "CHANGE ME", "ALL SERIES", "TYPE1PRODUCTCONFIGID",
        "0123456789", "123456789", "1234567890", "12345678", "1234567", "ABCDEFGHIJ", "XXXXXXXXXXXX", "INTEL CORPORATION SERIAL NUMBER",
    ]
    public static let bogusUUIDs: Set<String> = ["03000200-0400-0500-0006-000700080009", "00020003-0004-0005-0006-000700080009",
                                                 "12345678-1234-5678-90AB-CDDEEFAABBCC"]

    static func isSpace(_ v: UInt32) -> Bool { spaceRanges.contains { $0.contains(v) } }

    public static func disp(_ raw: String?) -> String? {
        guard let raw else { return nil }
        var out = String.UnicodeScalarView()
        var pending = false
        for sc in raw.unicodeScalars {
            if isSpace(sc.value) { pending = true; continue }
            if pending && !out.isEmpty { out.append(" ") }
            pending = false
            out.append(sc)
        }
        return String(out)
    }

    static func asciiUpper(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.map { (0x61...0x7a).contains($0.value) ? Unicode.Scalar($0.value - 32)! : $0 }))
    }

    public static func text(_ raw: String?) -> String? {
        guard let d = disp(raw), !d.isEmpty else { return nil }
        let u = asciiUpper(d)
        return invalid.contains(u) ? nil : u
    }

    public static func serial(_ raw: String?) -> String? {
        guard let u = text(raw) else { return nil }
        let core = u.unicodeScalars.filter { !" -._:/".unicodeScalars.contains($0) }
        if core.count < 3 { return nil }
        if let f = core.first, core.allSatisfy({ $0 == f }) { return nil }
        return u
    }

    static func isHex(_ s: String, count: Int) -> Bool {
        s.utf8.count == count && s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x46).contains($0) }
    }

    public static func uuid(_ raw: String?) -> String? {
        guard var u = text(raw) else { return nil }
        if u.hasPrefix("{") { u.removeFirst() }
        if u.hasSuffix("}") { u.removeLast() }
        let h = u.replacingOccurrences(of: "-", with: "")
        guard isHex(h, count: 32), !h.allSatisfy({ $0 == "0" }), !h.allSatisfy({ $0 == "F" }) else { return nil }
        let a = Array(h)
        let f = String(a[0..<8]) + "-" + String(a[8..<12]) + "-" + String(a[12..<16]) + "-" + String(a[16..<20]) + "-" + String(a[20...])
        return bogusUUIDs.contains(f) ? nil : f
    }

    public static func mac(_ raw: String?) -> String? {
        guard let u = text(raw) else { return nil }
        let h = String(u.filter { !"-:. ".contains($0) })
        guard isHex(h, count: 12), !h.allSatisfy({ $0 == "0" }), !h.allSatisfy({ $0 == "F" }) else { return nil }
        return h
    }

    public static func hexid(_ raw: String?) -> String? {
        guard let u = text(raw) else { return nil }
        return isHex(u, count: 32) && !u.allSatisfy({ $0 == "0" }) ? u : nil
    }

    public static func normalized(_ type: String, _ raw: String?) -> String? {
        switch type {
        case "serial": return serial(raw)
        case "uuid": return uuid(raw)
        case "mac": return mac(raw)
        case "hexid": return hexid(raw)
        default: return nil
        }
    }

    /// H(path, type, raw) = hex(SHA-256(UTF8("ob-dk-h1|" + path + "|" + N_type(raw))))  (INVENTORY.md §4.4)
    public static func fieldHash(_ path: String, _ type: String, _ raw: String?) -> String? {
        guard let n = normalized(type, raw) else { return nil }
        return Hash.sha256Hex(Data("ob-dk-h1|\(path)|\(n)".utf8))
    }
}

public struct InventoryError: Error, CustomStringConvertible, Sendable {
    public let description: String
}

/// raw (platforma yig'gan xom qiymatlar) -> wire (dk-inv-1). gen_vectors.mjs INV_SPEC bilan bir xil.
public enum Inventory {
    indirect enum F {
        case text, plain, hex
        /// 1.1.7: `virt.hypervisor_vendor`: xom matn (bo'sh ham) wire'da matn ("" saqlanadi); xom null -> null (spec vektori). Server: bo'sh bo'lmagan va `Microsoft Hv` dan farqli = `vm_hypervisor`.
        case vendor
        case hash(String, String) // type, path
        case obj([(String, F)])
        case list([(String, F)])
    }

    static let spec: [(String, F)] = [
        ("platform", .obj([("os", .plain), ("os_name", .text), ("os_version", .text), ("os_build", .text), ("arch", .plain), ("kernel", .text),
                           ("distro_id", .text), ("distro_version", .text), ("distro_id_like", .text)])),
        ("tpm", .obj([("present", .plain), ("spec", .text), ("manufacturer", .text), ("vendor_string", .text), ("fw_version", .text), ("kind", .plain)])),
        ("firmware", .obj([("vendor", .text), ("version", .text), ("date", .text), ("uefi", .plain), ("secure_boot", .plain),
                           ("smbios_uuid", .hash("uuid", "firmware.smbios_uuid"))])),
        ("system", .obj([("manufacturer", .text), ("product", .text), ("family", .text), ("serial", .hash("serial", "system.serial")), ("chassis", .plain)])),
        ("board", .obj([("vendor", .text), ("product", .text), ("version", .text), ("serial", .hash("serial", "board.serial"))])),
        ("cpu", .list([("vendor", .text), ("model", .text), ("family", .plain), ("model_id", .plain), ("stepping", .plain), ("cores", .plain),
                       ("threads", .plain), ("id", .hash("serial", "cpu.id"))])),
        ("gpu", .list([("vendor_id", .hex), ("device_id", .hex), ("subsys_id", .hex), ("name", .text), ("vram_mb", .plain), ("serial", .hash("serial", "gpu.serial"))])),
        ("ram", .obj([("total_mb", .plain), ("modules", .list([("slot", .text), ("manufacturer", .text), ("part", .text), ("size_mb", .plain),
                                                                ("speed_mts", .plain), ("serial", .hash("serial", "ram.modules.serial"))]))])),
        ("storage", .list([("system", .plain), ("type", .plain), ("bus", .text), ("model", .text), ("size_gb", .plain),
                           ("serial", .hash("serial", "storage.serial")), ("wwn", .hash("serial", "storage.wwn"))])),
        ("network", .obj([("adapters", .list([("kind", .plain), ("virtual", .plain), ("up", .plain), ("mac", .hash("mac", "network.adapters.mac")),
                                              ("perm_mac", .hash("mac", "network.adapters.perm_mac"))])),
                          ("lan", .list([("ip", .plain), ("prefix", .plain)]))])),
        ("displays", .list([("manufacturer", .text), ("product_code", .text), ("size_cm", .plain), ("resolution", .plain), ("internal", .plain),
                            ("serial", .hash("serial", "displays.serial"))])),
        ("peripherals", .list([("bus", .plain), ("class", .hex), ("vid", .hex), ("pid", .hex), ("serial", .hash("serial", "peripherals.serial"))])),
        ("virt", .obj([("hypervisor_bit", .plain), ("hypervisor_vendor", .vendor), ("vm_vendor_class", .plain), ("container", .plain), ("wsl", .plain),
                       ("remote_session", .plain), ("emulation", .plain)])),
        ("ids", .obj([("machine_guid", .hash("uuid", "ids.machine_guid")), ("machine_id", .hash("hexid", "ids.machine_id"))])),
    ]

    static func wireValue(_ f: F, _ v: JSON) throws -> JSON {
        switch f {
        case .hash(let type, let path): return .str(Norm.fieldHash(path, type, v.string))
        case .text: return Norm.text(v.string) == nil ? .null : .str(Norm.disp(v.string))
        // spec vektori (fingerprint.json): xom null -> wire null (o'zgarmagan); xom MATN (bo'sh "" ham) -> wire matn ("" saqlanadi). macOS xomi DOIM matn.
        case .vendor: return v.isNull ? .null : (Norm.text(v.string) == nil ? .str("") : .str(Norm.disp(v.string)))
        case .hex: return v.isNull ? .null : .str((v.string ?? "").lowercased())
        case .plain: return v
        case .obj(let fields): return try wireObj(fields, v)
        case .list(let fields):
            guard let a = v.array else { throw InventoryError(description: "list expected") }
            return .array(try a.map { try wireObj(fields, $0) })
        }
    }

    /// 1.1.7: `virt` xom bo'limi (MacInventory VA test mock'i uchun YAGONA quruvchi). `hypervisor_bit` = `kern.hv_vmm_present` (yoki VirtualMac modeli);
    /// `hypervisor_vendor` DOIM "" (Apple Silicon'da CPUID yo'q: vendor imzosi yo'q; server `Microsoft Hv` dan farqli bo'sh bo'lmagan qiymatni rad etadi).
    public static func virtRaw(hypervisorBit: Bool, model: String, remoteSession: Bool, rosetta: Bool) -> JSON {
        ["hypervisor_bit": .bool(hypervisorBit), "hypervisor_vendor": .string(""), "vm_vendor_class": .string(model.hasPrefix("VirtualMac") ? "vm" : "oem"),
         "container": nil, "wsl": nil, "remote_session": .bool(remoteSession), "emulation": .string(rosetta ? "rosetta" : "none")]
    }

    static func wireObj(_ fields: [(String, F)], _ raw: JSON) throws -> JSON {
        guard let o = raw.object else { throw InventoryError(description: "object expected") }
        var out = [String: JSON]()
        for (k, f) in fields {
            guard let v = o[k] else { continue }
            if case .hash = f { out[k + "_h"] = try wireValue(f, v) } else { out[k] = try wireValue(f, v) }
        }
        let known = Set(fields.map { $0.0 })
        for k in o.keys where !known.contains(k) { throw InventoryError(description: "unknown inventory field \(k)") }
        return .object(out)
    }

    public static func toWire(_ raw: JSON) throws -> JSON {
        guard let o = raw.object, let ts = o["collected_at"] else { throw InventoryError(description: "collected_at") }
        var w: [String: JSON] = ["schema": "dk-inv-1", "collected_at": ts]
        for (sec, f) in spec { if let v = o[sec] { w[sec] = try wireValue(f, v) } }
        for k in o.keys where k != "collected_at" && !spec.contains(where: { $0.0 == k }) {
            throw InventoryError(description: "unknown section \(k)")
        }
        return .object(w)
    }

    // MARK: komponentlar (INVENTORY.md §5)

    static func nn(_ x: JSON?) -> JSON { x ?? .null }
    static func tx(_ x: JSON?) -> JSON { guard let x, let s = x.string else { return .null }; return .str(Norm.text(s)) }
    static func sc(_ a: [JSON]) -> JSON? { a.allSatisfy { $0.isNull } ? nil : .array(a) }
    static func sortc(_ list: [JSON]) -> JSON {
        let keyed = list.map { (Array(((try? OBCJ1.encode($0)) ?? "").utf8), $0) }
        return .array(keyed.sorted { $0.0.lexicographicallyPrecedes($1.0) }.map { $0.1 })
    }

    public static func lanPrefix(_ ip: String) -> String? {
        let p4 = ip.split(separator: ".", omittingEmptySubsequences: false)
        if p4.count == 4, p4.allSatisfy({ (1...3).contains($0.count) && $0.allSatisfy(\.isASCII) && $0.allSatisfy(\.isNumber) }) {
            return "\(Int(p4[0])!).\(Int(p4[1])!).\(Int(p4[2])!).0/24"
        }
        guard !ip.isEmpty, ip.allSatisfy({ $0.isHexDigit || $0 == ":" }) else { return nil }
        let dbl = ip.components(separatedBy: "::")
        if dbl.count > 2 { return nil }
        let L = dbl[0].isEmpty ? [] : dbl[0].split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        var groups: [String]
        if dbl.count == 2 {
            let R = dbl[1].isEmpty ? [] : dbl[1].split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            let fill = 8 - L.count - R.count
            if fill < 0 { return nil }
            groups = L + Array(repeating: "0", count: fill) + R
        } else { groups = L }
        guard groups.count == 8, groups.allSatisfy({ (1...4).contains($0.count) }) else { return nil }
        return groups.prefix(4).map { String(Int($0, radix: 16)!, radix: 16) }.joined(separator: ":") + "::/64"
    }

    static func sec(_ w: [String: JSON], _ k: String) -> [String: JSON]? { w[k]?.object }

    public static let componentNames: [String] = ["bios", "board", "cpu", "disk", "gpu", "lan", "machine_id", "manufacturer", "model", "net",
                                                  "os", "os_build", "ram", "remote", "screen", "secure_boot", "serial", "sysdisk", "tpm_fw",
                                                  "tpm_mfr", "usb", "virt"]
    public static let defaultHard = ["board", "cpu", "manufacturer", "model", "os", "serial", "sysdisk", "tpm_mfr"]
    public static let defaultSoft = ["bios", "disk", "gpu", "net", "os_build", "ram", "screen", "tpm_fw", "usb"]

    public static func projection(_ name: String, _ wire: JSON) -> JSON? {
        guard let w = wire.object else { return nil }
        let system = sec(w, "system"), board = sec(w, "board"), firmware = sec(w, "firmware"), platform = sec(w, "platform")
        let tpm = sec(w, "tpm"), ram = sec(w, "ram"), virt = sec(w, "virt"), ids = sec(w, "ids"), network = sec(w, "network")
        func list(_ k: String) -> [[String: JSON]]? { w[k]?.array?.compactMap { $0.object } }
        switch name {
        case "manufacturer": return system.flatMap { sc([tx($0["manufacturer"])]) }
        case "model": return system.flatMap { sc([tx($0["product"])]) }
        case "board": return board.flatMap { sc([tx($0["vendor"]), tx($0["product"]), nn($0["serial_h"])]) }
        case "serial": return sc([nn(firmware?["smbios_uuid_h"]), nn(system?["serial_h"])])
        case "cpu": return list("cpu").map { sortc($0.map { c in .array([tx(c["vendor"]), tx(c["model"]), nn(c["family"]), nn(c["model_id"]),
                                                                          nn(c["stepping"]), nn(c["cores"]), nn(c["threads"]), nn(c["id_h"])]) }) }
        case "os": return platform.flatMap { sc([nn($0["os"]), nn($0["arch"])]) }
        case "tpm_mfr": return tpm.flatMap { sc([tx($0["manufacturer"]), nn($0["kind"])]) }
        case "sysdisk":
            guard let s = list("storage") else { return nil }
            let sys = s.filter { $0["system"] == .bool(true) }
            return sys.count == 1 ? .array([tx(sys[0]["model"]), nn(sys[0]["serial_h"]), nn(sys[0]["type"])]) : nil
        case "ram":
            guard let r = ram else { return nil }
            let mods: JSON = r["modules"]?.array.map { arr in sortc(arr.compactMap { $0.object }.map { m in
                .array([tx(m["slot"]), tx(m["manufacturer"]), tx(m["part"]), nn(m["size_mb"]), nn(m["serial_h"])]) }) } ?? .null
            return .array([nn(r["total_mb"]), mods])
        case "gpu": return list("gpu").map { sortc($0.map { g in .array([nn(g["vendor_id"]), nn(g["device_id"]), nn(g["subsys_id"]), nn(g["serial_h"])]) }) }
        case "disk": return list("storage").map { s in sortc(s.filter { $0["system"] != .bool(true) && $0["type"] != .string("usb") }
                .map { d in .array([tx(d["model"]), nn(d["serial_h"]), nn(d["type"]), nn(d["size_gb"])]) }) }
        case "screen": return list("displays").map { sortc($0.map { d in .array([tx(d["manufacturer"]), tx(d["product_code"]), nn(d["serial_h"]), nn(d["internal"])]) }) }
        case "usb": return list("peripherals").map { sortc($0.map { p in .array([nn(p["bus"]), nn(p["vid"]), nn(p["pid"]), nn(p["serial_h"])]) }) }
        case "net":
            guard let ad = network?["adapters"]?.array?.compactMap({ $0.object }) else { return nil }
            return sortc(ad.filter { $0["virtual"] != .bool(true) }.map { a in
                let pm = nn(a["perm_mac_h"])
                return .array([nn(a["kind"]), pm.isNull ? nn(a["mac_h"]) : pm])
            })
        case "bios": return firmware.flatMap { sc([tx($0["vendor"]), tx($0["version"]), tx($0["date"])]) }
        case "os_build": return platform.flatMap { sc([tx($0["os_version"]), tx($0["os_build"])]) }
        case "tpm_fw": return tpm.flatMap { sc([tx($0["fw_version"])]) }
        case "lan":
            guard let lan = network?["lan"]?.array?.compactMap({ $0.object }) else { return nil }
            return sortc(lan.map { l in
                let ip: String
                switch l["ip"] { case .string(let s): ip = s; case .int(let i): ip = String(i); default: ip = "null" }
                return .array([.str(lanPrefix(ip))])
            })
        case "virt": return virt.flatMap { sc([nn($0["hypervisor_bit"]), tx($0["hypervisor_vendor"]), nn($0["vm_vendor_class"]), nn($0["container"]),
                                               nn($0["wsl"]), nn($0["emulation"])]) }
        case "remote": return virt.flatMap { sc([nn($0["remote_session"])]) }
        case "machine_id": return ids.flatMap { sc([nn($0["machine_guid_h"]), nn($0["machine_id_h"])]) }
        case "secure_boot": return firmware.flatMap { sc([nn($0["uefi"]), nn($0["secure_boot"])]) }
        default: return nil
        }
    }

    public struct Fingerprint: Sendable {
        public let projections: [String: JSON]
        public let components: [String: String?]
        public let fpAll: String
        public let fpHard: String

        /// `fp` obyekti (common.json#/$defs/fp)
        public var wire: JSON {
            var c = [String: JSON]()
            for (k, v) in components { c[k] = .str(v) }
            return ["v": 1, "components": .object(c), "all": .string(fpAll)]
        }
    }

    public static func fingerprint(_ wire: JSON, hard: [String] = defaultHard) throws -> Fingerprint {
        var proj = [String: JSON](), comps = [String: String?]()
        for n in componentNames {
            let p = projection(n, wire)
            proj[n] = p ?? .null
            comps.updateValue(try p.map { Hash.sha256Hex(try domainMessage("ob.dk.fp.v1", ["c": .string(n), "v": $0])) }, forKey: n)
        }
        func agg(_ tag: String, _ names: [String]) throws -> String {
            let v = JSON.array(names.sorted().map { .array([.string($0), .str(comps[$0] ?? nil)]) })
            return Hash.sha256Hex(try domainMessage("ob.dk.fp.v1", ["c": .string(tag), "v": v]))
        }
        return Fingerprint(projections: proj, components: comps, fpAll: try agg("_all", componentNames), fpHard: try agg("_hard", hard))
    }

    // MARK: drift (INVENTORY.md §7.1) — ilovada faqat jurnal uchun (TAVSIYA), server SHART

    public struct DriftPolicy: Sendable {
        public var hard = Inventory.defaultHard, soft = Inventory.defaultSoft
        public var hardMissing = "hard", hardAction = "quarantine"
        public var softBurst = 3, priorSoft24h = 0
        public init() {}
    }

    public struct Drift: Equatable, Sendable {
        public var hard: [String] = [], soft: [String] = [], signal: [String] = []
        public var verdict = "none"
        public var reason: String?
    }

    public static func classifyDrift(old: [String: String?], new: [String: String?], policy: DriftPolicy) -> Drift {
        var r = Drift()
        for n in Set(old.keys).union(new.keys).sorted() {
            let o = old[n] ?? nil, w = new[n] ?? nil
            if o == w { continue }
            if policy.hard.contains(n) {
                if o != nil && w != nil { r.hard.append(n) } else if o != nil { if policy.hardMissing == "soft" { r.soft.append(n) } else { r.hard.append(n) } } else { r.soft.append(n) }
            } else if policy.soft.contains(n) { r.soft.append(n) } else { r.signal.append(n) }
        }
        if !r.hard.isEmpty { r.verdict = policy.hardAction == "quarantine" ? "quarantine" : "flag"; r.reason = "hard_drift" }
        else if !r.soft.isEmpty {
            if policy.softBurst > 0 && policy.priorSoft24h + r.soft.count > policy.softBurst { r.verdict = "quarantine"; r.reason = "soft_burst" }
            else { r.verdict = "flag"; r.reason = "soft_drift" }
        } else if !r.signal.isEmpty { r.verdict = "note"; r.reason = "signal" }
        return r
    }
}
