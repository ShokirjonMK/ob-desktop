// FAQAT TEST: soxta App Attest (format "ob-mock-appattest"), soxta platforma (Mac'ga o'xshash inventar), xotiradagi ombor.
// Haqiqiy App Attest (CBOR "apple-appattest", Apple Root CA, aclBlob) faqat Mac'da va haqiqiy serverda tekshiriladi.
import Foundation
import ObCore

public final class FakeAttester: AppAttester, @unchecked Sendable {
    let lock = NSLock()
    var keys: [String: SoftwareSigner] = [:]
    var counters: [String: Int64] = [:]
    public var supported: Bool
    public var invalidateNext = false
    public init(supported: Bool = true) { self.supported = supported }

    public var isSupported: Bool { supported }

    public func generateKey() async throws -> String {
        let k = SoftwareSigner()
        let id = Hash.sha256(k.publicKeySPKI).base64EncodedString() // Apple: standart base64
        lock.withLock { keys[id] = k; counters[id] = 0 }
        return id
    }

    func key(_ id: String) throws -> SoftwareSigner {
        try lock.withLock {
            if invalidateNext { invalidateNext = false; keys.removeAll(); throw AttestError.invalidKey }
            guard let k = keys[id] else { throw AttestError.invalidKey }
            return k
        }
    }

    /// Soxta attestatsiya: kanonik JSON {fmt, key_id, pub, cdh, sig = ES256(attest kaliti, "att"||cdh)}.
    public func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        let k = try key(keyId)
        var m = Data("att".utf8); m.append(clientDataHash)
        let doc: JSON = ["fmt": "ob-mock-appattest", "key_id": .string(B64U.fromStandard(keyId)!), "pub": .string(B64U.encode(k.publicKeySPKI)),
                         "cdh": .string(Hex.encode(clientDataHash)), "sig": .string(B64U.encode(try k.sign(m)))]
        return try OBCJ1.bytes(doc)
    }

    public static let appId = "OBTEST0001.uz.openbudget.desktop"

    /// Haqiqiy formatdagi assertion (CBOR {signature: DER, authenticatorData: rpIdHash||flags||counter}), dasturiy kalit bilan.
    public func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        let k = try key(keyId)
        let c: Int64 = lock.withLock { counters[keyId, default: 0] += 1; return counters[keyId]! }
        var ad = Hash.sha256(Data(FakeAttester.appId.utf8))
        ad.append(0)
        for i in stride(from: 24, through: 0, by: -8) { ad.append(UInt8((UInt64(c) >> UInt64(i)) & 0xff)) }
        let sig = try k.signDER(Hash.sha256(ad + clientDataHash))
        return CBOREncoder.encode(.map([(.text("signature"), .bytes(sig)), (.text("authenticatorData"), .bytes(ad))]))
    }
}

/// FAQAT TEST: CBOR kodlovchi (aniq uzunlik).
public enum CBOREncoder {
    static func head(_ major: UInt8, _ n: UInt64) -> Data {
        if n < 24 { return Data([major << 5 | UInt8(n)]) }
        if n < 0x100 { return Data([major << 5 | 24, UInt8(n)]) }
        if n < 0x10000 { return Data([major << 5 | 25, UInt8(n >> 8), UInt8(n & 0xff)]) }
        return Data([major << 5 | 26, UInt8(n >> 24 & 0xff), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)])
    }
    public static func encode(_ v: CBOR) -> Data {
        switch v {
        case .int(let i): return i >= 0 ? head(0, UInt64(i)) : head(1, UInt64(-1 - i))
        case .bytes(let d): return head(2, UInt64(d.count)) + d
        case .text(let s): return head(3, UInt64(s.utf8.count)) + Data(s.utf8)
        case .array(let a): return a.reduce(head(4, UInt64(a.count))) { $0 + encode($1) }
        case .map(let m): return m.reduce(head(5, UInt64(m.count))) { $0 + encode($1.0) + encode($1.1) }
        case .bool(let b): return Data([b ? 0xf5 : 0xf4])
        case .null: return Data([0xf6])
        }
    }
}

/// Mac'ga o'xshash xom inventar (ObMac/Inventory.swift bir xil shaklni yig'adi).
public final class FakeProbe: PlatformProbe, @unchecked Sendable {
    public var serial = "C02FAKE1234X"
    public var uuid = "8F3C2A10-5B6D-4E7F-9A1B-2C3D4E5F6A7B"
    public var post = Posture(appleSilicon: true, osMajor: 27, vm: false, rosetta: false, sipEnabled: true, security: "full", hwModel: "Mac15,6", osVersion: "27.1")
    public var flags: Set<String> = []
    public var codeSig = "valid"
    public var usbCount = 1
    public init() {}

    public func posture() -> Posture { post }

    public func inventoryRaw(sections: [String: Bool], nowMs: Int64) -> JSON {
        var periph = [JSON]()
        for i in 0..<usbCount { periph.append(["bus": "usb", "class": "03", "vid": "05AC", "pid": .string(String(format: "%04X", 0x0250 + i)), "serial": nil]) }
        var o: [String: JSON] = [
            "collected_at": .int(nowMs),
            "platform": ["os": "macos", "os_name": "macOS", "os_version": "27.1", "os_build": "27B74", "arch": "arm64", "kernel": "Darwin 27.1.0"],
            "tpm": ["present": false, "manufacturer": nil, "kind": "unknown"],
            "firmware": ["vendor": "Apple Inc.", "version": "iBoot-13822.41.1", "date": nil, "uefi": false, "secure_boot": nil, "smbios_uuid": .string(uuid)],
            "system": ["manufacturer": "Apple Inc.", "product": "Mac15,6", "family": nil, "serial": .string(serial), "chassis": "laptop"],
            "board": ["vendor": "Apple Inc.", "product": "J514sAP", "version": nil, "serial": nil],
            "cpu": [["vendor": "Apple", "model": "Apple M3 Pro", "family": nil, "model_id": nil, "stepping": nil, "cores": 12, "threads": 12, "id": nil]],
            "storage": [["system": true, "type": "nvme", "bus": "Apple Fabric", "model": "APPLE SSD AP1024Z", "size_gb": 1000, "serial": "0ba0123456789abc", "wwn": nil]],
            "virt": Inventory.virtRaw(hypervisorBit: post.vm, model: post.vm ? "VirtualMac2,1" : "Mac15,6", remoteSession: false, rosetta: post.rosetta),
        ]
        if sections["gpu"] ?? true { o["gpu"] = [] }
        if sections["ram"] ?? true { o["ram"] = ["total_mb": 18432] }
        if sections["network"] ?? true {
            var net: [String: JSON] = ["adapters": [["kind": "wifi", "virtual": false, "up": true, "mac": "8A:11:22:33:44:55", "perm_mac": "F4:D4:88:01:02:03"]]]
            if sections["lan"] ?? true { net["lan"] = [["ip": "192.168.1.23", "prefix": 24]] }
            o["network"] = .object(net)
        }
        if sections["displays"] ?? true { o["displays"] = [["manufacturer": "APP", "product_code": "a050", "size_cm": [30, 19], "resolution": "3024x1964", "internal": true, "serial": nil]] }
        if sections["peripherals"] ?? true { o["peripherals"] = .array(periph) }
        if sections["ids"] ?? true { o["ids"] = ["machine_guid": nil, "machine_id": nil] }
        return .object(o)
    }

    public func tamper() -> TamperReport {
        TamperReport(binSHA256: String(repeating: "ab", count: 32), codeSig: codeSig, signer: String(repeating: "cd", count: 32), flags: flags)
    }
}

public final class MemoryStore: StateStore, @unchecked Sendable {
    let lock = NSLock()
    var s: PersistedState?
    public init() {}
    public func load() -> PersistedState? { lock.withLock { s } }
    public func save(_ x: PersistedState) { lock.withLock { s = x } }
    public func wipe() { lock.withLock { s = nil } }
}
