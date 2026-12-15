// CRYPTO-v2 §3 (kalit sertifikatlari, KRL) va §12 (dk-release-2 / dk-rollout-2, ilova qarori). Windows ReleaseV2.cs bilan bir xil tartib.
// Vektorlar: spec/test-vectors/v2-kcert.json (cases, krl_cases), v2-release.json (update). Maxfiy qiymat yo'q: faqat ochiq kalitlar.
import Foundation

/// Build'ga tikilgan ROOT kaliti (CRYPTO-v2 §3.1): kid + Ed25519 ochiq kaliti (32 bayt).
public struct RootKey: Sendable, Equatable {
    public let kid: String, pub: Data
    public init(kid: String, pub: Data) { self.kid = kid; self.pub = pub }
}

public enum KeyCerts {
    public static let day: Int64 = 86_400_000
    private static let kidV2 = try! NSRegularExpression(pattern: "^(ShokirjonMK|MKdev)-(root|srv|rel|upd)-[0-9]{4}([0-9]{4})?[a-z]?$")

    static func isKid(_ s: String) -> Bool { kidV2.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil }
    /// Kanal: "prod" (ShokirjonMK) yoki "dev" (MKdev).
    public static func label(_ channel: String, _ name: String) -> String { (channel == "prod" ? "ShokirjonMK" : "MKdev") + "/ob-desktop/v2/" + name }
    public static func envOfKid(_ kid: String) -> String? { kid.hasPrefix("ShokirjonMK-") ? "prod" : kid.hasPrefix("MKdev-") ? "dev" : nil }
    public static func roleOfKid(_ kid: String) -> String? {
        let p = kid.split(separator: "-", omittingEmptySubsequences: false)
        return isKid(kid) && p.count >= 3 ? String(p[1]) : nil
    }
    public static func maxLife(_ role: String) -> Int64 { role == "rel" ? 400 * day : 30 * day }

    /// kch = hex(SHA-256(OB-CJ1(kcert, sig bilan))).
    public static func kch(_ kc: JSON) throws -> String { Hash.sha256Hex(try OBCJ1.bytes(kc)) }

    /// Tartib normativ (§3.4), birinchi xato bilan to'xtaydi. Natija: "ok" yoki xato kodi.
    public static func check(_ kc: JSON, channel: String, roots: [RootKey], now: Int64, roles: [String], revoked: Set<String>) -> String {
        guard kc["typ"]?.string == "dk-kcert-2", kc["alg"]?.string == "ed25519",
              let kid = kc["kid"]?.string, let iss = kc["iss"]?.string, let role = kc["role"]?.string, isKid(kid), isKid(iss) else { return "bad_schema" }
        guard envOfKid(kid) == channel, kc["env"]?.string == channel, envOfKid(iss) == channel else { return "E-KC-2" }
        guard let root = roots.first(where: { $0.kid == iss }), let sigS = kc["sig"]?.string, let sig = B64U.decode(sigS), sig.count == 64,
              let msg = try? domainMessage(label(channel, "kcert"), kc.removing("sig")),
              Ed25519.verify(publicRaw: root.pub, message: msg, signature: sig) else { return "E-KC-1" }
        guard roleOfKid(kid) == role, roles.contains(role) else { return "E-KC-5" }
        guard let nb = kc["nb"]?.int, let na = kc["na"]?.int else { return "bad_schema" }
        if na <= nb || na - nb > maxLife(role) { return "E-KC-3" }
        if now < nb || now >= na { return "E-KC-3" }
        if revoked.contains(kid) { return "E-KC-4" }
        guard let pubS = kc["pub"]?.string, B64U.decode(pubS)?.count == 32 else { return "bad_schema" }
        return "ok"
    }

    /// KRL: kanal (E-KC-2) -> ROOT imzosi (E-KC-1) -> seq >= saqlangan (E-KC-6).
    public static func checkKRL(_ krl: JSON, channel: String, roots: [RootKey], heldSeq: Int64) -> String {
        guard krl["typ"]?.string == "dk-krl-2", let iss = krl["iss"]?.string, roleOfKid(iss) == "root" else { return "bad_schema" }
        guard envOfKid(iss) == channel else { return "E-KC-2" }
        guard let root = roots.first(where: { $0.kid == iss }), let sigS = krl["sig"]?.string, let sig = B64U.decode(sigS), sig.count == 64,
              let msg = try? domainMessage(label(channel, "krl"), krl.removing("sig")),
              Ed25519.verify(publicRaw: root.pub, message: msg, signature: sig) else { return "E-KC-1" }
        guard krl.object?.count == 6,
              let seq = krl["seq"]?.int, seq >= 1,
              let issued = krl["iat"]?.int, (1_600_000_000_000...4_102_444_800_000).contains(issued),
              let revoked = krl["revoked"]?.array, revoked.count <= 500,
              revoked.allSatisfy({ $0.string.map(isKid) == true }) else { return "bad_schema" }
        return seq < heldSeq ? "E-KC-6" : "ok"
    }

    /// ONLINE/RELEASE kalit bilan imzolangan hujjat: kcert, keyin kid + kch + imzo (hujjat yorlig'i bilan).
    public static func checkDoc(_ doc: JSON, labelName: String, kc: JSON?, channel: String, roots: [RootKey], now: Int64, roles: [String], revoked: Set<String>) -> String {
        guard let kc = kc else { return "kcert_missing" }
        let r = check(kc, channel: channel, roots: roots, now: now, roles: roles, revoked: revoked)
        if r != "ok" { return r }
        guard let kid = kc["kid"]?.string, let h = try? kch(kc), let pubS = kc["pub"]?.string, let pub = B64U.decode(pubS) else { return "bad_schema" }
        guard doc["kid"]?.string == kid, doc["kch"]?.string == h else { return "kid_mismatch" }
        guard let sigS = doc["sig"]?.string, let sig = B64U.decode(sigS), sig.count == 64,
              let msg = try? domainMessage(label(channel, labelName), doc.removing("sig")) else { return "bad_signature" }
        return Ed25519.verify(publicRaw: pub, message: msg, signature: sig) ? "ok" : "bad_signature"
    }
}

/// Yangilanish qarori kirishlari (v2-release.json -> update.input).
public struct UpdateInput: Sendable {
    public var now: Int64
    public var platform: String, arch: String, deviceId: String, installed: String
    public var manifest: JSON, rollout: JSON
    public var relKcert: JSON?, rolloutKcert: JSON?
    /// Kalit kanali: "prod" yoki "dev" (ROOT/kid prefiksi).
    public var channel: String
    /// Build kanali (stable|pilot); nil = tekshirilmaydi. Mos kelmasa E-UP-1 (§12.2.6).
    public var appChannel: String?
    public var roots: [RootKey]
    public var revoked: Set<String>
    /// nil = fayl hali yuklanmagan ("download").
    public var fileSha256: String?
    public var fileSize: Int64
    public var osSigValid: Bool
    public var osSigner: String?
    public var buildPins: [String]
    public init(now: Int64, platform: String, arch: String, deviceId: String, installed: String, manifest: JSON, rollout: JSON, relKcert: JSON?, rolloutKcert: JSON?,
                channel: String, appChannel: String?, roots: [RootKey], revoked: Set<String>, fileSha256: String?, fileSize: Int64, osSigValid: Bool, osSigner: String?, buildPins: [String]) {
        self.now = now; self.platform = platform; self.arch = arch; self.deviceId = deviceId; self.installed = installed; self.manifest = manifest; self.rollout = rollout
        self.relKcert = relKcert; self.rolloutKcert = rolloutKcert; self.channel = channel; self.appChannel = appChannel; self.roots = roots; self.revoked = revoked
        self.fileSha256 = fileSha256; self.fileSize = fileSize; self.osSigValid = osSigValid; self.osSigner = osSigner; self.buildPins = buildPins
    }
}

public struct UpdateDecision: Equatable, Sendable {
    public let action: String   // install | download | wait | reject
    public let code: String?    // E-UP-n | halted | rollout_invalid
    public let detail: String   // jurnal uchun sabab (maxfiy qiymatsiz)
}

public enum UpdatePolicy {
    /// Tartib normativ (§12.2 qadam 4): manifest zanjiri + oyna + platforma + kanal (E-UP-1) -> rollout (wait) -> halted (wait) -> pasaytirish (E-UP-5)
    /// -> SHA-256 + hajm (E-UP-2) -> OS imzosi (E-UP-3) -> imzolovchi manifestda VA build pinlarida (E-UP-4) -> install.
    public static func decide(_ c: UpdateInput) -> UpdateDecision {
        func rej(_ code: String, _ d: String) -> UpdateDecision { .init(action: "reject", code: code, detail: d) }
        func wait(_ code: String, _ d: String) -> UpdateDecision { .init(action: "wait", code: code, detail: d) }
        let m = c.manifest, r = c.rollout
        let rc = KeyCerts.checkDoc(m, labelName: "release", kc: c.relKcert, channel: c.channel, roots: c.roots, now: c.now, roles: ["rel"], revoked: c.revoked)
        if rc != "ok" { return rej("E-UP-1", "release:doc:" + rc) }
        guard m["typ"]?.string == "dk-release-2", let nb = m["nb"]?.int, let na = m["na"]?.int, let ver = m["version"]?.string,
              let plat = m["platform"]?.string, let arch = m["arch"]?.string else { return rej("E-UP-1", "release:typ") }
        if c.now < nb || c.now > na { return rej("E-UP-1", "release:time") }
        if plat != c.platform || arch != c.arch { return rej("E-UP-1", "release:platform") }
        if let ac = c.appChannel, m["channel"]?.string != ac { return rej("E-UP-1", "release:channel") }
        let kc = KeyCerts.checkDoc(r, labelName: "rollout", kc: c.rolloutKcert, channel: c.channel, roots: c.roots, now: c.now, roles: ["upd", "srv"], revoked: c.revoked)
        if kc != "ok" { return wait("rollout_invalid", "rollout:doc:" + kc) }
        guard r["typ"]?.string == "dk-rollout-2", let did = r["device_id"]?.string, let iat = r["iat"]?.int, let exp = r["exp"]?.int, let rv = r["version"]?.string
        else { return wait("rollout_invalid", "rollout:typ") }
        if did != c.deviceId { return wait("rollout_invalid", "rollout:device") }
        if c.now < iat || c.now >= exp { return wait("rollout_invalid", "rollout:time") }
        if rv != ver { return wait("rollout_invalid", "rollout:version") }
        if r["halted"]?.bool == true { return wait("halted", "rollout:halted") }
        let downgradeOk = m["allow_downgrade"]?.bool == true
        guard let cmp = try? Version.compare(ver, c.installed) else { return rej("E-UP-1", "release:version") }
        if cmp <= 0 && !downgradeOk { return rej("E-UP-5", "version") }
        guard let fileSha = c.fileSha256 else { return .init(action: "download", code: nil, detail: "") }
        guard fileSha == m["sha256"]?.string, c.fileSize == m["size"]?.int else { return rej("E-UP-2", "file") }
        if !c.osSigValid { return rej("E-UP-3", "os_signature") }
        let inManifest = (m["signers"]?.array ?? []).contains { $0.string == c.osSigner }
        guard let signer = c.osSigner, inManifest, c.buildPins.contains(signer) else { return rej("E-UP-4", "signer") }
        return .init(action: "install", code: nil, detail: "")
    }
}
