// Protokol freymlari va imzolangan hujjatlar quruvchilari (PROTOCOL.md §5-6, CRYPTO.md §8.3, TAMPER.md §2, LOCAL-PORT §5)
// hamda macOS qo'shimchasi (apple_se: App Attest bog'lovchilari, `link_sign` freymi) — docs/SPEC-QOSHIMCHA.md.
import Foundation

public enum Labels {
    public static let req = "ob.dk.req.v1"
    public static let hello = "ob.dk.ws.hello.v1"
    public static let hb = "ob.dk.hb.v1"
    public static let vote = "ob.dk.vote.v1"
    public static let link = "ob.dk.link.v1"
    public static let fp = "ob.dk.fp.v1"
    /// PROTOCOL §4.4 (url_scheme): link_claim imzosi
    public static let linkClaim = "ob.dk.link.claim.v1"
    /// APPLE.md / apple.json: App Attest clientData (ro'yxat) va Secure Enclave DSK bog'lash imzosi
    public static let appleAttest = "ob.dk.apple.attest.v1"
    /// APPLE.md §4.7 (Mac App Store yig'masi): serial_hash/uuid_hash o'rnida DeviceCheck tokeni xeshi (`dc`)
    public static let appleAttestStore = "ob.dk.apple.attest.store.v1"
    public static let appleDSK = "ob.dk.apple.dsk.v1"
}

public struct AppInfo: Sendable, Equatable {
    public var version: String
    public var build: String?
    public var platform = "macos"
    public var arch = "arm64"
    public var channel = "stable"
    public init(version: String, build: String? = nil, channel: String = "stable") { self.version = version; self.build = build; self.channel = channel }

    public var json: JSON {
        var o: [String: JSON] = ["version": .string(version), "platform": .string(platform), "arch": .string(arch), "channel": .string(channel)]
        if let build { o["build"] = .string(build) }
        return .object(o)
    }
    /// X-DK-App: <platform>/<arch>/<version>/<channel>
    public var header: String { "\(platform)/\(arch)/\(version)/\(channel)" }
}

// MARK: tamper (dk-tamper-1)

public struct TamperReport: Sendable, Equatable {
    public var binSHA256: String
    public var codeSig: String // valid | untrusted_root | invalid | unsigned | unsupported | error
    public var signer: String?
    public var flags: Set<String>
    public var mods: Set<String>
    public init(binSHA256: String, codeSig: String, signer: String? = nil, flags: Set<String> = [], mods: Set<String> = []) {
        self.binSHA256 = binSHA256; self.codeSig = codeSig; self.signer = signer; self.flags = flags; self.mods = mods
    }

    /// TAMPER §3 (v1 katalogi) + SPEC-QOSHIMCHA §5 (macOS uchun taklif: server katalogiga qo'shilgach yuboriladi).
    /// Server katalogi (spec TAMPER §3, tamper.json client_flags): 10 nom. `integrity_fail` = o'z imzosi buzilgan (default block_vote);
    /// `browser_debug` Mac'da ishlatilmaydi (ro'yxatda turadi); debugger signali = mavjud `debugger` (alohida `debugger_detected` YO'Q).
    public static let catalogV1: Set<String> = ["automation_tool", "bin_location", "browser_debug", "debugger", "hook", "injected_input", "integrity_fail",
                                                "preload", "remote_control", "remote_session"]
    /// macOS posture o'zi `register/begin.posture` va App Attest aclBlob orqali serverga boradi (APPLE.md §4.2); bu nomlar faqat
    /// server katalogiga qo'shilgach (SPEC-QOSHIMCHA §4) heartbeat'da ham yuboriladi.
    public static let macProposed: Set<String> = ["sip_disabled", "vm", "rosetta"]

    static func sortedBytes(_ s: Set<String>) -> [String] { s.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) } }

    /// `extendedFlags = false`: faqat v1 katalogidagi nomlar (eski server `unknown_flag` qilmasin).
    public func json(extendedFlags: Bool) -> JSON {
        let allowed = extendedFlags ? TamperReport.catalogV1.union(TamperReport.macProposed) : TamperReport.catalogV1
        let f = TamperReport.sortedBytes(flags.intersection(allowed)).prefix(16)
        var o: [String: JSON] = ["v": 1, "bin_sha256": .string(binSHA256), "code_sig": .string(codeSig), "flags": .array(f.map { .string($0) })]
        if let signer { o["signer"] = .string(signer) }
        let m = TamperReport.sortedBytes(Set(mods.map { $0.lowercased() }.filter { regexMatch("^[a-z0-9][a-z0-9._+-]{0,63}$", $0) != nil })).prefix(16)
        if !m.isEmpty { o["mods"] = .array(m.map { .string($0) }) }
        return .object(o)
    }

    /// Server tomonidagi sxema qoidasi: flags/mods bayt tartibida, takrorsiz, mods bo'sh emas.
    public static func schemaOK(_ t: JSON) -> Bool {
        guard let flags = t["flags"]?.array?.compactMap({ $0.string }) else { return false }
        func sortedUnique(_ a: [String]) -> Bool {
            zip(a, a.dropFirst()).allSatisfy { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
        }
        if !sortedUnique(flags) { return false }
        if let mods = t["mods"] {
            guard let m = mods.array?.compactMap({ $0.string }), !m.isEmpty, sortedUnique(m) else { return false }
        }
        return t["v"] == 1 && t["bin_sha256"]?.string?.count == 64 && t["code_sig"]?.string != nil
    }
}

// MARK: freymlar (sig = ES256(SE kaliti) over M(label, freym sig'siz))

public enum Frames {
    /// Mac: `sig` = ES256(DSK), ixtiyoriy `assertion` (App Attest) — ikkalasi M(label, freym - sig - assertion) ustida (APPLE.md §7).
    public static func signed(_ doc: JSON, label: String, signer: DeviceSigner, assertion: String? = nil) throws -> JSON {
        var f = doc.setting("sig", .string(try signer.signDoc(label, doc)))
        if let assertion { f = f.setting("assertion", .string(assertion)) }
        return f
    }

    public static func helloDoc(deviceId: String, app: AppInfo, cfgSeq: Int64, n: String, ts: Int64, localPort: Int?, tamper: JSON? = nil) -> JSON {
        var d: JSON = ["t": "hello", "proto": 1, "device_id": .string(deviceId), "app": app.json, "cfg_seq": .int(cfgSeq), "n": .string(n), "ts": .int(ts)]
        if let localPort, (1024...65535).contains(localPort) { d = d.setting("local_port", .int(Int64(localPort))) }
        if let tamper { d = d.setting("tamper", tamper) } // 1.1.0: integrity_fail/debugger hello'da ham
        return d
    }

    public static func hello(deviceId: String, app: AppInfo, cfgSeq: Int64, n: String, ts: Int64, localPort: Int?, signer: DeviceSigner,
                             assertion: String? = nil) throws -> JSON {
        try signed(helloDoc(deviceId: deviceId, app: app, cfgSeq: cfgSeq, n: n, ts: ts, localPort: localPort), label: Labels.hello, signer: signer, assertion: assertion)
    }

    /// `sign = false` faqat `hb_sign_every > 1` va `seq % N != 0` bo'lganda.
    public static func hbDoc(deviceId: String, seq: Int64, n: String, ts: Int64, state: String, fpAll: String, tamper: JSON?) -> JSON {
        var d: JSON = ["t": "hb", "device_id": .string(deviceId), "seq": .int(seq), "n": .string(n), "ts": .int(ts), "state": .string(state), "fp_all": .string(fpAll)]
        if let tamper { d = d.setting("tamper", tamper) }
        return d
    }

    public static func hb(deviceId: String, seq: Int64, n: String, ts: Int64, state: String, fpAll: String, tamper: JSON?,
                          signer: DeviceSigner, sign: Bool = true, assertion: String? = nil) throws -> JSON {
        let d = hbDoc(deviceId: deviceId, seq: seq, n: n, ts: ts, state: state, fpAll: fpAll, tamper: tamper)
        return sign ? try signed(d, label: Labels.hb, signer: signer, assertion: assertion) : d
    }

    /// Vote intent: oynasiz, avtomatik (approve = true). Imzosiz hujjat App Attest assertion'ning clientData'si (SPEC-QOSHIMCHA §4).
    public static func intentDoc(offer: Offer, ts: Int64, approve: Bool, fpAll: String, appVersion: String, tamper: JSON?) -> JSON {
        var d: JSON = ["typ": "dk-vote-intent-1", "offer_id": .string(offer.offerId), "device_id": .string(offer.deviceId),
                       "initiative_id": .string(offer.initiativeId), "season_id": .string(offer.seasonId), "n": .string(offer.n),
                       "ts": .int(ts), "approve": .bool(approve), "fp_all": .string(fpAll), "app_version": .string(appVersion)]
        if let tamper { d = d.setting("tamper", tamper) }
        return d
    }

    /// LOCAL-PORT §5 / SPEC-QOSHIMCHA §6: {device_id, ch, ts} — ikkala kanalda (mahalliy port va obvote://link) bir xil hujjat.
    public static func linkDoc(deviceId: String, challenge: String, ts: Int64) -> JSON {
        ["device_id": .string(deviceId), "ch": .string(challenge), "ts": .int(ts)]
    }

    public static func linkResult(deviceId: String, challenge: String, ts: Int64, signer: DeviceSigner, assertion: String? = nil) throws -> JSON {
        let sig = try signer.signDoc(Labels.link, linkDoc(deviceId: deviceId, challenge: challenge, ts: ts))
        var f: JSON = ["t": "link_result", "device_id": .string(deviceId), "ts": .int(ts), "sig": .string(sig)]
        if let assertion { f = f.setting("assertion", .string(assertion)) }
        return f
    }

    /// PROTOCOL §4.4: url_scheme ulash da'vosi. sig = ES256(DSK) over M("ob.dk.link.claim.v1", {link_id, challenge, reg, ts}).
    /// `app_attest` (macOS) — Engine qo'shadi: assertion, clientDataHash = SHA-256(o'sha xabar).
    public static func linkClaimDoc(linkId: String, challenge: String, reg: String, ts: Int64) -> JSON {
        ["link_id": .string(linkId), "challenge": .string(challenge), "reg": .string(reg), "ts": .int(ts)]
    }

    public static func linkClaim(linkId: String, challenge: String, reg: String, ts: Int64, signer: DeviceSigner, appAttest: JSON?) throws -> JSON {
        let d = linkClaimDoc(linkId: linkId, challenge: challenge, reg: reg, ts: ts)
        var f = d.setting("t", "link_claim").setting("sig", .string(try signer.signDoc(Labels.linkClaim, d)))
        if let appAttest { f = f.setting("app_attest", appAttest) }
        return f
    }

    public static func isNonce16(_ s: String) -> Bool { regexMatch("^[A-Za-z0-9_-]{22}$", s) != nil }
    public static func isNonce32(_ s: String) -> Bool { regexMatch("^[A-Za-z0-9_-]{43}$", s) != nil && B64U.decode(s)?.count == 32 }
}

// MARK: HTTP so'rov imzosi (CRYPTO.md §8.3)

public enum SignedRequest {
    public static func doc(deviceId: String, method: String, pathWithQuery: String, ts: Int64, nonce: String, body: Data) -> JSON {
        ["d": .string(deviceId), "m": .string(method), "p": .string(pathWithQuery), "ts": .int(ts), "n": .string(nonce),
         "b": .string(Hash.sha256Hex(body))]
    }

    public static func headers(deviceId: String, method: String, pathWithQuery: String, ts: Int64, nonce: String = SecureRandom.nonce16(),
                               body: Data, signer: DeviceSigner) throws -> [String: String] {
        let d = doc(deviceId: deviceId, method: method, pathWithQuery: pathWithQuery, ts: ts, nonce: nonce, body: body)
        return ["X-DK-Device": deviceId, "X-DK-Ts": String(ts), "X-DK-Nonce": nonce, "X-DK-Sig": try signer.signDoc(Labels.req, d)]
    }

    /// APPLE.md §7: `X-DK-Assert` = App Attest assertion, clientDataHash = SHA-256(M("ob.dk.req.v1", doc)) — imzo satri o'zgarmaydi.
    public static func clientDataHash(deviceId: String, method: String, pathWithQuery: String, ts: Int64, nonce: String, body: Data) throws -> Data {
        Hash.sha256(try domainMessage(Labels.req, doc(deviceId: deviceId, method: method, pathWithQuery: pathWithQuery, ts: ts, nonce: nonce, body: body)))
    }
}

// MARK: apple_se (spec APPLE.md, test-vectors/apple.json)

public enum AppleBinding {
    /// identity: serial_hash = H("system.serial","serial",IOPlatformSerialNumber), uuid_hash = H("firmware.smbios_uuid","uuid",IOPlatformUUID)
    /// — inventardagi `system.serial_h` va `firmware.smbios_uuid_h` bilan bir xil qiymat.
    public static func identity(wire: JSON) -> (serial: String, uuid: String)? {
        guard let s = wire["system"]?["serial_h"]?.string, let u = wire["firmware"]?["smbios_uuid_h"]?.string else { return nil }
        return (s, u)
    }

    /// Server tomoni (va test): reg_input = "reg1|desktop|mac|" + hex(SHA-256(serial_hash + "|" + uuid_hash)); reg_source = hex(SHA-256(reg_input))
    public static func regInput(serialHash: String, uuidHash: String) -> String {
        "reg1|desktop|mac|" + Hash.sha256Hex(Data((serialHash + "|" + uuidHash).utf8))
    }

    /// begin `attestation.apple_se` bloki.
    public static func beginBlock(dskSPKI: Data, hwModel: String, os: String, posture: Posture, channel: String? = nil) -> JSON {
        // APPLE.md §4.2: sip bool, security full|reduced|permissive (ilova o'qiy olmasa "full": isbot = aclBlob, server tekshiradi)
        // SIP o'qib bo'lmasa (nil): fail-closed: sip=false, security="reduced" (server apple_sip_off bilan rad etadi); "true/full" deb TAXMIN QILINMAYDI
        let sec = posture.sipEnabled == nil ? "reduced" : (["full", "reduced", "permissive"].contains(posture.security) ? posture.security : "full")
        var b: [String: JSON] = ["dsk_spki": .string(B64U.encode(dskSPKI)), "hw_model": .string(hwModel), "os": .string(os), "arch": "arm64",
                "posture": ["sip": .bool(posture.sipEnabled ?? false), "security": .string(sec), "vmm": .bool(posture.vm), "translated": .bool(posture.rosetta)]]
        if let channel { b["channel"] = .string(channel) } // APPLE.md §4.7: "store"; Developer ID yig'masida maydon yo'q
        return .object(b)
    }

    /// App Attest clientData hujjati: M("ob.dk.apple.attest.v1", doc) -> clientDataHash = SHA-256(...)
    public static func clientDoc(dskSPKI: Data, hwModel: String, wire: JSON, keyIdB64U: String, nonce: String, os: String, regSession: String,
                                 serialHash: String, uuidHash: String) throws -> JSON {
        ["dsk": .string(Hash.sha256Hex(dskSPKI)), "hw_model": .string(hwModel), "inv": .string(Hash.sha256Hex(try OBCJ1.bytes(wire))),
         "key_id": .string(keyIdB64U), "nonce": .string(nonce), "os": .string(os), "reg_session": .string(regSession),
         "serial_hash": .string(serialHash), "uuid_hash": .string(uuidHash)]
    }

    /// DSK (Secure Enclave) bog'lash: dsk_sig = ES256(DSK) over M("ob.dk.apple.dsk.v1", {key_id, nonce, reg_session})
    public static func dskDoc(keyIdB64U: String, nonce: String, regSession: String) -> JSON {
        ["key_id": .string(keyIdB64U), "nonce": .string(nonce), "reg_session": .string(regSession)]
    }

    public static func clientDataHash(label: String, doc: JSON) throws -> Data { Hash.sha256(try domainMessage(label, doc)) }

    /// Imzolangan xabarlar uchun assertion: clientDataHash = SHA-256(M(label, doc sig'siz)) — DSK imzosi bilan bir xil xabar.
    public static func messageHash(label: String, doc: JSON) throws -> Data { try clientDataHash(label: label, doc: doc) }

    public static func appAttestBlock(keyIdB64U: String, assertion: Data) -> JSON {
        ["key_id": .string(keyIdB64U), "assertion": .string(B64U.encode(assertion))]
    }
}

/// APPLE.md §4.7: Mac App Store yig'masi. Apparat identifikatori YO'Q (serial/UUID/`*_h` yo'q); qayta o'rnatishni faqat Apple DeviceCheck biladi.
public enum AppleStore {
    public static let channel = "store"

    /// Inventardan har bir `*_h` maydon (identifikator xeshi) olib tashlanadi (§4.7 band 5; "yo'q yoki null"). Qolgan matnli maydonlar o'zgarmaydi.
    public static func stripIdentifiers(_ j: JSON) -> JSON {
        switch j {
        case .object(let o):
            let fields = o.filter { !$0.key.hasSuffix("_h") }
            // OB-CJ1 forbids {}. An identifier-only section keeps its field names with null values (APPLE §4.7).
            if fields.isEmpty, !o.isEmpty { return .object(o.mapValues { _ in .null }) }
            return .object(fields.mapValues(stripIdentifiers))
        case .array(let a): return .array(a.map(stripIdentifiers))
        default: return j
        }
    }

    /// `*_h` maydon qolganmi (sinov/xavfsizlik tekshiruvi): birinchi topilgan yo'l yoki nil.
    public static func firstIdentifierPath(_ j: JSON, path: String = "$") -> String? {
        switch j {
        case .object(let o):
            for k in o.keys.sorted() {
                if k.hasSuffix("_h"), o[k] != .null { return path + "." + k }
                if let p = firstIdentifierPath(o[k]!, path: path + "." + k) { return p }
            }
            return nil
        case .array(let a):
            for (i, v) in a.enumerated() { if let p = firstIdentifierPath(v, path: path + "[\(i)]") { return p } }
            return nil
        default: return nil
        }
    }

    /// clientData hujjati: {dc: hex(SHA-256(token)), dsk, hw_model, inv, key_id, nonce, os, reg_session}; serial_hash/uuid_hash YO'Q.
    public static func clientDoc(dskSPKI: Data, hwModel: String, wire: JSON, keyIdB64U: String, nonce: String, os: String, regSession: String,
                                 deviceCheckToken: Data) throws -> JSON {
        ["dc": .string(Hash.sha256Hex(deviceCheckToken)), "dsk": .string(Hash.sha256Hex(dskSPKI)), "hw_model": .string(hwModel),
         "inv": .string(Hash.sha256Hex(try OBCJ1.bytes(wire))), "key_id": .string(keyIdB64U), "nonce": .string(nonce), "os": .string(os),
         "reg_session": .string(regSession)]
    }

    /// register/finish `apple_se` bloki (serial_hash/uuid_hash yuborilmaydi).
    public static func finishBlock(attestation: Data, keyIdB64U: String, hwModel: String, os: String, dskSig: String, deviceCheckToken: Data) -> JSON {
        ["channel": .string(channel), "attestation_b64": .string(B64U.encode(attestation)), "key_id_b64": .string(keyIdB64U), "hw_model": .string(hwModel),
         "os": .string(os), "dsk_sig": .string(dskSig), "devicecheck_token": .string(B64U.encode(deviceCheckToken))]
    }

    /// Server tomoni (va test): reg_source = hex(SHA-256("reg1|desktop|mac-store|" + hex(key_id)))
    public static func regSource(keyId: Data) -> String { Hash.sha256Hex(Data(("reg1|desktop|mac-store|" + Hex.encode(keyId)).utf8)) }
}

// MARK: vaqt, backoff, heartbeat jitter

public struct ClockSync: Sendable {
    public private(set) var offsetMs: Int64 = 0
    public init() {}
    /// offset = server_time - (t_send + t_recv) / 2  (CRYPTO §9)
    public mutating func update(serverTime: Int64, tSend: Int64, tRecv: Int64) { offsetMs = serverTime - (tSend + tRecv) / 2 }
    public mutating func setOffset(_ o: Int64) { offsetMs = o }
    public func now(local: Int64) -> Int64 { local + offsetMs }
}

/// Server `Retry-After` / `retry_after` / `bye.retry_after_s` (audit2 M4): cheklanmagan qiymat (server to'liq oynani, 86400 s, yuborishi mumkin)
/// uxlamaydigan Mac'ni 24 soat jim qoldirardi. Chegara 1 soat; +0..20% jitter (ko'p Mac bir vaqtda qaytmasin).
public enum RetryAfter {
    public static let maxSeconds = 3600
    public static func delayMs(seconds: Int, random: Double = Double.random(in: 0...1)) -> Int64 {
        let s = Double(min(max(0, seconds), maxSeconds))
        return Int64(s * 1000.0 * (1.0 + 0.2 * min(1, max(0, random))))
    }
}

public enum Backoff {
    /// Eksponentsial, to'liq jitter, asos 1 s, maksimum 60 s; `retry_after` ga bo'ysunadi (PROTOCOL §5.5).
    public static func delayMs(attempt: Int, retryAfterS: Int? = nil, random: Double = Double.random(in: 0...1),
                               retryJitter: Double = Double.random(in: 0...1), capMs: Double = 60_000, baseMs: Double = 1000) -> Int64 {
        let cap = min(capMs, baseMs * pow(2.0, Double(min(attempt, 16))))
        let d = Int64(cap * random)
        if let ra = retryAfterS { return max(d, RetryAfter.delayMs(seconds: ra, random: retryJitter)) }
        return d
    }

    /// Heartbeat oralig'i: hb_s * 1000 * U, U ~ [0.80, 1.00] (TAMPER §6.1, SHART).
    public static func heartbeatMs(hbS: Int, random: Double = Double.random(in: 0...1)) -> Int64 {
        Int64(Double(hbS) * 1000.0 * (0.80 + 0.20 * random))
    }
}

/// Server anomaliya qoidalari (TAMPER §6.1-6.2) — server SHART; bu yerda mock va vektor testlari uchun.
public enum Anomaly {
    static func pstdev(_ xs: [Double]) -> Double {
        let m = xs.reduce(0, +) / Double(xs.count)
        return (xs.map { ($0 - m) * ($0 - m) }.reduce(0, +) / Double(xs.count)).squareRoot()
    }

    public static func hbRhythm(arrivals: [Int64], hbS: Int, window: Int, minJitterMs: Int) -> Bool {
        guard minJitterMs != 0, arrivals.count >= window + 1 else { return false }
        let a = Array(arrivals.suffix(window + 1))
        let iv = zip(a.dropFirst(), a).map { Double($0 - $1) }
        let mean = iv.reduce(0, +) / Double(iv.count)
        return pstdev(iv) < Double(minJitterMs) || mean < 0.70 * Double(hbS) * 1000
    }

    static let severity = ["ignore": 0, "flag": 1, "block_vote": 2, "quarantine": 3]

    /// TAMPER §5 hukmi (server SHART; mock va vektor testi uchun). os = windows | linux | macos.
    public static func tamperVerdict(report: JSON?, os: String, version: String, releaseBins: [(String, String, String)], signers: [String],
                                     devSigning: String, modulesAllowed: [String], serverSignals: [String], actions: [String: String])
        -> (signals: [(String, String)], action: String) {
        var s = Set<String>()
        if let r = report, !r.isNull {
            for f in r["flags"]?.array?.compactMap({ $0.string }) ?? [] { s.insert(TamperReport.catalogV1.contains(f) ? f : "unknown_flag") }
            let bin = r["bin_sha256"]?.string
            if !releaseBins.contains(where: { $0.0 == os && $0.1 == version && $0.2 == bin }) { s.insert("bin_unknown") }
            let cs = r["code_sig"]?.string
            let sigOK: Bool
            if os == "windows" {
                let signer = r["signer"]?.string
                sigOK = signer != nil && signers.contains(signer!) && (cs == "valid" || (cs == "untrusted_root" && devSigning == "allow"))
            } else { sigOK = cs == "unsupported" || cs == "valid" }
            if !sigOK { s.insert("code_sig") }
            if (r["mods"]?.array?.compactMap({ $0.string }) ?? []).contains(where: { !modulesAllowed.contains($0) }) { s.insert("injected_module") }
        } else { s.insert("report_missing") }
        for x in serverSignals { s.insert(x) }
        let defaults: (String) -> String = { $0 == "debugger" || $0 == "hook" ? "quarantine" : "block_vote" }
        let out = s.sorted().map { ($0, actions[$0] ?? defaults($0)) }.filter { $0.1 != "ignore" }
        let top = out.reduce("ignore") { (severity[$1.1] ?? 0) > (severity[$0] ?? 0) ? $1.1 : $0 }
        return (out, out.isEmpty ? "none" : top)
    }

    public static func voteSpeed(confirmMs: Int, history: [Int], minConfirmMs: Int, rhythmMs: Int) -> [String] {
        var out = [String]()
        if confirmMs < minConfirmMs { out.append("vote_speed") }
        let all = (history + [confirmMs]).suffix(5).map(Double.init)
        if rhythmMs > 0 && all.count >= 3 && pstdev(Array(all)) < Double(rhythmMs) { out.append("vote_rhythm") }
        return out
    }
}
