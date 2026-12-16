// FAQAT TEST: mock gateway (server tomoni) — windows/tools/mock-server/server.mjs va linux/tools/mock-gw g'oyasi asosida,
// macOS (apple_se) taklifiga moslab (docs/SPEC-QOSHIMCHA.md). Har tekshiruv `report` ga yoziladi. HTTP + WS bitta portda (http://127.0.0.1:<port>).
// Haqiqiy server: src/Modules/Desktop (alohida agent). Bu yerda App Attest SOXTA formatda ("ob-mock-appattest").
import Foundation
import ObCore
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public final class MockGateway: @unchecked Sendable {
    public struct Check: Sendable { public let name: String; public let ok: Bool; public let extra: String }

    struct Session { let store: Bool; let nonce: String; let wire: JSON; let keySPKI: Data; let hwModel: String; let os: String; let fpAll: String }
    final class Peer: @unchecked Sendable {
        let fd: Int32; let lock = NSLock(); var deviceId = ""; var challenge = ""; var nNext = ""; var seq: Int64 = 0
        var localPort: Int?; var hbArrivals: [Int64] = []; var signedCount: Int64 = 0
        init(fd: Int32) { self.fd = fd }
        func send(_ j: JSON) { if let t = try? j.canonical() { lock.withLock { _ = Net.write(fd, WSCodec.text(t, mask: false)) } } }
        func close(_ code: Int) { lock.withLock { _ = Net.write(fd, WSCodec.close(code, mask: false)) }; Net.shutdownAndClose(fd) }
    }
    public final class Device { var keySPKI: Data; var attestPub: Data; var counter: Int64 = 0; var invSeq: Int64 = 0; var fpAll: String; var keyIdB64U: String
        var macID: String; var created: Int
        init(keySPKI: Data, attestPub: Data, fpAll: String, keyIdB64U: String, macID: String) {
            self.keySPKI = keySPKI; self.attestPub = attestPub; self.fpAll = fpAll; self.keyIdB64U = keyIdB64U; self.macID = macID; created = 1
        }
    }
    struct PendingOffer { let deviceId: String; let offerId: String; let n: String; let token: String; let initiative: String; let season: String }

    public let port: Int
    let listenFD: Int32
    let lock = NSLock()
    public private(set) var report: [Check] = []
    let srvKey: Curve25519.Signing.PrivateKey
    let relKey: Curve25519.Signing.PrivateKey
    public let srvKid = "dk-srv-test-1", relKid = "dk-rel-test-1"
    let kDevice = Hash.sha256("ob-dk-mock|k_device")
    var sessions: [String: Session] = [:]
    var devices: [String: Device] = [:]
    var peers: [String: Peer] = [:]
    var nonces = Set<String>()
    var linkChallenges: [String: Bool] = [:] // challenge -> used
    public private(set) var linked: [String] = [] // device_id'lar (link/finish yoki link_sign)
    var offers: [String: PendingOffer] = [:]
    var cfgSeq: Int64 = 1
    public var hbS = 1
    public var expectedStoreToken: Data?
    public var appleSEAccepted = true
    public var killSwitch = false
    public var minVersion = "1.0.0"
    /// 1.1.12 (CRYPTO-v2 §12): POST update/check javobi `data` (nil = 404 update_unavailable); update/report va v2 KRL qayd/javobi
    public var updateCheckData: JSON?
    public var krlDoc: JSON?
    public private(set) var updateReports: [JSON] = []
    public func setUpdateCheck(_ d: JSON?) { lock.withLock { updateCheckData = d } }
    public func setKRL(_ d: JSON?) { lock.withLock { krlDoc = d } }
    public func reports() -> [JSON] { lock.withLock { updateReports } }
    public var origins = ["https://openbudget.test"]
    public var linkURLScheme = true
    // audit 2026-11-28: server WsSession xulqi — hb `seq % hbSignEvery == 0` imzolangan, assertion `seq % assertEvery == 0` da SHART
    // (`assertRuleBySeq = false`: spec matni, imzolangan hb'lar soni bo'yicha); `advertiseAssertEvery` = config'da `apple_assert_every`
    public var hbSignEvery = 1
    /// audit2 M11: panel `settings.app_confirm` (nil = config'da yo'q)
    public var appConfirm: Bool?
    /// 1.1.0: config'da `diag_pubkey`/`diag_kid` (nil = yo'q) va `/api/desktop/v1/diag` endpoint'i (false = 404)
    public var diagPubkey: String?
    public var diagKid = "dk-diag-test"
    public var diagEndpoint = false
    public private(set) var diagPosts = 0
    /// server xato taqlidi: (status, code, retry_after) — /diag so'rovi shuni qaytaradi (nil = o'chiq)
    public var diagFault: (Int, String, Int?)?
    public private(set) var diagFaultHits = 0
    var diagKey = Curve25519.KeyAgreement.PrivateKey()
    var diagLast: [String: Data] = [:]
    /// spec ob-docs/spec/desktop-diag-endpoint.md: config'ga diag_pubkey/diag_kid, endpoint yoqiladi (`endpoint: false` = 404)
    public func enableDiag(endpoint: Bool = true) {
        lock.withLock { diagPubkey = B64U.encode(diagKey.publicKey.rawRepresentation); diagEndpoint = endpoint }
    }
    /// server diag kalitini almashtiradi (yangi kid): ilovadagi config eskirgan, config qayta olingach yangisi keladi
    public func rotateDiagKey() {
        lock.withLock { diagKey = Curve25519.KeyAgreement.PrivateKey(); diagKid = "dk-diag-rot"; diagPubkey = B64U.encode(diagKey.publicKey.rawRepresentation); cfgSeq += 1 }
    }
    /// oxirgi qabul qilingan konvertning ochilgan (gunzip qilingan) matni
    public func lastDiagPlaintext(deviceId: String) -> Data? { lock.withLock { diagLast[deviceId] } }
    public var assertEvery = 1
    /// 1.1.3: imzolangan config `settings.base` bloki (E-BASE-1..5 sinovlari uchun); nil = yo'q
    public var baseBlock: JSON?
    /// config'ni yangi seq bilan qayta e'lon qiladi (ilova keyingi config'da yangisini oladi)
    public func bumpConfig() { lock.withLock { cfgSeq += 1 } }
    /// Panel o'zgarishi: seq oshadi va barcha ulangan qurilmalarga `config` freymi yuboriladi (PROTOCOL §5.4)
    public func pushConfig() {
        bumpConfig()
        let doc = configDoc()
        for p in lock.withLock({ Array(peers.values) }) { p.send(["t": "config", "config": doc]) }
    }
    public var assertRuleBySeq = true
    public var advertiseAssertEvery = false
    /// 1.1.2: hb_ack ga qo'shiladigan `vote_block {until, signals}` (nil = yo'q); intent shu bo'lsa 403 tamper_blocked (details.signals/until)
    public var voteBlockDoc: JSON?
    /// hb_ack.proto_warn.v1_sunset (ms); nil = yo'q
    public var protoWarnSunset: Int64?
    /// ready'gacha shuncha WS ulanishini 4400 bilan yopadi (backoff testi)
    public var rejectHelloTimes = 0
    /// hello assertion'i rad: server `error apple_assertion_invalid` yuboradi va 4401 bilan yopadi (haqiqiy server kabi)
    public var assertionInvalid = false
    /// barcha /api so'rovlariga 400 proto_unsupported (server v1 ni o'chirgan: desktop.protocol.min_version = 2)
    public var protoUnsupported = false
    public private(set) var wsConnects = 0
    /// WS upgrade so'roviga shu HTTP status bilan javob beradi (masalan 502: server qayta yig'ilmoqda); nil = oddiy
    public var wsUpgradeStatus: Int?
    public private(set) var wsUpgradeRefused = 0
    /// register/begin ga shuncha marta 4xx (`registerRefuseStatus`, kod `quote_replay`) bilan javob beradi (P-17)
    public var registerRefusals = 0
    /// 0-bosqich: register/begin yoki register/finish ga istalgan server xatosi (kod, `details`, tanadagi `retry_after`); bir martalik (nil bo'ladi)
    public struct Fault: Sendable { public let status: Int; public let code: String; public let details: JSON?; public let retryAfter: Int?
        public init(_ status: Int, _ code: String, details: JSON? = nil, retryAfter: Int? = nil) {
            self.status = status; self.code = code; self.details = details; self.retryAfter = retryAfter } }
    public var beginFault: Fault?
    /// §2.7.5 sinovi: har GET /config da yangi seq bilan qayta imzolash (standart: server kabi teng seq, yangi issued_at/expires_at)
    public var configSeqBumpOnGet = false
    /// CRYPTO §8.2 sinovi: teng seq bilan settings'ni o'zgartirish (buzilish belgisi: ilova rad etishi va jurnalga yozishi kerak)
    public var configSettingsTamper = false
    /// PROTOCOL §2.5: rozilik rejimi/versiyasi (ommaviy GET /consent va config `settings.consent`); nil = config'da consent YO'Q (spec: app_full)
    public var consentMode: String? = "site"
    public var consentVersion = "2026-11-27"
    public private(set) var consentFetches = 0
    public private(set) var lastBeginConsent: JSON?
    public var finishFault: Fault?
    public private(set) var registerFinishCalls = 0
    public var registerRefuseStatus = 409
    public private(set) var registerBeginCalls = 0
    public private(set) var registerBeginTimes: [Int64] = []
    public private(set) var claims: [String: String] = [:] // link_id -> result
    /// 1.1.8 (W5 2-bosqich): `link_preview` ga javob. `silent`/`oldServer` = javob yo'q (eski server freymni e'tiborsiz qoldiradi); `hint` = acct_hint (+expires_in);
    /// `error` = link_gone/link_used/link_expired/rate_limited; `custom` = ixtiyoriy freymlar (noto'g'ri ack, begona link_id va h.k.). Server qoidasi: bir link_id ga > 2 so'rov = rate_limited.
    public enum PreviewMode: Sendable { case silent, oldServer, hint(String, expiresIn: Int64?), error(String), custom(@Sendable (String) -> [JSON]) }
    public var previewMode: PreviewMode = .error("rate_limited")
    /// javob shuncha ms kechikadi (kechikkan javob testlari)
    public var previewDelayMs = 0
    public private(set) var previewCounts: [String: Int] = [:] // link_id -> kelgan link_preview soni
    public private(set) var previewFrames: [JSON] = []
    var urlLinks: [String: (challenge: String, used: Bool)] = [:]
    public private(set) var intents: [JSON] = []
    public private(set) var lastTamper: JSON?

    public var srvPublic: String { B64U.encode(srvKey.publicKey.rawRepresentation) }
    public var relPublic: String { B64U.encode(relKey.publicKey.rawRepresentation) }
    public var base: BaseTarget { BaseTarget(url: "http://127.0.0.1:\(port)", pins: []) }

    public init(port: UInt16 = 0) throws {
        Net.ignoreSigpipe()
        // test vektorlaridagi server kaliti (keys.json server_ed25519 seed) — ilova shu kid bilan pinlanadi
        srvKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Hex.decode("e9fa69023e6fbfacf81c849c99243825f0d6d6d60d92070fa6f0a0f5d06608f2")!)
        relKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Hash.sha256("ob-dk-test-key|release-ed25519|mock"))
        (listenFD, self.port) = try Net.listen(port: port)
        let fd = listenFD
        Net.thread { [weak self] in
            while true {
                let c = Net.accept(fd)
                if c < 0 { return }
                guard let self else { Net.shutdownAndClose(c); return }
                Net.thread { self.serve(c) }
            }
        }
    }

    public func stop() { Net.shutdownAndClose(listenFD); lock.withLock { for p in peers.values { p.close(1001) } } }

    func now() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    var acceptedCountersStore: [Int64] = []
    var counterRejects = 0
    public var acceptedCounters: [Int64] { lock.withLock { acceptedCountersStore } }
    public var counterReplayRejects: Int { lock.withLock { counterRejects } }
    public func check(_ name: String, _ ok: Bool, _ extra: String = "") { lock.withLock { report.append(Check(name: name, ok: ok, extra: extra)) } }
    public var failures: [Check] { lock.withLock { report.filter { !$0.ok } } }
    public func passed(_ name: String) -> Bool { lock.withLock { report.contains { $0.name == name && $0.ok } } }
    public func count(_ name: String) -> Int { lock.withLock { report.filter { $0.name == name && $0.ok }.count } }

    func signDoc(_ label: String, _ doc: JSON, key: Curve25519.Signing.PrivateKey) -> JSON {
        let sig = try! key.signature(for: try! domainMessage(label, doc))
        return doc.setting("sig", .string(B64U.encode(Data(sig))))
    }

    public func configDoc() -> JSON {
        let n = now()
        let s: JSON = ["heartbeat_s": .int(Int64(hbS)), "presence_ttl_s": 35, "offline_grace_s": 0, "clock_skew_s": 30, "min_version": .string(minVersion),
                       "kill_switch": .bool(killSwitch), "local_origins": .array(origins.map { .string($0) }),
                       "tls_pins": [.string("sha256/" + B64U.encode(Hash.sha256("p1"))), .string("sha256/" + B64U.encode(Hash.sha256("p2")))],
                       "inventory": ["gpu": true, "ram": true, "network": true, "lan": true, "displays": true, "peripherals": true, "ids": true],
                       "vote_offer_ttl_s": 120, "inventory_interval_s": 86400, "link_url_scheme": .bool(linkURLScheme)]
        var s2 = s
        if hbSignEvery != 1 { s2 = s2.setting("hb_sign_every", .int(Int64(hbSignEvery))) }
        if let dp = diagPubkey { s2 = s2.setting("diag_pubkey", .string(dp)).setting("diag_kid", .string(diagKid)) }
        if let bb = baseBlock { s2 = s2.setting("base", bb) }
        if let ac = appConfirm { s2 = s2.setting("app_confirm", .bool(ac)) }
        if advertiseAssertEvery { s2 = s2.setting("apple_assert_every", .int(Int64(assertEvery))) }
        if configSettingsTamper { s2 = s2.setting("heartbeat_s", .int(Int64(hbS + 1))) }
        let (cm, cv) = lock.withLock { (consentMode, consentVersion) }
        if let cm { s2 = s2.setting("consent", ["mode": .string(cm), "version": .string(cv)]) }
        let seq = lock.withLock { cfgSeq }
        return signDoc("ob.dk.config.v1", ["typ": "dk-config-1", "kid": .string(srvKid), "seq": .int(seq), "issued_at": .int(n), "expires_at": .int(n + 3_600_000),
                                           "scope": "global", "settings": s2], key: srvKey)
    }

    // MARK: HTTP

    func serve(_ fd: Int32) {
        let rd = SocketReader(fd: fd)
        guard let head = rd.readHead() else { Net.shutdownAndClose(fd); return }
        if head.target.hasPrefix("/api/desktop/v1/ws") { return wsServe(fd, head, leftover: rd.buf) }
        let len = Int(head.header("content-length") ?? "0") ?? 0
        guard let body = rd.readBody(length: len) else { Net.shutdownAndClose(fd); return }
        let (status, json) = route(head, body)
        let b = (try? OBCJ1.bytes(json)) ?? Data()
        Net.write(fd, HTTPWire.response(status, headers: [("Content-Type", "application/json; charset=utf-8"), ("Cache-Control", "no-store"),
                                                          ("X-DK-Server-Time", String(now()))], body: b))
        Net.shutdownAndClose(fd)
    }

    func ok(_ d: JSON, _ status: Int = 200) -> (Int, JSON) { (status, ["data": d]) }
    func fail(_ status: Int, _ code: String) -> (Int, JSON) { (status, ["error": ["code": .string(code), "message": .string(code)]]) }
    func fail(_ f: Fault) -> (Int, JSON) {
        var e: [String: JSON] = ["code": .string(f.code), "message": .string(f.code)]
        if let d = f.details { e["details"] = d }
        if let r = f.retryAfter { e["retry_after"] = .int(Int64(r)) }
        return (f.status, ["error": .object(e)])
    }

    func route(_ h: HTTPHead, _ body: Data) -> (Int, JSON) {
        let path = String(h.target.split(separator: "?").first ?? "")
        if !path.hasPrefix("/__") {
            check("hdr_proto \(path)", h.header("x-dk-proto") == "1")
            check("hdr_app \(path)", h.header("x-dk-app")?.hasPrefix("macos/arm64/") == true, h.header("x-dk-app") ?? "")
            if !body.isEmpty {
                let canonOK = (try? OBCJ1.parse(body)).flatMap { try? OBCJ1.bytes($0) } == body
                check("body_canonical \(path)", canonOK)
            }
        }
        let j = body.isEmpty ? nil : try? OBCJ1.parse(body)
        if protoUnsupported && path.hasPrefix("/api/") { return fail(400, "proto_unsupported") }
        switch path {
        case "/__report":
            return (200, ["checks": .array(lock.withLock { report }.map { ["name": .string($0.name), "ok": .bool($0.ok)] })])
        case "/__control/offer":
            let d = lock.withLock { peers.keys.first }
            guard let d else { return fail(409, "no_ws") }
            sendOffer(deviceId: d)
            return (200, ["ok": true])
        case "/__control/revoke":
            let d = lock.withLock { peers.keys.first }
            guard let d else { return fail(409, "no_ws") }
            sendRevoke(deviceId: d)
            return (200, ["ok": true])
        case "/__control/link_begin":
            return (200, ["challenge": .string(linkBegin())])
        case "/api/desktop/v1/time": return ok(["server_time": .int(now())])
        case "/api/desktop/v1/version":
            check("version_query", h.target.contains("platform=macos") && h.target.contains("arch=arm64") && h.target.contains("v="), h.target)
            let n = now()
            return ok(signDoc("ob.dk.release.v1", ["typ": "dk-release-1", "kid": .string(relKid), "seq": 1, "platform": "macos", "arch": "arm64", "channel": "stable",
                                                   "latest": .string(minVersion), "min_version": .string(minVersion), "force": false,
                                                   "url": "https://download.example.invalid/ObOvoz-1.0.0.pkg", "sha256": .string(String(repeating: "0", count: 64)),
                                                   "size": 1, "published_at": .int(n), "expires_at": .int(n + 3_600_000)], key: relKey))
        case "/api/desktop/v1/update/check":
            guard let d = lock.withLock({ updateCheckData }) else { return fail(404, "update_unavailable") }
            return ok(d)
        case "/api/desktop/v1/update/report":
            if let j { lock.withLock { updateReports.append(j) } }
            return ok(["ok": true])
        case "/api/desktop/v2/krl":
            guard let d = lock.withLock({ krlDoc }) else { return fail(404, "not_found") }
            return ok(d)
        case "/api/desktop/v1/consent":
            let (cm, cv) = lock.withLock { consentFetches += 1; return (consentMode ?? "app_full", consentVersion) }
            return ok(["mode": .string(cm), "version": .string(cv), "lang": "uz", "short": "Kompyuter ma'lumotlari ovozni tekshirish uchun yuboriladi.",
                       "full": "To'liq rozilik matni. Ma'lumotlar faqat ovozni tekshirish uchun ishlatiladi."])
        case "/api/desktop/v1/register/begin": return registerBegin(j)
        case "/api/desktop/v1/register/finish": return registerFinish(j)
        case "/api/desktop/v1/site/link/finish": return siteLinkFinish(j)
        default: break
        }
        // imzolangan so'rovlar (CRYPTO §8.3, ES256)
        guard let dev = verifySigned(h, body) else { return fail(401, "bad_signature") }
        let (deviceId, device) = dev
        if killSwitch { return fail(503, "desktop_disabled") }
        if path == "/api/desktop/v1/config" {
            if configSeqBumpOnGet { lock.withLock { cfgSeq += 1 } } // sinov: settings o'zgargandek seq oshadi (server odatda seq ni o'zgartirmay qayta imzolaydi)
            return ok(configDoc())
        }
        if path == "/api/desktop/v1/diag" {
            guard diagEndpoint else { return fail(404, "bad_request") }
            if let f = lock.withLock({ diagFault }) {
                lock.withLock { diagFaultHits += 1 }
                var r = fail(f.0, f.1)
                if let ra = f.2 { r.1 = ["error": ["code": .string(f.1), "message": .string(f.1), "retry_after": .int(Int64(ra))]] }
                return r
            }
            guard let j, j["kid"]?.string == lock.withLock({ diagKid }) else { return fail(409, "diag_kid_unknown") }
            guard body.count <= 256 * 1024 else { return fail(413, "payload_too_large") }
            guard let pt = try? DiagEnvelope.open(j, serverPrivate: lock.withLock({ diagKey }), deviceId: deviceId), let plain = Gzip.unwrapStored(pt) else {
                return fail(400, "diag_bad_envelope")
            }
            lock.withLock { diagPosts += 1; diagLast[deviceId] = plain }
            return (202, ["stored": true]) // server: o'ramsiz {"stored":true} (data yo'q)
        }
        if path == "/api/desktop/v1/inventory" {
            guard let j, let seq = j["seq"]?.int, let w = j["inventory"], let fpAll = j["fp"]?["all"]?.string else { return fail(422, "bad_schema") }
            let fpOK = (try? Inventory.fingerprint(w))?.fpAll == fpAll
            check("inventory_fp", fpOK)
            check("inventory_seq", seq > device.invSeq)
            if !fpOK { return fail(422, "inventory_fp_mismatch") }
            lock.withLock { device.invSeq = seq; device.fpAll = fpAll }
            return ok(["status": "active", "drift": ["hard": [], "soft": [], "signal": []]])
        }
        if path.hasPrefix("/api/desktop/v1/vote/intent/") { return intent(path, j, deviceId, device) }
        if path == "/api/desktop/v1/revoke" {
            check("revoke_request", j?["scope"] == "all_accounts" && ["user_unpair", "uninstall", "reset"].contains(j?["reason"]?.string ?? ""))
            return ok(["unlinked": 0])
        }
        return fail(404, "bad_request")
    }

    func verifySigned(_ h: HTTPHead, _ body: Data) -> (String, Device)? {
        guard let id = h.header("x-dk-device"), let dev = lock.withLock({ devices[id] }), let tsS = h.header("x-dk-ts"), let ts = Int64(tsS),
              let n = h.header("x-dk-nonce"), let sigS = h.header("x-dk-sig"), let sig = B64U.decode(sigS) else { check("http_sig", false, "headers"); return nil }
        let fresh = lock.withLock { nonces.insert(n).inserted }
        let skewOK = LocalRules.skewOK(ts: ts, now: now(), skewS: 30)
        let doc = SignedRequest.doc(deviceId: id, method: h.method, pathWithQuery: h.target, ts: ts, nonce: n, body: body)
        var ok = fresh && skewOK && ES256.verify(spkiDER: dev.keySPKI, message: (try? domainMessage(Labels.req, doc)) ?? Data(), signature: sig)
        check("http_sig \(h.method) \(h.target.split(separator: "?").first ?? "")", ok, "fresh=\(fresh) skew=\(skewOK)")
        if !h.target.hasPrefix("/api/desktop/v1/vote/intent/") {
            let aOK = verifyAssertion(raw: h.header("x-dk-assert"), label: Labels.req, doc: doc, dev: dev)
            check("http_assert \(h.target.split(separator: "?").first ?? "")", aOK)
            ok = ok && aOK
        }
        return ok ? (id, dev) : nil
    }

    func registerBegin(_ j: JSON?) -> (Int, JSON) {
        let refuse = lock.withLock { () -> Bool in
            registerBeginCalls += 1; registerBeginTimes.append(now())
            if registerRefusals > 0 { registerRefusals -= 1; return true }
            return false
        }
        if refuse { return fail(registerRefuseStatus, "quote_replay") }
        if let f = lock.withLock({ () -> Fault? in defer { beginFault = nil }; return beginFault }) { return fail(f) }
        guard let j, j["proto"] == 1, let a = j["attestation"], a["kind"] == "apple_se", let ase = a["apple_se"],
              let spkiS = ase["dsk_spki"]?.string, let spki = B64U.decode(spkiS), let hw = ase["hw_model"]?.string, let os = ase["os"]?.string,
              let w = j["inventory"], let fpAll = j["fp"]?["all"]?.string else { check("register_begin_schema", false); return fail(422, "bad_schema") }
        let store = ase["channel"]?.string == AppleStore.channel
        if store {
            guard expectedStoreToken != nil else { return fail(Fault(403, "attestation_kind_unsupported", details: ["reason": "store_not_configured"])) }
            guard AppleStore.firstIdentifierPath(w) == nil else { return fail(422, "inventory_invalid") }
        }
        let beginKeys = store ? ["arch", "channel", "dsk_spki", "hw_model", "os", "posture"] : ["arch", "dsk_spki", "hw_model", "os", "posture"]
        check("register_begin_schema", ase.object?.keys.sorted() == beginKeys, "\(ase.object?.keys.sorted() ?? [])")
        check("app_platform", j["app"]?["platform"] == "macos" && j["app"]?["arch"] == "arm64" && ase["arch"] == "arm64")
        check("dsk_p256_spki", spki.count == 91, "len=\(spki.count)")
        check("posture", ase["posture"]?["sip"] != nil && ase["posture"]?["vmm"]?.bool != nil && ase["posture"]?["translated"]?.bool != nil)
        check("inventory_macos", w["schema"] == "dk-inv-1" && w["platform"]?["os"] == "macos" && w["platform"]?["arch"] == "arm64")
        let fp = try? Inventory.fingerprint(w)
        check("register_fp", fp?.fpAll == fpAll && j["fp"]?["components"]?.object?.count == 22)
        // PROTOCOL §2.5 / E-CONSENT-3/4: app_* = joriy versiya + yaroqli til + accepted_at; site/off = consent YO'Q
        let (cm, cv) = lock.withLock { (consentMode ?? "app_full", consentVersion) }
        lock.withLock { lastBeginConsent = j["consent"] }
        if cm == "app_short" || cm == "app_full" {
            let c = j["consent"]
            let okC = c?["version"]?.string == cv && ["uz", "oz", "ru", "en", "kp"].contains(c?["lang"]?.string ?? "") && c?["accepted_at"]?.int != nil
                && c?.object?.keys.sorted() == ["accepted_at", "lang", "version"]
            check("register_consent", okC)
            if !okC { return (422, ["error": ["code": "bad_schema", "message": "bad_schema", "details": ["path": "$.consent"]]]) }
        } else {
            check("no_consent_field", j["consent"] == nil)
        }
        if !appleSEAccepted { return fail(403, "attestation_kind_unsupported") }
        let rs = SecureRandom.nonce16(), nonce = SecureRandom.nonce32()
        lock.withLock { sessions[rs] = Session(store: store, nonce: nonce, wire: w, keySPKI: spki, hwModel: hw, os: os, fpAll: fpAll) }
        return ok(["kind": "apple_se", "reg_session": .string(rs), "nonce": .string(nonce), "expires_in": 120, "server_time": .int(now())])
    }

    func registerFinish(_ j: JSON?) -> (Int, JSON) {
        lock.withLock { registerFinishCalls += 1 }
        if let f = lock.withLock({ () -> Fault? in defer { finishFault = nil }; return finishFault }) { return fail(f) }
        guard let j, let rs = j["reg_session"]?.string else { return fail(422, "bad_schema") }
        guard let s = lock.withLock({ sessions.removeValue(forKey: rs) }) else { return fail(410, "reg_session_gone") }
        guard let ase = j["apple_se"], let att = ase["attestation_b64"]?.string.flatMap(B64U.decode), let a = try? OBCJ1.parse(att),
              let kid = ase["key_id_b64"]?.string,
              let dskSig = ase["dsk_sig"]?.string.flatMap(B64U.decode) else { check("register_finish_schema", false); return fail(422, "bad_schema") }
        check("finish_hw_os", ase["hw_model"]?.string == s.hwModel && ase["os"]?.string == s.os)
        let doc: JSON?, label: String, regSource: String, macID: String
        if s.store {
            guard ase["channel"]?.string == AppleStore.channel, ase["serial_hash"] == nil, ase["uuid_hash"] == nil,
                  let expectedStoreToken, !expectedStoreToken.isEmpty,
                  ase["devicecheck_token"]?.string.flatMap(B64U.decode) == expectedStoreToken,
                  let raw = B64U.decode(kid), raw.count == 32 else { return fail(403, "apple_attest_invalid") }
            doc = try? AppleStore.clientDoc(dskSPKI: s.keySPKI, hwModel: s.hwModel, wire: s.wire, keyIdB64U: kid,
                                            nonce: s.nonce, os: s.os, regSession: rs, deviceCheckToken: expectedStoreToken)
            label = Labels.appleAttestStore
            regSource = AppleStore.regSource(keyId: raw)
            macID = regSource
        } else {
            guard let sh = ase["serial_hash"]?.string, let uh = ase["uuid_hash"]?.string,
                  let ident = AppleBinding.identity(wire: s.wire), ident.serial == sh, ident.uuid == uh else { return fail(403, "attestation_invalid") }
            check("identity_matches_inventory", true)
            doc = try? AppleBinding.clientDoc(dskSPKI: s.keySPKI, hwModel: s.hwModel, wire: s.wire, keyIdB64U: kid,
                                              nonce: s.nonce, os: s.os, regSession: rs, serialHash: sh, uuidHash: uh)
            label = Labels.appleAttest
            regSource = AppleBinding.regInput(serialHash: sh, uuidHash: uh)
            macID = sh
        }
        guard let doc, let cdh = try? AppleBinding.clientDataHash(label: label, doc: doc) else { return fail(500, "internal_error") }
        // soxta App Attest (haqiqiyda: CBOR apple-appattest, x5c -> Apple Root CA, nonce, aclBlob, RP ID, kategoriya — server)
        let pub = a["pub"]?.string.flatMap(B64U.decode) ?? Data()
        var m = Data("att".utf8); m.append(cdh)
        let attOK = a["fmt"] == "ob-mock-appattest" && a["key_id"]?.string == kid && B64U.encode(Hash.sha256(pub)) == kid
            && a["cdh"]?.string == Hex.encode(cdh) && ES256.verify(spkiDER: pub, message: m, signature: a["sig"]?.string.flatMap(B64U.decode) ?? Data())
        check("app_attest_binding", attOK)
        let dskMsg = (try? domainMessage(Labels.appleDSK, AppleBinding.dskDoc(keyIdB64U: kid, nonce: s.nonce, regSession: rs))) ?? Data()
        let dskOK = ES256.verify(spkiDER: s.keySPKI, message: dskMsg, signature: dskSig) && dskSig.count == 64
        check("dsk_sig", dskOK)
        guard attOK, dskOK else { return fail(403, "attestation_invalid") }
        let deviceId = RegNumber.deviceId(kDevice: kDevice, idHash: regSource)
        let created: Bool = lock.withLock {
            if let d = devices[deviceId] {
                d.keySPKI = s.keySPKI; d.attestPub = pub; d.counter = 0; d.fpAll = s.fpAll; d.keyIdB64U = kid; d.created += 1
                return false
            }
            devices[deviceId] = Device(keySPKI: s.keySPKI, attestPub: pub, fpAll: s.fpAll, keyIdB64U: kid, macID: macID)
            return true
        }
        return ok(["device_id": .string(deviceId), "reg_number": .string(RegNumber.compute(kDevice: kDevice, deviceId: deviceId)), "trust_level": "apple_se",
                   "status": "active", "created": .bool(created), "drift": ["hard": [], "soft": [], "signal": []], "config": configDoc(),
                   "server_time": .int(now())], created ? 201 : 200)
    }

    func verifyAssertion(_ att: JSON?, label: String, doc: JSON, dev: Device) -> Bool {
        guard let att, att["key_id"]?.string == dev.keyIdB64U, let a = att["assertion"]?.string else { return false }
        return verifyAssertion(raw: a, label: label, doc: doc, dev: dev)
    }

    /// APPLE.md §6.2: clientDataHash = SHA-256(M(label, freym - sig - assertion)), counter qat'iy o'sadi.
    public func verifyAssertion(raw: String?, label: String, doc: JSON, dev: Device) -> Bool {
        guard let raw, let a = B64U.decode(raw), let msg = try? domainMessage(label, doc) else { return false }
        // counter tekshiruvi + saqlash ATOMIK (server CAS); qabul qilingan counter'lar tartibda yoziladi
        let r: AppAttest.AssertionResult = lock.withLock {
            let r = AppAttest.verifyAssertion(a, clientDataHash: Hash.sha256(msg), publicKeySPKI: dev.attestPub, appId: FakeAttester.appId,
                                              previousCounter: UInt32(dev.counter))
            if r.ok, let c = r.counter { dev.counter = Int64(c); acceptedCountersStore.append(Int64(c)) }
            else if r.reason == "counter" { counterRejects += 1 }
            return r
        }
        return r.ok
    }

    func intent(_ path: String, _ j: JSON?, _ deviceId: String, _ dev: Device) -> (Int, JSON) {
        let token = String(path.split(separator: "/").last ?? "")
        guard let o = lock.withLock({ offers.removeValue(forKey: token) }), o.deviceId == deviceId else { return fail(410, "offer_gone") }
        guard let j, let it = j["intent"], let sig = it["sig"]?.string.flatMap(B64U.decode) else { return fail(422, "bad_schema") }
        // vote-intent.json: request = {intent, assertion}; intent_doc additionalProperties:false => intent ichida assertion = 422 (serverga mos)
        if it["assertion"] != nil || Set(j.object?.keys.map { $0 } ?? []).subtracting(["intent", "assertion", "quote"]).isEmpty == false { return fail(422, "bad_schema") }
        if let vb = lock.withLock({ voteBlockDoc }) {
            check("intent_blocked_by_tamper", true)
            return (403, ["error": ["code": "tamper_blocked", "message": "tamper_blocked",
                                    "details": ["signals": vb["signals"] ?? [], "until": vb["until"] ?? 0]]])
        }
        check("intent_no_quote", j["quote"] == nil)
        let bare = it.removing("sig").removing("assertion")
        let fieldsOK = it["typ"] == "dk-vote-intent-1" && it["offer_id"]?.string == o.offerId && it["n"]?.string == o.n
            && it["initiative_id"]?.string == o.initiative && it["season_id"]?.string == o.season && it["device_id"]?.string == deviceId
            && it["approve"] == true && it["fp_all"]?.string == lock.withLock({ dev.fpAll })
        check("intent_fields", fieldsOK, "fp=\(it["fp_all"]?.string ?? "-") dev=\(dev.fpAll)")
        let msg = (try? domainMessage(Labels.vote, bare)) ?? Data()
        check("intent_sig", ES256.verify(spkiDER: dev.keySPKI, message: msg, signature: sig) && sig.count == 64)
        let asOK = verifyAssertion(raw: j["assertion"]?.string, label: Labels.vote, doc: bare, dev: dev)
        check("intent_assertion", asOK)
        lock.withLock { intents.append(it); lastTamper = it["tamper"] }
        check("intent_tamper", it["tamper"].map(TamperReport.schemaOK) ?? false)
        guard fieldsOK, asOK else { return fail(403, "offer_mismatch") }
        return ok(["status": "accepted", "next": "site_confirm", "expires_in": 180])
    }

    /// PROTOCOL §4.4: sayt `site/link/begin {prefer: url_scheme}` (mock: sessiya/IP tekshiruvi yo'q). base = ilova base_url'i (`b` tegi uchun).
    public func linkBeginURLScheme() -> (linkId: String, challenge: String, url: String) {
        let l = B64U.encode(SecureRandom.bytes(16)), c = SecureRandom.nonce32()
        lock.withLock { urlLinks[l] = (c, false) }
        return (l, c, "obvote://link?l=\(l)&c=\(c)&b=\(URLScheme.baseTag(base.url))")
    }

    // MARK: ulash

    public func linkBegin() -> String {
        let ch = SecureRandom.nonce32()
        lock.withLock { linkChallenges[ch] = false }
        return ch
    }

    func verifyLink(deviceId: String, ch: String, ts: Int64, sig: String) -> Bool {
        guard let dev = lock.withLock({ devices[deviceId] }), let s = B64U.decode(sig) else { return false }
        let fresh: Bool = lock.withLock { if linkChallenges[ch] == false { linkChallenges[ch] = true; return true }; return false }
        let msg = (try? domainMessage(Labels.link, Frames.linkDoc(deviceId: deviceId, challenge: ch, ts: ts))) ?? Data()
        return fresh && LocalRules.skewOK(ts: ts, now: now(), skewS: 30) && ES256.verify(spkiDER: dev.keySPKI, message: msg, signature: s)
    }

    func siteLinkFinish(_ j: JSON?) -> (Int, JSON) {
        guard let j, let ch = j["challenge"]?.string, let d = j["device_id"]?.string, let ts = j["ts"]?.int, let sig = j["sig"]?.string else { return fail(422, "bad_schema") }
        guard verifyLink(deviceId: d, ch: ch, ts: ts, sig: sig), let dev = lock.withLock({ devices[d] }) else {
            check("site_link_finish", false)
            return fail(401, "bad_signature")
        }
        let assertion = j["assertion"]?.string
        let valid = verifyAssertion(raw: assertion, label: Labels.link, doc: Frames.linkDoc(deviceId: d, challenge: ch, ts: ts), dev: dev)
        check("site_link_assertion", valid)
        check("site_link_finish", valid)
        guard valid else {
            let details: JSON? = assertion == nil ? ["reason": "missing"] : nil
            return fail(Fault(401, "apple_assertion_invalid", details: details))
        }
        lock.withLock { linked.append(d) }
        return ok(["state": "linked"])
    }

    // MARK: WS

    public func sendOffer(deviceId: String) {
        guard let p = lock.withLock({ peers[deviceId] }) else { return }
        let n = now()
        let o = PendingOffer(deviceId: deviceId, offerId: SecureRandom.nonce16(), n: SecureRandom.nonce32(), token: B64U.encode(SecureRandom.bytes(24)),
                             initiative: "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", season: "0192f0e1-d2c3-7b4a-9f8e-7d6c5b4a3f2e")
        lock.withLock { offers[o.token] = o }
        p.send(["t": "vote_offer", "offer": signDoc("ob.dk.offer.v1", ["typ": "dk-vote-offer-1", "kid": .string(srvKid), "offer_id": .string(o.offerId),
            "device_id": .string(deviceId), "initiative_id": .string(o.initiative), "season_id": .string(o.season), "title": "Mahallada sport maydonchasi",
            "intent_url": .string("/api/desktop/v1/vote/intent/" + o.token), "n": .string(o.n), "issued_at": .int(n), "expires_at": .int(n + 120_000)], key: srvKey)])
    }

    public func sendRevoke(deviceId: String, reason: String = "staff_revoked", wrongChannel: Bool = false) {
        guard let p = lock.withLock({ peers[deviceId] }) else { return }
        p.send(["t": "revoke", "revoke": signDoc("ob.dk.revoke.v1", ["typ": "dk-revoke-1", "kid": .string(srvKid), "device_id": .string(deviceId),
            "reason": .string(reason), "issued_at": .int(now()), "n": .string(wrongChannel ? SecureRandom.nonce32() : p.challenge)], key: srvKey)])
        if !wrongChannel { Net.thread { Thread.sleep(forTimeInterval: 0.2); p.close(reason == "quarantined" ? 4030 : 4003) } }
    }

    public func sendForgedOffer(deviceId: String) {
        guard let p = lock.withLock({ peers[deviceId] }) else { return }
        let other = try! Curve25519.Signing.PrivateKey(rawRepresentation: Hash.sha256("attacker"))
        let n = now()
        p.send(["t": "vote_offer", "offer": signDoc("ob.dk.offer.v1", ["typ": "dk-vote-offer-1", "kid": .string(srvKid), "offer_id": .string(SecureRandom.nonce16()),
            "device_id": .string(deviceId), "initiative_id": "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", "season_id": "0192f0e1-d2c3-7b4a-9f8e-7d6c5b4a3f2e",
            "title": "x", "intent_url": .string("/api/desktop/v1/vote/intent/" + B64U.encode(SecureRandom.bytes(24))), "n": .string(SecureRandom.nonce32()),
            "issued_at": .int(n), "expires_at": .int(n + 120_000)], key: other)])
    }

    public func sendRaw(deviceId: String, _ j: JSON) { lock.withLock { peers[deviceId] }?.send(j) }
    public func closePeer(deviceId: String, code: Int) { lock.withLock { peers[deviceId] }?.close(code) }
    public func peerLocalPort(_ deviceId: String) -> Int? { lock.withLock { peers[deviceId]?.localPort } }
    public func hbArrivals(_ deviceId: String) -> [Int64] { lock.withLock { peers[deviceId]?.hbArrivals ?? [] } }
    public var connectedDevices: [String] { lock.withLock { Array(peers.keys) } }
    public var deviceIds: [String] { lock.withLock { Array(devices.keys) } }
    public func registrations(_ id: String) -> Int { lock.withLock { devices[id]?.created ?? 0 } }

    func wsServe(_ fd: Int32, _ h: HTTPHead, leftover: Data) {
        if let st = lock.withLock({ wsUpgradeStatus }) {
            lock.withLock { wsUpgradeRefused += 1 }
            Net.write(fd, HTTPWire.response(st)); Net.shutdownAndClose(fd); return
        }
        let okHdr = h.header("sec-websocket-protocol") == "ob-dk.v1" && h.header("x-dk-proto") == "1" && h.header("sec-websocket-extensions") == nil
        check("ws_headers", okHdr)
        guard okHdr, let key = h.header("sec-websocket-key") else { Net.write(fd, HTTPWire.response(400)); Net.shutdownAndClose(fd); return }
        Net.write(fd, HTTPWire.response(101, headers: [("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Accept", WSCodec.acceptKey(key)),
                                                      ("Sec-WebSocket-Protocol", "ob-dk.v1")]))
        let p = Peer(fd: fd)
        let reject = lock.withLock { () -> Bool in wsConnects += 1; if rejectHelloTimes > 0 { rejectHelloTimes -= 1; return true }; return false }
        p.challenge = SecureRandom.nonce32()
        p.send(["t": "challenge", "proto": 1, "n": .string(p.challenge), "server_time": .int(now())])
        var buf = leftover
        var authed = false
        var dev: Device?
        loop: while true {
            let f: WSFrame
            do { f = try WSCodec.decode(&buf, requireMasked: true, maxPayload: 16384) } catch WSCodec.DecodeError.needMore {
                guard let d = Net.read(fd) else { break loop }
                buf.append(d); continue
            } catch { check("client_frames_masked", false); p.close(1002); break loop }
            if f.opcode == 8 { break loop }
            guard f.opcode == 1, let text = String(data: f.payload, encoding: .utf8), let j = try? OBCJ1.parse(text), let t = j["t"]?.string else { continue }
            check("ws_frame_canonical \(t)", (try? j.canonical()) == text)
            if !authed {
                guard t == "hello", let id = j["device_id"]?.string, let d = lock.withLock({ devices[id] }), let sig = j["sig"]?.string.flatMap(B64U.decode) else {
                    check("ws_hello", false); p.close(4401); break loop
                }
                let hb = j.removing("sig").removing("assertion")
                let okHello = j["n"]?.string == p.challenge && j["proto"] == 1 && j["app"]?["platform"] == "macos"
                    && ES256.verify(spkiDER: d.keySPKI, message: (try? domainMessage(Labels.hello, hb)) ?? Data(), signature: sig)
                check("ws_hello", okHello)
                let helloAssert = verifyAssertion(raw: j["assertion"]?.string, label: Labels.hello, doc: hb, dev: d)
                check("ws_hello_assertion", helloAssert)
                if !okHello || !helloAssert { p.close(4401); break loop }
                if lock.withLock({ assertionInvalid }) { p.send(["t": "error", "code": "apple_assertion_invalid"]); p.close(4401); break loop }
                if reject { p.send(["t": "error", "code": "bad_schema"]); p.close(4400); break loop }
                authed = true; dev = d
                p.deviceId = id
                p.localPort = j["local_port"]?.int.map { Int($0) }
                p.nNext = SecureRandom.nonce32()
                let old = lock.withLock { () -> Peer? in let o = peers[id]; peers[id] = p; return o }
                if let old { old.send(["t": "bye", "reason": "replaced"]); old.close(4009) }
                if killSwitch { p.close(4050); break loop }
                p.send(["t": "ready", "conn_id": .string(SecureRandom.nonce16()), "hb_s": .int(Int64(hbS)), "presence_ttl_s": 35, "n_next": .string(p.nNext),
                        "server_time": .int(now()), "status": "active"])
                continue
            }
            switch t {
            case "hb":
                let sig = j["sig"]?.string.flatMap(B64U.decode) ?? Data()
                let hbDoc = j.removing("sig").removing("assertion")
                let seq = j["seq"]?.int ?? -1
                // server WsSession: `seq % sign_every == 0 || isset(sig)` = imzo tekshiriladi
                let signedHb = seq % Int64(hbSignEvery) == 0 || j["sig"] != nil
                if signedHb { p.signedCount += 1 }
                let okHb = seq == p.seq + 1 && j["n"]?.string == p.nNext && j["device_id"]?.string == p.deviceId
                    && (!signedHb || ES256.verify(spkiDER: dev!.keySPKI, message: (try? domainMessage(Labels.hb, hbDoc)) ?? Data(), signature: sig))
                check("ws_hb_chain", okHb, "seq=\(seq)")
                if signedHb {
                    let need = assertRuleBySeq ? seq % Int64(assertEvery) == 0 : p.signedCount % Int64(assertEvery) == 0
                    let present = j["assertion"]?.string != nil
                    // bor bo'lsa har doim tekshiriladi; yo'q bo'lsa faqat SHART bo'lganda xato (apple_assertion_invalid/missing)
                    let hbAssert = present ? verifyAssertion(raw: j["assertion"]?.string, label: Labels.hb, doc: hbDoc, dev: dev!) : !need
                    check("ws_hb_assertion", hbAssert, "seq=\(seq) need=\(need) present=\(present)")
                    if !hbAssert { p.send(["t": "error", "code": "apple_assertion_invalid"]); p.close(4401); break loop }
                } else if j["assertion"] != nil {
                    check("ws_hb_unsigned_assertion", false, "seq=\(seq)")
                }
                if !okHb { p.close(4401); break loop }
                check("hb_tamper", j["tamper"].map(TamperReport.schemaOK) ?? false)
                check("hb_fp", j["fp_all"]?.string == lock.withLock { dev!.fpAll })
                lock.withLock { lastTamper = j["tamper"]; p.hbArrivals.append(now()) }
                p.seq = j["seq"]!.int!; p.nNext = SecureRandom.nonce32()
                var ack: JSON = ["t": "hb_ack", "seq": .int(p.seq), "n_next": .string(p.nNext), "server_time": .int(now())]
                if let vb = lock.withLock({ voteBlockDoc }) { ack = ack.setting("vote_block", vb) }
                if let ps = lock.withLock({ protoWarnSunset }) { ack = ack.setting("proto_warn", ["v1_sunset": .int(ps)]) }
                p.send(ack)
            case "link_claim":
                guard let l = j["link_id"]?.string, let c = j["challenge"]?.string, let reg = j["reg"]?.string, let ts = j["ts"]?.int,
                      let sig = j["sig"]?.string.flatMap(B64U.decode) else { check("link_claim_schema", false); p.close(4400); break loop }
                let doc = Frames.linkClaimDoc(linkId: l, challenge: c, reg: reg, ts: ts)
                let link = lock.withLock { urlLinks[l] }
                var code: String?, reason: String?
                if link == nil { code = "link_gone"; reason = "unknown" } else if link!.used { code = "link_gone"; reason = "used" }
                else if link!.challenge != c { code = "link_gone"; reason = "challenge_mismatch" }
                else if reg != RegNumber.compute(kDevice: kDevice, deviceId: p.deviceId) { code = "bad_signature"; reason = "reg_mismatch" }
                else if !LocalRules.skewOK(ts: ts, now: now(), skewS: 30) { code = "clock_skew" }
                else if !(ES256.verify(spkiDER: dev!.keySPKI, message: (try? domainMessage(Labels.linkClaim, doc)) ?? Data(), signature: sig)
                          && verifyAssertion(j["app_attest"], label: Labels.linkClaim, doc: doc, dev: dev!)) { code = "bad_signature" }
                if link != nil { lock.withLock { urlLinks[l]?.used = true } }
                check("link_claim", code == nil, "\(code ?? "")/\(reason ?? "")")
                if code == nil { lock.withLock { linked.append(p.deviceId) } }
                lock.withLock { claims[l] = code ?? "linked" }
                var ack: JSON = ["t": "link_claim_ack", "link_id": .string(l), "result": code == nil ? "linked" : "failed"]
                if let code { ack = ack.setting("code", .string(code)) }
                if let reason { ack = ack.setting("reason", .string(reason)) }
                p.send(ack)
            case "link_preview":
                // sxema: aynan {t, link_id}; imzosiz; faqat autentifikatsiyalangan kanalda (hello'dan keyin shu halqada)
                let lid = j["link_id"]?.string ?? ""
                check("link_preview_schema", j.object?.count == 2 && lid.utf8.count == 22 && lid.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5a) || ($0 >= 0x61 && $0 <= 0x7a) || $0 == 0x2d || $0 == 0x5f })
                let (mode, delay, n) = lock.withLock { () -> (PreviewMode, Int, Int) in
                    previewCounts[lid, default: 0] += 1; previewFrames.append(j); return (previewMode, previewDelayMs, previewCounts[lid]!)
                }
                var out: [JSON] = []
                if n > 2 { out = [["t": "link_preview_ack", "link_id": .string(lid), "error": "rate_limited"]] } else {
                    switch mode {
                    case .silent, .oldServer: break
                    case .hint(let h, let ex):
                        var a: JSON = ["t": "link_preview_ack", "link_id": .string(lid), "acct_hint": .string(h)]
                        if let ex { a = a.setting("expires_in", .int(ex)) }
                        out = [a]
                    case .error(let e): out = [["t": "link_preview_ack", "link_id": .string(lid), "error": .string(e)]]
                    case .custom(let f): out = f(lid)
                    }
                }
                let frames = out
                if delay > 0 { DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(delay)) { for f in frames { p.send(f) } } } else { for f in frames { p.send(f) } }
            case "bye": check("ws_bye", j["reason"] == "client_exit")
            default: check("ws_unknown_frame", false, t)
            }
        }
        lock.withLock { if peers[p.deviceId] === p { peers.removeValue(forKey: p.deviceId) } }
        Net.shutdownAndClose(fd)
    }
}
