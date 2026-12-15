// Spec test vektorlari (CONFORMANCE §2: V01-V13 + apple.json). Har qiymat fayldan o'qiladi.
// macOS'ga tegishli bo'lmaganlari (TPM: keys/credential/attestation, RS256 imzo baytlari, consent oynasi) — README/hisobotda izohlangan.
import Foundation
import XCTest
@testable import ObCore

final class VectorTests: XCTestCase {
    func arr(_ j: JSON?) -> [JSON] { j?.array ?? [] }
    func str(_ j: JSON?) -> String? { j?.string }

    func testMacDistributionAttestation() throws {
        let rp = Hash.sha256(Data("V845339WXU.uz.openbudget.desktop".utf8))
        func parse(_ value: [UInt8], aaguid: Data = AppAttest.aaguidProduction,
                   wrongApp: Bool = false) throws -> AppAttest.AuthData {
            let field = Data("apple_validation_category_01".utf8)
            var ad = wrongApp ? Data(count: 32) : rp
            ad.append(contentsOf: [0x40, 0, 0, 0, 0])
            ad.append(aaguid)
            ad.append(contentsOf: [0, 0, 0xa0, 0xa1, 0x78, UInt8(field.count)])
            ad.append(field)
            ad.append(contentsOf: value)
            return try AppAttest.parseAuthData(ad)
        }
        for cat: [UInt8] in [[6], [0x44, 6, 0, 0, 0]] {
            let auth = try parse(cat)
            XCTAssertNil(AppAttest.distributionError(auth, store: false))
            XCTAssertEqual(AppAttest.distributionError(auth, store: true), "category")
        }
        for cat: UInt8 in [2, 4] {
            let auth = try parse([cat])
            XCTAssertNil(AppAttest.distributionError(auth, store: true))
            XCTAssertEqual(AppAttest.distributionError(auth, store: false), "category")
        }
        for bad: [UInt8] in [[3], [0x20], [0x41, 6], [0x1b, 0, 0, 0, 1, 0, 0, 0, 6]] {
            XCTAssertEqual(AppAttest.distributionError(try parse(bad), store: false), "category")
        }
        for env in [AppAttest.aaguidDevelopment, AppAttest.aaguidSandbox, Data(count: 16)] {
            XCTAssertEqual(AppAttest.distributionError(try parse([6], aaguid: env), store: false), "aaguid")
        }
        XCTAssertEqual(AppAttest.distributionError(try parse([6], wrongApp: true), store: false), "rp_id")
    }

    // V01
    func testCanonical() throws {
        let v = try Vectors.load("canonical.json")
        var n = 0
        for c in arr(v["cases"]) {
            let name = c["name"]!.string!, input = c["input"]!.string!
            if let err = c["expect"]?["error"]?.string {
                XCTAssertThrowsError(try OBCJ1.encode(try OBCJ1.parse(input)), name) { e in
                    XCTAssertEqual((e as? CanonError)?.code, err, name)
                }
            } else {
                let out = try OBCJ1.encode(try OBCJ1.parse(input))
                XCTAssertEqual(out, c["expect"]!.string!, name)
                if let h = c["expect_sha256"]?.string { XCTAssertEqual(Hash.sha256Hex(Data(out.utf8)), h, name) }
            }
            n += 1
        }
        XCTAssertGreaterThanOrEqual(n, 27)
    }

    // V02
    func testNormalization() throws {
        let v = try Vectors.load("normalization.json")
        XCTAssertEqual(Set(arr(v["invalid_values"]).compactMap { $0.string }), Norm.invalid)
        XCTAssertEqual(Set(arr(v["bogus_uuids"]).compactMap { $0.string }), Norm.bogusUUIDs)
        for c in arr(v["text_cases"]) {
            let raw = c["raw"]?.string
            let text = Norm.text(raw)
            XCTAssertEqual(text, c["text"]?.string, raw ?? "nil")
            XCTAssertEqual(text == nil ? nil : Norm.disp(raw), c["display"]?.string, raw ?? "nil")
        }
        for c in arr(v["hash_cases"]) {
            let t = c["type"]!.string!, p = c["path"]!.string!, raw = c["raw"]?.string
            XCTAssertEqual(Norm.normalized(t, raw), c["normalized"]?.string, "\(p) \(raw ?? "nil")")
            XCTAssertEqual(Norm.fieldHash(p, t, raw), c["hash"]?.string, "\(p) \(raw ?? "nil")")
        }
    }

    // V03
    func testFingerprint() throws {
        let v = try Vectors.load("fingerprint.json")
        XCTAssertEqual(arr(v["component_names"]).compactMap { $0.string }, Inventory.componentNames)
        XCTAssertEqual(arr(v["default_hard"]).compactMap { $0.string }, Inventory.defaultHard)
        XCTAssertEqual(arr(v["default_soft"]).compactMap { $0.string }, Inventory.defaultSoft)
        for c in arr(v["cases"]) {
            let name = c["name"]!.string!
            let wire = try Inventory.toWire(c["raw"]!)
            XCTAssertEqual(try wire.canonical(), try c["wire"]!.canonical(), name)
            XCTAssertEqual(Hash.sha256Hex(try OBCJ1.bytes(wire)), c["wire_canonical_sha256"]?.string, name)
            let fp = try Inventory.fingerprint(wire)
            for (k, p) in c["projections"]!.object! { XCTAssertEqual(fp.projections[k], p, "\(name) proj \(k)") }
            for (k, h) in c["components"]!.object! { XCTAssertEqual(fp.components[k] ?? nil, h.string, "\(name) comp \(k)") }
            XCTAssertEqual(fp.fpAll, c["fp_all"]?.string, name)
            XCTAssertEqual(fp.fpHard, c["fp_hard"]?.string, name)
        }
    }

    // V04 (ilova: TAVSIYA)
    func testDrift() throws {
        let v = try Vectors.load("drift.json")
        for c in arr(v["cases"]) {
            func comps(_ j: JSON?) -> [String: String?] { (j?.object ?? [:]).mapValues { $0.string } }
            var pol = Inventory.DriftPolicy()
            let p = c["policy"]?.object ?? [:]
            if let h = p["hard"]?.array { pol.hard = h.compactMap { $0.string } }
            if let s = p["soft"]?.array { pol.soft = s.compactMap { $0.string } }
            if let x = p["hard_missing"]?.string { pol.hardMissing = x }
            if let x = p["hard_action"]?.string { pol.hardAction = x }
            if let x = p["soft_burst"]?.int { pol.softBurst = Int(x) }
            if let x = p["prior_soft_24h"]?.int { pol.priorSoft24h = Int(x) }
            let r = Inventory.classifyDrift(old: comps(c["old_components"]), new: comps(c["new_components"]), policy: pol)
            let e = c["expect"]!
            let name = c["name"]!.string!
            XCTAssertEqual(r.hard, arr(e["hard"]).compactMap { $0.string }, name)
            XCTAssertEqual(r.soft, arr(e["soft"]).compactMap { $0.string }, name)
            XCTAssertEqual(r.signal, arr(e["signal"]).compactMap { $0.string }, name)
            XCTAssertEqual(r.verdict, e["verdict"]?.string, name)
            XCTAssertEqual(r.reason, e["reason"]?.string, name)
        }
    }

    // V05
    func testRegNumber() throws {
        let v = try Vectors.load("reg_number.json")
        for c in arr(v["validity"]) { XCTAssertEqual(RegNumber.isValid(c["reg_number"]!.string!), c["valid"]!.bool!, c["reg_number"]!.string!) }
        let k = Hex.decode(v["k_device_hex_TEST_ONLY"]!.string!)!
        for c in arr(v["cases"]) {
            let id = RegNumber.deviceId(kDevice: k, idHash: c["ek_hash"]!.string!)
            XCTAssertEqual(id, c["device_id"]?.string)
            XCTAssertEqual(RegNumber.compute(kDevice: k, deviceId: id), c["reg_number"]?.string)
            XCTAssertTrue(RegNumber.isValid(c["reg_number"]!.string!))
        }
    }

    // V07: domen xabari (message_hex) hammasi; Ed25519 server hujjatlari tekshiruvi; RS256 baytlari macOS'da yo'q (DSK = SE P-256, ES256).
    func testSignatures() throws {
        let v = try Vectors.load("signatures.json")
        let keys = try Vectors.load("keys.json")
        let kid = keys["server_ed25519"]!["kid"]!.string!, pub = keys["server_ed25519"]!["public_raw_b64u"]!.string!
        let ring = KeyRing(pinned: [kid: pub])
        for c in arr(v["cases"]) {
            let name = c["name"]!.string!, label = c["label"]!.string!, doc = c["doc"]!
            XCTAssertEqual(try doc.canonical(), c["canonical"]?.string, name)
            let m = try domainMessage(label, doc)
            XCTAssertEqual(Hex.encode(m), c["message_hex"]?.string, name)
            XCTAssertEqual(Hash.sha256Hex(m), c["message_sha256"]?.string, name)
            if c["alg"] == "ed25519" {
                XCTAssertTrue(Ed25519.verify(publicRaw: B64U.decode(pub)!, message: m, signature: B64U.decode(c["sig_b64u"]!.string!)!), name)
                let typ = doc["typ"]!.string!
                XCTAssertNoThrow(try ServerDocs.verify(c["frame"]!, expectTyp: typ, keys: ring, now: doc["issued_at"]!.int!), name)
                // buzilgan maydon -> bad_signature
                let tampered = c["frame"]!.setting("issued_at", .int(doc["issued_at"]!.int! + 1))
                XCTAssertThrowsError(try ServerDocs.verify(tampered, expectTyp: typ, keys: ring, now: doc["issued_at"]!.int!), name) {
                    XCTAssertEqual(($0 as? DocError)?.code, "bad_signature")
                }
            }
        }
        // ilova o'z xabarlarini shu quruvchilar bilan quradi: bir xil baytlar
        let hello = arr(v["cases"]).first { $0["name"] == "ws_hello" }!
        let d = hello["doc"]!
        let app = AppInfo(version: d["app"]!["version"]!.string!, build: d["app"]!["build"]?.string)
        var built = try Frames.hello(deviceId: d["device_id"]!.string!, app: app, cfgSeq: d["cfg_seq"]!.int!, n: d["n"]!.string!, ts: d["ts"]!.int!,
                                     localPort: Int(d["local_port"]!.int!), signer: SoftwareSigner()).removing("sig")
        built = built.setting("app", d["app"]!) // vektordagi platform=windows (macOS ilovasida macos)
        XCTAssertEqual(try domainMessage(Labels.hello, built), try domainMessage(Labels.hello, d))
        let link = arr(v["cases"]).first { $0["name"] == "link" }!["doc"]!
        XCTAssertEqual(try Frames.linkDoc(deviceId: link["device_id"]!.string!, challenge: link["ch"]!.string!, ts: link["ts"]!.int!).canonical(), try link.canonical())
        let req = arr(v["cases"]).first { $0["name"] == "http_request" }!["doc"]!
        let built2 = SignedRequest.doc(deviceId: req["d"]!.string!, method: req["m"]!.string!, pathWithQuery: req["p"]!.string!, ts: req["ts"]!.int!,
                                       nonce: req["n"]!.string!, body: Data("{\"pair_code\":\"K7Q4M2XD\"}".utf8))
        XCTAssertEqual(try built2.canonical(), try req.canonical())
        // server_config_base: ConfigRules qabul qiladi, base bloki o'qiladi
        let cfg = arr(v["cases"]).first { $0["name"] == "server_config_base" }!["frame"]!
        var r = ring
        let ac = try ConfigRules.accept(cfg, held: nil, keys: &r, now: cfg["issued_at"]!.int! + 1)
        XCTAssertEqual(ac.seq, 13)
        XCTAssertEqual(ac.base?["url"]?.string, "https://openbudget.uz")
        XCTAssertEqual(ac.localOrigins, ["https://openbudget.uz", "https://www.openbudget.uz"])
        // eski seq rad, teng seq + bir xil bayt jim qabul
        XCTAssertNoThrow(try ConfigRules.accept(cfg, held: ac, keys: &r, now: cfg["issued_at"]!.int! + 1))
        let older = arr(v["cases"]).first { $0["name"] == "server_config" }!["frame"]!
        XCTAssertThrowsError(try ConfigRules.accept(older, held: ac, keys: &r, now: cfg["issued_at"]!.int! + 1)) { XCTAssertEqual(($0 as? DocError)?.code, "stale_seq") }
        // muddati o'tgan
        XCTAssertThrowsError(try ConfigRules.accept(cfg, held: nil, keys: &r, now: cfg["expires_at"]!.int! + 1)) { XCTAssertEqual(($0 as? DocError)?.code, "expired") }
        // offer: boshqa qurilma rad, muddat
        let offer = arr(v["cases"]).first { $0["name"] == "server_vote_offer" }!["frame"]!
        let o = try OfferRules.accept(offer, deviceId: offer["device_id"]!.string!, keys: ring, now: offer["issued_at"]!.int!)
        XCTAssertEqual(o.intentURL, offer["intent_url"]!.string!)
        XCTAssertThrowsError(try OfferRules.accept(offer, deviceId: String(repeating: "0", count: 32), keys: ring, now: offer["issued_at"]!.int!))
        XCTAssertThrowsError(try OfferRules.accept(offer, deviceId: offer["device_id"]!.string!, keys: ring, now: offer["expires_at"]!.int!))
        // revoke: n = joriy challenge bo'lishi shart
        let rv = arr(v["cases"]).first { $0["name"] == "server_revoke" }!["frame"]!
        XCTAssertEqual(try RevokeRules.accept(rv, deviceId: rv["device_id"]!.string!, challenge: rv["n"]!.string!, keys: ring, now: rv["issued_at"]!.int!), "staff_revoked")
        XCTAssertThrowsError(try RevokeRules.accept(rv, deviceId: rv["device_id"]!.string!, challenge: SecureRandom.nonce32(), keys: ring, now: rv["issued_at"]!.int!))
        // noma'lum kid
        XCTAssertThrowsError(try ServerDocs.verify(rv, expectTyp: "dk-revoke-1", keys: KeyRing(pinned: [:]), now: 0)) { XCTAssertEqual(($0 as? DocError)?.code, "unknown_kid") }
    }

    // V10
    func testMisc() throws {
        let v = try Vectors.load("misc.json")
        for c in arr(v["version_compare"]) {
            let a = c["a"]!.string!, b = c["b"]!.string!
            if let e = c["expect"]?.int { XCTAssertEqual(try Version.compare(a, b), Int(e), "\(a) \(b)") } else { XCTAssertThrowsError(try Version.compare(a, b)) }
        }
        for c in arr(v["clock_skew"]) {
            XCTAssertEqual(LocalRules.skewOK(ts: c["ts"]!.int!, now: c["now"]!.int!, skewS: Int(c["skew_s"]!.int!)), c["ok"]!.bool!)
        }
        for c in arr(v["local_origin"]) {
            XCTAssertEqual(LocalRules.originAllowed(c["origin"]?.string, arr(c["allow"]).compactMap { $0.string }), c["ok"]!.bool!, c["origin"]?.string ?? "nil")
        }
        for c in arr(v["local_host"]) {
            XCTAssertEqual(LocalRules.hostAllowed(c["host"]?.string, port: Int(c["port"]!.int!)), c["ok"]!.bool!, c["host"]?.string ?? "nil")
        }
        for c in arr(v["version_policy"]) {
            let pols = arr(c["policies"]).map { p in
                Version.Policy(os: p["os"]!.string!, arch: p["arch"]!.string!, channel: p["channel"]!.string!, distro: p["distro"]!.string!,
                               minVersion: p["min_version"]!.string!, recommendedVersion: p["recommended_version"]!.string!, latest: p["latest"]!.string!,
                               forceUpdate: p["force_update"]!.bool!, blocked: arr(p["blocked_versions"]).compactMap { $0.string })
            }
            let a = c["app"]!
            let r = Version.policy(pols, os: a["os"]!.string!, arch: a["arch"]!.string!, channel: a["channel"]!.string!, distro: a["distro"]?.string,
                                   version: a["version"]!.string!)
            let e = c["expect"]!
            XCTAssertEqual(r.verdict, e["verdict"]?.string)
            XCTAssertEqual(r.error, e["error"]?.string)
            XCTAssertEqual(r.policy, e["policy"]?.string)
            XCTAssertEqual(r.minVersion, e["min_version"]?.string)
        }
    }

    // V11 (matn ko'rsatilmaydi: egasi qarori; harakat va kodlar aynan)
    func testErrors() throws {
        let v = try Vectors.load("errors.json")
        let codes = arr(v["codes"])
        XCTAssertGreaterThanOrEqual(codes.count, 44)
        for c in codes {
            let code = c["code"]!.string!
            guard let e = ErrorCatalog.codes[code] else { XCTFail("missing \(code)"); continue }
            XCTAssertEqual(e.http, c["http"]?.int.map { Int($0) }, code)
            XCTAssertEqual(e.ws, c["ws_close"]?.int.map { Int($0) }, code)
            XCTAssertEqual(e.retry, c["retry"]!.bool!, code)
            XCTAssertEqual(e.action, c["app_action"]!.string!, code)
        }
        XCTAssertEqual(ErrorCatalog.entry("future_code").retry, false)
    }

    // V12
    func testTamper() throws {
        let v = try Vectors.load("tamper.json")
        XCTAssertEqual(Set(arr(v["client_flags"]).compactMap { $0.string }), TamperReport.catalogV1)
        for c in arr(v["signed"]) {
            let name = c["name"]!.string!, doc = c["doc"]!
            XCTAssertEqual(Hex.encode(try domainMessage(c["label"]!.string!, doc)), c["message_hex"]?.string, name)
            if let t = doc["tamper"] {
                XCTAssertTrue(TamperReport.schemaOK(t), name)
                // TamperReport quruvchisi bir xil kanonik obyekt beradi
                let tr = TamperReport(binSHA256: t["bin_sha256"]!.string!, codeSig: t["code_sig"]!.string!, signer: t["signer"]?.string,
                                      flags: Set(arr(t["flags"]).compactMap { $0.string }), mods: Set(arr(t["mods"]).compactMap { $0.string }))
                XCTAssertEqual(try tr.json(extendedFlags: false).canonical(), try t.canonical(), name)
            }
        }
        for c in arr(v["negative"]) where c["expect"] == "bad_schema" {
            let ref = arr(v["signed"]).first { $0["name"] == c["frame_ref"] }!
            var t = ref["doc"]!["tamper"]!
            for (k, x) in c["mutate"]!.object! { t = t.setting(k, x) }
            XCTAssertFalse(TamperReport.schemaOK(t), c["name"]!.string!)
        }
        for c in arr(v["policy"]) {
            let ctx = c["ctx"]!
            let bins = arr(ctx["release_bins"]).map { ($0["os"]!.string!, $0["version"]!.string!, $0["sha256"]!.string!) }
            var actions = [String: String]()
            for (k, x) in ctx["actions"]?.object ?? [:] { actions[k] = x.string }
            let r = Anomaly.tamperVerdict(report: c["report"], os: ctx["os"]!.string!, version: ctx["version"]!.string!, releaseBins: bins,
                                          signers: arr(ctx["signers"]).compactMap { $0.string }, devSigning: ctx["dev_signing"]!.string!,
                                          modulesAllowed: arr(ctx["modules_allowed"]).compactMap { $0.string },
                                          serverSignals: arr(ctx["server_signals"]).compactMap { $0.string }, actions: actions)
            let e = c["expect"]!
            XCTAssertEqual(r.action, e["action"]?.string, c["name"]!.string!)
            XCTAssertEqual(r.signals.map { "\($0.0):\($0.1)" }, arr(e["signals"]).map { "\($0["signal"]!.string!):\($0["action"]!.string!)" }, c["name"]!.string!)
        }
        for c in arr(v["hb_rhythm"]) {
            XCTAssertEqual(Anomaly.hbRhythm(arrivals: arr(c["arrivals"]).compactMap { $0.int }, hbS: Int(c["hb_s"]!.int!), window: Int(c["window"]!.int!),
                                            minJitterMs: Int(c["min_jitter_ms"]!.int!)), c["expect"]!.bool!, c["name"]!.string!)
        }
        for c in arr(v["vote_speed"]) {
            XCTAssertEqual(Anomaly.voteSpeed(confirmMs: Int(c["confirm_ms"]!.int!), history: arr(c["history"]).compactMap { $0.int.map { Int($0) } },
                                             minConfirmMs: Int(c["min_confirm_ms"]!.int!), rhythmMs: Int(c["confirm_rhythm_ms"]!.int!)),
                           arr(c["expect"]).compactMap { $0.string }, c["name"]!.string!)
        }
    }

    // base.json (PROTOCOL §2.4, E-BASE-1..5, 7)
    func testBase() throws {
        let v = try Vectors.load("base.json")
        for c in arr(v["url_rules"]) {
            let allowed = c["allowed_hosts"]?.array?.compactMap { $0.string }
            let r = BaseURL.check(c["url"]?.string, allowed: allowed, prod: c["prod"]!.bool!, allowHTTP: c["allow_http"]?.bool ?? false)
            XCTAssertEqual(r, c["expect"]!.string!, c["url"]?.string ?? "nil")
        }
        for c in arr(v["derive"]) {
            let t = BaseTarget(url: c["base"]!.string!, pins: [])
            XCTAssertEqual(t.api("/api/desktop/v1/time"), c["api_time"]?.string)
            XCTAssertEqual(t.wsURL, c["ws"]?.string)
        }
        func target(_ j: JSON?) -> BaseTarget { BaseTarget(url: j!["url"]!.string!, pins: arr(j!["pins"]).compactMap { $0.string }) }
        for c in arr(v["config_decisions"]) {
            let st = c["state"]!
            let probe = st["probe"]?.bool ?? false
            let d = BaseURL.decide(sigOK: c["config"]!["sig_ok"]!.bool!, base: c["config"]!["base"], held: target(st["held"]), now: st["now"]!.int!,
                                   prod: st["prod"]!.bool!, allowHTTP: st["allow_http"]?.bool ?? false) { _ in probe }
            XCTAssertEqual(d.action, c["expect"]!["action"]!.string!, c["name"]!.string!)
            XCTAssertEqual(d.reason, c["expect"]!["reason"]?.string, c["name"]!.string!)
        }
        // 3e721c6: alt_bases (10 holat), transport_failure, ring_rotation, ring_sequences, rotate_after, max_alt_bases
        XCTAssertEqual(v["rotate_after"]?.int, Int64(BaseRotation.rotateAfter))
        XCTAssertEqual(v["max_alt_bases"]?.int, Int64(BaseRotation.maxAlt))
        XCTAssertNil(v["fallback"], "eski E-BASE-5 fallback vektori spec'dan o'chirilgan")
        XCTAssertEqual(arr(v["alt_bases"]).count, 10)
        for c in arr(v["alt_bases"]) {
            let name = c["name"]!.string!
            let boot: JSON = .object(["base_url": .string(c["bootstrap_base"]!.string!), "alt_bases": c["alt_bases"]!])
            let r = BootstrapList.parse(boot, prod: c["prod"]!.bool!, allowHTTP: c["allow_http"]!.bool!)
            let exp = c["expect"]!
            XCTAssertEqual(r != nil, exp["valid"]!.bool!, name)
            if exp["valid"]!.bool! { XCTAssertEqual(r?.alt.map(\.url), arr(exp["alternates"]).compactMap { $0.string }, name) }
        }
        // S9: yangi vektorda `retry_after_s` maydoni (yo'q = 0) bor; eski (sinxrondan oldingi) vektor faqat status bo'yicha
        let tf = arr(v["transport_failure"])
        let s9 = tf.contains { $0["retry_after_s"] != nil }
        if !s9 { XCTAssertEqual(tf.count, 20) }
        for c in tf {
            let st = Int(c["status"]!.int!), ra = Int(c["retry_after_s"]?.int ?? 0)
            let got = s9 ? BaseRotation.isTransportFailure(status: st, retryAfterS: ra) : BaseRotation.isTransportFailure(status: st)
            XCTAssertEqual(got, c["expect"]!.bool!, "status \(st) retry_after_s \(ra)")
        }
        func ringTargets(_ j: JSON?) -> [BaseTarget] { arr(j).compactMap { $0.string }.map { BaseTarget(url: $0, pins: []) } }
        for c in arr(v["ring_rotation"]) {
            let d = BaseRotation.decide(ring: ringTargets(c["ring"]), held: BaseTarget(url: c["held"]!.string!, pins: []), failures: Int(c["failures"]!.int!))
            XCTAssertEqual(d.action, c["expect"]!["action"]!.string!, c["name"]!.string!)
            XCTAssertEqual(d.next?.url, c["expect"]!["next"]?.string, c["name"]!.string!)
        }
        XCTAssertEqual(arr(v["ring_sequences"]).count, 2)
        for c in arr(v["ring_sequences"]) {
            // ko'chirilgan (config) base ishlagan manzil sifatida halqaga qo'shiladi (BaseRotation.candidates: lastGood)
            var ring = ringTargets(c["ring"]); var held = BaseTarget(url: c["held"]!.string!, pins: [])
            if !ring.contains(where: { $0.url == held.url }) { ring.append(held) }
            var seq = [String]()
            for _ in 0..<Int(c["rotations"]!.int!) {
                let d = BaseRotation.decide(ring: ring, held: held, failures: BaseRotation.rotateAfter)
                guard let nx = d.next else { break }
                held = nx; seq.append(nx.url)
            }
            XCTAssertEqual(seq, arr(c["expect_held_after_each_rotation"]).compactMap { $0.string }, c["name"]!.string!)
        }
    }

    // V13: link.json (url_scheme)
    func testLinkURLScheme() throws {
        let v = try Vectors.load("link.json")
        let u = v["url"]!
        XCTAssertEqual(URLScheme.baseTag(u["base_url"]!.string!), u["b"]?.string)
        for c in arr(v["url_parse"]) {
            // 1.1.6: `b` ishonchli to'plam bo'yicha (vektorda to'plam = [base_url]); to'plam kengayganda ham natija shu
            let r = URLScheme.parse(c["url"]!.string!, trusted: [c["base_url"]!.string!])
            XCTAssertEqual(r, URLScheme.parse(c["url"]!.string!, baseURL: c["base_url"]!.string!), c["name"]!.string!)
            let e = c["expect"]!
            if e["action"] == "claim" {
                XCTAssertEqual(r, .claim(linkId: e["link_id"]!.string!, challenge: e["challenge"]!.string!), c["name"]!.string!)
            } else {
                XCTAssertEqual(r, .ignore(e["reason"]!.string!), c["name"]!.string!)
            }
        }
        let cl = v["claim"]!
        let d = cl["doc"]!
        let built = Frames.linkClaimDoc(linkId: d["link_id"]!.string!, challenge: d["challenge"]!.string!, reg: d["reg"]!.string!, ts: d["ts"]!.int!)
        XCTAssertEqual(try built.canonical(), cl["canonical"]?.string)
        XCTAssertEqual(Hex.encode(try domainMessage(cl["label"]!.string!, built)), cl["message_hex"]?.string)
        XCTAssertEqual(cl["label"]?.string, Labels.linkClaim)
        // freym shakli: t + doc + sig (+ macOS app_attest); imzo t/sig/app_attest siz hujjat ustida
        let signer = SoftwareSigner()
        let f = try Frames.linkClaim(linkId: d["link_id"]!.string!, challenge: d["challenge"]!.string!, reg: d["reg"]!.string!, ts: d["ts"]!.int!,
                                     signer: signer, appAttest: ["key_id": "AAAA", "assertion": "BBBB"])
        XCTAssertEqual(Set(f.object!.keys), ["t", "link_id", "challenge", "reg", "ts", "sig", "app_attest"])
        XCTAssertTrue(ES256.verify(spkiDER: signer.publicKeySPKI, message: try domainMessage(Labels.linkClaim, built), signature: B64U.decode(f["sig"]!.string!)!))
        for a in arr(v["acks"]) { XCTAssertEqual(a["t"], "link_claim_ack") }
    }

    // apple.json (APPLE.md): CBOR, identity, ro'yxat bog'lovchilari, attestatsiya tahlili, assertion, Apple namunasi
    func testAppleCBOR() throws {
        let v = try Vectors.load("apple.json")
        let lim = v["cbor"]!["limits"]!
        XCTAssertEqual(CBORDecoder.maxDepth, Int(lim["max_depth"]!.int!))
        XCTAssertEqual(CBORDecoder.maxItems, Int(lim["max_items"]!.int!))
        XCTAssertEqual(CBORDecoder.maxTotalItems, Int(lim["max_total_items"]!.int!))
        XCTAssertEqual(CBORDecoder.maxBytes, Int(lim["max_bytes"]!.int!))
        func toJSONish(_ c: CBOR) -> JSON {
            switch c {
            case .int(let i): return .int(i)
            case .text(let s): return .string(s)
            case .bytes(let d): return ["bytes_hex": .string(Hex.encode(d))]
            case .array(let a): return .array(a.map(toJSONish))
            case .map(let m): return ["map": .array(m.map { .array([toJSONish($0.0), toJSONish($0.1)]) })]
            case .bool(let b): return .bool(b)
            case .null: return .null
            }
        }
        for c in arr(v["cbor"]!["cases"]) {
            let name = c["name"]!.string!
            let d = Hex.decode(c["hex"]!.string!)!
            if let err = c["error"]?.string {
                XCTAssertThrowsError(try CBORDecoder.decode(d), name) { XCTAssertEqual(($0 as? CBORError)?.code, err, name) }
            } else {
                let r = try CBORDecoder.decode(d)
                if name == "depth_8_ok" { continue }
                XCTAssertEqual(toJSONish(r), c["ok"]!, name)
            }
        }
    }

    func testAppleIdentityAndRegistration() throws {
        let v = try Vectors.load("apple.json")
        XCTAssertEqual(v["constants"]!["labels"]!["attest"]?.string, Labels.appleAttest)
        XCTAssertEqual(v["constants"]!["labels"]!["dsk"]?.string, Labels.appleDSK)
        XCTAssertEqual(Data(base64Encoded: v["constants"]!["acl_macos_full_b64"]!.string!), AppAttest.aclMacOSFull)
        XCTAssertEqual(Hex.encode(AppAttest.aaguidProduction), v["constants"]!["aaguid_production_hex"]?.string)
        XCTAssertEqual(Hex.encode(AppAttest.aaguidDevelopment), v["constants"]!["aaguid_development_hex"]?.string)
        let pepper = Hex.decode(v["identity"]!["pepper_hex"]!.string!)!
        for c in arr(v["identity"]!["cases"]) {
            // ilova bu qiymatlarni inventar H-maydonlari sifatida hisoblaydi (system.serial_h, firmware.smbios_uuid_h)
            let sh = Norm.fieldHash("system.serial", "serial", c["serial"]!.string!)
            let uh = Norm.fieldHash("firmware.smbios_uuid", "uuid", c["uuid"]!.string!)
            XCTAssertEqual(sh, c["serial_hash"]?.string)
            XCTAssertEqual(uh, c["uuid_hash"]?.string)
            let ri = AppleBinding.regInput(serialHash: sh!, uuidHash: uh!)
            XCTAssertEqual(ri, c["reg_input"]?.string)
            XCTAssertEqual(Hash.sha256Hex(Data(ri.utf8)), c["reg_source"]?.string)
            XCTAssertEqual(Hex.encode(Hash.hmacSHA256(key: pepper, Data(ri.utf8))), c["reg_fp_hmac"]?.string)
            // inventar orqali: identity(wire) bir xil
            let wire = try Inventory.toWire(["collected_at": 1795651200000, "system": ["serial": .string(c["serial"]!.string!)],
                                             "firmware": ["smbios_uuid": .string(c["uuid"]!.string!)]])
            XCTAssertEqual(AppleBinding.identity(wire: wire)?.serial, sh)
            XCTAssertEqual(AppleBinding.identity(wire: wire)?.uuid, uh)
        }
        let r = v["registration"]!
        let begin = r["begin_apple_se"]!
        let dskSPKI = B64U.decode(begin["dsk_spki"]!.string!)!
        // begin bloki quruvchisi
        let post = Posture(appleSilicon: true, osMajor: 27, vm: begin["posture"]!["vmm"]!.bool!, rosetta: begin["posture"]!["translated"]!.bool!,
                           sipEnabled: begin["posture"]!["sip"]!.bool!, security: begin["posture"]!["security"]!.string!,
                           hwModel: begin["hw_model"]!.string!, osVersion: begin["os"]!.string!)
        XCTAssertEqual(try AppleBinding.beginBlock(dskSPKI: dskSPKI, hwModel: post.hwModel, os: post.osVersion, posture: post).canonical(), try begin.canonical())
        // clientData: hujjat -> M(label) baytlari -> hash
        let cd = r["client_data_doc"]!
        XCTAssertEqual(cd["dsk"]?.string, Hash.sha256Hex(dskSPKI))
        let msg = try domainMessage(Labels.appleAttest, cd)
        XCTAssertEqual(Hex.encode(msg), r["client_data_hex"]?.string)
        XCTAssertEqual(Hex.encode(Hash.sha256(msg)), r["client_data_hash_hex"]?.string)
        // dsk bog'lash
        let dd = AppleBinding.dskDoc(keyIdB64U: r["dsk_doc"]!["key_id"]!.string!, nonce: r["dsk_doc"]!["nonce"]!.string!, regSession: r["dsk_doc"]!["reg_session"]!.string!)
        XCTAssertEqual(try dd.canonical(), try r["dsk_doc"]!.canonical())
        let dmsg = try domainMessage(Labels.appleDSK, dd)
        XCTAssertEqual(Hex.encode(dmsg), r["dsk_message_hex"]?.string)
        let fin = r["finish_apple_se"]!
        XCTAssertTrue(ES256.verify(spkiDER: dskSPKI, message: dmsg, signature: B64U.decode(fin["dsk_sig"]!.string!)!))
        XCTAssertEqual(Set(fin.object!.keys), ["attestation_b64", "key_id_b64", "serial_hash", "uuid_hash", "hw_model", "os", "dsk_sig"])
        // attestatsiya obyekti tahlili va ilova o'z-tekshiruvi
        let att = try AppAttest.parseAttestation(B64U.decode(fin["attestation_b64"]!.string!)!)
        let e = r["expect"]!
        XCTAssertEqual(att.keyId.map(Hex.encode), e["key_id_hex"]?.string)
        XCTAssertEqual(Int64(att.authData.counter), e["counter"]?.int)
        XCTAssertEqual(att.authData.environment, e["environment"]?.string)
        XCTAssertEqual(att.authData.validationCategory.map { Int64($0) }, e["validation_category"]?.int)
        XCTAssertEqual(att.authData.bundleVersion, e["bundle_version"]?.string)
        XCTAssertEqual(att.aclIsMacOSFull, e["acl_ok"]?.bool)
        XCTAssertEqual(Hex.encode(att.rawAuthData), r["auth_data_hex"]?.string)
        XCTAssertEqual(att.nonce.map(Hex.encode), r["attestation_nonce_hex"]?.string)
        XCTAssertEqual(B64U.encode(att.leaf), B64U.encode(Data(base64Encoded: r["leaf_b64"]!.string!)!))
        XCTAssertEqual(AppAttest.selfCheck(att, keyId: B64U.decode(fin["key_id_b64"]!.string!)!, clientDataHash: Hash.sha256(msg)), [])
        let dev = try AppAttest.parseAttestation(B64U.decode(r["development"]!["attestation_b64"]!.string!)!)
        XCTAssertEqual(dev.authData.environment, "development")
        XCTAssertEqual(dev.authData.validationCategory, 3)
        for (marker, expected) in [("appattestsandbox", "development"), ("unrecognizedGUID", "unknown")] {
            var data = dev.rawAuthData
            data.replaceSubrange(37..<53, with: marker.utf8)
            XCTAssertEqual(try AppAttest.parseAuthData(data).environment, expected)
        }
        // salbiy attestatsiyalar: ilova o'z-tekshiruvi qamraydigan sabablar (qolganlari — zanjir, RP ID, kategoriya, muddat — server)
        let clientSide: Set<String> = ["nonce", "acl", "counter", "key_id", "credential_id", "cose_key", "fmt", "cbor"]
        for n in arr(v["attestation_negative"]) {
            let reason = n["reason"]!.string!
            guard clientSide.contains(reason) else { continue }
            let data = B64U.decode(n["attestation_b64"]!.string!)!
            guard let a = try? AppAttest.parseAttestation(data) else { XCTAssertEqual(reason, "cbor", n["name"]!.string!); continue }
            let bad = AppAttest.selfCheck(a, keyId: B64U.decode(n["key_id_b64"]!.string!)!, clientDataHash: Hex.decode(n["client_data_hash_hex"]!.string!)!)
            XCTAssertFalse(bad.isEmpty, n["name"]!.string!)
        }
    }

    /// APPLE.md §4.7: Mac App Store yig'masi (test-vectors/apple.json `registration_store`).
    func testAppleCredentialIdentifierLength() {
        for count in [0, 1, 31, 33, 64] {
            XCTAssertNil(AppAttest.wireKeyID(Data(repeating: 1, count: count).base64EncodedString()))
        }
        let raw = Data(repeating: 255, count: 32)
        XCTAssertEqual(AppAttest.wireKeyID(raw.base64EncodedString()), B64U.encode(raw))
        XCTAssertNil(AppAttest.wireKeyID("invalid"))
    }

    func testAppleStoreRegistration() throws {
        let r = try Vectors.load("apple.json")["registration_store"]!
        let begin = r["begin_apple_se"]!
        let dskSPKI = B64U.decode(begin["dsk_spki"]!.string!)!
        let post = Posture(appleSilicon: true, osMajor: 27, vm: begin["posture"]!["vmm"]!.bool!, rosetta: begin["posture"]!["translated"]!.bool!,
                           sipEnabled: begin["posture"]!["sip"]!.bool!, security: begin["posture"]!["security"]!.string!,
                           hwModel: begin["hw_model"]!.string!, osVersion: begin["os"]!.string!)
        XCTAssertEqual(try AppleBinding.beginBlock(dskSPKI: dskSPKI, hwModel: post.hwModel, os: post.osVersion, posture: post, channel: AppleStore.channel).canonical(),
                       try begin.canonical())
        // SIP o'qib bo'lmasa (nil) fail-closed: sip=false, security=reduced (taxminiy true/full yuborilmaydi)
        var unknownSip = post; unknownSip.sipEnabled = nil
        let ub = AppleBinding.beginBlock(dskSPKI: dskSPKI, hwModel: post.hwModel, os: post.osVersion, posture: unknownSip)
        XCTAssertEqual(ub["posture"]?["sip"]?.bool, false)
        XCTAssertEqual(ub["posture"]?["security"]?.string, "reduced")
        // Developer ID yig'masida `channel` maydoni yo'q
        XCTAssertNil(AppleBinding.beginBlock(dskSPKI: dskSPKI, hwModel: post.hwModel, os: post.osVersion, posture: post)["channel"])
        // finish: DeviceCheck tokeni va xesh
        let fin = r["finish_apple_se"]!
        let token = B64U.decode(fin["devicecheck_token"]!.string!)!
        let e = r["expect"]!
        XCTAssertEqual(Hash.sha256Hex(token), e["devicecheck_token_sha256"]?.string)
        // clientData: hujjat (dc) -> M(store label) baytlari -> hash; serial_hash/uuid_hash YO'Q
        let cd = r["client_data_doc"]!
        XCTAssertEqual(Set(cd.object!.keys), ["dc", "dsk", "hw_model", "inv", "key_id", "nonce", "os", "reg_session"])
        XCTAssertEqual(cd["dc"]?.string, Hash.sha256Hex(token))
        XCTAssertEqual(cd["dsk"]?.string, Hash.sha256Hex(dskSPKI))
        XCTAssertEqual(Labels.appleAttestStore, "ob.dk.apple.attest.store.v1")
        let msg = try domainMessage(Labels.appleAttestStore, cd)
        XCTAssertEqual(Hex.encode(msg), r["client_data_hex"]?.string)
        XCTAssertEqual(Hex.encode(Hash.sha256(msg)), r["client_data_hash_hex"]?.string)
        // quruvchi bir xil hujjat beradi (inventar xeshidan tashqari: vektor inventarini bermaydi, `inv` qiymati tekshiriladi)
        let wire: JSON = ["schema": "dk-inv-1"]
        let built = try AppleStore.clientDoc(dskSPKI: dskSPKI, hwModel: cd["hw_model"]!.string!, wire: wire, keyIdB64U: cd["key_id"]!.string!, nonce: cd["nonce"]!.string!,
                                             os: cd["os"]!.string!, regSession: cd["reg_session"]!.string!, deviceCheckToken: token)
        XCTAssertEqual(Set(built.object!.keys), Set(cd.object!.keys))
        for k in ["dc", "dsk", "hw_model", "key_id", "nonce", "os", "reg_session"] { XCTAssertEqual(built[k], cd[k], k) }
        // dsk bog'lash o'zgarmagan
        let dd = AppleBinding.dskDoc(keyIdB64U: r["dsk_doc"]!["key_id"]!.string!, nonce: r["dsk_doc"]!["nonce"]!.string!, regSession: r["dsk_doc"]!["reg_session"]!.string!)
        XCTAssertEqual(try dd.canonical(), try r["dsk_doc"]!.canonical())
        XCTAssertTrue(ES256.verify(spkiDER: dskSPKI, message: try domainMessage(Labels.appleDSK, dd), signature: B64U.decode(fin["dsk_sig"]!.string!)!))
        // finish bloki: aynan vektordagi maydonlar (serial_hash/uuid_hash yo'q)
        let att = B64U.decode(fin["attestation_b64"]!.string!)!
        let fb = AppleStore.finishBlock(attestation: att, keyIdB64U: fin["key_id_b64"]!.string!, hwModel: fin["hw_model"]!.string!, os: fin["os"]!.string!,
                                        dskSig: fin["dsk_sig"]!.string!, deviceCheckToken: token)
        XCTAssertEqual(try fb.canonical(), try fin.canonical())
        XCTAssertNil(fb["serial_hash"]); XCTAssertNil(fb["uuid_hash"])
        // attestatsiya: kategoriya 4, key_id, o'z-tekshiruv; reg_source
        let parsed = try AppAttest.parseAttestation(att)
        XCTAssertEqual(parsed.keyId.map(Hex.encode), e["key_id_hex"]?.string)
        XCTAssertEqual(parsed.authData.validationCategory.map { Int64($0) }, e["validation_category"]?.int)
        XCTAssertEqual(AppAttest.selfCheck(parsed, keyId: B64U.decode(fin["key_id_b64"]!.string!)!, clientDataHash: Hash.sha256(msg)), [])
        XCTAssertEqual(AppleStore.regSource(keyId: parsed.keyId!), e["reg_source"]?.string)
        // salbiy: Developer ID toifasi (6) Store yo'lida server rad etadi; ilova tomonida tahlil o'tadi, lekin kategoriya 4 emas
        for n in arr(r["negative"]) {
            let a = try AppAttest.parseAttestation(B64U.decode(n["attestation_b64"]!.string!)!)
            XCTAssertNotEqual(a.authData.validationCategory, 4, n["name"]!.string!)
        }
    }

    /// APPLE.md §4.7 band 5: inventardan har bir `*_h` olib tashlanadi, qolgan matnli maydonlar o'zgarmaydi; fp shundan hisoblanadi.
    func testIdentifierOnlyStoreInventoryIsCanonical() throws {
        let wire: JSON = ["firmware": ["smbios_uuid_h": "redacted"], "usb": [["serial_h": "redacted"]]]
        let stripped = AppleStore.stripIdentifiers(wire)
        XCTAssertNil(AppleStore.firstIdentifierPath(stripped))
        XCTAssertEqual(stripped["firmware"]?["smbios_uuid_h"], .null)
        XCTAssertEqual(try OBCJ1.parse(OBCJ1.bytes(stripped)), stripped)
    }

    func testAppleStoreStripsIdentifiers() throws {
        let raw: JSON = ["collected_at": 1795651200000, "system": ["manufacturer": "Apple Inc.", "product": "Mac15,12", "serial": "C02XXXXXXXXX", "chassis": "laptop"],
                         "firmware": ["vendor": "Apple Inc.", "smbios_uuid": "11111111-2222-3333-4444-555555555555"],
                         "storage": [["system": true, "type": "nvme", "size_gb": 512, "serial": "SN123", "wwn": nil]]]
        let full = try Inventory.toWire(raw)
        XCTAssertNotNil(AppleStore.firstIdentifierPath(full))
        let stripped = AppleStore.stripIdentifiers(full)
        XCTAssertNil(AppleStore.firstIdentifierPath(stripped))
        XCTAssertNil(stripped["system"]?["serial_h"])
        XCTAssertNil(stripped["firmware"]?["smbios_uuid_h"])
        XCTAssertNil(stripped["storage"]?.array?.first?["serial_h"])
        XCTAssertEqual(stripped["system"]?["product"]?.string, "Mac15,12")
        XCTAssertEqual(stripped["storage"]?.array?.first?["size_gb"]?.int, 512)
        XCTAssertNoThrow(try Inventory.fingerprint(stripped))
    }

    func testAppleAssertions() throws {
        let v = try Vectors.load("apple.json")
        let a = v["assertions"]!
        let spki = AppAttest.spki(fromPEM: a["public_key_pem"]!.string!)!
        let appId = v["config"]!["team_id"]!.string! + "." + v["config"]!["app_id"]!.string!
        let dskSPKI = B64U.decode(v["registration"]!["begin_apple_se"]!["dsk_spki"]!.string!)!
        for c in arr(a["positive"]) {
            let m = try domainMessage(c["label"]!.string!, c["doc"]!)
            XCTAssertEqual(Hex.encode(m), c["message_hex"]?.string)
            XCTAssertEqual(Hex.encode(try AppleBinding.messageHash(label: c["label"]!.string!, doc: c["doc"]!)), c["client_data_hash_hex"]?.string)
            let r = AppAttest.verifyAssertion(B64U.decode(c["assertion_b64"]!.string!)!, clientDataHash: Hex.decode(c["client_data_hash_hex"]!.string!)!,
                                              publicKeySPKI: spki, appId: appId, previousCounter: UInt32(c["previous_counter"]!.int!))
            XCTAssertTrue(r.ok, c["name"]!.string!)
            XCTAssertEqual(r.counter.map { Int64($0) }, c["counter"]?.int)
            XCTAssertTrue(ES256.verify(spkiDER: dskSPKI, message: m, signature: B64U.decode(c["dsk_sig"]!.string!)!), c["name"]!.string!)
        }
        for c in arr(a["negative"]) {
            let r = AppAttest.verifyAssertion(B64U.decode(c["assertion_b64"]!.string!)!, clientDataHash: Hex.decode(c["client_data_hash_hex"]!.string!)!,
                                              publicKeySPKI: spki, appId: appId, previousCounter: UInt32(c["previous_counter"]!.int!))
            XCTAssertFalse(r.ok, c["name"]!.string!)
            XCTAssertEqual(r.error, c["error"]?.string, c["name"]!.string!)
            XCTAssertEqual(r.reason, c["reason"]?.string, c["name"]!.string!)
        }
    }

    func testAppleDocSample() throws {
        let s = try Vectors.load("apple.json")["apple_doc_sample"]!
        let att = try AppAttest.parseAttestation(Data(base64Encoded: s["attestation_b64"]!.string!)!)
        let e = s["expect"]!
        XCTAssertEqual(att.nonce?.base64EncodedString(), e["nonce_b64"]?.string)
        XCTAssertEqual(att.authData.rpIdHash.base64EncodedString(), e["rp_id_hash_b64"]?.string)
        XCTAssertEqual(att.authData.rpIdHash, Hash.sha256(Data((s["team_id"]!.string! + "." + s["app_id"]!.string!).utf8)))
        XCTAssertEqual(Int64(att.authData.counter), e["counter"]?.int)
        XCTAssertEqual(att.authData.environment, e["aaguid"]?.string)
        XCTAssertEqual(att.authData.validationCategory.map { Int64($0) }, e["validation_category"]?.int)
        XCTAssertEqual(att.authData.bundleVersion, e["bundle_version"]?.string)
        XCTAssertEqual(att.aclIsMacOSFull, e["acl_is_macos_full"]?.bool)
        XCTAssertEqual(Int64(att.authData.flags), e["flags"]?.int)
        XCTAssertEqual(att.keyId?.base64EncodedString(), s["key_id_b64"]?.string)
        // namunada clientDataHash = xom challenge (Apple hujjatidagi nomuvofiqlik, forum 842509)
        XCTAssertEqual(att.nonce, Hash.sha256(att.rawAuthData + Data(s["client_data_hash_utf8"]!.string!.utf8)))
    }
}
