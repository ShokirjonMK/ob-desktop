import Foundation
import XCTest
import CryptoKit
@testable import ObCore
@testable import ObTestKit

/// 1.1.12: Engine.updateOfferV2 / finishUpdate / reportUpdate / KRL, mock gateway ustida. Kalitlar testning o'zida yaratiladi (vaqtga bog'liq vektor yo'q).
final class UpdateV2EngineTests: XCTestCase {
    let root = Curve25519.Signing.PrivateKey(), rel = Curve25519.Signing.PrivateKey(), upd = Curve25519.Signing.PrivateKey()
    let rootKid = "MKdev-root-2026", relKid = "MKdev-rel-2026", updKid = "MKdev-upd-20261201"
    let team = "V845339WXU"

    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end { if await cond() { return }; try? await Task.sleep(nanoseconds: 50_000_000) }
        XCTFail("timeout: \(what)")
    }

    func sign(_ doc: [String: JSON], _ label: String, _ key: Curve25519.Signing.PrivateKey) throws -> JSON {
        var d = doc
        d["sig"] = .string(B64U.encode(try key.signature(for: domainMessage(label, .object(doc)))))
        return .object(d)
    }

    func kcert(_ kid: String, role: String, key: Curve25519.Signing.PrivateKey, now: Int64) throws -> (JSON, String) {
        let kc = try sign(["typ": "dk-kcert-2", "kid": .string(kid), "role": .string(role), "alg": "ed25519", "pub": .string(B64U.encode(key.publicKey.rawRepresentation)),
                           "env": "dev", "nb": .int(now - KeyCerts.day), "na": .int(now + 10 * KeyCerts.day), "iss": .string(rootKid), "seq": 1], "MKdev/ob-desktop/v2/kcert", root)
        return (kc, try KeyCerts.kch(kc))
    }

    struct Fixture { var engine: Engine, gw: MockGateway, signer: SoftwareSigner, attester: FakeAttester, data: JSON, relKc: JSON, relKch: String }

    func fixture(file: Data = Data("0123456789".utf8), channel: String = "stable", version: String = "1.1.12", gw gwIn: MockGateway? = nil, store: MemoryStore = MemoryStore(), appVersion: String = "1.1.11", waitOnline: Bool = true, signer: SoftwareSigner = SoftwareSigner(), attester: FakeAttester = FakeAttester(),
                 configure: (inout EngineConfig) -> Void = { _ in }) async throws -> Fixture {
        let gw = try gwIn ?? MockGateway()
        var c = EngineConfig(app: AppInfo(version: appVersion, build: "u2"), bootstrap: gw.base, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                             srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"], extendedTamperFlags: false)
        c.update = UpdateConfig(roots: [RootKey(kid: rootKid, pub: root.publicKey.rawRepresentation)], signers: [team], keyChannel: "dev")
        configure(&c)
        let engine = Engine(config: c, http: PosixHTTP(), ws: PosixWSConnector(), attester: attester, probe: FakeProbe(), store: store, signer: signer)
        await engine.start()
        if waitOnline { await waitUntil(15, "online") { await engine.state == .online } }
        else { await waitUntil(15, "registered") { await engine.st.deviceId != nil } }
        let did = await engine.st.deviceId ?? ""
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let (relKc, relKch) = try kcert(relKid, role: "rel", key: rel, now: now)
        let (updKc, updKch) = try kcert(updKid, role: "upd", key: upd, now: now)
        let manifest = try sign(["typ": "dk-release-2", "kid": .string(relKid), "kch": .string(relKch), "seq": 1, "platform": "macos", "arch": "arm64", "channel": .string(channel),
                                 "distro": "*", "version": .string(version), "min_version": "1.0.0", "file": .string("ObOvoz-\(version)-demo.pkg"),
                                 "sha256": .string(Hash.sha256Hex(file)), "size": .int(Int64(file.count)), "signers": [.string(team)],
                                 "nb": .int(now - KeyCerts.day), "na": .int(now + 30 * KeyCerts.day), "allow_downgrade": false], "MKdev/ob-desktop/v2/release", rel)
        let rollout = try sign(["typ": "dk-rollout-2", "kid": .string(updKid), "kch": .string(updKch), "version": .string(version), "force": false, "percent": 100, "halted": false,
                                "device_id": .string(did), "iat": .int(now - 60_000), "exp": .int(now + 3_600_000)], "MKdev/ob-desktop/v2/rollout", upd)
        let data: JSON = .object(["manifest": manifest, "rollout": rollout, "rel_kc": relKc, "upd_kc": updKc,
                                  "download": .object(["url": .string("/api/desktop/v1/update/file/" + String(repeating: "A", count: 32)), "expires_in": .int(300)])])
        gw.setUpdateCheck(data)
        return Fixture(engine: engine, gw: gw, signer: signer, attester: attester, data: data, relKc: relKc, relKch: relKch)
    }

    func testOfferThenInstallDecisionAndRejections() async throws {
        let file = Data("0123456789".utf8)
        let f = try await fixture(file: file)
        defer { f.gw.stop() }
        let offer = try await f.engine.updateOfferV2()
        XCTAssertEqual(offer?.version, "1.1.12"); XCTAssertEqual(offer?.size, 10); XCTAssertEqual(offer?.fileName, "ObOvoz-1.1.12-demo.pkg")
        let o = try XCTUnwrap(offer)
        let sha = Hash.sha256Hex(file)
        let ok = await f.engine.finishUpdate(o, fileSha256: sha, fileSize: 10, osSigValid: true, osSigner: team)
        XCTAssertEqual(ok.action, "install"); XCTAssertNil(ok.code)
        XCTAssertTrue(f.gw.reports().isEmpty, "muvaffaqiyatda rad hisoboti yo'q")
        let h = await f.engine.finishUpdate(o, fileSha256: String(repeating: "0", count: 64), fileSize: 10, osSigValid: true, osSigner: team)
        XCTAssertEqual(h.code, "E-UP-2")
        let sg = await f.engine.finishUpdate(o, fileSha256: sha, fileSize: 10, osSigValid: false, osSigner: team)
        XCTAssertEqual(sg.code, "E-UP-3")
        let other = await f.engine.finishUpdate(o, fileSha256: sha, fileSize: 10, osSigValid: true, osSigner: "ABCDE12345")
        XCTAssertEqual(other.code, "E-UP-4")
        let reps = f.gw.reports()
        XCTAssertEqual(reps.compactMap { $0["code"]?.string }, ["E-UP-2", "E-UP-3", "E-UP-4"])
        XCTAssertTrue(reps.allSatisfy { $0["result"]?.string == "rejected" && $0["version"]?.string == "1.1.12" })
        await f.engine.shutdown()
    }

    func testNoUpdateIsNilAndSameVersionRejectedAsDowngrade() async throws {
        let f = try await fixture(version: "1.1.11")   // o'rnatilgan 1.1.11: pasaytirish/teng = E-UP-5
        defer { f.gw.stop() }
        do { _ = try await f.engine.updateOfferV2(); XCTFail("E-UP-5 kutilgan") } catch let r as UpdateRejection { XCTAssertEqual(r.code, "E-UP-5") }
        f.gw.setUpdateCheck(nil)
        let none = try await f.engine.updateOfferV2()
        XCTAssertNil(none, "404 update_unavailable = yangilanish yo'q")
        await f.engine.shutdown()
    }

    func testManifestChannelMismatchRejectedAndReported() async throws {
        let f = try await fixture(channel: "pilot")   // ilova kanali stable
        defer { f.gw.stop() }
        do { _ = try await f.engine.updateOfferV2(); XCTFail("E-UP-1 kutilgan") } catch let r as UpdateRejection { XCTAssertEqual(r.code, "E-UP-1") }
        XCTAssertEqual(f.gw.reports().first?["code"]?.string, "E-UP-1")
        await f.engine.shutdown()
    }

    func testRolloutForOtherDeviceWaitsSilently() async throws {
        let f = try await fixture()
        defer { f.gw.stop() }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let (updKc, updKch) = try kcert(updKid, role: "upd", key: upd, now: now)
        let other = try sign(["typ": "dk-rollout-2", "kid": .string(updKid), "kch": .string(updKch), "version": "1.1.12", "force": false, "percent": 100, "halted": false,
                              "device_id": "ffffffffffffffffffffffffffffffff", "iat": .int(now - 1000), "exp": .int(now + 600_000)], "MKdev/ob-desktop/v2/rollout", upd)
        f.gw.setUpdateCheck(f.data.setting("rollout", other).setting("upd_kc", updKc))
        let r = try await f.engine.updateOfferV2()
        XCTAssertNil(r, "boshqa qurilma rollout'i = kutish (wait), rad hisoboti yo'q")
        XCTAssertTrue(f.gw.reports().isEmpty)
        await f.engine.shutdown()
    }

    func testSignedMalformedKRLIsRejectedBeforeCacheUpdate() throws {
        let roots = [RootKey(kid: rootKid, pub: root.publicKey.rawRepresentation)]
        let document: [String: JSON] = ["typ": "dk-krl-2", "iss": .string(rootKid), "seq": 7,
                                        "iat": 1_800_000_000_000, "revoked": [.string(relKid)]]
        let changes: [(String, JSON?)] = [("revoked", nil), ("revoked", .string(relKid)),
                                          ("revoked", [.string(relKid), .int(1)]), ("revoked", ["unknown"]),
                                          ("revoked", .array(Array(repeating: .string(relKid), count: 501))),
                                          ("iat", 0), ("seq", 0), ("extra", true)]
        for (field, value) in changes {
            var altered = document
            altered[field] = value
            let signed = try sign(altered, KeyCerts.label("dev", "krl"), root)
            XCTAssertEqual(KeyCerts.checkKRL(signed, channel: "dev", roots: roots, heldSeq: 5), "bad_schema", field)
        }
    }

    func testKRLRevokesReleaseKeyAndOlderSeqIgnored() async throws {
        let f = try await fixture()
        defer { f.gw.stop() }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        f.gw.setKRL(try sign(["typ": "dk-krl-2", "iss": .string(rootKid), "seq": 5, "iat": .int(now), "revoked": [.string(relKid)]], "MKdev/ob-desktop/v2/krl", root))
        do { _ = try await f.engine.updateOfferV2(); XCTFail("KRL'da rel kalit: rad kutilgan") } catch let r as UpdateRejection { XCTAssertEqual(r.code, "E-UP-1") }
        let seq1 = await f.engine.st.krlSeq, rev1 = await f.engine.st.krlRevoked
        XCTAssertEqual(seq1, 5); XCTAssertEqual(rev1, [relKid])
        // eski seq (4) bo'sh ro'yxat bilan: E-KC-6, saqlanganni O'ZGARTIRMAYDI
        f.gw.setKRL(try sign(["typ": "dk-krl-2", "iss": .string(rootKid), "seq": 4, "iat": .int(now), "revoked": []], "MKdev/ob-desktop/v2/krl", root))
        do { _ = try await f.engine.updateOfferV2(); XCTFail("hamon rad") } catch let r as UpdateRejection { XCTAssertEqual(r.code, "E-UP-1") }
        let rev2 = await f.engine.st.krlRevoked
        XCTAssertEqual(rev2, [relKid])
        await f.engine.shutdown()
    }

    /// (a) 1.1.12: o'rnatuvchi ochilishidan oldin updPending; shu run'da hisobot YO'Q; keyingi ishga tushishda versiya >= pending = installed, aks holda failed/pkg_not_applied.
    func testPendingUpdateReportedOnNextRun() async throws {
        for (appVer, wantResult, wantCode) in [("1.1.12", "installed", nil), ("1.1.11", "failed", "pkg_not_applied")] as [(String, String, String?)] {
            let store = MemoryStore()
            let a = try await fixture(store: store)
            defer { a.gw.stop() }
            await a.engine.markUpdatePending("1.1.12")
            await a.engine.reportPendingUpdate()
            XCTAssertTrue(a.gw.reports().isEmpty, "shu run'da hisobot yo'q")
            let pend = await a.engine.st.updPending
            XCTAssertEqual(pend, "1.1.12")
            await a.engine.shutdown()
            let b = try await fixture(gw: a.gw, store: store, appVersion: appVer, waitOnline: false, signer: a.signer, attester: a.attester)
            await b.engine.reportPendingUpdate()
            let r = a.gw.reports()
            XCTAssertEqual(r.count, 1, appVer); XCTAssertEqual(r.first?["result"]?.string, wantResult); XCTAssertEqual(r.first?["code"]?.string, wantCode)
            XCTAssertEqual(r.first?["version"]?.string, "1.1.12")
            let cleared = await b.engine.st.updPending
            XCTAssertNil(cleared)
            await b.engine.shutdown()
        }
    }

    func testUpdateConfigParse() {
        let pub = B64U.encode(root.publicKey.rawRepresentation)
        func j(_ o: [String: JSON]) -> JSON { .object(o) }
        XCTAssertEqual(UpdateConfig.parse(nil), .disabled)
        XCTAssertEqual(UpdateConfig.parse(j(["enabled": false])), .disabled)
        // yoqilgan, lekin roots/signers bo'sh = o'chiq (fail-closed)
        XCTAssertEqual(UpdateConfig.parse(j(["enabled": true, "roots": [], "signers": [.string(team)]])), .disabled)
        XCTAssertEqual(UpdateConfig.parse(j(["enabled": true, "roots": [j(["kid": .string(rootKid), "pub": .string(pub)])], "signers": []])), .disabled)
        guard case .enabled(let u) = UpdateConfig.parse(j(["enabled": true, "roots": [j(["kid": .string(rootKid), "pub": .string(pub)])], "signers": [.string(team)]])) else { return XCTFail("enabled kutilgan") }
        XCTAssertEqual(u.keyChannel, "dev"); XCTAssertEqual(u.signers, [team]); XCTAssertEqual(u.roots.count, 1)
        // noto'g'ri: rol root emas; kalit uzunligi; aralash kanal; Team ID shakli
        XCTAssertEqual(UpdateConfig.parse(j(["enabled": true, "roots": [j(["kid": "MKdev-rel-2026", "pub": .string(pub)])], "signers": [.string(team)]])), .invalid)
        XCTAssertEqual(UpdateConfig.parse(j(["enabled": true, "roots": [j(["kid": .string(rootKid), "pub": "AAAA"])], "signers": [.string(team)]])), .invalid)
        XCTAssertEqual(UpdateConfig.parse(j(["enabled": true, "roots": [j(["kid": .string(rootKid), "pub": .string(pub)]), j(["kid": "ShokirjonMK-root-2026", "pub": .string(pub)])], "signers": [.string(team)]])), .invalid)
        XCTAssertEqual(UpdateConfig.parse(j(["enabled": true, "roots": [j(["kid": .string(rootKid), "pub": .string(pub)])], "signers": ["v845339wxu"]])), .invalid)
        XCTAssertEqual(UpdateConfig.parse(.string("x")), .invalid)
    }

    func testUpdateFilePathAndPkgutilParsing() {
        XCTAssertTrue(Engine.isUpdateFilePath("/api/desktop/v1/update/file/" + String(repeating: "a", count: 32)))
        XCTAssertFalse(Engine.isUpdateFilePath("/api/desktop/v1/update/file/short"))
        XCTAssertFalse(Engine.isUpdateFilePath("https://evil.example/api/desktop/v1/update/file/" + String(repeating: "a", count: 32)))
        XCTAssertFalse(Engine.isUpdateFilePath("/api/desktop/v1/update/file/" + String(repeating: "a", count: 31) + "/"))
        let out = "Package \"x.pkg\":\n   Status: signed by a developer certificate issued by Apple for distribution\n   Certificate Chain:\n    1. Developer ID Installer: Davron (V845339WXU)\n"
        XCTAssertTrue(UpdatePackage.signatureStatusOK(out)); XCTAssertEqual(UpdatePackage.installerTeams(output: out), ["V845339WXU"])
        XCTAssertFalse(UpdatePackage.signatureStatusOK("Status: no signature"))
        XCTAssertNil(UpdatePackage.checkSignature(output: out)); XCTAssertEqual(UpdatePackage.checkSignature(output: out, expectedTeam: "ABCDE12345"), .signer)
    }
}
