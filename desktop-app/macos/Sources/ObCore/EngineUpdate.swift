// 1.1.12: CRYPTO-v2 §12 qurilma-autentifikatsiyalangan yangilanish (Developer ID kanali). Store build chaqirmaydi (App Store yangilaydi).
// Oqim: [KRL] -> POST update/check (DSK imzoli) -> UpdatePolicy.decide (fayl yo'q: "download") -> GET update/file/<token> (DSK imzoli)
// -> ilova (ObMac) pkg imzosi + notarizatsiyani o'qiydi -> finishUpdate (SHA-256, hajm, OS imzosi, imzolovchi pini) -> o'rnatish -> POST update/report.
import Foundation

public struct UpdateOfferV2: Sendable, Equatable {
    public let version: String
    public let downloadPath: String   // /api/desktop/v1/update/file/<32>
    public let sha256: String
    public let size: Int
    public let fileName: String
    let manifest: JSON, rollout: JSON
    let relKcert: JSON?, rolloutKcert: JSON?
}

/// Yangilanish rad etildi (E-UP-1..5): paket o'rnatilmaydi, server'ga `update/report` yuboriladi.
public struct UpdateRejection: Error, Equatable, Sendable {
    public let code: String
    public init(code: String) { self.code = code }
}

extension Engine {
    public var updateV2Enabled: Bool { cfg.update != nil }

    private func updateInput(_ o: (manifest: JSON, rollout: JSON, relKc: JSON?, updKc: JSON?), u: UpdateConfig, fileSha256: String?, fileSize: Int64,
                             osSigValid: Bool, osSigner: String?) -> UpdateInput {
        UpdateInput(now: now, platform: cfg.app.platform, arch: cfg.app.arch, deviceId: st.deviceId ?? "", installed: cfg.app.version,
                    manifest: o.manifest, rollout: o.rollout, relKcert: o.relKc, rolloutKcert: o.updKc, channel: u.keyChannel, appChannel: cfg.app.channel,
                    roots: u.roots, revoked: Set(st.krlRevoked), fileSha256: fileSha256, fileSize: fileSize, osSigValid: osSigValid, osSigner: osSigner,
                    buildPins: u.signers)
    }

    /// CRYPTO-v2 §3.3: KRL (ROOT imzosi) olinadi, `seq` kichik bo'lsa rad (E-KC-6). Xato/yo'q = saqlangan ro'yxat qoladi.
    func refreshKRL(_ u: UpdateConfig) async {
        guard let d = try? await call("GET", "/api/desktop/v2/krl", body: nil, signed: false) else { return }
        let krl = d["krl"] ?? d
        guard KeyCerts.checkKRL(krl, channel: u.keyChannel, roots: u.roots, heldSeq: st.krlSeq) == "ok", let seq = krl["seq"]?.int else { return }
        st.krlSeq = seq
        st.krlRevoked = (krl["revoked"]?.array ?? []).compactMap { $0.string }
        save()
    }

    /// nil = yangilanish yo'q (404 update_unavailable) yoki hozir kutish (rollout: halted/yaroqsiz/foiz). Rad = `UpdateRejection` (+ update/report).
    public func updateOfferV2() async throws -> UpdateOfferV2? {
        guard let u = cfg.update else { throw UpdateRejection(code: "E-UP-1") }
        await refreshKRL(u)
        let body: JSON = .object(["platform": .string(cfg.app.platform), "arch": .string(cfg.app.arch), "channel": .string(cfg.app.channel), "current_version": .string(cfg.app.version)])
        let d: JSON
        do { d = try await call("POST", "/api/desktop/v1/update/check", body: body, signed: true) }
        catch let e as ApiError where e.code == "update_unavailable" { return nil }
        guard let manifest = d["manifest"], let rollout = d["rollout"], let dl = d["download"]?["url"]?.string else { throw UpdateRejection(code: "E-UP-1") }
        let ctx = (manifest: manifest, rollout: rollout, relKc: d["rel_kc"], updKc: d["upd_kc"])
        let dec = UpdatePolicy.decide(updateInput(ctx, u: u, fileSha256: nil, fileSize: 0, osSigValid: false, osSigner: nil))
        switch dec.action {
        case "wait": return nil
        case "reject":
            let code = dec.code ?? "E-UP-1"
            await reportUpdate(version: manifest["version"]?.string ?? cfg.app.version, result: "rejected", code: code)
            throw UpdateRejection(code: code)
        default: break
        }
        guard let ver = manifest["version"]?.string, let sha = manifest["sha256"]?.string?.lowercased(), sha.count == 64, sha.allSatisfy({ $0.isHexDigit }),
              let size = manifest["size"]?.int, size > 0, size <= Int64(UpdatePackage.maxSize), let name = manifest["file"]?.string, UpdatePackage.isPackageName(name),
              Self.isUpdateFilePath(dl) else { throw UpdateRejection(code: "E-UP-1") }
        return UpdateOfferV2(version: ver, downloadPath: dl, sha256: sha, size: Int(size), fileName: name, manifest: manifest, rollout: rollout, relKcert: d["rel_kc"], rolloutKcert: d["upd_kc"])
    }

    static func isUpdateFilePath(_ p: String) -> Bool {
        let pre = "/api/desktop/v1/update/file/"
        guard p.hasPrefix(pre) else { return false }
        let t = p.dropFirst(pre.count)
        return t.count == 32 && t.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || $0 == 45 || $0 == 95 }
    }

    /// Bir martalik fayl (DSK imzoli GET). Hajm `offer.size` dan oshsa rad.
    public func fetchUpdateFile(_ o: UpdateOfferV2) async throws -> Data {
        let data = try await callBinary("GET", o.downloadPath)
        guard data.count == o.size else { throw UpdateRejection(code: "E-UP-2") }
        return data
    }

    /// Yuklangandan keyin to'liq qaror: SHA-256 + hajm (E-UP-2), OS imzosi (E-UP-3), imzolovchi manifestda VA build pinida (E-UP-4). `install` bo'lsagina o'rnatiladi.
    public func finishUpdate(_ o: UpdateOfferV2, fileSha256: String, fileSize: Int, osSigValid: Bool, osSigner: String?) async -> UpdateDecision {
        guard let u = cfg.update else { return .init(action: "reject", code: "E-UP-1", detail: "disabled") }
        let dec = UpdatePolicy.decide(updateInput((o.manifest, o.rollout, o.relKcert, o.rolloutKcert), u: u, fileSha256: fileSha256.lowercased(), fileSize: Int64(fileSize),
                                                  osSigValid: osSigValid, osSigner: osSigner))
        if dec.action != "install" { await reportUpdate(version: o.version, result: "rejected", code: dec.code ?? "E-UP-1") }
        return dec
    }

    /// update/report: natija serverga. `code` ^[A-Za-z0-9_-]{1,40}$. true = server qabul qildi (xato e'tiborsiz, qayta urinish chaqiruvchida).
    @discardableResult
    public func reportUpdate(version: String, result: String, code: String?) async -> Bool {
        var d: [String: JSON] = ["version": .string(version), "result": .string(result)]
        if let code, !code.isEmpty, code.count <= 40 { d["code"] = .string(code) }
        return (try? await call("POST", "/api/desktop/v1/update/report", body: .object(d), signed: true)) != nil
    }

    /// O'rnatuvchini OCHISHDAN OLDIN: holatga `updPending` yoziladi (keyingi ishga tushishda natija hisoboti).
    public func markUpdatePending(_ version: String) {
        st.updPending = version; updPendingThisRun = true; save()
    }

    /// Keyingi ishga tushishda (shu run'da o'rnatuvchi ochilmagan bo'lsa): joriy versiya >= pending bo'lsa `installed`, aks holda `failed/pkg_not_applied`.
    /// Hisobot serverga yetsagina `updPending` o'chiriladi (yetmasa keyingi safar qayta uriniladi). Yaroqsiz qiymat jim o'chiriladi.
    public func reportPendingUpdate() async {
        guard let pending = st.updPending, !updPendingThisRun else { return }
        guard let c = try? Version.compare(cfg.app.version, pending) else { st.updPending = nil; save(); return }
        let sent = c >= 0 ? await reportUpdate(version: pending, result: "installed", code: nil)
                          : await reportUpdate(version: pending, result: "failed", code: "pkg_not_applied")
        if sent { st.updPending = nil; save() }
    }

    /// `call` ning ikkilik (JSON bo'lmagan) javob varianti: 200 = xom bayt; xato = `call` bilan bir xil ApiError; clock_skew bir marta qayta.
    func callBinary(_ method: String, _ path: String, retrySkew: Bool = true) async throws -> Data {
        var h = ["X-DK-Proto": "1", "X-DK-App": cfg.app.header, "Accept": "application/octet-stream, application/json"]
        guard let id = st.deviceId else { throw ApiError(status: 0, code: "device_unknown", retryAfter: nil, details: nil) }
        let ts = now, nonce = SecureRandom.nonce16()
        for (k, v) in try SignedRequest.headers(deviceId: id, method: method, pathWithQuery: path, ts: ts, nonce: nonce, body: Data(), signer: signer) { h[k] = v }
        var token: Int?
        if let keyStd = st.keyId {
            let tk = await acquireAssert(holdMs: 15_000)
            token = tk
            do {
                let cdh = try SignedRequest.clientDataHash(deviceId: id, method: method, pathWithQuery: path, ts: ts, nonce: nonce, body: Data())
                h["X-DK-Assert"] = B64U.encode(try await attester.generateAssertion(keyStd, clientDataHash: cdh))
                bump("assertion")
            } catch { releaseAssert(tk); throw error }
        }
        let r: HTTPResponse
        do { r = try await http.send(HTTPRequest(method: method, path: path, headers: h, body: Data()), base: transportBase(held)) } catch {
            if let token { releaseAssert(token) }
            throw error
        }
        if let token { releaseAssert(token) }
        if r.status > 0, BaseRotation.isTransportFailure(status: r.status) { throw TransportError("cf_edge") }
        if BaseRotation.isEdgeUnavailable(status: r.status, headers: r.headers, body: r.body) { throw TransportError("edge_unavailable") }
        if r.status == 200, r.headers["content-type"]?.lowercased().hasPrefix("application/json") != true { return r.body }
        let j = try? OBCJ1.parse(r.body)
        let e = j?["error"]
        let err = ApiError(status: r.status, code: e?["code"]?.string ?? r.headers["x-dk-error"].flatMap { ServerReject.sanitizeCode($0) } ?? "internal_error",
                           retryAfter: (e?["retry_after"]?.int).map { Int($0) } ?? ServerReject.retryAfter(r.headers["retry-after"]), details: e?["details"])
        if err.code == "clock_skew" && retrySkew {
            if let s = err.details?["server_time"]?.int { clock.setOffset(s - localNow()) } else { try await syncTime() }
            return try await callBinary(method, path, retrySkew: false)
        }
        throw err
    }
}
