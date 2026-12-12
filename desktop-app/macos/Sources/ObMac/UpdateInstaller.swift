// 1.1.11: paketni yuklash va o'rnatishdan OLDIN tekshirish (ObCore.UpdatePackage mantiqi): hajm + sha256 (imzolangan hujjatdan) + pkgutil imzosi (Team ID).
// Hech biri o'tmasa fayl o'chiriladi va o'rnatuvchi OCHILMAYDI. Fayl foydalanuvchi uchun yopiq vaqtinchalik papkada (0700).
import Foundation
import ObCore

public enum UpdateInstaller {
    public static func downloadAndVerify(_ o: UpdateOffer) async -> Result<URL, UpdatePackage.Reject> {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("uz.openbudget.desktop-update-\(UUID().uuidString)", isDirectory: true)
        do { try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]) } catch { return .failure(.hash) }
        let file = dir.appendingPathComponent(o.url.lastPathComponent)
        func fail(_ r: UpdatePackage.Reject) -> Result<URL, UpdatePackage.Reject> { try? FileManager.default.removeItem(at: dir); return .failure(r) }
        var req = URLRequest(url: o.url); req.timeoutInterval = 120; req.cachePolicy = .reloadIgnoringLocalCacheData
        let cfg = URLSessionConfiguration.ephemeral; cfg.httpCookieStorage = nil; cfg.urlCredentialStorage = nil
        guard let (tmp, resp) = try? await URLSession(configuration: cfg).download(for: req), (resp as? HTTPURLResponse)?.statusCode == 200,
              let attrs = try? FileManager.default.attributesOfItem(atPath: tmp.path), let size = (attrs[.size] as? NSNumber)?.intValue,
              size == o.size, (try? FileManager.default.moveItem(at: tmp, to: file)) != nil,
              let data = try? Data(contentsOf: file, options: .mappedIfSafe) else { return fail(.hash) }
        if let r = UpdatePackage.verify(size: data.count, sha256Hex: Hash.sha256Hex(data), against: o) { return fail(r) }
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/sbin/pkgutil"); p.arguments = ["--check-signature", file.path]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        guard (try? p.run()) != nil else { return fail(.signature) }
        let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        if p.terminationStatus != 0 { return fail(.signature) }
        if let r = UpdatePackage.checkSignature(output: out) { return fail(r) }
        // Notarizatsiya: Gatekeeper (`spctl -a -t install`); imzosiz/notarizatsiyasiz paket o'rnatilmaydi (fail-closed)
        let s = Process(); s.executableURL = URL(fileURLWithPath: "/usr/sbin/spctl"); s.arguments = ["-a", "-t", "install", "-vv", file.path]
        let sp = Pipe(); s.standardOutput = sp; s.standardError = sp
        guard (try? s.run()) != nil else { return fail(.signature) }
        let sout = String(decoding: sp.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        s.waitUntilExit()
        if let r = UpdatePackage.checkNotarization(exitStatus: s.terminationStatus, output: sout) { return fail(r) }
        return .success(file)
    }

    /// 1.1.12 (CRYPTO-v2 §12): bir martalik fayl DSK imzoli GET bilan, SHA-256/hajm/OS imzosi/imzolovchi pini `Engine.finishUpdate` da (E-UP-2..4).
    /// pkgutil + spctl natijasi faqat MA'LUMOT sifatida beriladi; qaror ObCore.UpdatePolicy'da. `install` bo'lmasa fayl o'chiriladi.
    public static func downloadAndVerifyV2(engine: Engine, offer: UpdateOfferV2) async -> Result<URL, UpdateRejection> {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("uz.openbudget.desktop-update-\(UUID().uuidString)", isDirectory: true)
        guard (try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])) != nil else {
            await engine.reportUpdate(version: offer.version, result: "failed", code: "tmp_dir"); return .failure(UpdateRejection(code: "tmp_dir"))
        }
        func fail(_ code: String) -> Result<URL, UpdateRejection> { try? FileManager.default.removeItem(at: dir); return .failure(UpdateRejection(code: code)) }
        let data: Data
        do { data = try await engine.fetchUpdateFile(offer) } catch {
            let code = (error as? UpdateRejection)?.code ?? "download_failed"
            await engine.reportUpdate(version: offer.version, result: (error is UpdateRejection) ? "rejected" : "failed", code: code)
            return fail(code)
        }
        let file = dir.appendingPathComponent(offer.fileName)
        guard (try? data.write(to: file, options: .atomic)) != nil else { await engine.reportUpdate(version: offer.version, result: "failed", code: "write_failed"); return fail("write_failed") }
        let (pkgOK, team) = osSignature(file)
        let dec = await engine.finishUpdate(offer, fileSha256: Hash.sha256Hex(data), fileSize: data.count, osSigValid: pkgOK, osSigner: team)
        guard dec.action == "install" else { return fail(dec.code ?? "E-UP-1") }
        return .success(file)
    }

    /// pkgutil imzosi + spctl notarizatsiyasi: (ikkalasi o'tdimi, Developer ID Installer Team ID).
    static func osSignature(_ file: URL) -> (Bool, String?) {
        func run(_ exe: String, _ args: [String]) -> (Int32, String)? {
            let p = Process(); p.executableURL = URL(fileURLWithPath: exe); p.arguments = args
            let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
            guard (try? p.run()) != nil else { return nil }
            let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            p.waitUntilExit()
            return (p.terminationStatus, out)
        }
        guard let (st, out) = run("/usr/sbin/pkgutil", ["--check-signature", file.path]), st == 0, UpdatePackage.signatureStatusOK(out) else { return (false, nil) }
        let team = UpdatePackage.installerTeams(output: out).first
        guard let (sst, sout) = run("/usr/sbin/spctl", ["-a", "-t", "install", "-vv", file.path]), UpdatePackage.checkNotarization(exitStatus: sst, output: sout) == nil else { return (false, team) }
        return (true, team)
    }

    /// Tekshiruv bilan Installer'ni ochish orasida fayl almashtirilmaganini bilish uchun: SHA-256 yana bir marta (1.1.12). false = o'rnatilmaydi, fayl o'chiriladi.
    public static func stillMatches(_ file: URL, sha256: String) -> Bool {
        if let data = try? Data(contentsOf: file, options: .mappedIfSafe), Hash.sha256Hex(data) == sha256.lowercased() { return true }
        try? FileManager.default.removeItem(at: file.deletingLastPathComponent())
        return false
    }
}
