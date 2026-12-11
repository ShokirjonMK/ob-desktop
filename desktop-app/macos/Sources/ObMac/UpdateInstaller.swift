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
}
