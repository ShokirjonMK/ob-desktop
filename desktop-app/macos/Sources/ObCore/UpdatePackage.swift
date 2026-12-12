// 1.1.11 (Developer ID / demo kanal; Store'da yangilashni App Store qiladi): ilova ichidan yangilash, 1-bosqich.
// Tekshirilgan (dk-rel imzosi) release_doc dan taklif: versiya yangi, url https + ruxsat etilgan host, fayl nomi pkg, sha256 va hajm.
// Yuklangan fayl o'rnatishdan OLDIN: hajm + sha256 (imzolangan hujjatdan) + pkgutil imzosi (Team ID). Hech biri o'tmasa o'rnatilmaydi.
// Sof mantiq (Linux'da testlanadi); yuklash, pkgutil va `open` ObOvozApp da. Privileged helper YO'Q: o'rnatishni macOS Installer (admin so'rovi) bajaradi.
import Foundation

public struct UpdateOffer: Sendable, Equatable {
    public let version: String
    public let url: URL
    public let sha256: String
    public let size: Int
    public init(version: String, url: URL, sha256: String, size: Int) { self.version = version; self.url = url; self.sha256 = sha256; self.size = size }
}

public enum UpdatePackage {
    public static let teamID = "V845339WXU"
    public static let maxSize = 200 * 1024 * 1024

    /// Rad kodlari (E-UP-*, PROTOCOL §12): manifest = 1, xesh/hajm = 2, OS imzosi = 3, imzolovchi = 4, pasaytirish = 5.
    public enum Reject: String, Error, Equatable, Sendable { case manifest = "E-UP-1", hash = "E-UP-2", signature = "E-UP-3", signer = "E-UP-4", downgrade = "E-UP-5" }

    /// `doc` imzosi AVVAL tekshirilgan bo'lishi shart (ReleaseRules.evaluate). nil = taklif yo'q yoki yaroqsiz (fail-closed).
    public static func offer(from doc: JSON, currentVersion: String, allowedHosts: Set<String>) -> UpdateOffer? {
        guard let latest = doc["latest"]?.string, VersionText.sanitizeLatest(latest) != nil,
              ((try? Version.compare(latest, currentVersion)) ?? 0) > 0,
              let urlS = doc["url"]?.string, let url = URL(string: urlS), url.scheme == "https", url.user == nil, url.port == nil,
              url.query == nil, url.fragment == nil, let host = url.host?.lowercased(), allowedHosts.contains(host),
              let name = url.pathComponents.last, isPackageName(name),
              let sha = doc["sha256"]?.string?.lowercased(), sha.count == 64, sha.allSatisfy({ $0.isHexDigit }),
              let size64 = doc["size"]?.int, size64 > 0, size64 <= Int64(maxSize) else { return nil }
        return UpdateOffer(version: latest, url: url, sha256: sha, size: Int(size64))
    }

    /// WS `update_required {min_version}`: true = ilova eskirgan (outdated holat). min_version yo'q/yaroqsiz = true (fail-closed);
    /// min_version <= o'z versiyasi = false (kadr eskirgan, app_outdated QILINMAYDI).
    public static func updateRequiredApplies(minVersion: String?, own: String) -> Bool {
        guard let mv = minVersion, let c = try? Version.compare(own, mv) else { return true }
        return c < 0
    }

    public static func isPackageName(_ n: String) -> Bool {
        n.hasSuffix(".pkg") && n.count <= 80 && n.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || $0 == 46 || $0 == 45 || $0 == 95 }
    }

    /// Yuklangan baytlar taklifga mos (hajm AYNAN, sha256 AYNAN).
    public static func verify(size: Int, sha256Hex: String, against o: UpdateOffer) -> Reject? {
        size == o.size && sha256Hex.lowercased() == o.sha256 ? nil : .hash
    }

    /// `spctl -a -t install -vv` natijasi: Gatekeeper qabul qilgan va manba "Notarized Developer ID" (notarizatsiya bilet). Aks holda E-UP-3.
    public static func checkNotarization(exitStatus: Int32, output: String) -> Reject? {
        let low = output.lowercased()
        return exitStatus == 0 && low.contains("accepted") && low.contains("source=notarized developer id") ? nil : .signature
    }

    /// `pkgutil --check-signature`: imzolangan, zanjir Apple'ga, bekor qilinmagan va muddati o'tmagan.
    public static func signatureStatusOK(_ output: String) -> Bool {
        let low = output.lowercased()
        return low.contains("status: signed by a developer certificate issued by apple") && !low.contains("revoked") && !low.contains("expired")
    }

    /// Sertifikat nomidagi `Developer ID Installer: ... (TEAMID)` dan Team ID (v2 `signers[]` / build pini bilan solishtiriladi). Yo'q = nil.
    public static func installerTeams(output: String) -> [String] {
        output.split(whereSeparator: \.isNewline).compactMap { line -> String? in
            guard line.contains("Developer ID Installer:"), let open = line.lastIndex(of: "("), let close = line.lastIndex(of: ")"), open < close else { return nil }
            return String(line[line.index(after: open)..<close])
        }
    }

    /// `pkgutil --check-signature` chiqishi: imzolangan va zanjir Apple'ga ("signed by a developer certificate issued by Apple"),
    /// sertifikat nomida `(TEAMID)` aynan bizniki. Boshqa jamoa, imzosiz, yoki "revoked/expired" = rad.
    public static func checkSignature(output: String, expectedTeam: String = teamID) -> Reject? {
        guard signatureStatusOK(output) else { return .signature }
        return installerTeams(output: output).contains(expectedTeam) ? nil : .signer
    }
}
