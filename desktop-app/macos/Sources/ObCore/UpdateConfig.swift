// Bootstrap `update` bo'limi (Windows/Linux bilan bir xil maydon): {"enabled": true, "roots": [{"kid","pub"}], "signers": ["V845339WXU"]}.
// Qoida (Windows ServerDocs.cs): har ROOT kid'i roli "root" va hammasi bitta kanal (prod/dev); noto'g'ri = bootstrap YAROQSIZ.
// Yoqilgan, lekin roots yoki signers bo'sh = v2 yangilanish O'CHIQ (fail-closed), v1 /version qoladi.
import Foundation

public struct UpdateConfig: Sendable, Equatable {
    public let roots: [RootKey]
    /// macOS: pkg imzosidagi Team ID (^[A-Z0-9]{10}$); `UpdateInput.buildPins`
    public let signers: [String]
    /// "prod" (ShokirjonMK-root-*) yoki "dev" (MKdev-root-*)
    public let keyChannel: String

    public enum Parsed: Equatable, Sendable { case disabled, invalid, enabled(UpdateConfig) }

    public static func parse(_ j: JSON?) -> Parsed {
        guard let j else { return .disabled }
        guard let o = j.object else { return .invalid }
        guard o["enabled"]?.bool == true else { return .disabled }
        var roots: [RootKey] = []
        for r in o["roots"]?.array ?? [] {
            guard let kid = r["kid"]?.string, KeyCerts.roleOfKid(kid) == "root", let pubS = r["pub"]?.string, let pub = B64U.decode(pubS), pub.count == 32 else { return .invalid }
            roots.append(RootKey(kid: kid, pub: pub))
        }
        var signers: [String] = []
        for s in o["signers"]?.array ?? [] {
            guard let t = s.string, t.count == 10, t.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) }) else { return .invalid }
            signers.append(t)
        }
        let envs = Set(roots.compactMap { KeyCerts.envOfKid($0.kid) })
        guard envs.count <= 1 else { return .invalid }
        guard let env = envs.first, !signers.isEmpty else { return .disabled }
        return .enabled(UpdateConfig(roots: roots, signers: signers, keyChannel: env))
    }
}
