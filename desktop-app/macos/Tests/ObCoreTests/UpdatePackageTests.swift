// 1.1.11: ilova ichidan yangilash, 1-bosqich: taklif tekshiruvi (host, https, fayl nomi, sha256, hajm, versiya), yuklangan fayl va pkgutil imzosi.
import Foundation
import XCTest
@testable import ObCore

final class UpdatePackageTests: XCTestCase {
    let sha = String(repeating: "ab", count: 32)
    let hosts: Set<String> = ["demo.openbudget.uz"]

    func doc(latest: String = "1.1.11", url: String = "https://demo.openbudget.uz/desktop-dist/ObOvoz-1.1.11-demo.pkg", sha: String? = nil, size: Int64 = 900_000) -> JSON {
        .object(["latest": .string(latest), "url": .string(url), "sha256": .string(sha ?? self.sha), "size": .int(size)])
    }

    func testValidOffer() {
        let o = UpdatePackage.offer(from: doc(), currentVersion: "1.1.10", allowedHosts: hosts)
        XCTAssertEqual(o?.version, "1.1.11"); XCTAssertEqual(o?.size, 900_000); XCTAssertEqual(o?.sha256, sha)
    }

    func testNoOfferWhenNotNewer() {
        XCTAssertNil(UpdatePackage.offer(from: doc(latest: "1.1.10"), currentVersion: "1.1.10", allowedHosts: hosts))
        XCTAssertNil(UpdatePackage.offer(from: doc(latest: "1.1.9"), currentVersion: "1.1.10", allowedHosts: hosts), "pasaytirish taklif qilinmaydi")
    }

    func testRejectsBadURLs() {
        for u in ["http://demo.openbudget.uz/desktop-dist/a.pkg", "https://evil.example/desktop-dist/a.pkg", "https://demo.openbudget.uz.evil.com/a.pkg",
                  "https://user@demo.openbudget.uz/a.pkg", "https://demo.openbudget.uz:8443/a.pkg", "https://demo.openbudget.uz/a.pkg?x=1",
                  "https://demo.openbudget.uz/a.zip", "https://demo.openbudget.uz/a b.pkg", "https://demo.openbudget.uz/", "file:///tmp/a.pkg"] {
            XCTAssertNil(UpdatePackage.offer(from: doc(url: u), currentVersion: "1.1.10", allowedHosts: hosts), u)
        }
    }

    func testRejectsBadHashAndSize() {
        for s in ["", "zz" + String(repeating: "a", count: 62), String(repeating: "a", count: 63), String(repeating: "a", count: 65)] {
            XCTAssertNil(UpdatePackage.offer(from: doc(sha: s), currentVersion: "1.1.10", allowedHosts: hosts), s)
        }
        for z: Int64 in [0, -1, Int64(UpdatePackage.maxSize) + 1] { XCTAssertNil(UpdatePackage.offer(from: doc(size: z), currentVersion: "1.1.10", allowedHosts: hosts), "\(z)") }
        XCTAssertNil(UpdatePackage.offer(from: doc(), currentVersion: "1.1.10", allowedHosts: []), "host ro'yxati bo'sh = rad")
    }

    func testVerifyFile() {
        let o = UpdateOffer(version: "1.1.11", url: URL(string: "https://demo.openbudget.uz/a.pkg")!, sha256: sha, size: 10)
        XCTAssertNil(UpdatePackage.verify(size: 10, sha256Hex: sha.uppercased(), against: o))
        XCTAssertEqual(UpdatePackage.verify(size: 11, sha256Hex: sha, against: o), .hash)
        XCTAssertEqual(UpdatePackage.verify(size: 10, sha256Hex: String(repeating: "cd", count: 32), against: o), .hash)
    }

    func testPkgutilSignature() {
        let ok = """
        Package "a.pkg":
           Status: signed by a developer certificate issued by Apple for distribution
           Notarization: trusted by the Apple notary service
           Certificate Chain:
            1. Developer ID Installer: DAVRON BAZAROV (V845339WXU)
        """
        XCTAssertNil(UpdatePackage.checkSignature(output: ok))
        XCTAssertEqual(UpdatePackage.checkSignature(output: ok.replacingOccurrences(of: "V845339WXU", with: "ABCDE12345")), .signer)
        XCTAssertEqual(UpdatePackage.checkSignature(output: "Package \"a.pkg\":\n   Status: no signature"), .signature)
        XCTAssertEqual(UpdatePackage.checkSignature(output: ok + "\n   Status: revoked"), .signature)
        // notarizatsiya (spctl -a -t install -vv)
        let accepted = "a.pkg: accepted\nsource=Notarized Developer ID\norigin=Developer ID Installer: Open Budget (V845339WXU)"
        XCTAssertNil(UpdatePackage.checkNotarization(exitStatus: 0, output: accepted))
        XCTAssertEqual(UpdatePackage.checkNotarization(exitStatus: 3, output: "a.pkg: rejected\nsource=no usable signature"), .signature)
        XCTAssertEqual(UpdatePackage.checkNotarization(exitStatus: 0, output: "a.pkg: accepted\nsource=Developer ID"), .signature, "notarizatsiyasiz Developer ID rad")
        XCTAssertEqual(UpdatePackage.checkSignature(output: ok.replacingOccurrences(of: "Developer ID Installer", with: "Mac Developer")), .signer)
    }

    func testUpdateRequiredFrameRule() {
        XCTAssertFalse(UpdatePackage.updateRequiredApplies(minVersion: "1.1.10", own: "1.1.10"), "min == o'zimiz: outdated emas")
        XCTAssertFalse(UpdatePackage.updateRequiredApplies(minVersion: "1.1.9", own: "1.1.10"))
        XCTAssertTrue(UpdatePackage.updateRequiredApplies(minVersion: "1.1.11", own: "1.1.10"))
        XCTAssertTrue(UpdatePackage.updateRequiredApplies(minVersion: nil, own: "1.1.10"), "min_version yo'q = fail-closed")
        XCTAssertTrue(UpdatePackage.updateRequiredApplies(minVersion: "abc", own: "1.1.10"), "yaroqsiz = fail-closed")
    }

    func testStringsInAllLanguages() {
        for l in StatusText.languages {
            for k in ["update_check", "update_none", "update_found", "update_download", "update_cancel", "update_check_failed", "update_rejected", "update_installer_opened", "update_available_item"] {
                XCTAssertNotEqual(StatusText.text(k, lang: l), k, "\(l) \(k)")
            }
            XCTAssertTrue(StatusText.text("update_found", lang: l).contains("{0}"), l)
        }
    }
}
