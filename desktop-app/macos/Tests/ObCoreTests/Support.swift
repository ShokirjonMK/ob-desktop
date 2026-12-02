import Foundation
import XCTest
@testable import ObCore

/// Spec nusxasi: desktop-app/macos/spec (scripts/sync-spec.sh). Qiymatlar koddan emas, fayldan o'qiladi (CONFORMANCE §2).
enum Vectors {
    static let root: URL = {
        var u = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 { u.deleteLastPathComponent() }
        return u.appendingPathComponent("spec/test-vectors")
    }()

    static func load(_ name: String) throws -> JSON {
        try OBCJ1.parse(try Data(contentsOf: root.appendingPathComponent(name)))
    }
}

/// 1.1.8: menyuda "tekshirilmoqda" (link_preview javobi kutilmoqda) bo'lsa tugmalar chiqquncha kutadi, so'ng "Tasdiqlash". So'rov yo'q/muddati o'tgan bo'lsa darhol.
func approveReady(_ e: Engine, timeout: Double = 8) async {
    let end = Date().addingTimeInterval(timeout)
    while Date() < end, e.linkBox.linkRequestView()?.phase == .checking { try? await Task.sleep(nanoseconds: 20_000_000) }
    await e.approveLink()
}
