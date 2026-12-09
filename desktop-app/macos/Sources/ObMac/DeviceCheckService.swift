// Apple DeviceCheck (APPLE.md §4.7): faqat Mac App Store yig'masi. Token shaffof emas (faqat Apple ochadi); server uni xeshlab clientData'ga bog'laydi
// va Apple'ning 2 bitiga (qayta o'rnatilgan / bloklangan) so'raydi. Apparat identifikatori o'qilmaydi.
#if os(macOS)
import DeviceCheck
import Foundation
import ObCore

public struct DeviceCheckService: DeviceCheckTokens {
    public init() {}

    public var isSupported: Bool { DCDevice.current.isSupported }

    public func generateToken() async throws -> Data {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
            DCDevice.current.generateToken { token, err in
                if let token { c.resume(returning: token) } else { c.resume(throwing: err ?? AttestError.other("devicecheck_nil")) }
            }
        }
    }
}
#endif
