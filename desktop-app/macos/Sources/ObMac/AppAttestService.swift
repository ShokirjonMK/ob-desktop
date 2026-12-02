// App Attest (DeviceCheck). macOS 27+ da, faqat to'liq ilova jarayonida (LaunchAgent/daemon'da yo'q) — shu sabab menyu satri
// ilovasining o'zi (SMAppService.mainApp login item) attestatsiya qiladi (09 §3 M8).
// Manba: https://developer.apple.com/documentation/devicecheck/dcappattestservice (completion-handler API, macOS 11.0+ e'lon;
// amalda faqat macOS 27+ da isSupported = true — 09-MACOS-TAHLIL §1).
#if os(macOS)
import DeviceCheck
import Foundation
import ObCore

public struct AppAttestService: AppAttester {
    public init() {}

    public var isSupported: Bool { DCAppAttestService.shared.isSupported }

    static func map(_ e: Error) -> AttestError {
        let ns = e as NSError
        if ns.domain == DCErrorDomain, let code = DCError.Code(rawValue: ns.code) {
            switch code {
            case .serverUnavailable: return .serverUnavailable
            case .invalidKey, .invalidInput: return .invalidKey
            case .featureUnsupported: return .unsupported
            default: return .other("dc_\(ns.code)")
            }
        }
        return .other("\(ns.domain)_\(ns.code)")
    }

    public func generateKey() async throws -> String {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<String, Error>) in
            DCAppAttestService.shared.generateKey { keyId, err in
                if let keyId { c.resume(returning: keyId) } else { c.resume(throwing: err.map(Self.map) ?? AttestError.other("nil")) }
            }
        }
    }

    public func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
            DCAppAttestService.shared.attestKey(keyId, clientDataHash: clientDataHash) { obj, err in
                if let obj { c.resume(returning: obj) } else { c.resume(throwing: err.map(Self.map) ?? AttestError.other("nil")) }
            }
        }
    }

    public func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
            DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: clientDataHash) { obj, err in
                if let obj { c.resume(returning: obj) } else { c.resume(throwing: err.map(Self.map) ?? AttestError.other("nil")) }
            }
        }
    }
}
#endif
