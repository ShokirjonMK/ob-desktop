import Foundation

/// Independent web flow. Never creates an apple_se identity or authorizes a vote.
public enum MacPair {
    public enum Failure: Error { case invalid, unavailable, expired }
    public static let path = "/api/desktop/v1/mac-pair/"
    public static let label = "ob.mac.pair.v1"
    public enum Availability: Sendable, Equatable { case checking, ready, offline, disabled, hardware, pending }
    public static func eligible(os: Int, base: BaseTarget) -> Bool {
        (15..<27).contains(os) && base.url == "https://demo.openbudget.uz" && Set(base.pins).count >= 2
    }

    public static func availability(base: BaseTarget, http: HTTPTransport) async -> Availability {
        guard base.url == "https://demo.openbudget.uz", Set(base.pins).count >= 2 else { return .disabled }
        do {
            let r = try await http.send(HTTPRequest(method: "GET", path: path + "status",
                headers: ["Cache-Control":"no-store", "Accept":"application/json"], body: Data()), base: base)
            if r.status == 404 || r.status == 403 { return .disabled }
            guard r.status == 200, r.body.count <= 512 else { return .offline }
            let doc = try OBCJ1.parse(r.body)
            guard doc["protocol"]?.string == label, doc["enabled"]?.bool == true,
                  doc["origin"]?.string == base.url else { return .disabled }
            return .ready
        } catch { return .offline }
    }

    public static func validCode(_ s: String) -> Bool {
        s.utf8.count == 12 && s.utf8.allSatisfy { "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".utf8.contains($0) }
    }
    public static func exchange(code: String, base: BaseTarget, http: HTTPTransport, signer: DeviceSigner,
                                now: @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }) async throws -> String {
        guard validCode(code), base.url == "https://demo.openbudget.uz", Set(base.pins).count >= 2,
              signer.algorithm == "es256" else { throw Failure.invalid }
        func post(_ route: String, _ body: JSON) async throws -> JSON {
            try Task.checkCancellation()
            let r = try await http.send(HTTPRequest(method: "POST", path: path + route,
                headers: ["Content-Type":"application/json","Cache-Control":"no-store"], body: try OBCJ1.bytes(body)), base: base)
            try Task.checkCancellation()
            if r.status == 410 { throw Failure.expired }
            guard r.status == 200, r.body.count <= 4096 else { throw Failure.unavailable }
            return try OBCJ1.parse(r.body)
        }
        let begin = try await post("begin", ["code":.string(code),"spki":.string(B64U.encode(signer.publicKeySPKI))])
        guard let id = begin["id"]?.string, B64U.decode(id)?.count == 16,
              let nonce = begin["nonce"]?.string, B64U.decode(nonce)?.count == 32,
              let digest = begin["tx"]?.string, B64U.decode(digest)?.count == 32,
              let exp = begin["exp"]?.int, begin["key"]?.string == signer.keyHash,
              begin["origin"]?.string == base.url, begin["purpose"]?.string == "web_pair",
              case let .object(fields) = begin, fields.count == 7 else { throw Failure.invalid }
        let t = now()
        guard exp > t, exp <= t + 120 else { throw Failure.expired }
        let sig = try signer.signDoc(label, begin)
        guard now() < exp else { throw Failure.expired }
        let result = try await post("finish", ["id":.string(id),"sig":.string(sig)])
        guard result.object?.count == 2, result["id"]?.string == id, result["state"]?.string == "awaiting_passkey",
              now() < exp else { throw Failure.invalid }
        return String(digest.prefix(8))
    }
}
