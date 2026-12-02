// Server bilan aloqa: URLSession (REST) va URLSessionWebSocketTask (WSS), TLS SPKI pinlari (PROTOCOL §2.1, §2.4).
// http:// base faqat dev yig'mada (OB_DEV) va faqat imzolangan config/bootstrap bersa (pinsiz, maxfiylik yo'q) — prodda rad.
// Siqish (permessage-deflate) URLSessionWebSocketTask'da muzokara qilinmaydi [T: Mac'da Wireshark bilan tasdiqlanadi].
// Manbalar: https://developer.apple.com/documentation/foundation/urlsessionwebsockettask ;
//           https://developer.apple.com/documentation/security/sectrustcopycertificatechain(_:)
#if os(macOS)
import CryptoKit
import Foundation
import ObCore
import Security

/// SPKI pin: sha256/<b64u(SHA-256(SubjectPublicKeyInfo DER))> — zanjirdagi kamida bitta sertifikat pin to'plamida bo'lishi SHART.
enum SPKIPin {
    static let rsaAlg: [UInt8] = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]
    static let ecP256Alg: [UInt8] = [0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
    static let ecP384Alg: [UInt8] = [0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]

    static func derLen(_ n: Int) -> [UInt8] {
        if n < 128 { return [UInt8(n)] }
        var b = [UInt8](), x = n
        while x > 0 { b.insert(UInt8(x & 0xff), at: 0); x >>= 8 }
        return [0x80 | UInt8(b.count)] + b
    }

    static func spki(_ cert: SecCertificate) -> Data? {
        guard let key = SecCertificateCopyKey(cert), let attrs = SecKeyCopyAttributes(key) as? [String: Any],
              let raw = SecKeyCopyExternalRepresentation(key, nil) as Data? else { return nil }
        let type = attrs[kSecAttrKeyType as String] as? String
        let bits = attrs[kSecAttrKeySizeInBits as String] as? Int ?? 0
        let alg: [UInt8]
        if type == (kSecAttrKeyTypeRSA as String) { alg = rsaAlg } else if type == (kSecAttrKeyTypeECSECPrimeRandom as String) {
            alg = bits == 384 ? ecP384Alg : ecP256Alg
        } else { return nil }
        let bitString: [UInt8] = [0x03] + derLen(raw.count + 1) + [0x00] + [UInt8](raw)
        let body = alg + bitString
        return Data([0x30] + derLen(body.count) + body)
    }

    static func pin(_ cert: SecCertificate) -> String? {
        spki(cert).map { "sha256/" + B64U.encode(Data(SHA256.hash(data: $0))) }
    }
}

final class PinningDelegate: NSObject, URLSessionDelegate, URLSessionTaskDelegate, URLSessionWebSocketDelegate, @unchecked Sendable {
    let pins: Set<String>
    let onClose: (@Sendable (Int) -> Void)?
    let lock = NSLock()
    var lastFailure: (code: String, at: Date)?
    init(pins: [String], onClose: (@Sendable (Int) -> Void)? = nil) { self.pins = Set(pins); self.onClose = onClose }

    /// oxirgi 30 s ichidagi TLS rad sababi (`pin_mismatch` / `tls_untrusted`): URLError.cancelled o'rniga dk (DK-NET-2) uchun
    func recentFailure() -> String? {
        lock.withLock { lastFailure.flatMap { Date().timeIntervalSince($0.at) < 30 ? $0.code : nil } }
    }

    /// HTTP yo'naltirish (3xx) QABUL QILINMAYDI: REST manzili faqat imzolangan base_url (PROTOCOL §2.4); boshqa host/sxemaga o'tish yo'q.
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        // P-02 (Windows 1.0.4 W-03): hech qanday credential yuborilmaydi. Proksi (Basic/NTLM/Negotiate/Digest) yoki server HTTP auth
        // so'rovi = bekor (`performDefaultHandling` Keychain/autologon credential ishlatishi mumkin edi). 407 = `proxy_auth` (DK-NET-3).
        // Tizim proksisi (PAC/WPAD/tizim sozlamasi) URLSession tomonidan qabul qilinadi: bu foydalanuvchi ilovasi (Windows xizmatidan farqli).
        switch AuthChallengePolicy.decide(method: challenge.protectionSpace.authenticationMethod, isProxy: challenge.protectionSpace.isProxy()) {
        case .cancel(let code):
            lock.withLock { lastFailure = (code, Date()) }
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        case .evaluateServerTrust: break
        }
        guard let trust = challenge.protectionSpace.serverTrust else { completionHandler(.cancelAuthenticationChallenge, nil); return }
        // 1) tizim CA ombori bo'yicha to'liq tekshiruv, 2) SPKI pin (pinsiz zaxira yo'l TAQIQ)
        var err: CFError?
        guard SecTrustEvaluateWithError(trust, &err) else {
            lock.withLock { lastFailure = ("tls_untrusted", Date()) }
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        guard !pins.isEmpty, let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              chain.contains(where: { SPKIPin.pin($0).map(pins.contains) ?? false }) else {
            lock.withLock { lastFailure = ("pin_mismatch", Date()) }
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask, didCloseWith closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        onClose?(closeCode.rawValue)
    }
}

public struct BuildPolicy: Sendable {
    public let allowHTTP: Bool
    public init(allowHTTP: Bool) { self.allowHTTP = allowHTTP }
}

/// URLError -> TransportError (dk: DK-NET-1/2/4/6). Server javob bergan xato bu yerga kelmaydi (ApiError).
func transportError(_ e: Error, delegate: PinningDelegate?) -> Error {
    guard let u = e as? URLError else { return e }
    if let f = delegate?.recentFailure(), u.code == .cancelled || u.code == .userCancelledAuthentication || u.code == .serverCertificateUntrusted
        || u.code == .secureConnectionFailed {
        return TransportError(f)
    }
    switch u.code {
    case .cannotFindHost, .dnsLookupFailed: return TransportError("dns")
    case .serverCertificateUntrusted, .serverCertificateHasBadDate, .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid:
        return TransportError("tls_untrusted")
    case .secureConnectionFailed: return TransportError("tls")
    default: return TransportError("network")
    }
}

public final class MacHTTP: HTTPTransport, @unchecked Sendable {
    let policy: BuildPolicy
    let lock = NSLock()
    var sessions: [String: (URLSession, PinningDelegate)] = [:]
    public init(policy: BuildPolicy) { self.policy = policy }

    func session(for base: BaseTarget) -> (URLSession, PinningDelegate) {
        lock.lock(); defer { lock.unlock() }
        let key = base.url + "|" + base.pins.joined(separator: ",")
        if let s = sessions[key] { return s }
        // eski base/pin to'plamlari (ko'chish, pin rotatsiyasi) sessiyalari bekor qilinadi: uzoq ishlashda oqmasin. Ko'chish sinovi
        // (probeBase) vaqtida ikki base navbatma-navbat ishlatiladi: sessiya qayta yaratiladi (ephemeral, kesh yo'q), xato emas.
        for (_, old) in sessions { old.0.finishTasksAndInvalidate() }
        sessions.removeAll()
        let c = URLSessionConfiguration.ephemeral // kesh, cookie, kredensial saqlanmaydi
        c.timeoutIntervalForRequest = 20
        c.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        c.httpShouldSetCookies = false
        c.urlCredentialStorage = nil // credential ombori ishlatilmaydi (P-02)
        c.tlsMinimumSupportedProtocolVersion = .TLSv12 // server siyosati 1.3 (panel); 1.2 faqat ECDHE+AEAD (tizim)
        let d = PinningDelegate(pins: base.pins)
        let s = URLSession(configuration: c, delegate: d, delegateQueue: nil)
        sessions[key] = (s, d)
        return (s, d)
    }

    public func send(_ request: HTTPRequest, base: BaseTarget) async throws -> HTTPResponse {
        if base.isHTTP && !policy.allowHTTP { throw AttestError.other("http_forbidden") }
        if !base.isHTTP && base.pins.count < 2 { throw AttestError.other("pins_missing") }
        guard let url = URL(string: base.url + request.path) else { throw AttestError.other("bad_url") }
        var r = URLRequest(url: url)
        r.httpMethod = request.method
        for (k, v) in request.headers { r.setValue(v, forHTTPHeaderField: k) }
        if !request.body.isEmpty { r.httpBody = request.body }
        let (session, delegate) = session(for: base)
        let data: Data, resp: URLResponse
        do { (data, resp) = try await session.data(for: r) } catch { throw transportError(error, delegate: delegate) }
        guard let h = resp as? HTTPURLResponse else { throw AttestError.other("no_http") }
        if let c = AuthChallengePolicy.transportCode(forHTTPStatus: h.statusCode) { throw TransportError(c) } // 407 (P-02)
        var headers = [String: String]()
        for (k, v) in h.allHeaderFields { if let ks = k as? String, let vs = v as? String { headers[ks.lowercased()] = vs } }
        return HTTPResponse(status: h.statusCode, headers: headers, body: data)
    }
}

final class MacWSConnection: WSConnection, @unchecked Sendable {
    let task: URLSessionWebSocketTask
    let session: URLSession
    let delegate: PinningDelegate
    let queue = AsyncQueue<WSEvent>()
    let lock = NSLock()
    var closed = false

    init(task: URLSessionWebSocketTask, session: URLSession, delegate: PinningDelegate) {
        self.task = task
        self.session = session
        self.delegate = delegate
        pump()
    }

    /// Tartib SAQLANADI (audit 2026-11-28): keyingi `receive` faqat oldingi freym navbatga qo'yilgach chaqiriladi. Avval har freym alohida
    /// `Task { push }` bilan qo'yilib darhol keyingisi o'qilardi: tuzilmagan Task'lar tartibi kafolatlanmagan (ready/config/error/yopish
    /// joy almashishi mumkin edi).
    func pump() {
        task.receive { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(.string(let s)):
                Task { await self.queue.push(.text(s)); self.pump() }
            case .success:
                self.pump() // binar freymlar e'tiborsiz
            case .failure:
                let code = self.task.closeCode.rawValue
                Task { await self.queue.push(.closed(code == 0 ? 1006 : code)); await self.queue.finish() }
            }
        }
    }

    /// P-19: upgrade 101 bo'lmasa HTTP status (URLSessionTask.response); 5xx = `ws_unavailable`. Proksi autentifikatsiyasi bekor qilingan bo'lsa 407
    /// (`proxy_auth`). [T: Mac'da tasdiqlanadi: URLSessionWebSocketTask upgrade xatosida `response` to'ldiriladi]
    var upgradeFailureStatus: Int? {
        if let h = task.response as? HTTPURLResponse { return h.statusCode }
        if delegate.recentFailure() == "proxy_auth" { return 407 }
        return nil
    }

    /// audit2 M2: upgrade rad javobining sarlavhalari (kichik harf): `x-dk-error`, `retry-after`. [T: Mac'da tasdiqlanadi]
    var upgradeFailureHeaders: [String: String] {
        guard let h = task.response as? HTTPURLResponse else { return [:] }
        var out = [String: String]()
        for (k, v) in h.allHeaderFields { if let ks = k as? String, let vs = v as? String { out[ks.lowercased()] = vs } }
        return out
    }

    func send(_ text: String) async throws { try await task.send(.string(text)) }
    func receive() async -> WSEvent { await queue.next() ?? .closed(task.closeCode.rawValue == 0 ? 1006 : task.closeCode.rawValue) }
    /// Idempotent: Engine har sessiya oxirida chaqiradi (sessiya va delegate bitta marta bekor qilinadi).
    func close(_ code: Int) async {
        let first = lock.withLock { () -> Bool in if closed { return false }; closed = true; return true }
        guard first else { return }
        task.cancel(with: URLSessionWebSocketTask.CloseCode(rawValue: code) ?? .normalClosure, reason: nil)
        session.finishTasksAndInvalidate()
        await queue.finish()
    }
}

public struct MacWSConnector: WSConnector {
    let policy: BuildPolicy
    public init(policy: BuildPolicy) { self.policy = policy }

    public func connect(base: BaseTarget, headers: [String: String]) async throws -> WSConnection {
        if base.isHTTP && !policy.allowHTTP { throw AttestError.other("http_forbidden") }
        if !base.isHTTP && base.pins.count < 2 { throw AttestError.other("pins_missing") }
        guard let url = URL(string: base.wsURL) else { throw AttestError.other("bad_url") }
        var r = URLRequest(url: url)
        for (k, v) in headers { r.setValue(v, forHTTPHeaderField: k) }
        r.setValue("ob-dk.v1", forHTTPHeaderField: "Sec-WebSocket-Protocol")
        let c = URLSessionConfiguration.ephemeral
        c.httpShouldSetCookies = false
        c.urlCredentialStorage = nil // P-02
        c.tlsMinimumSupportedProtocolVersion = .TLSv12
        let d = PinningDelegate(pins: base.pins)
        let s = URLSession(configuration: c, delegate: d, delegateQueue: nil)
        let t = s.webSocketTask(with: r)
        t.maximumMessageSize = 16 * 1024 // PROTOCOL §5.1: freym <= 16 KiB
        t.resume()
        return MacWSConnection(task: t, session: s, delegate: d)
    }
}
#endif
