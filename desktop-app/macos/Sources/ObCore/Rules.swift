// Kichik deterministik qoidalar: reg_number formati, versiya solishtirish/siyosat, soat oynasi, Origin/Host (LOCAL-PORT §3),
// bitta base_url qoidalari va almashtirish qarorlari (PROTOCOL §2.4; vektorlar misc.json, base.json).
import Foundation

func regexMatch(_ pattern: String, _ s: String) -> [String?]? {
    guard let re = try? NSRegularExpression(pattern: pattern) else { return nil }
    let ns = s as NSString
    guard let m = re.firstMatch(in: s, range: NSRange(location: 0, length: ns.length)) else { return nil }
    return (0..<m.numberOfRanges).map { i in
        let r = m.range(at: i)
        return r.location == NSNotFound ? nil : ns.substring(with: r)
    }
}

public enum RegNumber {
    public static let b32 = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    /// Ilova reg_number'ni hisoblay olmaydi (K_device serverda), faqat formatni va nazorat belgisini tekshiradi.
    public static func isValid(_ s: String) -> Bool {
        guard let m = regexMatch("^OB-([0-9A-HJKMNP-TV-Z]{4})-([0-9A-HJKMNP-TV-Z]{4})-([0-9A-HJKMNP-TV-Z])$", s),
              let a = m[1], let b = m[2], let c = m[3] else { return false }
        let sym = Array(a + b).map { ch in b32.firstIndex(of: ch)! }
        let sum = sym.enumerated().reduce(0) { $0 + $1.element * ($1.offset + 1) }
        return String(b32[sum % 32]) == c
    }

    /// FAQAT test/mock (server formulasi; K_device serverda).
    public static func compute(kDevice: Data, deviceId: String) -> String {
        let h = Hex.encode(Hash.hmacSHA256(key: kDevice, Data("regno|\(deviceId)".utf8)))
        let n = UInt64(h.prefix(10), radix: 16)!
        var sym = [Int]()
        for i in stride(from: 7, through: 0, by: -1) { sym.append(Int((n >> UInt64(5 * i)) & 31)) }
        let check = b32[sym.enumerated().reduce(0) { $0 + $1.element * ($1.offset + 1) } % 32]
        let body = String(sym.map { b32[$0] })
        return "OB-\(body.prefix(4))-\(body.suffix(4))-\(check)"
    }

    /// FAQAT test/mock.
    public static func deviceId(kDevice: Data, idHash: String) -> String {
        String(Hex.encode(Hash.hmacSHA256(key: kDevice, Data("reg1|desktop|\(idHash)".utf8))).prefix(32))
    }
}

public enum Version {
    public struct BadVersion: Error {}

    public static func parse(_ v: String) throws -> [Int] {
        guard let m = regexMatch("^(0|[1-9][0-9]{0,4})\\.(0|[1-9][0-9]{0,4})\\.(0|[1-9][0-9]{0,4})$", v) else { throw BadVersion() }
        return m[1...3].map { Int($0!)! }
    }

    public static func compare(_ a: String, _ b: String) throws -> Int {
        let x = try parse(a), y = try parse(b)
        for i in 0..<3 where x[i] != y[i] { return x[i] < y[i] ? -1 : 1 }
        return 0
    }

    public struct Policy: Sendable {
        public var os, arch, channel, distro: String
        public var minVersion, recommendedVersion, latest: String
        public var forceUpdate: Bool
        public var blocked: [String]
        public init(os: String, arch: String, channel: String, distro: String, minVersion: String, recommendedVersion: String,
                    latest: String, forceUpdate: Bool, blocked: [String]) {
            self.os = os; self.arch = arch; self.channel = channel; self.distro = distro; self.minVersion = minVersion
            self.recommendedVersion = recommendedVersion; self.latest = latest; self.forceUpdate = forceUpdate; self.blocked = blocked
        }
    }

    public struct Verdict: Equatable, Sendable {
        public var verdict: String, error: String?, policy: String?, minVersion: String?
    }

    /// PROTOCOL §4.3 (server tomoni; ilova release_doc bo'yicha o'zini baholaydi — `selfCheck`).
    public static func policy(_ policies: [Policy], os: String, arch: String, channel: String, distro: String?, version: String) -> Verdict {
        func pick(_ d: String) -> Policy? { policies.first { $0.os == os && $0.arch == arch && $0.channel == channel && $0.distro == d } }
        let p = (os == "linux" && distro != nil ? pick(distro!) : nil) ?? pick("*")
        guard let pol = p else { return Verdict(verdict: "unsupported", error: "os_unsupported", policy: nil, minVersion: nil) }
        let eff = pol.forceUpdate && ((try? compare(pol.latest, pol.minVersion)) ?? 0) > 0 ? pol.latest : pol.minVersion
        let key = [pol.os, pol.arch, pol.channel, pol.distro].joined(separator: "/")
        guard let c = try? compare(version, eff) else { return Verdict(verdict: "bad_version", error: "bad_request", policy: key, minVersion: eff) }
        if pol.blocked.contains(version) { return Verdict(verdict: "blocked", error: "app_version_blocked", policy: key, minVersion: eff) }
        if c < 0 { return Verdict(verdict: "outdated", error: "app_outdated", policy: key, minVersion: eff) }
        if ((try? compare(version, pol.recommendedVersion)) ?? 0) < 0 { return Verdict(verdict: "update_available", error: nil, policy: key, minVersion: eff) }
        return Verdict(verdict: "ok", error: nil, policy: key, minVersion: eff)
    }
}

public enum LocalRules {
    /// Origin bayt-bayt teng (LOCAL-PORT §3.1).
    public static func originAllowed(_ origin: String?, _ allow: [String]) -> Bool {
        // 1.1.7 (xavfsizlik tekshiruvi): "null" (sandbox iframe, file://, data:) va bo'sh Origin HECH QACHON o'tmaydi, ro'yxatda bo'lsa ham;
        // ro'yxat a'zosi ham o'zi Origin shaklida bo'lishi shart (`^https?://[a-z0-9.-]+(:port)?$`), ya'ni "null", "*", yo'l, katta harf yo'q.
        guard let origin, !origin.isEmpty, origin != "null", isOriginForm(origin) else { return false }
        return allow.contains(origin)
    }
    /// sxema + host + ixtiyoriy port, kichik harf, yo'l/so'rov/`@`/bo'shliq yo'q (LOCAL-PORT §3-1, §4.1 regex bilan bir xil).
    public static func isOriginForm(_ o: String) -> Bool {
        regexMatch("^https?://[a-z0-9.-]{1,253}(:[0-9]{1,5})?\\z", o) != nil
    }
    /// DNS rebinding: Host = 127.0.0.1:<port> | localhost:<port> | [::1]:<port>.
    public static func hostAllowed(_ host: String?, port: Int) -> Bool {
        guard let host else { return false }
        return host == "127.0.0.1:\(port)" || host == "localhost:\(port)" || host == "[::1]:\(port)"
    }
    public static func skewOK(ts: Int64, now: Int64, skewS: Int) -> Bool { abs(ts - now) <= Int64(skewS) * 1000 }

    /// local-port.json `dk`: `^DK-[A-Z]{2,6}-([0-9]|[A-Z]{2,8})$`
    public static func isReasonCode(_ s: String) -> Bool { regexMatch("^DK-[A-Z]{2,6}-([0-9]|[A-Z]{2,8})$", s) != nil }
}

// MARK: base_url (PROTOCOL §2.4)

public struct BaseTarget: Equatable, Codable, Sendable {
    public var url: String
    public var pins: [String]
    public init(url: String, pins: [String]) { self.url = url; self.pins = pins }

    public var isHTTP: Bool { url.hasPrefix("http://") }
    public func api(_ path: String) -> String { url + path }
    public var wsURL: String {
        (isHTTP ? "ws://" + url.dropFirst(7) : "wss://" + url.dropFirst(8)) + "/api/desktop/v1/ws"
    }
}

public enum BaseURL {
    static let loopback = ["localhost", "127.0.0.1", "[::1]"]

    /// "ok" yoki sabab. Tartib ilova, server (BaseUrl::check) va check_vectors.py da bir xil.
    public static func check(_ url: String?, allowed: [String]?, prod: Bool, allowHTTP: Bool = false) -> String {
        guard let url, url.utf8.count <= 300 else { return "not_canonical" }
        let http = !prod && allowHTTP && url.hasPrefix("http://")
        if !http && !url.hasPrefix("https://") { return "not_https" }
        guard let m = regexMatch("^https?://(\\[::1\\]|[a-z0-9.-]+)(?::([0-9]+))?((?:/[A-Za-z0-9._~-]+){0,4})$", url) else { return "not_canonical" }
        let host = m[1]!, port = m[2] ?? "", prefix = m[3] ?? ""
        if !port.isEmpty {
            let n = Int(port) ?? Int.max
            if port.hasPrefix("0") || port.count > 5 || n > 65535 || n == (http ? 80 : 443) { return "bad_port" }
        }
        if prefix.split(separator: "/", omittingEmptySubsequences: false).contains(where: { $0 == "." || $0 == ".." }) { return "bad_prefix" }
        let ip4 = regexMatch("^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$", host) != nil
        if !ip4 && host != "[::1]" && (host.count > 253 ||
            regexMatch("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$", host) == nil) { return "not_canonical" }
        let special = ip4 || host == "[::1]" || !host.contains(".") || regexMatch("\\.(localhost|local|internal|home\\.arpa)$", host) != nil
        if special && !http && (prod || !loopback.contains(host)) { return "host_forbidden" }
        if let allowed, !allowed.contains(host), !(!prod && allowed.isEmpty && loopback.contains(host)) { return "host_not_allowed" }
        return "ok"
    }

    static func validPins(_ list: [String]) -> [String] {
        var seen = Set<String>(), out = [String]()
        for p in list where regexMatch("^sha256/[A-Za-z0-9_-]{43}$", p) != nil && !seen.contains(p) { seen.insert(p); out.append(p) }
        return out
    }

    static func authority(_ u: String) -> String {
        let rest = u.hasPrefix("https://") ? u.dropFirst(8) : u.hasPrefix("http://") ? u.dropFirst(7) : Substring(u)
        return String(rest.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
    }

    public static func acceptPins(held: BaseTarget?, target: BaseTarget, prod: Bool, allowHTTP: Bool) -> String {
        if check(target.url, allowed: nil, prod: prod, allowHTTP: allowHTTP) != "ok" { return "bad_url" }
        if target.isHTTP { return "ok" }
        let np = validPins(target.pins)
        if np.count < 2 { return "few_pins" }
        if let held, authority(held.url) == authority(target.url), !validPins(held.pins).contains(where: { np.contains($0) }) { return "pin_no_overlap" }
        return "ok"
    }

    /// audit2 M1: transport pin to'plami = saqlangan (held) UNION build (bootstrap, bir xil host) UNION imzolangan config `tls_pins` (bir xil host).
    /// Avval faqat saqlangan `base.pins` ishlatilardi: `update_pins` bootstrap pinlarni to'liq almashtirib, ops zaxira kalitga o'tganda va yangi
    /// config eski kalitni olib tashlaganda `pin_mismatch` doimiy bo'lardi (URL o'zgarmagani uchun bootstrap'ga qaytish ishlamaydi, holat Keychain'da).
    /// Windows `CompanionEngine.PinsFor` analogi (config pinlari faqat QO'SHADI). http (dev) base'da pin yo'q.
    public static func effective(held: BaseTarget, bootstrap: BaseTarget, configPins: [String]) -> BaseTarget {
        if held.isHTTP { return held }
        let same = authority(held.url) == authority(bootstrap.url)
        let merged = validPins(held.pins + (same ? bootstrap.pins + configPins : []))
        return BaseTarget(url: held.url, pins: merged.isEmpty ? held.pins : merged)
    }

    public struct Decision: Equatable, Sendable {
        public var action: String, reason: String?
        public var target: BaseTarget?
    }

    /// Imzolangan config'dagi `base` bloki bo'yicha qaror (E-BASE-1..4). `probe` = yangi manzil time+version'ni (pin bilan) o'tkazdimi.
    public static func decide(sigOK: Bool, base: JSON?, held: BaseTarget, now: Int64, prod: Bool, allowHTTP: Bool,
                              probe: (BaseTarget) -> Bool) -> Decision {
        if !sigOK { return Decision(action: "ignore", reason: "bad_signature") }
        guard let b = base?.object else { return Decision(action: "keep", reason: "no_base") }
        func tgt(_ o: [String: JSON]?) -> BaseTarget? {
            guard let o, let u = o["url"]?.string else { return nil }
            return BaseTarget(url: u, pins: o["pins"]?.array?.compactMap { $0.string } ?? [])
        }
        var target = tgt(b)
        if let nx = b["next"]?.object, let nb = nx["not_before"]?.int, now >= nb { target = tgt(nx) }
        guard let t = target else { return Decision(action: "ignore", reason: "bad_url") }
        let r = acceptPins(held: held, target: t, prod: prod, allowHTTP: allowHTTP)
        if r != "ok" { return Decision(action: "ignore", reason: r) }
        if t.url == held.url { return Decision(action: "update_pins", reason: "same_url", target: t) }
        if !probe(t) { return Decision(action: "keep", reason: "probe_failed") }
        return Decision(action: "switch", reason: "proven", target: t)
    }
}

/// PROTOCOL §2.4 band 6 (1.1.4): manzillar halqasi = [bootstrap, bootstrap `alt_bases`..., oxirgi ishlagan (config bilan ko'chgan) base].
/// Noyob url bo'yicha; alt_bases `BaseURL.check` dan o'tishi shart (prodda http yo'q), https bo'lsa >= 1 pin. Config seq qulfi halqani to'xtatmaydi.
public enum BaseRotation {
    /// bootstrap + ko'pi bilan 4 alt_bases + lastGood
    public static let maxAlt = 4
    public static let maxCandidates = 1 + maxAlt + 1
    /// Joriy manzilga ketma-ket shuncha transport xatosi (tarmoq/TLS/pin/Cloudflare 520..530) = KEYINGI manzil (spec: 2)
    public static let rotateAfter = 2

    /// base.json `transport_failure`: HTTP status 0 (tarmoq/TLS/pin, javob yo'q) va Cloudflare 520..530 = transport xatosi; boshqa status (500/502/503/504/519/531, 4xx) = server javobi.
    public static func isTransportFailure(status: Int) -> Bool { status == 0 || (520...530).contains(status) }

    /// S9 (2026-12-04, PROTOCOL §2.4 band 6): 502/504 `Retry-After`'siz = transport xatosi (`edge_unavailable`, upstream'siz edge):
    /// ketma-ket 2 ta = halqadagi keyingi pinlangan base. Retry-After = tana `error.retry_after` > 0 yoki sarlavha > 0 (butun soniya).
    /// 503 va Retry-After'li 502/504 = server javobi. base.json `transport_failure` (`retry_after_s`; yo'q = 0).
    public static func isTransportFailure(status: Int, retryAfterS: Int) -> Bool {
        isTransportFailure(status: status) || ((status == 502 || status == 504) && retryAfterS <= 0)
    }

    /// Faqat 502/504 uchun (Cloudflare 520..530 alohida `cf_edge`). `headers` nomlari kichik harfda (HTTPResponse).
    public static func isEdgeUnavailable(status: Int, headers: [String: String], body: Data) -> Bool {
        guard status == 502 || status == 504 else { return false }
        return isTransportFailure(status: status, retryAfterS: retryAfterS(headers: headers, body: body))
    }

    /// Retry-After manbasi (PROTOCOL §2.7, birinchisi qo'llanadi): tana `error.retry_after` (soniya) -> `Retry-After` sarlavhasi
    /// (faqat butun soniya; HTTP-sana va noto'g'ri qiymat = 0, ya'ni berilmagan).
    public static func retryAfterS(headers: [String: String], body: Data) -> Int {
        if let n = (try? OBCJ1.parse(body))?["error"]?["retry_after"]?.int, n > 0 { return Int(n) }
        return ClientRules.retryAfterSeconds(headers["retry-after"])
    }

    /// base.json `ring_rotation`: `failures` ketma-ket transport xatosidan keyin qaror ("keep" yoki "rotate" + keyingi manzil).
    public static func decide(ring: [BaseTarget], held: BaseTarget, failures: Int) -> (action: String, next: BaseTarget?) {
        guard failures >= rotateAfter, let nx = next(after: held, in: ring), nx.url != held.url else { return ("keep", nil) }
        return ("rotate", nx)
    }

    public static func candidates(bootstrap: BaseTarget, alt: [BaseTarget], lastGood: BaseTarget?, prod: Bool, allowHTTP: Bool) -> [BaseTarget] {
        var out = [BaseTarget](), seen = Set<String>()
        func add(_ t: BaseTarget?, force: Bool = false) {
            guard let t, out.count < maxCandidates, !seen.contains(t.url) else { return }
            if !force {
                guard BaseURL.check(t.url, allowed: nil, prod: prod, allowHTTP: allowHTTP) == "ok" else { return }
                if !t.isHTTP && BaseURL.validPins(t.pins).isEmpty { return }
            }
            seen.insert(t.url); out.append(t)
        }
        add(bootstrap, force: true)
        for f in alt.prefix(maxAlt) { add(f) }
        add(lastGood)
        return out
    }

    /// `held` dan keyingi nomzod (aylanma: oxirgidan keyin yana bootstrap). `held` ro'yxatda bo'lmasa (ko'chirilgan base) = birinchi (bootstrap). Bitta nomzod = nil.
    public static func next(after held: BaseTarget, in list: [BaseTarget]) -> BaseTarget? {
        guard list.count > 1 || (list.count == 1 && list[0].url != held.url) else { return nil }
        guard let i = list.firstIndex(where: { $0.url == held.url }) else { return list[0] }
        return list[(i + 1) % list.count]
    }
}

/// bootstrap.json (PROTOCOL §2.4 band 6): `base_url`+`pins` (asosiy) va ixtiyoriy `alt_bases: [{base_url, tls_pins[]}]` (ko'pi bilan 4,
/// har biri https bo'lsa >= 1 pin). Windows (`Bootstrap.Parse`) kabi qat'iy: noto'g'ri yozuv (base_url shakli, pinsiz https) yoki 4 dan ko'p
/// XOM yozuv = `nil` (bootstrap to'liq emas); takror url (asosiy yoki avvalgi alt) tekshiruvdan keyin jim tashlanadi.
public enum BootstrapList {
    public static func parse(_ j: JSON, prod: Bool, allowHTTP: Bool) -> (primary: BaseTarget, alt: [BaseTarget])? {
        guard let bu = j["base_url"]?.string else { return nil }
        let primary = BaseTarget(url: bu, pins: j["pins"]?.array?.compactMap { $0.string } ?? [])
        var seen: Set<String> = [primary.url], alt = [BaseTarget]()
        let raw = j["alt_bases"]?.array ?? []
        if raw.count > BaseRotation.maxAlt { return nil }   // spec (3e721c6): > 4 xom yozuv = butun bootstrap yaroqsiz
        for v in raw {
            guard let o = v.object, let u = o["base_url"]?.string,
                  BaseURL.check(u, allowed: nil, prod: prod, allowHTTP: allowHTTP) == "ok" else { return nil }
            let t = BaseTarget(url: u, pins: o["tls_pins"]?.array?.compactMap { $0.string } ?? [])
            if !t.isHTTP && BaseURL.validPins(t.pins).isEmpty { return nil }
            if seen.contains(t.url) { continue }
            if alt.count < BaseRotation.maxAlt { seen.insert(t.url); alt.append(t) }
        }
        return (primary, alt)
    }
}
