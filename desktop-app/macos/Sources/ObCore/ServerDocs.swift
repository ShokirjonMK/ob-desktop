// Server hujjatlari (Ed25519): config, revoke, offer, release (CRYPTO.md §8.2, schemas/server-docs.json) va xato katalogi (errors.json).
import Foundation

public struct DocError: Error, Equatable, CustomStringConvertible, Sendable {
    public let code: String
    public init(_ c: String) { code = c }
    public var description: String { "doc:\(code)" }
}

/// Pinlangan Ed25519 kalitlari: build'dagilar + imzolangan config `next_keys` (faqat `not_before` o'tgach).
public struct KeyRing: Sendable {
    public struct Key: Sendable { public let raw: Data; public let notBefore: Int64 }
    public private(set) var keys: [String: Key] = [:]

    public init(pinned: [String: String]) {
        for (kid, pub) in pinned { if let d = B64U.decode(pub), d.count == 32 { keys[kid] = Key(raw: d, notBefore: 0) } }
    }

    public mutating func announce(_ nextKeys: [JSON]?) {
        for k in nextKeys ?? [] {
            guard let kid = k["kid"]?.string, let pub = k["public_raw"]?.string, let d = B64U.decode(pub), d.count == 32,
                  let nb = k["not_before"]?.int, keys[kid] == nil else { continue }
            keys[kid] = Key(raw: d, notBefore: nb)
        }
    }

    public func key(_ kid: String, now: Int64) -> Data? {
        guard let k = keys[kid], now >= k.notBefore else { return nil }
        return k.raw
    }
}

public enum ServerDocs {
    public static let labels = ["dk-config-1": "ob.dk.config.v1", "dk-revoke-1": "ob.dk.revoke.v1",
                                "dk-vote-offer-1": "ob.dk.offer.v1", "dk-release-1": "ob.dk.release.v1"]

    /// Imzo tekshiruvi: kid pinlangan, Ed25519 over M(label, doc sig'siz). Noto'g'ri imzo = hujjat e'tiborsiz.
    public static func verify(_ doc: JSON, expectTyp: String, keys: KeyRing, now: Int64) throws {
        guard doc["typ"]?.string == expectTyp, let label = labels[expectTyp] else { throw DocError("bad_schema") }
        guard let kid = doc["kid"]?.string else { throw DocError("bad_schema") }
        guard let pub = keys.key(kid, now: now) else { throw DocError("unknown_kid") }
        guard let sigS = doc["sig"]?.string, let sig = B64U.decode(sigS), sig.count == 64 else { throw DocError("bad_signature") }
        let msg: Data
        do { msg = try domainMessage(label, doc.removing("sig")) } catch { throw DocError("bad_canonical") }
        guard Ed25519.verify(publicRaw: pub, message: msg, signature: sig) else { throw DocError("bad_signature") }
    }
}

/// Ilovaga kerakli config sozlamalari (server-docs.json#/$defs/settings). Server hammasini baribir o'zi qo'llaydi.
public struct AppConfig: Sendable, Equatable {
    public var seq: Int64
    public var expiresAt: Int64
    public var heartbeatS: Int
    public var presenceTTLS: Int
    public var clockSkewS: Int
    public var minVersion: String
    public var killSwitch: Bool
    public var localOrigins: [String]
    public var localEnabled: Bool
    public var tlsPins: [String]
    public var inventory: [String: Bool]
    public var inventoryIntervalS: Int
    public var hbSignEvery: Int
    public var voteOfferTTLS: Int
    public var base: JSON?
    /// PROTOCOL §4.4: obvote://link qabul qilinadi va link_claim yuboriladi (yo'q = false)
    public var linkURLScheme: Bool = false
    /// APPLE.md §9 `desktop.apple.assert_every` (config'da bo'lsa `apple_assert_every`; yo'q = 1, eng qattiq)
    public var appleAssertEvery: Int = 1
    /// Panel `settings.app_confirm` (ixtiyoriy bool, audit2 M11): hozircha FAQAT o'qiladi (holat/diagnostika). Ilovada ovoz tasdiq oynasi YO'Q (egasi qarori);
    /// `true` bo'lsa nima qilish SPEC-QOSHIMCHA §9.
    public var appConfirm: Bool = false
    /// `diag_pubkey` + `diag_kid` (1.1.0; yo'q = diagnostika yuborish yashirin)
    public var diag: DiagSettings? = nil
    /// panel `boot_timeout_s` (bosqich taymautlari); yo'q = standart
    public var bootTimeouts: BootTimeouts = BootTimeouts()
    public var canonical: String
    /// CRYPTO §8.2 (2026-12-02): teng `seq` da qayta imzolangan hujjatni ajratish uchun
    public var issuedAt: Int64 = 0
    /// `settings` ning kanonik ko'rinishi (teng `seq` + farqli settings = `seq_conflict`)
    public var settingsCanonical: String = ""
    /// PROTOCOL §2.5 `settings.consent {mode, version}` (yo'q = app_full, versiya noma'lum)
    public var consentMode: ConsentMode = .appFull
    public var consentVersion: String?

    /// Eng qattiq standartlar (config yo'q yoki eskirgan: ovoz yo'q).
    public static func strictest(origins: [String]) -> AppConfig {
        AppConfig(seq: 0, expiresAt: 0, heartbeatS: 15, presenceTTLS: 35, clockSkewS: 30, minVersion: "1.0.0", killSwitch: false,
                  localOrigins: origins, localEnabled: true, tlsPins: [], inventory: [:], inventoryIntervalS: 86400, hbSignEvery: 1,
                  voteOfferTTLS: 120, base: nil, linkURLScheme: false, appleAssertEvery: 1, appConfirm: false, canonical: "")
    }
}

public enum ConfigRules {
    /// config_doc qabul qilish: imzo, typ, muddat, seq monoton (CRYPTO §8.2, 2026-12-02; vektor config-seq.json): kichik seq = `stale_seq`;
    /// teng seq: bayt-bayt bir xil = qabul, settings bir xil + issued_at kattaroq = qabul (server qayta imzolagan: faqat issued_at/expires_at
    /// yangilanadi), settings bir xil + issued_at katta emas = `stale_seq`, settings farqli = `seq_conflict` (chaqiruvchi jurnalga yozadi); katta seq = qabul.
    /// `allowHTTPOrigins`: faqat dev yig'ma (OB_DEV) — LAN dev sayti http:// Origin'i bilan (SPEC-QOSHIMCHA §6).
    public static func accept(_ doc: JSON, held: AppConfig?, keys: inout KeyRing, now: Int64, allowHTTPOrigins: Bool = false) throws -> AppConfig {
        try ServerDocs.verify(doc, expectTyp: "dk-config-1", keys: keys, now: now)
        guard let seq = doc["seq"]?.int, let exp = doc["expires_at"]?.int, let iat = doc["issued_at"]?.int, let sj = doc["settings"],
              let s = sj.object else { throw DocError("bad_schema") }
        let canon = try doc.canonical()
        let settingsCanon = try sj.canonical()
        if let held, held.seq > 0 {
            if seq < held.seq { throw DocError("stale_seq") }
            if seq == held.seq && canon != held.canonical {
                if settingsCanon != held.settingsCanonical { throw DocError("seq_conflict") }
                if iat <= held.issuedAt { throw DocError("stale_seq") }
            }
        }
        if exp <= now { throw DocError("expired") }
        func i(_ k: String, _ d: Int, _ lo: Int, _ hi: Int) -> Int { min(hi, max(lo, Int(s[k]?.int ?? Int64(d)))) }
        let originRe = allowHTTPOrigins ? "^https?://[a-z0-9.-]+(:[0-9]{1,5})?\\z" : "^https://[a-z0-9.-]+(:[0-9]{1,5})?\\z"
        let origins = (s["local_origins"]?.array ?? []).compactMap { $0.string }.filter { regexMatch(originRe, $0) != nil && $0 != "null" }
        var inv = [String: Bool]()
        for (k, v) in s["inventory"]?.object ?? [:] { if let b = v.bool { inv[k] = b } }
        keys.announce(s["next_keys"]?.array)
        return AppConfig(seq: seq, expiresAt: exp, heartbeatS: i("heartbeat_s", 15, 5, 120), presenceTTLS: i("presence_ttl_s", 35, 10, 300),
                         clockSkewS: i("clock_skew_s", 30, 10, 300), minVersion: s["min_version"]?.string ?? "1.0.0",
                         killSwitch: s["kill_switch"]?.bool ?? false, localOrigins: origins, localEnabled: s["local_enabled"]?.bool ?? true,
                         tlsPins: (s["tls_pins"]?.array ?? []).compactMap { $0.string }, inventory: inv,
                         inventoryIntervalS: i("inventory_interval_s", 86400, 3600, 604800), hbSignEvery: i("hb_sign_every", 1, 1, 20),
                         voteOfferTTLS: i("vote_offer_ttl_s", 120, 30, 600), base: s["base"],
                         linkURLScheme: s["link_url_scheme"]?.bool ?? false, appleAssertEvery: i("apple_assert_every", 1, 1, 20),
                         appConfirm: s["app_confirm"]?.bool ?? false, diag: DiagSettings.parse(s),
                         bootTimeouts: BootTimeouts(settings: s["boot_timeout_s"]), canonical: canon, issuedAt: iat, settingsCanonical: settingsCanon,
                         consentMode: ConsentPolicy.fromSettings(s["consent"]).mode, consentVersion: ConsentPolicy.fromSettings(s["consent"]).version)
    }
}

public struct Offer: Sendable, Equatable {
    public let offerId, deviceId, initiativeId, seasonId, n, intentURL, title: String
    public let expiresAt: Int64
}

public enum OfferRules {
    public static func accept(_ doc: JSON, deviceId: String, keys: KeyRing, now: Int64) throws -> Offer {
        try ServerDocs.verify(doc, expectTyp: "dk-vote-offer-1", keys: keys, now: now)
        guard let oid = doc["offer_id"]?.string, let did = doc["device_id"]?.string, let ini = doc["initiative_id"]?.string,
              let sea = doc["season_id"]?.string, let n = doc["n"]?.string, let url = doc["intent_url"]?.string,
              let exp = doc["expires_at"]?.int else { throw DocError("bad_schema") }
        guard did == deviceId else { throw DocError("wrong_device") }
        guard regexMatch("^/api/desktop/v1/vote/intent/[A-Za-z0-9_-]{32}$", url) != nil else { throw DocError("bad_schema") }
        guard exp > now else { throw DocError("expired") }
        return Offer(offerId: oid, deviceId: did, initiativeId: ini, seasonId: sea, n: n, intentURL: url, title: doc["title"]?.string ?? "", expiresAt: exp)
    }
}

public enum RevokeRules {
    /// revoke_doc: imzo, device_id, `n` = joriy ulanish challenge'i. Natija: sabab.
    public static func accept(_ doc: JSON, deviceId: String, challenge: String, keys: KeyRing, now: Int64) throws -> String {
        try ServerDocs.verify(doc, expectTyp: "dk-revoke-1", keys: keys, now: now)
        guard doc["device_id"]?.string == deviceId else { throw DocError("wrong_device") }
        guard doc["n"]?.string == challenge else { throw DocError("wrong_channel") }
        return doc["reason"]?.string ?? "staff_revoked"
    }
}

public enum ReleaseRules {
    public enum Verdict: Equatable, Sendable { case ok, updateAvailable(String), outdated(String), blocked(String) }

    /// release_doc (dk-rel kaliti) bo'yicha ilovaning o'z versiyasi hukmi.
    /// `channel`: CRYPTO-v2 §12.2.6 (SHART): hujjatda `channel` bo'lib, ilova kanaliga mos kelmasa rad (`E-UP-1`). Hujjatda kanal yo'q (v1) = tekshirilmaydi.
    public static func evaluate(_ doc: JSON, platform: String, arch: String, version: String, keys: KeyRing, now: Int64, channel: String? = nil) throws -> Verdict {
        try ServerDocs.verify(doc, expectTyp: "dk-release-1", keys: keys, now: now)
        if let want = channel, let got = doc["channel"] { guard got.string == want else { throw DocError("E-UP-1") } }
        guard doc["platform"]?.string == platform, doc["arch"]?.string == arch,
              let minV = doc["min_version"]?.string, let latest = doc["latest"]?.string else { throw DocError("bad_schema") }
        if let exp = doc["expires_at"]?.int, exp <= now { throw DocError("expired") }
        let force = doc["force"]?.bool ?? false
        let eff = force && ((try? Version.compare(latest, minV)) ?? 0) > 0 ? latest : minV
        if (doc["blocked_versions"]?.array ?? []).contains(.string(version)) { return .blocked(eff) }
        guard let c = try? Version.compare(version, eff) else { throw DocError("bad_version") }
        if c < 0 { return .outdated(eff) }
        if let rec = doc["recommended_version"]?.string, ((try? Version.compare(version, rec)) ?? 0) < 0 { return .updateAvailable(rec) }
        return .ok
    }
}

// MARK: xato katalogi (test-vectors/errors.json). Matn ko'rsatilmaydi (egasi qarori: holat saytda), faqat harakat.

public struct ErrorEntry: Equatable, Sendable {
    public let http: Int?, ws: Int?, retry: Bool, action: String
    public init(http: Int?, ws: Int?, retry: Bool, action: String) { self.http = http; self.ws = ws; self.retry = retry; self.action = action }
}

public enum ErrorCatalog {
    public static let codes: [String: ErrorEntry] = [
        "bad_request": .init(http: 400, ws: nil, retry: false, action: "fix_client"),
        "bad_schema": .init(http: 422, ws: 4400, retry: false, action: "fix_client"),
        "bad_canonical": .init(http: 422, ws: 4400, retry: false, action: "fix_client"),
        "proto_unsupported": .init(http: 400, ws: 4400, retry: false, action: "update"),
        "app_outdated": .init(http: 426, ws: 4026, retry: false, action: "update"),
        "app_version_blocked": .init(http: 426, ws: 4027, retry: false, action: "update"),
        "desktop_disabled": .init(http: 503, ws: 4050, retry: true, action: "wait"),
        "clock_skew": .init(http: 401, ws: 4401, retry: true, action: "resync_time"),
        "bad_signature": .init(http: 401, ws: 4401, retry: false, action: "reregister"),
        "nonce_replayed": .init(http: 401, ws: 4401, retry: false, action: "retry_new_nonce"),
        "nonce_unknown": .init(http: 401, ws: 4401, retry: true, action: "retry_new_nonce"),
        "device_unknown": .init(http: 401, ws: 4404, retry: false, action: "reregister"),
        "device_revoked": .init(http: 403, ws: 4003, retry: false, action: "show_revoked"),
        "device_blocked": .init(http: 403, ws: 4003, retry: false, action: "show_blocked"),
        "device_quarantined": .init(http: 403, ws: 4030, retry: false, action: "show_quarantine"),
        "device_offline": .init(http: 403, ws: nil, retry: true, action: "reconnect"),
        "tpm_required": .init(http: 403, ws: nil, retry: false, action: "show_tpm_help"),
        "attestation_kind_unsupported": .init(http: 403, ws: nil, retry: false, action: "show_unsupported"),
        "tpm_untrusted": .init(http: 403, ws: nil, retry: false, action: "show_unsupported"),
        "ek_cert_missing": .init(http: 403, ws: nil, retry: true, action: "retry_later"),
        "ek_invalid": .init(http: 403, ws: nil, retry: false, action: "show_unsupported"),
        "ak_invalid": .init(http: 422, ws: nil, retry: false, action: "reregister"),
        "dsk_invalid": .init(http: 422, ws: nil, retry: false, action: "reregister"),
        "credential_mismatch": .init(http: 403, ws: nil, retry: false, action: "reregister"),
        "quote_invalid": .init(http: 403, ws: nil, retry: false, action: "reregister"),
        "quote_replay": .init(http: 403, ws: nil, retry: false, action: "reregister"),
        "vm_detected": .init(http: 403, ws: nil, retry: false, action: "show_unsupported"),
        "os_unsupported": .init(http: 403, ws: nil, retry: false, action: "show_unsupported"),
        "inventory_invalid": .init(http: 422, ws: nil, retry: false, action: "fix_client"),
        "inventory_fp_mismatch": .init(http: 422, ws: nil, retry: false, action: "fix_client"),
        "device_clone_suspect": .init(http: 403, ws: nil, retry: false, action: "show_quarantine"),
        "reg_session_gone": .init(http: 410, ws: nil, retry: false, action: "restart_registration"),
        "download_token_gone": .init(http: 410, ws: nil, retry: false, action: "restart_download"),
        "not_linked": .init(http: 403, ws: nil, retry: false, action: "relink"),
        "link_gone": .init(http: 410, ws: nil, retry: false, action: "relink"),
        "offer_gone": .init(http: 410, ws: nil, retry: false, action: "none"),
        "offer_used": .init(http: 409, ws: nil, retry: false, action: "none"),
        "offer_mismatch": .init(http: 403, ws: nil, retry: false, action: "none"),
        "vote_not_allowed": .init(http: 403, ws: nil, retry: false, action: "show_state"),
        "device_limit": .init(http: 403, ws: nil, retry: false, action: "show_limit"),
        "device_account_limit": .init(http: 409, ws: nil, retry: false, action: "show_limit"),
        "diag_bad_envelope": .init(http: 400, ws: nil, retry: false, action: "fix_client"),
        "diag_kid_unknown": .init(http: 409, ws: nil, retry: false, action: "retry_later"),
        "diag_unconfigured": .init(http: 503, ws: nil, retry: true, action: "retry_later"),
        "payload_too_large": .init(http: 413, ws: nil, retry: false, action: "fix_client"),
        "rate_limited": .init(http: 429, ws: 4029, retry: true, action: "backoff"),
        "registry_unavailable": .init(http: 503, ws: 1013, retry: true, action: "backoff"),
        "internal_error": .init(http: 500, ws: 1011, retry: true, action: "backoff"),
        "tamper_blocked": .init(http: 403, ws: nil, retry: false, action: "show_tamper"),
        // 2026-11-27 (5): v2 (CRYPTO-v2) va umumiy; macOS ilovasi v1 da ishlaydi, kodlar faqat katalog uchun
        "aead_failed": .init(http: nil, ws: 4421, retry: true, action: "reconnect"),
        "rekey_required": .init(http: nil, ws: 4422, retry: true, action: "reconnect"),
        "entry_required": .init(http: 403, ws: nil, retry: false, action: "none"),
        "session_unbound": .init(http: 403, ws: nil, retry: false, action: "reconnect"),
        "update_unavailable": .init(http: 404, ws: nil, retry: false, action: "none"),
        "update_token_gone": .init(http: 410, ws: nil, retry: false, action: "retry_check"),
        // 2026-11-27 (6): faqat register/*; Retry-After bo'yicha uzoq kutish (ilova dk = DK-REG-PAUSED)
        "registration_paused": .init(http: 503, ws: nil, retry: true, action: "wait"),
        // APPLE.md §8 (macOS, apple_se) — errors.json da (2026-11-27 (6) dan)
        "apple_unsupported_hw": .init(http: 403, ws: nil, retry: false, action: "show_unsupported"),
        "apple_vm": .init(http: 403, ws: nil, retry: false, action: "show_unsupported"),
        "apple_sip_off": .init(http: 403, ws: nil, retry: false, action: "show_unsupported"),
        "apple_os_too_old": .init(http: 403, ws: nil, retry: false, action: "update_os"),
        "apple_attest_invalid": .init(http: 403, ws: nil, retry: false, action: "restart_registration"),
        "apple_assertion_invalid": .init(http: 401, ws: 4401, retry: false, action: "reregister"),
        "apple_assertion_replay": .init(http: 401, ws: 4401, retry: false, action: "reregister"),
    ]

    /// Noma'lum kod = internal_error kabi, qayta urinishsiz (spec README §Versiyalash).
    public static func entry(_ code: String) -> ErrorEntry {
        codes[code] ?? ErrorEntry(http: 500, ws: nil, retry: false, action: "backoff")
    }
}
