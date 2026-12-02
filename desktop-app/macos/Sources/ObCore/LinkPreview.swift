// 1.1.8 (W5 2-bosqich, spec d0254109 + 87cf280d, PROTOCOL §4.4 "link_preview"): tasdiq so'rovi ko'rsatilishidan OLDIN ilova ochiq (autentifikatsiyalangan)
// WS kanalida `link_preview {link_id}` yuboradi; server `link_preview_ack {link_id, acct_hint | error, expires_in?}` bilan hisob oxirini (`…1234`) beradi.
// `acct_hint` MAXFIY: hech qayerga yozilmaydi (jurnal, diagnostika, mahalliy port, hisoblagich, disk) va tasdiq/rad/muddat/almashtirishdan keyin xotiradan o'chiriladi.
import Foundation

/// Menyudagi ulash so'rovi bosqichi: `checking` = ko'rsatkich javobi kutilmoqda ("tekshirilmoqda", tugmalarsiz); `ask` = Tasdiqlash / Rad etish.
public enum LinkAskPhase: Sendable, Equatable { case checking, ask }

/// Menyu uchun surat. `hint` faqat `ask` bosqichida va faqat server bergan bo'lsa. Chop etilganda qiymat YASHIRILADI.
public struct LinkRequestView: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    public let phase: LinkAskPhase
    public let hint: String?
    public var description: String { "LinkRequestView(\(phase), hint: \(hint == nil ? "none" : "<redacted>"))" }
    public var debugDescription: String { description }
}

/// `link_preview_ack` tahlili (sxema: ws-frames.json#/$defs/link_preview_ack). Noto'g'ri ack = `.malformed` (ko'rsatkichsiz davom etiladi).
public enum PreviewAck: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    /// `acct_hint` (^[0-9A-Za-z]{1,6}$) va ixtiyoriy `expires_in` (0...600 soniya)
    case hint(String, expiresIn: Int64?)
    /// `link_gone` / `link_used` / `link_expired`: so'rov yopiladi (DK-LINK-2)
    case closed(String)
    /// `rate_limited`: ko'rsatkich hozir berilmaydi (limit YOKI hisobda manba yo'q): ko'rsatkichsiz tasdiq
    case noHint
    case malformed

    public var description: String {
        switch self {
        case .hint(_, let e): return "PreviewAck.hint(<redacted>, expiresIn: \(e.map(String.init) ?? "nil"))"
        case .closed(let c): return "PreviewAck.closed(\(c))"
        case .noHint: return "PreviewAck.noHint"
        case .malformed: return "PreviewAck.malformed"
        }
    }
    public var debugDescription: String { description }

    static let keys: Set<String> = ["t", "link_id", "acct_hint", "expires_in", "error"]
    public static let closingErrors: Set<String> = ["link_gone", "link_used", "link_expired"]

    /// Ilova -> server: aynan {t, link_id} (imzosiz; sxema additionalProperties:false)
    public static func request(linkId: String) -> JSON { ["t": "link_preview", "link_id": .string(linkId)] }

    public static func validHint(_ s: String) -> Bool {
        let u = Array(s.utf8)
        return (1...6).contains(u.count) && u.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0) }
    }

    public static func parse(_ f: JSON) -> PreviewAck {
        guard let o = f.object, Set(o.keys).isSubset(of: keys), f["t"]?.string == "link_preview_ack",
              let id = f["link_id"]?.string, id.utf8.count == 22, Frames.isNonce16(id) else { return .malformed }
        let hasHint = o["acct_hint"] != nil, hasErr = o["error"] != nil
        guard hasHint != hasErr else { return .malformed } // aynan bittasi
        var ex: Int64?
        if let e = o["expires_in"] {
            guard let v = e.int, (0...600).contains(v) else { return .malformed }
            ex = v
        }
        if hasHint {
            guard let h = o["acct_hint"]?.string, validHint(h) else { return .malformed }
            return .hint(h, expiresIn: ex)
        }
        guard let err = o["error"]?.string else { return .malformed }
        if closingErrors.contains(err) { return .closed(err) }
        return err == "rate_limited" ? .noHint : .malformed
    }
}

public extension LinkRequestText {
    /// Menyu sarlavhasi: `checking` = "tekshirilmoqda..."; `ask` + hint = "Bu kompyuterni hisob …1234 ga ulaysizmi?"; `ask` hintsiz = 1.1.7 matni.
    static func header(lang: String, view: LinkRequestView) -> String {
        switch (view.phase, view.hint) {
        case (.checking, _): return StatusText.text("link_checking", lang: lang)
        case (.ask, let h?): return StatusText.text("link_req_hint", lang: lang).replacingOccurrences(of: "{0}", with: h)
        case (.ask, nil): return StatusText.text("link_req", lang: lang)
        }
    }
}
