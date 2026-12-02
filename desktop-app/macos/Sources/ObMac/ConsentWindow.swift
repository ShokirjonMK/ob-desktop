// Rozilik oynasi (PROTOCOL §2.5; MAC-JAVOBLAR-2 §3): faqat panel `app_short` / `app_full` rejimida (standart `site` da oyna YO'Q).
// app_short: bitta gap + "Davom etish" (+ ixtiyoriy "To'liq matn"); app_full: to'liq matn (aylantiriladi) + "Roziman" / "Rad etish".
// Matn serverdan keladi va FAQAT oddiy matn sifatida ko'rsatiladi (HTML/havola talqin qilinmaydi; ObCore.ConsentPolicy.sanitize).
// Qaror Engine'ga LinkBox.answerConsent orqali; oyna yopilsa = qaror yo'q (menyuda "Rozilik matnini ochish" qoladi).
#if os(macOS)
import AppKit
import ObCore

@MainActor
public final class ConsentWindow: NSObject, NSWindowDelegate {
    var panel: NSPanel?
    var shownVersion: String?
    let answer: (Bool) -> Void

    public init(answer: @escaping (Bool) -> Void) { self.answer = answer }

    public var isVisible: Bool { panel?.isVisible ?? false }

    /// So'rov bor bo'lsa oynani ko'rsatadi (shu versiya allaqachon ochiq bo'lsa qayta yaratmaydi); `force` = menyudan qayta ochish.
    public func show(_ info: ConsentInfo, lang: String, force: Bool = false) {
        if !force, shownVersion == info.version + info.mode.rawValue { return }
        shownVersion = info.version + info.mode.rawValue
        close()
        let full = info.mode == .appFull
        let w: CGFloat = full ? 560 : 440, h: CGFloat = full ? 520 : 200
        let p = NSPanel(contentRect: NSRect(x: 0, y: 0, width: w, height: h), styleMask: [.titled, .closable], backing: .buffered, defer: false)
        p.title = StatusText.text("consent_title", lang: lang)
        p.isReleasedWhenClosed = false
        p.level = .floating
        p.delegate = self
        let content = NSView(frame: p.contentRect(forFrameRect: p.frame))
        let margin: CGFloat = 20, buttonsH: CGFloat = 52
        let textRect = NSRect(x: margin, y: buttonsH, width: w - 2 * margin, height: h - buttonsH - margin)
        let scroll = NSScrollView(frame: textRect)
        scroll.hasVerticalScroller = full
        scroll.borderType = full ? .bezelBorder : .noBorder
        scroll.drawsBackground = false
        let tv = NSTextView(frame: NSRect(origin: .zero, size: textRect.size))
        tv.isEditable = false
        tv.isSelectable = true
        tv.isRichText = false
        tv.importsGraphics = false
        tv.drawsBackground = false
        tv.font = .systemFont(ofSize: full ? 13 : 14)
        tv.string = full ? info.full : info.short // oddiy matn (setString): HTML/havola talqin qilinmaydi
        tv.textContainerInset = NSSize(width: 4, height: 6)
        tv.autoresizingMask = [.width]
        tv.textContainer?.widthTracksTextView = true
        scroll.documentView = tv
        content.addSubview(scroll)

        func button(_ key: String, _ sel: Selector, x: CGFloat, primary: Bool) -> NSButton {
            let b = NSButton(title: StatusText.text(key, lang: lang), target: self, action: sel)
            b.bezelStyle = .rounded
            b.sizeToFit()
            b.frame = NSRect(x: x - b.frame.width, y: 14, width: max(b.frame.width, 110), height: 30)
            if primary { b.keyEquivalent = "\r" }
            content.addSubview(b)
            return b
        }
        if full {
            let agree = button("consent_agree", #selector(accept), x: w - margin, primary: true)
            _ = button("consent_decline", #selector(decline), x: agree.frame.minX - 10, primary: false)
        } else {
            let cont = button("consent_continue", #selector(accept), x: w - margin, primary: true)
            if !info.full.isEmpty {
                let more = button("consent_full_link", #selector(showFull), x: cont.frame.minX - 10, primary: false)
                more.bezelStyle = .inline
            }
            fullText = info.full
        }
        p.contentView = content
        p.center()
        panel = p
        NSApp.activate(ignoringOtherApps: true)
        p.makeKeyAndOrderFront(nil)
    }

    var fullText = ""

    @objc func showFull() {
        guard let tv = (panel?.contentView?.subviews.compactMap { $0 as? NSScrollView }.first?.documentView as? NSTextView) else { return }
        tv.string = fullText
        (tv.enclosingScrollView)?.hasVerticalScroller = true
    }

    @objc func accept() { answer(true); close() }
    @objc func decline() { answer(false); close() }

    /// So'rov yopilganda (qabul qilindi yoki bekor) chaqiriladi.
    public func requestGone() { shownVersion = nil; close() }

    public func close() { panel?.orderOut(nil); panel = nil }

    public func windowWillClose(_ notification: Notification) { panel = nil } // yopish = qaror yo'q (menyudan qayta ochiladi)
}
#endif
