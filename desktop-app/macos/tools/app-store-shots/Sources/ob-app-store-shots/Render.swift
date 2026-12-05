// Kadr: chapda asl AppIcon (Resources/Assets.xcassets) + "Open Budjet Vote" + qisqa SF bold sarlavha, o'ngda capture qilingan native menyu piksellari
// (qayta chizilmaydi, faqat masshtab va soya). Fon: to'q ko'k -> azure -> och moviy gradient va yengil to'lqinlar. 2880x1800, sRGB, alfasiz PNG.
import AppKit

enum Render {
    static let width = 2880, height = 1800
    static let iconPath = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../../../Resources/Assets.xcassets/AppIcon.appiconset/icon_512x512@2x.png").standardized

    struct Frame {
        let name: String
        let title: String
        let banner: String?
        let main: MenuShot
        let sub: (MenuShot, CGRect)?
    }

    /// `about` faqat build/raw ga (03 kadrda About o'rniga "Open at login": About submenyusi keng va o'chirilgan qatorlar, kadrda juda mayda chiqadi)
    /// Kadr matnlari (til -> 01 sarlavha, 01 banner, 02, 03); menyuning o'zi shu tilda haqiqiy StatusMenu'dan olinadi
    static let titles: [String: [String]] = [
        "en": ["Check your connection", "Menu bar app for Mac", "Choose your language", "Open at login, your choice"],
        "uz": ["Ulanishni tekshiring", "Mac uchun menyu satri ilovasi", "Tilni tanlang", "Avtomatik ishga tushish, tanlov sizda"],
    ]

    static func all(main: MenuShot, language: (MenuShot, CGRect), dark: MenuShot, about: MenuShot, titles t: [String], outDir: URL, buildDir: URL) throws {
        guard let icon = NSImage(contentsOf: iconPath) else { throw NSError(domain: "icon", code: 1, userInfo: [NSLocalizedDescriptionKey: iconPath.path]) }
        let fm = FileManager.default
        try fm.createDirectory(at: outDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: buildDir.appendingPathComponent("preview"), withIntermediateDirectories: true)
        try fm.createDirectory(at: buildDir.appendingPathComponent("raw"), withIntermediateDirectories: true)
        for (n, s) in [("main", main), ("language", language.0), ("main-dark", dark), ("about", about)] {
            try writePNG(s.image, to: buildDir.appendingPathComponent("raw/\(n).png"), opaque: false)
        }
        let frames = [
            Frame(name: "01-status", title: t[0], banner: t[1], main: main, sub: nil),
            Frame(name: "02-language", title: t[2], banner: nil, main: main, sub: language),
            Frame(name: "03-about", title: t[3], banner: nil, main: dark, sub: nil),
        ]
        for f in frames {
            let img = try draw(f, icon: icon)
            try writePNG(img, to: outDir.appendingPathComponent(f.name + ".png"), opaque: true)
            try writePNG(resize(img, width: 900), to: buildDir.appendingPathComponent("preview/\(f.name).png"), opaque: true)
            print("yozildi:", f.name)
        }
    }

    static func color(_ hex: UInt32, _ a: CGFloat = 1) -> NSColor {
        NSColor(srgbRed: CGFloat(hex >> 16 & 0xff) / 255, green: CGFloat(hex >> 8 & 0xff) / 255, blue: CGFloat(hex & 0xff) / 255, alpha: a)
    }

    static func context(_ w: Int, _ h: Int, opaque: Bool) -> CGContext {
        CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0, space: CGColorSpace(name: CGColorSpace.sRGB)!,
                  bitmapInfo: opaque ? CGImageAlphaInfo.noneSkipLast.rawValue : CGImageAlphaInfo.premultipliedLast.rawValue)!
    }

    static func draw(_ f: Frame, icon: NSImage) throws -> CGImage {
        let W = CGFloat(width), H = CGFloat(height)
        let cg = context(width, height, opaque: true)
        cg.interpolationQuality = .high
        // yuqori-chapdan koordinata (AppKit flipped)
        cg.translateBy(x: 0, y: H); cg.scaleBy(x: 1, y: -1)
        NSGraphicsContext.current = NSGraphicsContext(cgContext: cg, flipped: true)
        defer { NSGraphicsContext.current = nil }

        NSGradient(colors: [color(0x061A45), color(0x0B3B8F), color(0x2A86F0), color(0xBFE2FF)], atLocations: [0, 0.38, 0.72, 1],
                   colorSpace: .sRGB)!.draw(in: NSRect(x: 0, y: 0, width: W, height: H), angle: -28)
        // to'lqinlar: bir nechta yarim shaffof sinus tasma, pastki qismda
        for (i, (hex, a)) in [(0x2F8BFF, 0.24), (0x4FA3FF, 0.20), (0x7CBEFF, 0.18), (0xA9D6FF, 0.18)].enumerated() {
            let p = NSBezierPath()
            let base = H * (0.70 + CGFloat(i) * 0.065), amp = 70 - CGFloat(i) * 10, phase = CGFloat(i) * 1.3
            p.move(to: NSPoint(x: 0, y: H))
            for x in stride(from: CGFloat(0), through: W, by: 8) {
                p.line(to: NSPoint(x: x, y: base + amp * sin(x / W * 2 * .pi * 1.15 + phase)))
            }
            p.line(to: NSPoint(x: W, y: H)); p.close()
            color(UInt32(hex), a).setFill(); p.fill()
        }
        let line = NSBezierPath()
        for x in stride(from: CGFloat(0), through: W, by: 8) {
            let pt = NSPoint(x: x, y: H * 0.64 + 90 * sin(x / W * 2 * .pi * 0.9 + 2.2))
            if x == 0 { line.move(to: pt) } else { line.line(to: pt) }
        }
        line.lineWidth = 3; color(0xFFFFFF, 0.14).setStroke(); line.stroke()

        // chap ustun
        let left: CGFloat = 190, colW: CGFloat = 900
        let titleStyle = NSMutableParagraphStyle(); titleStyle.lineHeightMultiple = 0.92
        let title = NSAttributedString(string: f.title, attributes: [.font: NSFont.systemFont(ofSize: 136, weight: .bold), .foregroundColor: NSColor.white,
                                                                     .paragraphStyle: titleStyle, .kern: -1.5])
        let titleH = ceil(title.boundingRect(with: NSSize(width: colW, height: 1000), options: .usesLineFragmentOrigin).height)
        let name = NSAttributedString(string: "Open Budjet Vote", attributes: [.font: NSFont.systemFont(ofSize: 64, weight: .semibold),
                                                                               .foregroundColor: color(0xFFFFFF, 0.92)])
        let iconS: CGFloat = 260, bannerH: CGFloat = f.banner == nil ? 0 : 76 + 56
        let block = bannerH + iconS + 40 + 76 + 70 + titleH
        var y = (H - block) / 2 - 30
        if let b = f.banner {
            let bs = NSAttributedString(string: b, attributes: [.font: NSFont.systemFont(ofSize: 38, weight: .semibold), .foregroundColor: NSColor.white])
            let bw = ceil(bs.size().width) + 64
            let pill = NSBezierPath(roundedRect: NSRect(x: left, y: y, width: bw, height: 76), xRadius: 38, yRadius: 38)
            color(0xFFFFFF, 0.16).setFill(); pill.fill()
            color(0xFFFFFF, 0.35).setStroke(); pill.lineWidth = 2; pill.stroke()
            bs.draw(at: NSPoint(x: left + 32, y: y + (76 - bs.size().height) / 2))
            y += bannerH
        }
        let sh = NSShadow(); sh.shadowColor = color(0x000000, 0.35); sh.shadowBlurRadius = 40; sh.shadowOffset = NSSize(width: 0, height: -14)
        NSGraphicsContext.saveGraphicsState(); sh.set()
        icon.draw(in: NSRect(x: left - 18, y: y, width: iconS, height: iconS), from: .zero, operation: .sourceOver, fraction: 1, respectFlipped: true, hints: nil)
        NSGraphicsContext.restoreGraphicsState()
        y += iconS + 40
        name.draw(at: NSPoint(x: left, y: y)); y += 76 + 70
        title.draw(with: NSRect(x: left, y: y, width: colW, height: titleH + 10), options: .usesLineFragmentOrigin)

        // o'ng: native menyu(lar), nuqta o'lchamida joylashuv: submenyu ota qator yonida (macOS kabi: 5 pt ichki chegara)
        var parts: [(MenuShot, CGPoint)] = [(f.main, .zero)]
        if let (s, row) = f.sub { parts.append((s, CGPoint(x: f.main.size.width - 4, y: row.minY - 5))) }
        let minX = parts.map { $0.1.x }.min()!, minY = parts.map { $0.1.y }.min()!
        let maxX = parts.map { $0.1.x + $0.0.size.width }.max()!, maxY = parts.map { $0.1.y + $0.0.size.height }.max()!
        let region = NSRect(x: 1190, y: 150, width: W - 1190 - 130, height: H - 300)
        let scale = min(region.width / (maxX - minX), region.height / (maxY - minY), captureScale)
        let ox = region.midX - (maxX - minX) * scale / 2 - minX * scale, oy = region.midY - (maxY - minY) * scale / 2 - minY * scale
        for (s, p) in parts {
            let ms = NSShadow(); ms.shadowColor = color(0x001033, 0.45); ms.shadowBlurRadius = 22 * scale / 2; ms.shadowOffset = NSSize(width: 0, height: -8 * scale / 2)
            NSGraphicsContext.saveGraphicsState(); ms.set()
            NSImage(cgImage: s.image, size: s.size).draw(in: NSRect(x: ox + p.x * scale, y: oy + p.y * scale, width: s.size.width * scale, height: s.size.height * scale),
                                                        from: .zero, operation: .sourceOver, fraction: 1, respectFlipped: true, hints: [.interpolation: NSImageInterpolation.high.rawValue])
            NSGraphicsContext.restoreGraphicsState()
        }
        print(f.name, "masshtab", String(format: "%.2f", scale), "x (capture \(Int(captureScale))x)")
        guard let img = cg.makeImage() else { throw NSError(domain: "render", code: 2) }
        return img
    }

    static func resize(_ img: CGImage, width w: Int) -> CGImage {
        let h = Int((Double(img.height) * Double(w) / Double(img.width)).rounded())
        let c = context(w, h, opaque: true)
        c.interpolationQuality = .high
        c.draw(img, in: CGRect(x: 0, y: 0, width: w, height: h))
        return c.makeImage()!
    }

    static func writePNG(_ img: CGImage, to url: URL, opaque: Bool) throws {
        var out = img
        if opaque {
            let c = context(img.width, img.height, opaque: true)
            c.draw(img, in: CGRect(x: 0, y: 0, width: img.width, height: img.height))
            out = c.makeImage()!
        }
        guard let d = CGImageDestinationCreateWithURL(url as CFURL, "public.png" as CFString, 1, nil) else { throw NSError(domain: "png", code: 1) }
        CGImageDestinationAddImage(d, out, nil)
        guard CGImageDestinationFinalize(d) else { throw NSError(domain: "png", code: 2) }
    }
}
