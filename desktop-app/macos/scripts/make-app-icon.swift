// AppIcon manbasi (1.1.10): Windows `windows/assets/ObOvoz.ico` va Linux `linux/packaging/icons/ob-companion.svg` dagi belgi
// (ko'k yumaloq kvadrat + oq belgi) macOS ikonka to'rida (1024 kanvas, 824 pt asosiy shakl, soya). Natija deterministik PNG'lar:
//   swift scripts/make-app-icon.swift Resources/Assets.xcassets/AppIcon.appiconset
// Fayllar qo'lda tahrirlanmaydi: o'zgartirish faqat shu skript orqali (scripts/test_app_assets.py o'lcham va to'liqlikni tekshiradi).
import AppKit

let out = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "Resources/Assets.xcassets/AppIcon.appiconset")
try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)

func render(_ px: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
                               isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let k = CGFloat(px) / 1024
    let body = NSRect(x: 100 * k, y: 100 * k, width: 824 * k, height: 824 * k)
    let shape = NSBezierPath(roundedRect: body, xRadius: 185 * k, yRadius: 185 * k)
    // soya (macOS ikonkalari pastga 10 pt, xira)
    NSGraphicsContext.saveGraphicsState()
    let sh = NSShadow()
    sh.shadowColor = NSColor.black.withAlphaComponent(0.30)
    sh.shadowOffset = NSSize(width: 0, height: -10 * k)
    sh.shadowBlurRadius = 20 * k
    sh.set()
    NSColor(srgbRed: 0.10, green: 0.27, blue: 0.60, alpha: 1).setFill()
    shape.fill()
    NSGraphicsContext.restoreGraphicsState()
    // gradient: tepasi ochroq (Windows ikonkasi bilan bir xil ohang)
    NSGradient(starting: NSColor(srgbRed: 0.17, green: 0.40, blue: 0.76, alpha: 1),
               ending: NSColor(srgbRed: 0.09, green: 0.25, blue: 0.56, alpha: 1))!.draw(in: shape, angle: -90)
    // belgi: 256 pt Windows chizmasidagi nuqtalar (68,126) (112,170) (190,82), y yuqoridan
    func pt(_ x: CGFloat, _ y: CGFloat) -> NSPoint { NSPoint(x: body.minX + x / 256 * body.width, y: body.maxY - y / 256 * body.height) }
    let check = NSBezierPath()
    check.move(to: pt(68, 130)); check.line(to: pt(112, 172)); check.line(to: pt(190, 84))
    check.lineWidth = 27 / 256 * body.width
    check.lineCapStyle = .round
    check.lineJoinStyle = .round
    NSColor.white.setStroke()
    check.stroke()
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

// Asset catalog (macOS): 16, 32, 128, 256, 512 pt x 1x/2x
var images: [[String: String]] = []
for pt in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let name = "icon_\(pt)x\(pt)\(scale == 2 ? "@2x" : "").png"
        try render(pt * scale).write(to: out.appendingPathComponent(name))
        images.append(["idiom": "mac", "size": "\(pt)x\(pt)", "scale": "\(scale)x", "filename": name])
    }
}
let contents: [String: Any] = ["images": images, "info": ["author": "xcode", "version": 1]]
let json = try JSONSerialization.data(withJSONObject: contents, options: [.prettyPrinted, .sortedKeys])
try json.write(to: out.appendingPathComponent("Contents.json"))
let root = out.deletingLastPathComponent().appendingPathComponent("Contents.json")
try Data("{\n  \"info\" : {\n    \"author\" : \"xcode\",\n    \"version\" : 1\n  }\n}\n".utf8).write(to: root)
print("AppIcon: \(images.count) ta PNG -> \(out.path)")
