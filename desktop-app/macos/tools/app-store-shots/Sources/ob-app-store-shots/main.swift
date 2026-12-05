// App Store skrinshotlari (FAQAT LOKAL VOSITA, ilovaga kirmaydi). Haqiqiy ObMac.StatusMenu (Store kanali, inglizcha, .starting + bo'sh BootTracker)
// ishga tushiriladi; asosiy NSMenu haqiqiy status tugmasi orqali, item.submenu'lari native NSMenu.popUp bilan ochiladi va FAQAT shu jarayonning menyu oynasi
// (NSPopupMenuWindow.contentView) cacheDisplay bilan 6x piksel zichlikda olinadi. Ekran yozish ruxsati, boshqa oynalar, tarmoq, Engine,
// ro'yxat/ovoz YO'Q. Foydalanuvchi sozlamalari o'zgarmaydi: til faqat xotiradagi registration domain orqali ("en"), saqlanmaydi.
//
//   swift run -c release ob-app-store-shots <docs/app-store/screenshots/en-GB> <build/app-store-shots> [en|uz]
import AppKit
import ObCore
import ObMac

let args = CommandLine.arguments
guard args.count == 3 || args.count == 4, let titles = Render.titles[args.count == 4 ? args[3] : "en"] else {
    print("foydalanish: ob-app-store-shots <png papka> <build papka> [\(Render.titles.keys.sorted().joined(separator: "|"))]"); exit(2)
}
let lang = args.count == 4 ? args[3] : "en"
UserDefaults.standard.register(defaults: [LanguageChoice.defaultsKey: lang])
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let outDir = URL(fileURLWithPath: args[1]), buildDir = URL(fileURLWithPath: args[2])
let captureScale: CGFloat = 6
var keep: [AnyObject] = []

/// Bitta native menyu oynasining asl piksellari va qatorlari (yuqoridan, nuqtada).
struct MenuShot {
    let image: CGImage
    let size: CGSize
    let rows: [CGRect]
}

func findButton(_ v: NSView?) -> NSStatusBarButton? {
    guard let v else { return nil }
    if let b = v as? NSStatusBarButton { return b }
    for c in v.subviews { if let b = findButton(c) { return b } }
    return nil
}

func rowRects(_ v: NSView, in root: NSView, into out: inout [CGRect]) {
    if v is NSTableRowView {
        var r = v.convert(v.bounds, to: root)
        if !root.isFlipped { r.origin.y = root.bounds.height - r.maxY }
        out.append(r)
        return
    }
    v.subviews.forEach { rowRects($0, in: root, into: &out) }
}

func snapshot() -> MenuShot? {
    guard let w = app.windows.last(where: { $0.isVisible && $0.className.contains("Menu") }), let v = w.contentView else { return nil }
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(v.bounds.width * captureScale), pixelsHigh: Int(v.bounds.height * captureScale),
                               bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = v.bounds.size
    v.cacheDisplay(in: v.bounds, to: rep)
    var rows: [CGRect] = []
    rowRects(v, in: v, into: &rows)
    guard let img = rep.cgImage else { return nil }
    return MenuShot(image: img, size: v.bounds.size, rows: rows.sorted { $0.minY < $1.minY })
}

/// Native popUp (modal); kursordan uzoq joyda ochiladi (hover belgisi tushmasin), oyna capture qilingach yopiladi.
func capture(_ menu: NSMenu) -> MenuShot? {
    let vf = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
    let m = NSEvent.mouseLocation
    let at = NSPoint(x: m.x < vf.midX ? vf.maxX - 720 : vf.minX + 40, y: m.y < vf.midY ? vf.maxY - 20 : vf.minY + 420)
    var shot: MenuShot?
    RunLoop.main.add(Timer(timeInterval: 1.0, repeats: false) { _ in shot = snapshot(); menu.cancelTracking() }, forMode: .common)
    menu.popUp(positioning: nil, at: at, in: nil)
    return shot
}

/// Asosiy menyu: haqiqiy status tugmasi orqali (NSStatusItem ochiladigan joyida; popUp'dagidan farqli, ajratgich chiziqlari ham chiziladi).
/// Kursor menyu ustida bo'lsa (hover belgisi tushadi) kadr tashlanadi va qayta uriniladi.
func captureStatus(_ b: NSStatusBarButton) -> MenuShot? {
    for attempt in 1...6 {
        var shot: MenuShot?, hovered = false
        RunLoop.main.add(Timer(timeInterval: 1.0, repeats: false) { _ in
            if let w = app.windows.last(where: { $0.isVisible && $0.className.contains("Menu") }) { hovered = w.frame.insetBy(dx: -4, dy: -4).contains(NSEvent.mouseLocation) }
            shot = snapshot()
            trackedMenu?.cancelTracking()
        }, forMode: .common)
        b.performClick(nil)
        if let shot, !hovered { return shot }
        print("asosiy menyu: kursor menyu ustida (\(attempt)), qayta urinish")
        Thread.sleep(forTimeInterval: 1.5)
    }
    return nil
}
var trackedMenu: NSMenu?

MainActor.assumeIsolated {
    let bt = BootTracker()
    // main.swift (Store yig'masi) bilan bir xil konstruktor; holat: ishga tushish (.starting, DK-RUN-1), bosqichlar boshlanmagan
    let sm = StatusMenu(appVersion: "1.1.10", siteHost: nil, onReconnect: {}, onQuit: {},
                        bootProvider: { bt.snapshot(nowMs: Int64(Date().timeIntervalSince1970 * 1000)) }, storeChannel: true)
    sm.update(.starting, dk: ReasonCode.dk(.starting), reg: nil)
    keep.append(sm) // NSMenuItem.target weak: capture davomida strong
    NotificationCenter.default.addObserver(forName: NSMenu.didBeginTrackingNotification, object: nil, queue: nil) { n in
        if trackedMenu == nil { trackedMenu = n.object as? NSMenu }
    }
    DispatchQueue.main.async {
        // StatusMenu'ning NSMenu'si ochiq API'da yo'q: status tugmasi bosilganda NSMenu.didBeginTracking'dan olinadi
        guard let b = app.windows.lazy.compactMap({ findButton($0.contentView?.superview) }).first else { print("status tugmasi topilmadi"); exit(1) }
        guard let main = captureStatus(b), let menu = trackedMenu else { print("asosiy menyu capture bo'lmadi"); exit(1) }
        let visible = menu.items.filter { !$0.isHidden }
        let parents = visible.filter { $0.submenu != nil }
        guard parents.count == 2 else { print("submenyular topilmadi"); exit(1) }
        guard main.rows.count == visible.count else { print("qatorlar soni mos emas: \(main.rows.count) / \(visible.count)"); exit(1) }
        var subs: [(MenuShot, CGRect)] = []
        for p in parents {
            guard let s = capture(p.submenu!) else { print("submenyu capture bo'lmadi: \(p.title)"); exit(1) }
            subs.append((s, main.rows[visible.firstIndex(of: p)!]))
            print("submenyu:", p.title, s.size, p.submenu!.items.map { "\($0.state == .on ? "✓ " : "")\($0.title)" })
        }
        print("asosiy:", main.size, visible.map(\.title))
        // 03: o'sha menyu macOS Dark ko'rinishida (NSMenu.appearance, faqat shu jarayonda; tizim sozlamasi o'zgarmaydi)
        menu.appearance = NSAppearance(named: .darkAqua)
        guard let dark = captureStatus(b) else { print("dark menyu capture bo'lmadi"); exit(1) }
        do {
            try Render.all(main: main, language: subs[0], dark: dark, about: subs[1].0, titles: titles, outDir: outDir, buildDir: buildDir)
        } catch { print("render xato: \(error)"); exit(1) }
        exit(0)
    }
}
app.run()
