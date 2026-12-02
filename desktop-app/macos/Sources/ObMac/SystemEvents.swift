// Tizim hodisalari (audit 2026-11-28): uyqudan uyg'onish va tarmoq qaytishi. Avval ilova ularni kuzatmasdi: uyg'ongach eski WS
// 2 x hb_s (hb_ack taym-auti) va backoff tugaguncha "Aloqa yo'q" qolardi (saytda DESKTOP_OFFLINE).
//   NSWorkspace.didWakeNotification     -> Engine.reconnect() (uxlagan WS ishonchsiz: darhol yangi ulanish)
//   NSWorkspace.willSleepNotification   -> hech narsa (server TTL o'zi presence'ni o'chiradi; bye yuborish uyquni kechiktirmasin)
//   NWPathMonitor .satisfied (qayta)    -> Engine.nudge() (backoff kutishini to'xtatadi; ochiq ulanishga tegmaydi)
// Manbalar: https://developer.apple.com/documentation/appkit/nsworkspace/didwakenotification ;
//           https://developer.apple.com/documentation/network/nwpathmonitor
#if os(macOS)
import AppKit
import Network
import ObCore

@MainActor
public final class SystemEvents {
    let engine: Engine
    let monitor = NWPathMonitor()
    let queue = DispatchQueue(label: "uz.openbudget.obovoz.path")
    var observers: [NSObjectProtocol] = []

    public init(engine: Engine) { self.engine = engine }

    public func start() {
        let e = engine
        let nc = NSWorkspace.shared.notificationCenter
        observers.append(nc.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { _ in
            Task { await e.reconnect(manual: false) } // M6: uyg'onish bekor qilingan qurilmani tiriltirmaydi; M3: 4xx hold kutishni uzmaydi
        })
        let last = PathState()
        monitor.pathUpdateHandler = { path in
            let ok = path.status == .satisfied
            if last.swap(ok) == false && ok { Task { await e.nudge() } }
        }
        monitor.start(queue: queue)
    }

    public func stop() {
        monitor.cancel()
        let nc = NSWorkspace.shared.notificationCenter
        for o in observers { nc.removeObserver(o) }
        observers.removeAll()
    }
}

/// oldingi yo'l holati (NWPathMonitor navbatida o'qiladi/yoziladi; qulf bilan)
final class PathState: @unchecked Sendable {
    let lock = NSLock()
    var value: Bool?
    /// yangi qiymatni yozadi, eskisini qaytaradi
    func swap(_ v: Bool) -> Bool? { lock.withLock { let o = value; value = v; return o } }
}
#endif
