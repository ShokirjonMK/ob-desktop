// App Nap boshqaruvi (1.1.0): faol ulanish (online/offer) paytida beginActivity — heartbeat taymerlari kechikmasin; oflayn/terminal holatda
// activity tugatiladi (tizim ilovani uxlatadi: idle CPU/batareya). Tizim uyqusiga to'sqinlik QILINMAYDI (.idleSystemSleepDisabled yo'q).
// Qaror mantig'i ObCore.PowerPolicy (Linux'da testlangan).
// Manba: https://developer.apple.com/documentation/foundation/processinfo/beginactivity(options:reason:)
#if os(macOS)
import Foundation
import ObCore

public final class PowerActivity: @unchecked Sendable {
    let lock = NSLock()
    var token: NSObjectProtocol?

    public init() {}

    public func update(_ s: AppState) {
        lock.lock(); defer { lock.unlock() }
        if PowerPolicy.wantsActivity(s) {
            if token == nil {
                // userInitiated dan idleSystemSleepDisabled olib tashlangan: faqat App Nap/timer coalescing o'chadi
                token = ProcessInfo.processInfo.beginActivity(options: [.userInitiatedAllowingIdleSystemSleep], reason: "Open Budget presence heartbeat")
            }
        } else if let t = token {
            ProcessInfo.processInfo.endActivity(t)
            token = nil
        }
    }
}
#endif
