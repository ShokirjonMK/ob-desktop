// Mahalliy port (Chrome/Firefox/Edge uchun; spec LOCAL-PORT §2-5): faqat 127.0.0.1, OS bergan TASODIFIY port (bind :0),
// Network.framework NWListener. Protokol mantig'i ObCore.LocalPortSession'da (Linux'da testlangan); bu fayl faqat baytlarni tashiydi.
// Safari bu kanalni ishlatmaydi (https sahifadan ws://127.0.0.1 bloklanadi) — u obvote://link (url_scheme) orqali.
// Manbalar: https://developer.apple.com/documentation/network/nwlistener ;
//           https://developer.apple.com/documentation/network/nwparameters/requiredlocalendpoint
#if os(macOS)
import Foundation
import Network
import ObCore

public final class LocalListener: @unchecked Sendable {
    let engine: Engine
    let appVersion: String
    let queue = DispatchQueue(label: "uz.openbudget.obovoz.local")
    let gate = LocalPortGate(max: 2)
    let verifier: LocalCallerVerifier
    /// libproc/Security chaqiruvlari bloklovchi: tinglovchi navbatini to'smaslik uchun alohida navbat
    let verifyQueue = DispatchQueue(label: "uz.openbudget.obovoz.local.verify", qos: .userInitiated)
    var listener: NWListener?
    public private(set) var port: Int?
    /// audit2 M10: `.failed` (tarmoq stegi qayta ishga tushdi, interfeys o'zgardi) dan keyin tinglovchi o'zi qayta ishga tushadi (backoff 1, 2, 4 ... 60 s).
    /// `stop()` chaqirilgach qayta ishga tushmaydi.
    var stopped = false
    var restartAttempt = 0
    var onReadyHandler: (@Sendable (Int?) -> Void)?
    /// Qayta ishga tushirish kutishi (soniya): sof funksiya (test: ObCore.ListenerBackoff).
    static func restartDelay(attempt: Int) -> Double { ListenerBackoff.delayS(attempt: attempt) }

    public init(engine: Engine, appVersion: String, verifier: LocalCallerVerifier = MacCallerVerifier()) {
        self.engine = engine
        self.appVersion = appVersion
        self.verifier = verifier
    }

    /// `onReady(port)` — port ma'lum bo'lgach (WS `hello.local_port` uchun).
    public func start(onReady: @escaping @Sendable (Int?) -> Void) {
        stopped = false
        onReadyHandler = onReady
        launch()
    }

    func launch() {
        guard !stopped, let onReady = onReadyHandler else { return }
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: NWEndpoint.Host("127.0.0.1"), port: .any)
        params.allowLocalEndpointReuse = false
        params.acceptLocalOnly = true
        guard let l = try? NWListener(using: params) else { onReady(nil); scheduleRestart(); return }
        listener = l
        l.stateUpdateHandler = { [weak self] st in
            guard let self, self.listener === l else { return } // eskirgan tinglovchining kechikkan holati e'tiborsiz
            switch st {
            case .ready:
                let p = l.port.map { Int($0.rawValue) }
                self.port = p
                self.restartAttempt = 0
                onReady(p)
            case .failed:
                self.port = nil
                onReady(nil)
                l.cancel()
                self.listener = nil
                self.scheduleRestart()
            case .cancelled:
                self.port = nil
                onReady(nil)
            default: break
            }
        }
        l.newConnectionHandler = { [weak self] c in self?.accept(c) }
        l.start(queue: queue)
    }

    func scheduleRestart() {
        guard !stopped else { return }
        let delay = Self.restartDelay(attempt: restartAttempt)
        restartAttempt += 1
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in self?.launch() }
    }

    public func stop() { stopped = true; let l = listener; listener = nil; port = nil; l?.cancel() }

    func accept(_ c: NWConnection) {
        // faqat loopback manbadan (acceptLocalOnly) va ko'pi bilan 2 ta ulanish
        guard let port, engine.linkBox.enabled, gate.enter() else { c.cancel(); return }
        // P-01: chaqiruvchi jarayon aniqlanadi (soket jadvali + kod imzosi) HAR ulanishda; aniqlanmasa/rad = 403 (fail-closed).
        // Mijoz porti = ulanishning masofaviy tomoni; manba 127.0.0.1 bo'lmasa (kutilmagan) rad.
        var clientPort: Int?
        if case let .hostPort(host, p) = c.endpoint, "\(host)" == "127.0.0.1" { clientPort = Int(p.rawValue) }
        let verifier = self.verifier
        verifyQueue.async { [weak self] in
            var reason: String? = "caller_unknown"
            if let cp = clientPort {
                let d = CallerPolicy.decide(verifier.identify(clientPort: cp, serverPort: port), ownUID: getuid())
                reason = d.ok ? nil : d.reason
            }
            if let reason { self?.engine.linkBox.noteCallerReject(reason) }
            self?.queue.async { self?.serve(c, port: port, callerRejection: reason) }
        }
    }

    func serve(_ c: NWConnection, port: Int, callerRejection: String?) {
        let box = engine.linkBox
        var lc = LocalPortConfig(port: port, origins: box.currentOrigins, appVersion: appVersion, status: { box.currentStatus })
        lc.callerRejection = callerRejection
        let s = LocalPortSession(config: lc, now: Self.nowMs())
        let gate = self.gate
        var done = false
        func finish() { if !done { done = true; gate.leave(); c.cancel() } }
        func apply(_ o: LocalPortSession.Output) {
            for d in o.send { c.send(content: d, completion: .contentProcessed { _ in }) }
            if o.close {
                c.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in finish() })
                return
            }
            if let ch = o.linkChallenge {
                let engine = self.engine
                Task {
                    let outcome = await engine.localLink(ch)
                    self.queue.async { apply(s.complete(outcome)) }
                }
            }
        }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 0.5, repeating: 0.5)
        timer.setEventHandler { if done { timer.cancel() } else { apply(s.tick(now: Self.nowMs())) } }
        timer.resume()
        func receive() {
            c.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, err in
                if let data, !data.isEmpty { apply(s.feed(data, now: Self.nowMs())) }
                if isComplete || err != nil || s.isClosed { finish(); return }
                receive()
            }
        }
        c.stateUpdateHandler = { st in
            switch st {
            case .failed, .cancelled: finish()
            default: break
            }
        }
        c.start(queue: queue)
        receive()
    }

    static func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
}
#endif
