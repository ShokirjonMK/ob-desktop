// Paritet 1.0.4-1.0.15 (Windows -> macOS): P-01 chaqiruvchi tekshiruvi, P-02 proksi autentifikatsiyasi, P-05 masofaviy sessiya,
// P-09 versiya qatori, P-10 til, P-14 bitta nusxa/eskirgan nusxa, P-17 ro'yxat rad etilgach kutish, P-19 WS 5xx.
// Mac'ga xos qism (libproc, Security, NSMenu) bu yerda emas: u fake verifier orqali; haqiqiy Mac'da tekshirish -> hisobot.
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

final class ParityUnitTests: XCTestCase {
    // MARK: P-17

    func testRegistrationRefusalFloor() {
        XCTAssertEqual(RegistrationRefusal.minMs, 300_000)
        XCTAssertEqual(RegistrationRefusal.delayMs(1_000, status: 409), 300_000)
        XCTAssertEqual(RegistrationRefusal.delayMs(1_000, status: 400), 300_000)
        XCTAssertEqual(RegistrationRefusal.delayMs(1_000, status: 499), 300_000)
        XCTAssertEqual(RegistrationRefusal.delayMs(900_000, status: 429), 900_000, "uzoqroq backoff/retry_after saqlanadi")
        XCTAssertEqual(RegistrationRefusal.delayMs(1_000, status: 500), 1_000, "5xx: oddiy backoff")
        XCTAssertEqual(RegistrationRefusal.delayMs(1_000, status: 503), 1_000)
        XCTAssertEqual(RegistrationRefusal.delayMs(1_000, status: 399), 1_000)
        XCTAssertEqual(RegistrationRefusal.delayMs(1_000, status: 0), 1_000)
        XCTAssertEqual(RegistrationRefusal.delayMs(1_000, status: 409, floorMs: 50), 1_000)
    }

    // MARK: P-09

    func testVersionTextAllForms() {
        XCTAssertEqual(VersionText.line(lang: "uz", current: "1.0.6", latest: "1.0.6", updateRequired: false), "Versiya: 1.0.6 - oxirgi versiya")
        XCTAssertEqual(VersionText.line(lang: "uz", current: "1.0.6", latest: "1.0.7", updateRequired: false), "Versiya: 1.0.6 - yangi versiya bor: 1.0.7")
        XCTAssertEqual(VersionText.line(lang: "uz", current: "1.0.6", latest: "1.0.7", updateRequired: true), "Versiya: 1.0.6 - yangilash majburiy (1.0.7)")
        XCTAssertEqual(VersionText.line(lang: "uz", current: "1.0.6", latest: nil, updateRequired: false), "Versiya: 1.0.6")
        XCTAssertEqual(VersionText.line(lang: "uz", current: "1.0.6", latest: nil, updateRequired: true), "Versiya: 1.0.6 - yangilash majburiy")
        XCTAssertEqual(VersionText.line(lang: "en", current: "1.0.6", latest: "1.0.7", updateRequired: false), "Version: 1.0.6 - new version available: 1.0.7")
        XCTAssertEqual(VersionText.line(lang: "ru", current: "1.0.6", latest: "1.0.6", updateRequired: false), "Версия: 1.0.6 - последняя версия")
        XCTAssertEqual(VersionText.line(lang: "oz", current: "1.0.6", latest: "1.0.6", updateRequired: false), "Версия: 1.0.6 - охирги версия")
        XCTAssertEqual(VersionText.line(lang: "kp", current: "1.0.6", latest: "1.0.9", updateRequired: false), "Versiya: 1.0.6 - jan'a versiya bar: 1.0.9")
        // joriy versiya yangiroq (server ortda) = "oxirgi"; begona/uzun latest e'tiborsiz
        XCTAssertEqual(VersionText.line(lang: "uz", current: "1.0.9", latest: "1.0.7", updateRequired: false), "Versiya: 1.0.9 - oxirgi versiya")
        XCTAssertEqual(VersionText.line(lang: "uz", current: "1.0.6", latest: "<b>1.0.7</b>", updateRequired: false), "Versiya: 1.0.6")
        XCTAssertEqual(VersionText.line(lang: "uz", current: "1.0.6", latest: "1.0.7\n", updateRequired: false), "Versiya: 1.0.6")
        XCTAssertNil(VersionText.sanitizeLatest(String(repeating: "1", count: 30)))
        XCTAssertEqual(VersionText.sanitizeLatest("1.2.3"), "1.2.3")
        XCTAssertEqual(VersionText.line(lang: "uz", current: "", latest: nil, updateRequired: false), "Versiya: ?")
    }

    func testUpdatePageOnlyOfficialHost() {
        let held = "https://openbudget.example/prefix", boot = "https://boot.example"
        XCTAssertEqual(UpdatePage.resolve(downloadPage: "https://openbudget.example/yuklash", heldBase: held, bootstrapBase: boot), "https://openbudget.example/yuklash")
        XCTAssertEqual(UpdatePage.resolve(downloadPage: "https://boot.example/d", heldBase: held, bootstrapBase: boot), "https://boot.example/d")
        // begona host / foydalanuvchi ma'lumoti / sxema = base_url (sayt) ga qaytadi
        XCTAssertEqual(UpdatePage.resolve(downloadPage: "https://evil.example/x", heldBase: held, bootstrapBase: boot), held)
        XCTAssertEqual(UpdatePage.resolve(downloadPage: "https://u:p@openbudget.example/x", heldBase: held, bootstrapBase: boot), held)
        XCTAssertEqual(UpdatePage.resolve(downloadPage: "file:///etc/passwd", heldBase: held, bootstrapBase: boot), held)
        XCTAssertEqual(UpdatePage.resolve(downloadPage: nil, heldBase: held, bootstrapBase: boot), held)
        XCTAssertNil(UpdatePage.resolve(downloadPage: nil, heldBase: "javascript:alert(1)", bootstrapBase: boot))
    }

    // MARK: P-10

    func testLanguageChoiceAndAbout() {
        XCTAssertEqual(StatusText.languages, ["uz", "oz", "ru", "en", "kp"])
        XCTAssertEqual(Set(LanguageChoice.names.keys), Set(StatusText.languages))
        XCTAssertEqual(LanguageChoice.names["uz"], "O\u{2018}zbekcha")
        XCTAssertEqual(LanguageChoice.names["kp"], "Qaraqalpaqsha")
        // saqlangan tanlov OS tilidan ustun; yaroqsiz saqlangan qiymat e'tiborsiz
        XCTAssertEqual(LanguageChoice.resolve(saved: "ru", preferred: ["en-US"]), "ru")
        XCTAssertEqual(LanguageChoice.resolve(saved: nil, preferred: ["en-US"]), "en")
        XCTAssertEqual(LanguageChoice.resolve(saved: "xx", preferred: ["uz-Cyrl-UZ"]), "oz")
        XCTAssertEqual(LanguageChoice.resolve(saved: nil, preferred: []), "uz")
        XCTAssertEqual(LanguageChoice.resolve(saved: "", preferred: ["kaa"]), "kp")
        XCTAssertEqual(LanguageChoice.sanitize("kp"), "kp")
        XCTAssertNil(LanguageChoice.sanitize("de"))
        XCTAssertNil(LanguageChoice.sanitize(nil))
        // har tilda menyu kalitlari bor va tarjima qilingan (kalitning o'zi emas)
        for lang in StatusText.languages {
            for k in ["app_title", "ver_label", "ver_latest", "ver_new", "ver_required", "language", "about", "about_desc", "about_site"] {
                XCTAssertNotEqual(StatusText.text(k, lang: lang), k, "\(lang) \(k)")
            }
        }
        XCTAssertEqual(StatusText.text("language", lang: "ru"), "Язык")
        let a = AboutText.lines(lang: "en", version: "1.0.15", siteHost: "openbudget.uz")
        XCTAssertEqual(a.count, 3)
        XCTAssertEqual(a[0], "Open Budget Ovoz 1.0.15")
        XCTAssertEqual(a[2], "Site: openbudget.uz")
        XCTAssertEqual(AboutText.lines(lang: "uz", version: "", siteHost: nil).count, 2)
    }

    // MARK: P-19 / P-02 sabab kodlari

    func testReasonCodesParity() {
        XCTAssertEqual(ReasonCode.dk(.offline, lastError: "ws_unavailable"), "DK-SRV-2")
        XCTAssertEqual(ReasonCode.dk(.registering, lastError: "ws_unavailable"), "DK-SRV-2")
        XCTAssertEqual(ReasonCode.dk(.offline, lastError: "ws_blocked"), "DK-NET-5", "bloklangan alohida")
        XCTAssertEqual(ReasonCode.dk(.offline, lastError: "proxy_auth"), "DK-NET-3")
        XCTAssertEqual(ReasonCode.dk(.registering, lastError: "proxy_refused"), "DK-NET-3")
        XCTAssertEqual(ReasonCode.dk(.offline, lastError: "device_account_limit"), "DK-LIM-1")
        for c in ["ws_unavailable", "proxy_auth", "ws_blocked"] { XCTAssertTrue(LocalRules.isReasonCode(ReasonCode.dk(.offline, lastError: c))) }
    }

    func testAuthChallengePolicyNeverSendsCredentials() {
        XCTAssertEqual(AuthChallengePolicy.decide(method: "NSURLAuthenticationMethodServerTrust", isProxy: false), .evaluateServerTrust)
        for m in ["NSURLAuthenticationMethodHTTPBasic", "NSURLAuthenticationMethodNTLM", "NSURLAuthenticationMethodNegotiate",
                  "NSURLAuthenticationMethodHTTPDigest", "NSURLAuthenticationMethodDefault", "NSURLAuthenticationMethodClientCertificate"] {
            XCTAssertEqual(AuthChallengePolicy.decide(method: m, isProxy: true), .cancel("proxy_auth"), m)
            XCTAssertEqual(AuthChallengePolicy.decide(method: m, isProxy: false), .cancel("auth_refused"), m)
        }
        // proksi himoya maydoni (isProxy) uchun har qanday usul = bekor (CONNECT tunneldagi server TLS ishonchi proksi maydoni emas)
        XCTAssertEqual(AuthChallengePolicy.decide(method: "NSURLAuthenticationMethodServerTrust", isProxy: true), .cancel("proxy_auth"))
        XCTAssertEqual(AuthChallengePolicy.transportCode(forHTTPStatus: 407), "proxy_auth")
        XCTAssertNil(AuthChallengePolicy.transportCode(forHTTPStatus: 401))
        XCTAssertNil(AuthChallengePolicy.transportCode(forHTTPStatus: 502))
    }

    // MARK: P-05

    func testRemoteSessions() {
        let ssh = """
        Active Internet connections (including servers)
        Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
        tcp4       0      0  10.0.0.5.22            10.0.0.9.51322         ESTABLISHED
        tcp4       0      0  *.22                   *.*                    LISTEN
        """
        let vnc = "tcp4  0  0  10.0.0.5.5900  10.0.0.9.60001  ESTABLISHED\ntcp6  0  0  fe80::1.5900  fe80::2.5000  ESTABLISHED"
        let listenOnly = "tcp4  0  0  *.5900  *.*  LISTEN\ntcp4  0  0  *.22  *.*  LISTEN"
        let outbound = "tcp4  0  0  10.0.0.5.51322  10.0.0.9.22  ESTABLISHED\ntcp4  0  0  10.0.0.5.443  1.2.3.4.5900  ESTABLISHED"
        XCTAssertTrue(RemoteSessions.establishedOnPorts(ssh))
        XCTAssertTrue(RemoteSessions.establishedOnPorts(vnc))
        XCTAssertFalse(RemoteSessions.establishedOnPorts(listenOnly), "LISTEN remote emas")
        XCTAssertFalse(RemoteSessions.establishedOnPorts(outbound), "chiquvchi ulanish (biz mijoz) remote emas")
        XCTAssertFalse(RemoteSessions.establishedOnPorts(""))
        XCTAssertTrue(RemoteSessions.establishedOnPorts("tcp4 0 0 10.0.0.5.3283 10.0.0.9.5000 ESTABLISHED"))

        let me = "ali"
        let console = UtmpxEntry(userProcess: true, user: me, line: "console", host: "")
        let term = UtmpxEntry(userProcess: true, user: me, line: "ttys000", host: "")
        let sshLogin = UtmpxEntry(userProcess: true, user: me, line: "ttys001", host: "10.0.0.9")
        let otherUser = UtmpxEntry(userProcess: true, user: "bob", line: "ttys002", host: "10.0.0.9")
        let dead = UtmpxEntry(userProcess: false, user: me, line: "ttys003", host: "10.0.0.9")
        XCTAssertFalse(RemoteSessions.hasRemoteLogin([console, term], user: me))
        XCTAssertTrue(RemoteSessions.hasRemoteLogin([console, sshLogin], user: me))
        XCTAssertFalse(RemoteSessions.hasRemoteLogin([otherUser, dead], user: me))

        XCTAssertFalse(RemoteSessions.anyRemote(sshEnv: false, utmpx: [console, term], user: me, netstat: listenOnly))
        XCTAssertTrue(RemoteSessions.anyRemote(sshEnv: true, utmpx: [], user: me, netstat: nil))
        XCTAssertTrue(RemoteSessions.anyRemote(sshEnv: false, utmpx: [sshLogin], user: me, netstat: nil))
        XCTAssertTrue(RemoteSessions.anyRemote(sshEnv: false, utmpx: [], user: me, netstat: vnc))
        XCTAssertFalse(RemoteSessions.anyRemote(sshEnv: false, utmpx: [], user: me, netstat: nil), "signal olinmasa remote emas (qaror server siyosatida)")
    }

    // MARK: P-14

    func testInstancePolicyNewestWins() {
        typealias I = InstancePolicy.Inst
        // yagona nusxa
        XCTAssertEqual(InstancePolicy.decide(me: I(pid: 10, startMs: 100), others: []).exitSelf, false)
        // yangi nusxa (men) eskisini to'xtatadi
        let d1 = InstancePolicy.decide(me: I(pid: 20, startMs: 200), others: [I(pid: 10, startMs: 100), I(pid: 11, startMs: 150)])
        XCTAssertFalse(d1.exitSelf); XCTAssertEqual(Set(d1.terminate), [10, 11])
        // mendan keyin ishga tushgan bor: men chiqaman, hech kimni o'ldirmayman
        let d2 = InstancePolicy.decide(me: I(pid: 10, startMs: 100), others: [I(pid: 20, startMs: 200)])
        XCTAssertTrue(d2.exitSelf); XCTAssertTrue(d2.terminate.isEmpty)
        // teng vaqt: PID kattasi qoladi, aniq bitta g'olib
        let a = I(pid: 10, startMs: 100), b = I(pid: 11, startMs: 100)
        XCTAssertTrue(InstancePolicy.decide(me: a, others: [b]).exitSelf)
        XCTAssertFalse(InstancePolicy.decide(me: b, others: [a]).exitSelf)
        XCTAssertEqual(InstancePolicy.decide(me: b, others: [a]).terminate, [10])
    }

    func testStalePolicy() {
        XCTAssertTrue(StalePolicy.isStale(running: "1.0.1", onDisk: "1.0.2"))
        XCTAssertTrue(StalePolicy.isStale(running: "1.0.2", onDisk: "1.0.1"), "farq = eskirgan (qayta o'rnatish ham)")
        XCTAssertFalse(StalePolicy.isStale(running: "1.0.2", onDisk: "1.0.2"))
        XCTAssertFalse(StalePolicy.isStale(running: "1.0.2", onDisk: nil), "disk o'qilmasa chiqilmaydi")
        XCTAssertFalse(StalePolicy.isStale(running: "1.0.2", onDisk: "garbage"))
        XCTAssertFalse(StalePolicy.isStale(running: "dev", onDisk: "1.0.2"))
    }
}

// MARK: P-01

final class FakeVerifier: LocalCallerVerifier, @unchecked Sendable {
    var result: LocalCaller?
    var asked: [(Int, Int)] = []
    init(_ r: LocalCaller?) { result = r }
    func identify(clientPort: Int, serverPort: Int) -> LocalCaller? { asked.append((clientPort, serverPort)); return result }
}

final class CallerPolicyTests: XCTestCase {
    let me: UInt32 = 501

    func caller(team: String? = nil, id: String? = nil, valid: Bool = true, platform: Bool = false, uid: UInt32 = 501, pid: Int32 = 4321,
                path: String? = "/Applications/X.app/Contents/MacOS/X") -> LocalCaller {
        LocalCaller(pid: pid, uid: uid, path: path, code: CodeIdentity(valid: valid, applePlatform: platform, teamID: team, identifier: id))
    }

    func testRemoteDebuggingBrowserRejected() {
        func c(_ a: [String]?) -> LocalCaller { LocalCaller(pid: 4321, uid: 501, path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                                                           code: CodeIdentity(valid: true, teamID: "EQHXZ8M8AV", identifier: "com.google.Chrome"), args: a) }
        XCTAssertEqual(CallerPolicy.decide(c(["chrome", "--remote-debugging-port=9222"]), ownUID: me).reason, "caller_browser_debug")
        XCTAssertEqual(CallerPolicy.decide(c(["chrome", "--Remote-Debugging-Pipe"]), ownUID: me).reason, "caller_browser_debug")
        XCTAssertEqual(CallerPolicy.decide(c(["chrome", "--remote-debugging-port", "0"]), ownUID: me).reason, "caller_browser_debug")
        XCTAssertEqual(CallerPolicy.decide(c(["firefox", "-remote-debugging-port=1"]), ownUID: me).reason, "caller_browser_debug")
        XCTAssertEqual(CallerPolicy.decide(c(["chrome", "--enable-automation"]), ownUID: me).reason, "caller_browser_debug")
        XCTAssertEqual(CallerPolicy.decide(c(["firefox", "--marionette"]), ownUID: me).reason, "caller_browser_debug")
        XCTAssertTrue(CallerPolicy.decide(c(["chrome", "--profile-directory=Default", "https://openbudget.uz"]), ownUID: me).ok)
        XCTAssertTrue(CallerPolicy.decide(c(["chrome", "--remote-debugging-portal"]), ownUID: me).ok, "prefiks emas, to'liq nom")
        XCTAssertTrue(CallerPolicy.decide(c(nil), ownUID: me).ok, "args nil faqat testda; platforma o'qiy olmasa caller nil qaytaradi")
    }

    func testParseProcArgs() {
        func buf(_ argc: Int32, _ path: String, _ args: [String]) -> [UInt8] {
            var b = withUnsafeBytes(of: argc.littleEndian) { Array($0) }
            b += Array(path.utf8) + [0, 0, 0]
            for a in args { b += Array(a.utf8) + [0] }
            b += Array("ENV=1".utf8) + [0]
            return b
        }
        XCTAssertEqual(CallerPolicy.parseProcArgs(buf(2, "/x/chrome", ["chrome", "--remote-debugging-port=1"])), ["chrome", "--remote-debugging-port=1"])
        XCTAssertEqual(CallerPolicy.parseProcArgs(buf(0, "/x", [])), [])
        XCTAssertNil(CallerPolicy.parseProcArgs(buf(5, "/x", ["a"])), "argc kesilgan buferdan katta")
        XCTAssertNil(CallerPolicy.parseProcArgs([1, 0]))
        XCTAssertNil(CallerPolicy.parseProcArgs([255, 255, 255, 127, 0]))
    }

    func testKnownBrowsersAllowed() {
        // asosiy jarayon va yordamchi (network service) identifikatorlari
        let ok: [(String, String)] = [
            ("EQHXZ8M8AV", "com.google.Chrome"), ("EQHXZ8M8AV", "com.google.Chrome.helper"), ("EQHXZ8M8AV", "com.google.Chrome.canary"),
            ("43AQ936H96", "org.mozilla.firefox"), ("UBF8T346G9", "com.microsoft.edgemac"), ("UBF8T346G9", "com.microsoft.edgemac.helper"),
            ("KL8N8XSYF4", "com.brave.Browser"), ("KL8N8XSYF4", "com.brave.Browser.helper"), ("A2P9LX4JPN", "com.operasoftware.Opera"),
            ("4XF3XNRN6Y", "com.vivaldi.Vivaldi.helper"), ("S6N382Y83G", "company.thebrowser.Browser"),
            ("477EAT77S3", "ru.yandex.desktop.yandex-browser"), ("477EAT77S3", "ru.yandex.desktop.yandex-browser.helper"),
            ("477EAT77S3", "ru.yandex.desktop.yandex-browser.helper.renderer"),
        ]
        for (t, i) in ok { XCTAssertEqual(CallerPolicy.decide(caller(team: t, id: i), ownUID: me), .allow, "\(t) \(i)") }
    }

    func testCallerRejectDiagnostics() {
        let b = LinkBox()
        XCTAssertNil(b.lastCallerReject())
        b.noteCallerReject("not_caller", nowMs: 1)
        b.noteCallerReject("caller_/tmp/x", nowMs: 1)
        XCTAssertNil(b.lastCallerReject(), "faqat xavfsiz caller_* kodi")
        b.noteCallerReject("caller_signer", nowMs: 5)
        b.noteCallerReject("caller_identifier", nowMs: 9)
        let r = b.lastCallerReject()
        XCTAssertEqual(r?.code, "caller_identifier"); XCTAssertEqual(r?.atMs, 9); XCTAssertEqual(r?.count, 2)
    }

    func testSafariApplePlatform() {
        XCTAssertTrue(CallerPolicy.decide(caller(id: "com.apple.Safari", platform: true), ownUID: me).ok)
        // audit2 M7: WebKit.Networking har qanday ilovaning WKWebView'iga xizmat qiladi = brauzer emas
        XCTAssertEqual(CallerPolicy.decide(caller(id: "com.apple.WebKit.Networking", platform: true), ownUID: me).reason, "caller_not_browser")
        // boshqa Apple binary (Terminal, curl) = brauzer emas
        XCTAssertEqual(CallerPolicy.decide(caller(id: "com.apple.Terminal", platform: true), ownUID: me).reason, "caller_not_browser")
        XCTAssertEqual(CallerPolicy.decide(caller(id: "com.apple.curl", platform: true), ownUID: me).reason, "caller_not_browser")
        // identifikatorni qo'lga yozgan, lekin Apple platforma emas = rad (anchor apple emas)
        XCTAssertFalse(CallerPolicy.decide(caller(team: nil, id: "com.apple.Safari", platform: false), ownUID: me).ok)
    }

    func testRejections() {
        func r(_ c: LocalCaller?) -> String { CallerPolicy.decide(c, ownUID: me).reason }
        XCTAssertEqual(r(nil), "caller_unknown")
        XCTAssertEqual(r(caller(team: "EQHXZ8M8AV", id: "com.google.Chrome", pid: 1)), "caller_system")
        XCTAssertEqual(r(caller(team: "EQHXZ8M8AV", id: "com.google.Chrome", uid: 0)), "caller_uid")
        XCTAssertEqual(r(caller(team: "EQHXZ8M8AV", id: "com.google.Chrome", uid: 502)), "caller_uid")
        XCTAssertEqual(r(caller(team: "EQHXZ8M8AV", id: "com.google.Chrome", path: nil)), "caller_image")
        XCTAssertEqual(r(caller(team: "EQHXZ8M8AV", id: "com.google.Chrome", path: "")), "caller_image")
        XCTAssertEqual(r(LocalCaller(pid: 99, uid: 501, path: "/tmp/x", code: nil)), "caller_unsigned")
        XCTAssertEqual(r(caller(team: "EQHXZ8M8AV", id: "com.google.Chrome", valid: false)), "caller_unsigned", "imzo buzilgan")
        XCTAssertEqual(r(caller(team: nil, id: "com.google.Chrome")), "caller_signer", "ad-hoc imzo: Team ID yo'q")
        XCTAssertEqual(r(caller(team: "ZZZZZZZZZZ", id: "com.google.Chrome")), "caller_signer", "begona Team ID, brauzer nomini taqlid")
        XCTAssertEqual(r(caller(team: "EQHXZ8M8AV", id: "com.google.GoogleDrive")), "caller_identifier", "bir xil Team ID dagi boshqa ilova")
        XCTAssertEqual(r(caller(team: "EQHXZ8M8AV", id: "com.google.Chromekit")), "caller_identifier", "prefiks chegarasi nuqta bilan")
        XCTAssertEqual(r(caller(team: "477EAT77S3", id: "ru.yandex.disk")), "caller_identifier", "Yandex'ning boshqa ilovasi")
        XCTAssertEqual(r(caller(team: "ZZZZZZZZZZ", id: "ru.yandex.desktop.yandex-browser")), "caller_signer", "Yandex nomini taqlid")
        XCTAssertEqual(r(caller(team: "EQHXZ8M8AV", id: nil)), "caller_identifier")
        XCTAssertEqual(r(caller(team: "43AQ936H96", id: "com.google.Chrome")), "caller_identifier", "Team ID boshqa brauzerniki")
    }

    func testTableSanity() {
        let teams = CallerPolicy.browsers.map(\.teamID)
        XCTAssertEqual(Set(teams).count, teams.count)
        for t in teams { XCTAssertNotNil(t.range(of: "^[A-Z0-9]{10}$", options: .regularExpression), t) }
        XCTAssertFalse(teams.contains("EQHS4NQ6XL"), "tasdiqlanmagan Chrome ID (buyruqdagi) kodga kiritilmagan: hisobotga qarang")
    }

    func testSessionRejectsBeforeHandshake() throws {
        let origin = "https://openbudget.uz"
        let hs = Data(("GET /ob-local/v1 HTTP/1.1\r\nHost: 127.0.0.1:50123\r\nOrigin: \(origin)\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                       "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: ob-local.v1\r\n\r\n").utf8)
        var cfg = LocalPortConfig(port: 50123, origins: [origin], appVersion: "1.0.0")
        // ruxsat etilgan chaqiruvchi: 101
        var s = LocalPortSession(config: cfg, now: 0)
        let ok = s.feed(hs, now: 0)
        XCTAssertTrue(String(decoding: ok.send.first ?? Data(), as: UTF8.self).hasPrefix("HTTP/1.1 101"))
        // har bir rad sababi: 403, imzo (101) yo'q, ulanish yopiladi, sabab jurnal uchun saqlanadi
        for why in ["caller_unknown", "caller_unsigned", "caller_signer", "caller_not_browser", "caller_uid"] {
            cfg.callerRejection = why
            s = LocalPortSession(config: cfg, now: 0)
            let o = s.feed(hs, now: 0)
            let head = String(decoding: o.send.first ?? Data(), as: UTF8.self)
            XCTAssertTrue(head.hasPrefix("HTTP/1.1 403"), why)
            XCTAssertTrue(o.close && s.isClosed)
            XCTAssertEqual(s.reason, why)
            XCTAssertFalse(head.contains("101"))
            XCTAssertNil(o.linkChallenge)
        }
        // preflight (OPTIONS) ham begona chaqiruvchiga javob bermaydi
        let pre = Data(("OPTIONS /ob-local/v1 HTTP/1.1\r\nHost: 127.0.0.1:50123\r\nOrigin: \(origin)\r\n\r\n").utf8)
        cfg.callerRejection = "caller_unsigned"
        s = LocalPortSession(config: cfg, now: 0)
        XCTAssertTrue(String(decoding: s.feed(pre, now: 0).send.first ?? Data(), as: UTF8.self).hasPrefix("HTTP/1.1 403"))
    }

    func testFakeVerifierFlow() {
        // transport: verifier.identify(client, server) -> decide -> callerRejection (LocalListener bilan bir xil zanjir)
        func rejection(_ v: FakeVerifier) -> String? {
            let d = CallerPolicy.decide(v.identify(clientPort: 55555, serverPort: 50123), ownUID: me)
            return d.ok ? nil : d.reason
        }
        XCTAssertNil(rejection(FakeVerifier(caller(team: "EQHXZ8M8AV", id: "com.google.Chrome.helper"))))
        XCTAssertEqual(rejection(FakeVerifier(nil)), "caller_unknown", "aniqlanmasa fail-closed")
        let v = FakeVerifier(caller(team: "EQHXZ8M8AV", id: "com.google.Chrome"))
        _ = rejection(v)
        XCTAssertEqual(v.asked.first?.0, 55555); XCTAssertEqual(v.asked.first?.1, 50123)
    }
}

// MARK: P-17 va P-19 E2E (mock gateway)

final class FiveXXConnection: WSConnection, @unchecked Sendable {
    let status: Int?
    init(status: Int?) { self.status = status }
    func send(_ text: String) async throws {}
    func receive() async -> WSEvent { .closed(1006) }
    func close(_ code: Int) async {}
    var upgradeFailureStatus: Int? { status }
}

struct FiveXXConnector: WSConnector {
    let status: Int?
    func connect(base: BaseTarget, headers: [String: String]) async throws -> WSConnection { FiveXXConnection(status: status) }
}

final class ParityE2ETests: XCTestCase {
    func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    func cfg(_ gw: MockGateway, refusalMs: Int64? = nil) -> EngineConfig {
        var c = EngineConfig(app: AppInfo(version: "1.0.0", build: "e2e"), bootstrap: gw.base, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                             srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                             extendedTamperFlags: false)
        if let r = refusalMs { c.registrationRefusalMinMs = r }
        return c
    }

    func testDefaultRefusalFloorIsFiveMinutes() throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        XCTAssertEqual(cfg(gw).registrationRefusalMinMs, 300_000)
    }

    /// P-17: server 4xx rad etgach keyingi register/begin kamida `registrationRefusalMinMs` dan keyin; tarmoq signali (nudge) kutishni uzmaydi.
    func testRegistrationRefusalWaitsFloorAndNudgeDoesNotBypass() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.registerRefusals = 1
        gw.registerRefuseStatus = 409
        let floor: Int64 = 1800
        // backoff (to'liq jitter, attempt>=1 da 2-4 s gacha) poldan oshsa pol "qo'llanmaydi" va stat yozilmaydi: testni deterministik qilish uchun backoff < pol
        var c = cfg(gw, refusalMs: floor)
        c.backoffCapMs = 1000
        let engine = Engine(config: c, http: PosixHTTP(), ws: PosixWSConnector(), attester: FakeAttester(), probe: FakeProbe(),
                            store: MemoryStore(), signer: SoftwareSigner())
        await engine.start()
        await waitUntil(10, "first refused begin") { gw.registerBeginCalls >= 1 }
        // tarmoq qaytdi / "Qayta ulash" signali: kutish baribir tugamaydi
        try await Task.sleep(nanoseconds: 300_000_000)
        await engine.nudge()
        await engine.reconnect()
        await waitUntil(20, "second begin") { gw.registerBeginCalls >= 2 }
        let t = gw.registerBeginTimes
        XCTAssertGreaterThanOrEqual(t[1] - t[0], floor - 50, "ikkinchi urinish kamida \(floor) ms dan keyin: \(t)")
        await waitUntil(10, "refusal floor stat") { await engine.stats["registration_refusal_floor"] == 1 }
        let applied = await engine.stats["registration_refusal_floor"]
        XCTAssertEqual(applied, 1)
        await waitUntil(15, "online after refusal") { await engine.state == .online }
        await engine.shutdown()
    }

    /// P-17 qarshi tekshiruv: 5xx (503 registration_paused emas, oddiy 5xx) uchun pol qo'llanmaydi — sof funksiya testi yuqorida; bu yerda
    /// pol 0 bo'lganda oddiy backoff ishlashi (urinishlar tez).
    func testNoFloorWhenDisabled() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.registerRefusals = 1
        let engine = Engine(config: cfg(gw, refusalMs: 0), http: PosixHTTP(), ws: PosixWSConnector(), attester: FakeAttester(), probe: FakeProbe(),
                            store: MemoryStore(), signer: SoftwareSigner())
        await engine.start()
        await waitUntil(10, "online") { await engine.state == .online }
        let applied = await engine.stats["registration_refusal_floor"]
        XCTAssertNil(applied)
        await engine.shutdown()
    }

    /// P-19 (Posix: connect() ichida 5xx): server qayta yig'ilmoqda = `ws_unavailable` (DK-SRV-2), "bloklangan" (DK-NET-5) emas, base almashtirish hisobiga qo'shilmaydi.
    func testWsUpgrade5xxIsServerBusyNotBlocked() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.wsUpgradeStatus = 502
        let engine = Engine(config: cfg(gw), http: PosixHTTP(), ws: PosixWSConnector(), attester: FakeAttester(), probe: FakeProbe(), store: MemoryStore(),
                            signer: SoftwareSigner())
        await engine.start()
        await waitUntil(15, "ws_unavailable") { await engine.lastError == "ws_unavailable" }
        let dk = engine.linkBox.currentStatus.dk
        XCTAssertEqual(dk, "DK-SRV-2")
        let failures = await engine.failures
        XCTAssertEqual(failures, 0, "server javob bergan: transport xatosi hisobiga kirmaydi")
        // server tuzaldi: ilova o'zi qayta ulanadi
        gw.wsUpgradeStatus = nil
        await waitUntil(30, "online after recovery") { await engine.state == .online }
        XCTAssertGreaterThanOrEqual(gw.wsUpgradeRefused, 1)
        await engine.shutdown()
    }

    /// P-19 (Mac yo'li: URLSession upgrade xatosi 1006 + `upgradeFailureStatus`): 5xx -> ws_unavailable; status yo'q (firewall) -> ws_blocked; 407 -> proxy_auth.
    func testWsFailureClassificationViaConnection() async throws {
        for (status, want, dk) in [(502, "ws_unavailable", "DK-SRV-2"), (503, "ws_unavailable", "DK-SRV-2"), (nil, "ws_blocked", "DK-NET-5"),
                                   (407, "proxy_auth", "DK-NET-3")] as [(Int?, String, String)] {
            let gw = try MockGateway()
            defer { gw.stop() }
            let engine = Engine(config: cfg(gw), http: PosixHTTP(), ws: FiveXXConnector(status: status), attester: FakeAttester(), probe: FakeProbe(),
                                store: MemoryStore(), signer: SoftwareSigner())
            await engine.start()
            await waitUntil(15, "\(want)") { await engine.lastError == want }
            XCTAssertEqual(engine.linkBox.currentStatus.dk, dk, want)
            let failures = await engine.failures
            if want == "ws_unavailable" { XCTAssertEqual(failures, 0, want) } else { XCTAssertGreaterThanOrEqual(failures, 1, want) }
            await engine.shutdown()
        }
    }

    /// P-09: imzolangan release_doc.latest menyu uchun LinkBox'ga tushadi (faqat x.y.z).
    func testLatestVersionPublishedToLinkBox() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let engine = Engine(config: cfg(gw), http: PosixHTTP(), ws: PosixWSConnector(), attester: FakeAttester(), probe: FakeProbe(), store: MemoryStore(),
                            signer: SoftwareSigner())
        XCTAssertNil(engine.linkBox.latest)
        await engine.start()
        await waitUntil(15, "online") { await engine.state == .online }
        XCTAssertEqual(engine.linkBox.latest, "1.0.0")
        XCTAssertEqual(engine.linkBox.updatePage, gw.base.url, "download_page yo'q: base_url (sayt)")
        await engine.shutdown()
    }
}
