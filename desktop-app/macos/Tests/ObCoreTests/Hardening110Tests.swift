// macOS 1.1.0 testlari: BootStage/pre-flight, hold_wait, keyingi qadam, upgrade-in-place (holat dekodlash), SecureLog (zanjir/MAC/filtr),
// integrity/anti-debug qarori, quvvat siyosati, diagnostika (konvert sxemasi KUTILMOQDA: faqat stub xulqi) va dvigatel E2E.
import Foundation
import XCTest
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
@testable import ObCore
@testable import ObTestKit

final class BootStageTests: XCTestCase {
    func testStagesProgressAndLines() {
        var p = BootProgress()
        XCTAssertFalse(p.isComplete)
        XCTAssertEqual(p.current, .check)
        p.start(.check, nowMs: 1000)
        p.complete(.check)
        p.start(.register, nowMs: 2000)
        XCTAssertEqual(p.status(.check), .done)
        XCTAssertEqual(p.status(.register), .running)
        XCTAssertEqual(p.status(.connect), .pending)
        let l = p.lines(lang: "uz", tz: TimeZone(secondsFromGMT: 0)!)
        XCTAssertEqual(l.count, 3)
        XCTAssertTrue(l[0].hasPrefix("✓ 1/3") && l[1].hasPrefix("… 2/3") && l[2].hasPrefix("· 3/3"), "\(l)")
        p.complete(.register); p.start(.connect, nowMs: 3000); p.complete(.connect)
        XCTAssertTrue(p.isComplete)
        XCTAssertNil(p.current)
    }

    func testStartMarksEarlierDoneAndResetsLater() {
        var p = BootProgress()
        p.start(.connect, nowMs: 5)
        XCTAssertEqual(p.status(.check), .done)
        XCTAssertEqual(p.status(.register), .done)
        p.start(.register, nowMs: 9) // qayta ro'yxat: ulanish yana kutilmoqda
        XCTAssertEqual(p.status(.connect), .pending)
    }

    func testTimeoutIsPerStageAndOneShot() {
        var p = BootProgress()
        let t = BootTimeouts()
        p.start(.register, nowMs: 0)
        XCTAssertNil(p.expire(nowMs: t.registerMs, timeouts: t))
        XCTAssertEqual(p.expire(nowMs: t.registerMs + 1, timeouts: t), .register)
        XCTAssertEqual(p.status(.register), .timedOut)
        XCTAssertNil(p.expire(nowMs: t.registerMs + 100_000, timeouts: t), "bir marta")
        for l in StatusText.languages {
            XCTAssertTrue(p.lines(lang: l)[1].contains(StatusText.text("boot_timeout", lang: l)))
        }
    }

    func testFailedAndWaitingLines() {
        var p = BootProgress()
        p.fail(.check, dk: "DK-MAC-1")
        XCTAssertTrue(p.lines(lang: "en")[0].hasPrefix("✗ 1/3") && p.lines(lang: "en")[0].hasSuffix("(DK-MAC-1)"))
        var q = BootProgress()
        q.start(.register, nowMs: 0)
        q.wait(.register, untilMs: 1_700_000_600_000)
        let tz = TimeZone(secondsFromGMT: 5 * 3600)!
        XCTAssertEqual(q.lines(lang: "uz", tz: tz)[1], "◷ 2/3 Ro'yxatdan o'tish: " + HoldClock.hhmm(ms: 1_700_000_600_000, tz: tz))
    }

    func testTimeoutsFromSettingsAreClamped() {
        let t = BootTimeouts(settings: ["check": 1, "register": 100_000, "connect": 30])
        XCTAssertEqual(t.checkMs, 5_000)
        XCTAssertEqual(t.registerMs, 900_000)
        XCTAssertEqual(t.connectMs, 30_000)
        XCTAssertEqual(BootTimeouts(settings: nil), BootTimeouts())
    }

    func testTrackerSnapshotAppliesExpiryWithoutMutating() {
        let tr = BootTracker()
        tr.start(.connect, nowMs: 0)
        XCTAssertEqual(tr.snapshot(nowMs: 61_000).status(.connect), .timedOut)
        XCTAssertEqual(tr.snapshot(nowMs: 1_000).status(.connect), .running)
        XCTAssertEqual(tr.expire(nowMs: 61_000), .connect)
    }
}

final class PreflightTests: XCTestCase {
    func post(arm: Bool = true, os: Int = 27, se: Bool = true) -> Posture {
        Posture(appleSilicon: arm, osMajor: os, vm: false, rosetta: false, sipEnabled: true, secureEnclave: se)
    }

    func testReasonsAndCodes() {
        XCTAssertEqual(Preflight.evaluate(post(), attestSupported: true), PreflightResult(ok: true, reason: "", dk: "DK-OK-0"))
        XCTAssertEqual(Preflight.evaluate(post(arm: false), attestSupported: true).reason, "intel")
        XCTAssertEqual(Preflight.evaluate(post(arm: false), attestSupported: true).dk, "DK-MAC-1")
        XCTAssertEqual(Preflight.evaluate(post(os: 14), attestSupported: true).reason, "macos_old")
        XCTAssertEqual(Preflight.evaluate(post(os: 14), attestSupported: true).dk, "DK-OS-1")
        XCTAssertEqual(Preflight.evaluate(post(se: false), attestSupported: true).reason, "secure_enclave")
        XCTAssertEqual(Preflight.evaluate(post(se: false), attestSupported: true).dk, "DK-MAC-1")
        XCTAssertEqual(Preflight.evaluate(post(), attestSupported: false).reason, "app_attest")
        // SIP o'chiq / VM: mahalliy RAD EMAS (qaror serverda)
        XCTAssertTrue(Preflight.evaluate(Posture(appleSilicon: true, osMajor: 27, vm: true, rosetta: false, sipEnabled: false), attestSupported: true).ok)
    }

    func testEngineStopsWithExplicitReasonAndFailedStage() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let probe = FakeProbe()
        probe.post.appleSilicon = false
        let e = H110.engine(gw, probe: probe)
        await e.start()
        await H110.waitUntil(5, "unsupported") { await e.state == .unsupported("intel") }
        XCTAssertEqual(e.linkBox.currentStatus.dk, "DK-MAC-1")
        let snap = e.boot.snapshot(nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        XCTAssertEqual(snap.status(.check), .failed(dk: "DK-MAC-1"))
        XCTAssertEqual(gw.registerBeginCalls, 0, "serverga hech narsa yuborilmaydi")
        await e.shutdown()
    }
}

final class MenuModelTests: XCTestCase {
    let tz = TimeZone(secondsFromGMT: 5 * 3600)!
    let now: Int64 = 1_700_000_000_000 // 2023-11-14 22:13:20 UTC = 03:13 (+5)

    func testHoldWaitAllLanguagesReplacesStatusOnlyForSrv2() {
        for l in StatusText.languages {
            let m = MenuModel.build(state: .offline, dk: "DK-SRV-2", reg: nil, lang: l, boot: BootProgress(), holdRemainingMs: 600_000, nowMs: now, tz: tz)
            XCTAssertTrue(m.statusLine.contains("03:23"), "\(l): \(m.statusLine)")
            XCTAssertFalse(m.statusLine.contains("{0}"))
            XCTAssertTrue(m.statusLine.hasSuffix("(DK-SRV-2)"))
            XCTAssertNil(m.holdLine, "hold_wait bo'lganda alohida hisoblagich qatori yo'q")
        }
        // boshqa kod: oddiy holat qatori + hisoblagich
        let m = MenuModel.build(state: .offline, dk: "DK-NET-1", reg: nil, lang: "uz", boot: BootProgress(), holdRemainingMs: 90_000, nowMs: now, tz: tz)
        XCTAssertEqual(m.statusLine, "Serverga ulanib bo'lmadi (DK-NET-1)") // 1.1.3 (M-C)
        XCTAssertNotNil(m.holdLine)
        // hold yo'q: oddiy
        let n = MenuModel.build(state: .offline, dk: "DK-SRV-2", reg: nil, lang: "uz", boot: BootProgress(), holdRemainingMs: 0, nowMs: now, tz: tz)
        XCTAssertTrue(n.statusLine.hasPrefix("Holat:"))
    }

    func testHhmmInvariantFormat() {
        XCTAssertEqual(HoldClock.hhmm(ms: now, tz: TimeZone(secondsFromGMT: 0)!), "22:13")
        XCTAssertEqual(HoldClock.hhmm(ms: now + 3_600_000 * 2, tz: TimeZone(secondsFromGMT: 0)!), "00:13")
    }

    func testBootLinesOnlyWhileIncompleteAndRelevant() {
        var p = BootProgress(); p.start(.register, nowMs: 0)
        XCTAssertEqual(MenuModel.build(state: .registering, dk: "DK-RUN-2", reg: nil, lang: "uz", boot: p, holdRemainingMs: 0, nowMs: 0).bootLines.count, 3)
        XCTAssertTrue(MenuModel.build(state: .online, dk: "DK-OK-0", reg: nil, lang: "uz", boot: p, holdRemainingMs: 0, nowMs: 0).bootLines.isEmpty)
        XCTAssertTrue(MenuModel.build(state: .revoked, dk: "DK-DEV-1", reg: nil, lang: "uz", boot: p, holdRemainingMs: 0, nowMs: 0).bootLines.isEmpty)
        for s in BootStage.allCases { p.complete(s) }
        XCTAssertTrue(MenuModel.build(state: .offline, dk: "DK-NET-1", reg: nil, lang: "uz", boot: p, holdRemainingMs: 0, nowMs: 0).bootLines.isEmpty)
    }

    func testMacOS14ExplainsVotingRequirementInEveryMenuLanguage() {
        let device = Posture(appleSilicon: true, osMajor: 14, vm: false, rosetta: false,
                             sipEnabled: true, secureEnclave: true)
        let result = Preflight.evaluate(device, attestSupported: false)
        XCTAssertEqual(result.dk, "DK-OS-1")
        var translations = Set<String>()
        for language in StatusText.languages {
            let menu = MenuModel.build(state: .unsupported(result.reason), dk: result.dk, reg: nil, lang: language,
                                       boot: BootProgress(), holdRemainingMs: 0, nowMs: 0)
            let text = menu.nextStep ?? ""
            XCTAssertTrue(text.contains("macOS 15"), language)
            translations.insert(text)
        }
        XCTAssertEqual(translations.count, StatusText.languages.count)
    }

    func testOfflineTextAllLanguages() {
        for l in StatusText.languages {
            XCTAssertTrue(StatusText.text("offline", lang: l).lowercased().contains("offline") || StatusText.text("offline", lang: l).contains("Офлайн"), l)
        }
    }

    func testEveryEmittedDKHasNextStepInAllLanguages() {
        var dks = Set<String>()
        let states: [AppState] = [.starting, .registering, .offline, .online, .outdated("x"), .quarantined, .revoked, .disabled,
                                  .unsupported("intel"), .unsupported("macos_old"), .unsupported("app_attest"), .unsupported("secure_enclave"),
                                  .unsupported("apple_sip_off"), .unsupported("vm_detected"), .unsupported("bootstrap"), .unsupported("inventory")]
        let errors = ["rate_limited", "clock_skew", "pin_mismatch", "dns", "ws_blocked", "ws_unavailable", "proxy_auth", "network", "bad_signature",
                      "device_limit", "registration_paused", "tls", "weird_code", ""]
        for s in states { for e in errors { dks.insert(ReasonCode.dk(s, lastError: e)) } }
        dks.insert(ReasonCode.dk(.online, voteBlocked: true))
        XCTAssertGreaterThan(dks.count, 12)
        for dk in dks where NextStep.key(dk: dk) != nil {
            for l in StatusText.languages {
                let t = NextStep.text(dk: dk, lang: l)
                XCTAssertNotNil(t, dk)
                XCTAssertNotEqual(t, NextStep.key(dk: dk), "\(dk)/\(l): tarjima yo'q")
            }
        }
        XCTAssertNil(NextStep.key(dk: "DK-OK-0"))
        XCTAssertNotNil(NextStep.key(dk: "DK-NET-1"))
    }

    func testAllNewTextKeysTranslatedInAllLanguages() {
        for k in StatusText.extra["uz"]!.keys {
            for l in StatusText.languages { XCTAssertNotNil(StatusText.extra[l]?[k], "\(l).\(k)") }
        }
        XCTAssertEqual(StatusText.text("hold_wait", lang: "en"), "Too many attempts, the app will retry by itself after {0}.")
    }
}

final class UpgradeInPlaceTests: XCTestCase {
    /// 1.0.x Keychain yozuvi (yangi maydonlarsiz) 1.1.0 da dekodlanadi: qayta ro'yxat SHART EMAS.
    func testOldStateDecodesAndKeepsIdentity() throws {
        let old = #"{"installId":"abc","deviceId":"d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0","regNumber":"R1","keyId":"a2V5","invSeq":7,"revoked":false}"#
        let s = try JSONDecoder().decode(PersistedState.self, from: Data(old.utf8))
        XCTAssertEqual(s.deviceId, "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0")
        XCTAssertEqual(s.keyId, "a2V5")
        XCTAssertEqual(s.invSeq, 7)
        XCTAssertEqual(s.bootstrapLockSeq, 0)
        XCTAssertFalse(s.quarantined)
    }

    func testFutureStateWithUnknownKeysStillDecodes() throws {
        let fut = #"{"installId":"abc","deviceId":null,"newField":{"x":1},"invSeq":3}"#
        XCTAssertEqual(try JSONDecoder().decode(PersistedState.self, from: Data(fut.utf8)).invSeq, 3)
    }

    func testRoundTrip() throws {
        var s = PersistedState(installId: "i")
        s.deviceId = "d"; s.keyId = "k"; s.invSeq = 9; s.held = BaseTarget(url: "https://x", pins: ["p"]); s.revoked = true
        XCTAssertEqual(try JSONDecoder().decode(PersistedState.self, from: JSONEncoder().encode(s)), s)
    }

    func testEngineOnUpgradeDoesNotReRegister() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let store = MemoryStore()
        let att = FakeAttester(), signer = SoftwareSigner()
        let e1 = H110.engine(gw, store: store, attester: att, signer: signer)
        await e1.start()
        await H110.waitUntil(20, "online") { await e1.state == .online }
        await e1.shutdown()
        let id = store.load()?.deviceId
        XCTAssertNotNil(id)
        // "yangi versiya": xuddi shu ombor (Keychain) va kalitlar bilan yangi Engine
        let e2 = H110.engine(gw, store: store, attester: att, signer: signer)
        await e2.start()
        await H110.waitUntil(20, "online again") { await e2.state == .online }
        XCTAssertEqual(store.load()?.deviceId, id)
        XCTAssertEqual(gw.registerBeginCalls, 1, "qayta ro'yxat bo'lmadi")
        await e2.shutdown()
    }
}

final class SecureLogTests: XCTestCase {
    func filled(_ n: Int, capacity: Int = 96) -> SecureLog {
        let l = SecureLog(capacity: capacity, key: Data(repeating: 7, count: 32))
        for i in 0..<n { l.append("evt.\(i % 7)_x", stage: i % 2 == 0 ? "boot" : "net", tMs: Int64(1000 + i)) }
        return l
    }

    func testChainVerifies() {
        let l = filled(20)
        XCTAssertEqual(l.verify(), .ok)
        XCTAssertEqual(l.count, 20)
        XCTAssertEqual(SecureLog().verify(), .ok, "bo'sh jurnal")
    }

    func testModifiedEntryDetected() {
        var s = filled(10).snapshot()
        s.entries[4].code = "evt.other"
        XCTAssertEqual(SecureLog.verify(s), .tampered(at: 4))
        var t = filled(10).snapshot()
        t.entries[2].tMs += 1
        XCTAssertEqual(SecureLog.verify(t), .tampered(at: 2))
    }

    func testDeletedMiddleDetected() {
        var s = filled(10).snapshot()
        s.entries.remove(at: 5)
        if case .tampered = SecureLog.verify(s) {} else { XCTFail("o'chirish aniqlanmadi: \(SecureLog.verify(s))") }
    }

    func testDeletedOldestDetected() {
        var s = filled(10).snapshot()
        s.entries.removeFirst()
        if case .tampered = SecureLog.verify(s) {} else { XCTFail("boshidan o'chirish aniqlanmadi") }
    }

    func testReorderDetected() {
        var s = filled(10).snapshot()
        s.entries.swapAt(3, 4)
        if case .tampered = SecureLog.verify(s) {} else { XCTFail("qayta tartiblash aniqlanmadi") }
    }

    func testTailTruncationAndInsertionDetected() {
        var s = filled(10).snapshot()
        s.entries.removeLast()
        // headSeq/headMac o'zgarmagan: oxiri mos kelmaydi (qisqargan bufer headSeq - count siljishi bilan seq xatosi yoki oxirgi MAC)
        XCTAssertNotEqual(SecureLog.verify(s), .ok)
        var t = filled(10).snapshot()
        t.entries.append(t.entries[9])
        XCTAssertNotEqual(SecureLog.verify(t), .ok)
    }

    func testWrongKeyFails() {
        var s = filled(5).snapshot()
        s.key = Data(repeating: 9, count: 32)
        XCTAssertEqual(SecureLog.verify(s), .tampered(at: 0))
    }

    func testRingOverflowKeepsChainVerifiable() {
        let l = filled(200, capacity: 32)
        XCTAssertEqual(l.count, 32)
        let s = l.snapshot()
        XCTAssertEqual(s.headSeq, 200)
        XCTAssertEqual(s.entries.first?.seq, 168)
        XCTAssertEqual(SecureLog.verify(s), .ok)
        // eski yozuvlarni tashlab eksport qilish (hajm chegarasi) zanjirni buzmaydi
        let t = s.trimmed(keepLast: 10)
        XCTAssertEqual(t.entries.count, 10)
        XCTAssertEqual(SecureLog.verify(t), .ok)
        var bad = t; bad.entries[0].code = "evt.zz"
        XCTAssertEqual(SecureLog.verify(bad), .tampered(at: 0))
    }

    func testClearResetsAndRekeys() {
        let l = filled(5)
        let k1 = l.snapshot().key
        l.clear()
        XCTAssertEqual(l.count, 0)
        XCTAssertNotEqual(l.snapshot().key, k1)
        XCTAssertEqual(l.verify(), .ok)
    }

    func testSnapshotJSONHasNoPlainSecretsAndIsCanonical() throws {
        let j = filled(3).snapshot().json
        XCTAssertNoThrow(try OBCJ1.bytes(j))
        XCTAssertEqual(j["entries"]?.array?.count, 3)
    }

    // MARK: filtr

    func testFilterRejectsSecretPatterns() {
        let bad = [
            "eyJhbGciOiJIUzI1NiJ9.payload.sig",                                  // JWT
            "Bearer abc", "token_abc", "password", "secret_key", "nonce_xyz",     // so'zlar
            String(repeating: "a", count: 41),                                    // uzun
            "dGhpcyBpcyBhIHRva2Vu" + "dGhpcyBpcyBhIHRva2Vu",                      // b64
            "n_" + Hex.encode(Hash.sha256("x")),                                  // sha256 hex
            "d" + Hex.encode(SecureRandom.bytes(8)),                              // device id bo'lagi
            "ip.10.0.0.1", "ip_192.168.1.20",                                     // IPv4
            "t1700000000000", "port54321", "phone998901234567",                   // vaqt/port/telefon
            "email_a", "a@b.uz", "user name", "Upper", "1abc", "", "x-y", "k=v", "a/b",
            "pinfl12345", "reg_number", "initiative_id", "uuid"
        ]
        for b in bad { XCTAssertFalse(LogFilter.isSafe(b), "o'tib ketdi: \(b)") }
        let l = SecureLog()
        for b in bad { l.append(b, tMs: 1) }
        let s = l.snapshot()
        XCTAssertTrue(s.entries.allSatisfy { $0.code == LogFilter.redacted }, "qiymat saqlanmasligi kerak")
        XCTAssertEqual(s.redacted, bad.count)
        let all = s.entries.map { $0.code }.joined()
        XCTAssertFalse(all.contains("eyJ") || all.contains("Bearer"))
    }

    func testFilterAcceptsEventAndServerCodes() {
        for ok in ["state.online", "err.rate_limited", "err.device_account_limit", "err.apple_assertion_replay", "err.auth_4401", "hold.set",
                   "preflight.intel", "guard.integrity_fail", "vote.blocked_degraded", "diag.sent", "err.ws_unavailable", "http_429"] {
            XCTAssertTrue(LogFilter.isSafe(ok), ok)
        }
    }

    func testUnknownStageNormalized() {
        let l = SecureLog()
        l.append("evt", stage: "https://evil/secret", tMs: 1)
        XCTAssertEqual(l.snapshot().entries[0].stage, "x")
    }
}

final class IntegrityTests: XCTestCase {
    func testPolicyMatrix() {
        for sig in ["invalid", "unsigned", "untrusted_root"] {
            XCTAssertEqual(IntegrityPolicy.evaluate(codeSig: sig, enforced: true), .fail(sig))
            XCTAssertEqual(IntegrityPolicy.evaluate(codeSig: sig, enforced: false), .ok, "dev/Debug: o'chirilgan")
        }
        for sig in ["valid", "error", "unsupported"] { XCTAssertEqual(IntegrityPolicy.evaluate(codeSig: sig, enforced: true), .ok, sig) }
    }

    func testAntiDebugStartupPlan() {
        XCTAssertEqual(AntiDebugPolicy.startupPlan(traced: false, enforced: true), .init(denyAttach: true, signal: false))
        // kuzatilayotgan jarayonda PT_DENY_ATTACH yadroni jarayonni o'ldirishga majbur qiladi: chaqirilmaydi, signal beriladi
        XCTAssertEqual(AntiDebugPolicy.startupPlan(traced: true, enforced: true), .init(denyAttach: false, signal: true))
        XCTAssertEqual(AntiDebugPolicy.startupPlan(traced: true, enforced: false), .init(denyAttach: false, signal: false))
        XCTAssertEqual(AntiDebugPolicy.startupPlan(traced: false, enforced: false), .init(denyAttach: false, signal: false))
    }

    func report(_ sig: String = "valid", flags: Set<String> = []) -> TamperReport {
        TamperReport(binSHA256: String(repeating: "a", count: 64), codeSig: sig, flags: flags)
    }

    func testGuardDegradesStickyAndAddsSignals() {
        let g = SecurityGuard(enforced: true)
        XCTAssertFalse(g.observe(report()))
        XCTAssertFalse(g.degraded)
        XCTAssertTrue(g.observe(report("invalid")), "birinchi degrade")
        XCTAssertFalse(g.observe(report("invalid")), "ikkinchi marta yangi emas")
        XCTAssertTrue(g.degraded)
        XCTAssertFalse(g.observe(report("valid")), "tiklanmaydi (yopishqoq)")
        XCTAssertTrue(g.degraded)
        let r = g.apply(to: report())
        XCTAssertTrue(r.flags.contains("integrity_fail"))
        let ext = r.json(extendedFlags: true)["flags"]?.array?.compactMap { $0.string } ?? []
        XCTAssertTrue(ext.contains("integrity_fail"))
        let std = r.json(extendedFlags: false)["flags"]?.array?.compactMap { $0.string } ?? []
        XCTAssertTrue(std.contains("integrity_fail"), "integrity_fail server katalogida (10 nom): extended rejimsiz ham ketadi")
        XCTAssertTrue(TamperReport.schemaOK(r.json(extendedFlags: true)), "bayt tartibi va sxema")
    }

    func testDebuggerSignalUsesExistingName() {
        let g = SecurityGuard(enforced: true)
        XCTAssertTrue(g.observe(report(flags: ["debugger"])))
        let r = g.apply(to: report())
        XCTAssertTrue(r.flags.contains("debugger"))
        XCTAssertFalse(r.flags.contains("debugger_detected"), "alohida nom yo'q")
        let std = r.json(extendedFlags: false)["flags"]?.array?.compactMap { $0.string } ?? []
        XCTAssertEqual(std, ["debugger"])
    }

    func testNotEnforcedNeverDegrades() {
        let g = SecurityGuard(enforced: false)
        XCTAssertFalse(g.observe(report("invalid", flags: ["debugger"])))
        g.noteStartupDebugger()
        XCTAssertFalse(g.degraded)
        XCTAssertEqual(g.apply(to: report()).flags, [])
    }

    func testStartupDebuggerDegrades() {
        let g = SecurityGuard(enforced: true)
        g.noteStartupDebugger()
        XCTAssertTrue(g.degraded && g.debuggerDetected && !g.integrityFailed)
    }

    func testPowerPolicy() {
        XCTAssertTrue(PowerPolicy.wantsActivity(.online) && PowerPolicy.wantsActivity(.offerShown))
        for s in [AppState.offline, .starting, .registering, .revoked, .unsupported("intel"), .disabled] { XCTAssertFalse(PowerPolicy.wantsActivity(s)) }
    }
}

final class DiagEnvelopeTests: XCTestCase {
    let serverPriv = Curve25519.KeyAgreement.PrivateKey()
    var serverPub: Data { serverPriv.publicKey.rawRepresentation }

    func testSettingsParsingFromConfigKeys() {
        let pk = B64U.encode(SecureRandom.bytes(32))
        XCTAssertNotNil(DiagSettings.parse(["diag_pubkey": .string(pk), "diag_kid": "dk-diag-2026"]))
        XCTAssertNil(DiagSettings.parse(["diag_pubkey": .string(pk)]))
        XCTAssertNil(DiagSettings.parse(["diag_pubkey": .string(B64U.encode(SecureRandom.bytes(31))), "diag_kid": "k"]))
        XCTAssertNil(DiagSettings.parse(["diag_pubkey": .string(pk), "diag_kid": "bad kid!"]))
    }

    func testRoundTripWithSpecShape() throws {
        let pt = Data("{\"v\":1}".utf8)
        let env = try DiagEnvelope.seal(plaintext: pt, kid: "dk-diag-1", serverPublic: serverPub, deviceId: "dev1")
        XCTAssertEqual(Set(env.object?.keys.map { $0 } ?? []), ["v", "kid", "epk", "nonce", "ct"], "aynan spec maydonlari")
        XCTAssertEqual(B64U.decode(env["epk"]!.string!)?.count, 32)
        XCTAssertEqual(B64U.decode(env["nonce"]!.string!)?.count, 12)
        XCTAssertEqual(B64U.decode(env["ct"]!.string!)?.count, pt.count + 16, "ct = shifrmatn || 16 bayt tag")
        XCTAssertEqual(try DiagEnvelope.open(env, serverPrivate: serverPriv, deviceId: "dev1"), pt)
    }

    /// Spec §3 formulasini mustaqil (qo'lda) hisoblab solishtirish: ss -> HKDF(salt = epk, info) -> AES-GCM(aad = 0x01 || kid || device_id).
    func testMatchesSpecFormulaIndependently() throws {
        let eph = Curve25519.KeyAgreement.PrivateKey()
        let nonce = Data(repeating: 3, count: 12)
        let pt = Data("hello diag".utf8)
        let env = try DiagEnvelope.seal(plaintext: pt, kid: "K", serverPublic: serverPub, deviceId: "D", ephemeral: eph, nonce: nonce)
        let epk = eph.publicKey.rawRepresentation
        let ss = try serverPriv.sharedSecretFromKeyAgreement(with: eph.publicKey)
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: ss.withUnsafeBytes { SymmetricKey(data: Data($0)) }, salt: epk,
                                         info: Data("ob.desktop.diag.v1".utf8), outputByteCount: 32)
        var aad = Data([1]); aad.append(Data("K".utf8)); aad.append(Data("D".utf8))
        let ct = B64U.decode(env["ct"]!.string!)!
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: ct.prefix(ct.count - 16), tag: ct.suffix(16))
        XCTAssertEqual(try AES.GCM.open(box, using: key, authenticating: aad), pt)
        XCTAssertEqual(env["epk"]?.string, B64U.encode(epk))
    }

    func testBindingToKidDeviceAndKey() throws {
        let env = try DiagEnvelope.seal(plaintext: Data("x".utf8), kid: "k1", serverPublic: serverPub, deviceId: "dev1")
        XCTAssertThrowsError(try DiagEnvelope.open(env, serverPrivate: serverPriv, deviceId: "dev2"), "AAD: boshqa qurilma")
        XCTAssertThrowsError(try DiagEnvelope.open(env, serverPrivate: Curve25519.KeyAgreement.PrivateKey(), deviceId: "dev1"), "boshqa server kaliti")
        XCTAssertThrowsError(try DiagEnvelope.open(env.setting("kid", "k2"), serverPrivate: serverPriv, deviceId: "dev1"), "AAD: boshqa kid")
        var ct = B64U.decode(env["ct"]!.string!)!
        ct[0] ^= 1
        XCTAssertThrowsError(try DiagEnvelope.open(env.setting("ct", .string(B64U.encode(ct))), serverPrivate: serverPriv, deviceId: "dev1"), "buzilgan ct")
    }

    func testFreshEphemeralAndNoncePerSealAndNoPlaintextLeak() throws {
        let pt = Data(repeating: 0x41, count: 200)
        let a = try DiagEnvelope.seal(plaintext: pt, kid: "k", serverPublic: serverPub, deviceId: "d")
        let b = try DiagEnvelope.seal(plaintext: pt, kid: "k", serverPublic: serverPub, deviceId: "d")
        XCTAssertNotEqual(a["epk"], b["epk"])
        XCTAssertNotEqual(a["ct"], b["ct"])
        XCTAssertFalse(B64U.decode(a["ct"]!.string!)!.contains(sequence: pt.prefix(16)))
    }

    /// KAT (server testi 4c399ce bilan UMUMIY vektor, RAW X25519 skalyarlar). Plaintext "ob-diag-kat" (gzip'siz: faqat shifrlash qatlami);
    /// device_id = hex MATN (UTF-8 baytlari), 16 bayt emas.
    func testServerSharedKAT() throws {
        func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
        let server = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x11, count: 32))
        let eph = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x22, count: 32))
        XCTAssertEqual(hex(server.publicKey.rawRepresentation), "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13")
        XCTAssertEqual(B64U.encode(eph.publicKey.rawRepresentation), "D6poTtKIZ7l_Smot7l34zpdOdrcBjj8iocTPJnhXDyA")
        let ss = try eph.sharedSecretFromKeyAgreement(with: server.publicKey)
        XCTAssertEqual(hex(DiagEnvelope.key(shared: ss, epk: eph.publicKey.rawRepresentation).withUnsafeBytes { Data($0) }),
                       "e7457ee695935254829db47f545af0e48c9732c44bfe74dd7c571b7d6d09b48a")
        let env = try DiagEnvelope.seal(plaintext: Data("ob-diag-kat".utf8), kid: "dk-diag-2026", serverPublic: server.publicKey.rawRepresentation,
                                        deviceId: "00112233445566778899aabbccddeeff", ephemeral: eph, nonce: Data(repeating: 3, count: 12))
        XCTAssertEqual(env["ct"]?.string, "p7Q9ThjXf-R_fOZP3a5FcVkc5KrRxKr8_uC1")
        XCTAssertEqual(env["epk"]?.string, "D6poTtKIZ7l_Smot7l34zpdOdrcBjj8iocTPJnhXDyA")
        XCTAssertEqual(env["nonce"]?.string, B64U.encode(Data(repeating: 3, count: 12)))
        XCTAssertEqual(env["kid"]?.string, "dk-diag-2026")
        XCTAssertEqual(env["v"], 1)
        XCTAssertEqual(try DiagEnvelope.open(env, serverPrivate: server, deviceId: "00112233445566778899aabbccddeeff"), Data("ob-diag-kat".utf8))
    }

    func testBadServerKeyRejected() {
        XCTAssertThrowsError(try DiagEnvelope.seal(plaintext: Data(), kid: "k", serverPublic: Data(repeating: 1, count: 31), deviceId: "d"))
    }

    func testGzipContainerValid() throws {
        for n in [0, 1, 100, 65535, 65536, 70_000] {
            let d = Data((0..<n).map { UInt8($0 % 251) })
            let g = Gzip.wrap(d)
            XCTAssertEqual(Array(g.prefix(3)), [0x1f, 0x8b, 8])
            XCTAssertEqual(Gzip.unwrapStored(g), d, "n=\(n)")
        }
        XCTAssertEqual(Gzip.crc32(Data("123456789".utf8)), 0xCBF43926, "CRC-32 standart vektori")
        var bad = Gzip.wrap(Data("abc".utf8)); bad[bad.count - 9] ^= 1
        XCTAssertNil(Gzip.unwrapStored(bad))
    }

    func testRefusesOversizedEnvelope() {
        XCTAssertThrowsError(try DiagEnvelope.seal(plaintext: Data(count: 200 * 1024), kid: "k", serverPublic: serverPub, deviceId: "d")) { e in
            XCTAssertEqual(e as? DiagError, .tooLarge)
        }
    }

    func testFirstOfTimeoutReturnsEvenIfOpIgnoresCancel() async {
        let t0 = Date()
        do {
            _ = try await firstOf(timeoutMs: 200) { () -> Int in
                try? await Task.sleep(nanoseconds: 3_000_000_000) // bekor qilinsa ham 3 s uxlaydi (Apple chaqiruvi kabi)
                return 1
            }
            XCTFail("taymaut kutilgan edi")
        } catch is TimeoutError { XCTAssertLessThan(Date().timeIntervalSince(t0), 1.5) } catch { XCTFail("\(error)") }
        let v = try? await firstOf(timeoutMs: 2000) { 5 }
        XCTAssertEqual(v, 5)
    }
}

extension Data {
    func contains(sequence s: Data) -> Bool { !s.isEmpty && range(of: s) != nil }
}

final class DiagSendPathTests: XCTestCase {
    func testNoConfigKeyMeansUnavailableAndHidden() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let e = H110.engine(gw)
        let r0 = await e.sendDiagnostics()
        XCTAssertEqual(r0, .unavailable)
        await e.start()
        await H110.waitUntil(20, "online") { await e.state == .online }
        let r1 = await e.sendDiagnostics()
        XCTAssertEqual(r1, .unavailable)
        XCTAssertFalse(e.linkBox.diagAvailable, "menyu bandi yashirin")
        await e.shutdown()
    }

    func testEndToEndServerDecryptsAndRateLimits() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.enableDiag()
        let log = SecureLog()
        let e = H110.engine(gw, secureLog: log)
        await e.start()
        await H110.waitUntil(20, "online") { await e.state == .online }
        XCTAssertTrue(e.linkBox.diagAvailable)
        let r = await e.sendDiagnostics()
        XCTAssertEqual(r, .sent)
        XCTAssertEqual(gw.diagPosts, 1)
        // server o'z yopiq kaliti bilan ochadi: gzip -> JSON, spec §4 shakli, PII yo'q
        let id = try XCTUnwrap(gw.deviceIds.first)
        let plain = try XCTUnwrap(gw.lastDiagPlaintext(deviceId: id))
        let j = try OBCJ1.parse(plain)
        XCTAssertEqual(j["v"], 1)
        XCTAssertEqual(j["app"]?["os"], "macos")
        XCTAssertEqual(j["chain_ok"], true)
        XCTAssertNotNil(j["log"]?.array)
        let text = String(decoding: plain, as: UTF8.self)
        XCTAssertFalse(text.contains(id), "device_id ochiq matnda yo'q")
        XCTAssertTrue((j["log"]?.array ?? []).allSatisfy { LogFilter.isSafe($0["ev"]?.string ?? "") })
        let again = await e.sendDiagnostics()
        if case .rateLimited = again {} else { XCTFail("\(again)") }
        XCTAssertEqual(log.verify(), .ok)
        await e.shutdown()
    }

    func testServerWithoutEndpointMapsToUnavailable() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.enableDiag(endpoint: false)
        let e = H110.engine(gw)
        await e.start()
        await H110.waitUntil(20, "online") { await e.state == .online }
        let r = await e.sendDiagnostics()
        XCTAssertEqual(r, .unavailable)
        await e.shutdown()
    }

    func testKidRotationRefreshesConfigAndRetriesOnce() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.enableDiag()
        let e = H110.engine(gw)
        await e.start()
        await H110.waitUntil(20, "online") { await e.state == .online }
        gw.rotateDiagKey() // server kalitni almashtirdi: ilovadagi config eski kid
        let r = await e.sendDiagnostics()
        XCTAssertEqual(r, .sent, "409 diag_kid_unknown -> config yangilandi -> qayta yuborildi")
        XCTAssertEqual(gw.diagPosts, 1, "409 hisoblanmaydi, qayta yuborilgani saqlandi")
        await e.shutdown()
    }

    func testBareStoredAnd429HoldsWithoutRetry() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.enableDiag()
        let e = H110.engine(gw)
        await e.start()
        await H110.waitUntil(20, "online") { await e.state == .online }
        gw.diagFault = (429, "rate_limited", 1800)
        let r = await e.sendDiagnostics()
        guard case .rateLimited(let w) = r else { return XCTFail("\(r)") }
        XCTAssertEqual(w, 1800)
        gw.diagFault = nil
        let r2 = await e.sendDiagnostics()
        if case .rateLimited = r2 {} else { XCTFail("hold: qayta urinmaydi \(r2)") }
        XCTAssertEqual(gw.diagPosts, 0)
        await e.shutdown()
    }

    func testServerErrorsMapQuietlyAndNeverRetry() async throws {
        for (status, code) in [(503, "diag_unconfigured"), (413, "payload_too_large"), (400, "diag_bad_envelope")] {
            let gw = try MockGateway()
            defer { gw.stop() }
            gw.enableDiag()
            let e = H110.engine(gw)
            await e.start()
            await H110.waitUntil(20, "online") { await e.state == .online }
            gw.diagFault = (status, code, nil)
            let r = await e.sendDiagnostics()
            XCTAssertEqual(r, .failed(code), "\(status)")
            XCTAssertEqual(gw.diagFaultHits, 1, "\(status): bitta urinish")
            let r2 = await e.sendDiagnostics()
            if case .rateLimited = r2 {} else { XCTFail("\(status): qayta urinmaslik \(r2)") }
            XCTAssertEqual(gw.diagFaultHits, 1, "\(status): ikkinchi so'rov ketmadi")
            await e.shutdown()
        }
    }

    func testPersistent409RetriesExactlyOnce() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        gw.enableDiag()
        let e = H110.engine(gw)
        await e.start()
        await H110.waitUntil(20, "online") { await e.state == .online }
        gw.diagFault = (409, "diag_kid_unknown", nil)
        let r = await e.sendDiagnostics()
        XCTAssertEqual(r, .failed("diag_kid_unknown"))
        XCTAssertEqual(gw.diagFaultHits, 2, "1 so'rov + config yangilanib BIR marta qayta")
        await e.shutdown()
    }
}

final class Engine110E2ETests: XCTestCase {
    func testBootStagesCompleteOnlineAndLogIsClean() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let log = SecureLog()
        let e = H110.engine(gw, secureLog: log)
        await e.start()
        await H110.waitUntil(20, "online") { await e.state == .online }
        let snap = e.boot.snapshot(nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        XCTAssertTrue(snap.isComplete, "\(snap.lines(lang: "uz"))")
        XCTAssertEqual(log.verify(), .ok)
        let codes = log.snapshot().entries.map { $0.code }
        XCTAssertTrue(codes.contains("state.online") && codes.contains("registered"))
        XCTAssertTrue(codes.allSatisfy { LogFilter.isSafe($0) }, "jurnalda faqat xavfsiz kodlar: \(codes)")
        // hech qanday identifikator/xesh jurnalga tushmagan
        let id = e.linkBox.deviceId ?? ""
        XCTAssertFalse(codes.joined().contains(id) && !id.isEmpty)
        await e.shutdown()
    }

    func testHoldWaitFromRealRejection() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let conn = RejectingConnector(status: 429, headers: ["retry-after": "30"])
        let e = H110.engine(gw, ws: conn)
        await e.start()
        await H110.waitUntil(15, "DK-SRV-2") { e.linkBox.currentStatus.dk == "DK-SRV-2" && e.linkBox.holdRemainingMs() > 0 }
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        let m = MenuModel.build(state: await e.state, dk: e.linkBox.currentStatus.dk, reg: nil, lang: "uz",
                                boot: e.boot.snapshot(nowMs: nowMs), holdRemainingMs: e.linkBox.holdRemainingMs(), nowMs: nowMs)
        XCTAssertTrue(m.statusLine.hasPrefix("Juda ko'p urinish bo'ldi, ilova "), m.statusLine)
        XCTAssertTrue(m.statusLine.hasSuffix("(DK-SRV-2)"))
        XCTAssertNotNil(m.nextStep)
        await e.shutdown()
    }

    func testDegradedBlocksVoteSigningButKeepsPresenceAndSignals() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let probe = FakeProbe()
        probe.codeSig = "invalid"
        let log = SecureLog()
        let e = H110.engine(gw, probe: probe, guardian: SecurityGuard(enforced: true), secureLog: log)
        await e.start()
        await H110.waitUntil(20, "online") { await e.state == .online }
        let id = try XCTUnwrap(gw.deviceIds.first)
        gw.sendOffer(deviceId: id)
        await H110.waitUntil(10, "blocked") { await e.stats["intent_blocked_degraded"] == 1 }
        try await Task.sleep(nanoseconds: 500_000_000)
        XCTAssertEqual(gw.intents.count, 0, "ovoz imzolanmadi")
        let st = await e.state
        XCTAssertEqual(st, .online, "crash/uzilish yo'q: presence davom etadi")
        XCTAssertEqual(e.linkBox.currentStatus.dk, "DK-VOTE-1")
        // signal hb'da `tamper` ichida ketadi (hello'da ham)
        await H110.waitUntil(10, "hb tamper") { (gw.lastTamper?["flags"]?.array?.compactMap { $0.string } ?? []).contains("integrity_fail") }
        XCTAssertEqual(gw.lastTamper?["code_sig"]?.string, "invalid")
        XCTAssertEqual(log.verify(), .ok)
        XCTAssertTrue(log.snapshot().entries.contains { $0.code == "guard.integrity_fail" })
        await e.shutdown()
    }

    func testDebuggerFlagDegradesAndSignals() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let probe = FakeProbe()
        probe.flags = ["debugger"]
        let e = H110.engine(gw, probe: probe, guardian: SecurityGuard(enforced: true))
        await e.start()
        await H110.waitUntil(20, "online") { await e.state == .online }
        await H110.waitUntil(10, "hb tamper") { (gw.lastTamper?["flags"]?.array?.compactMap { $0.string } ?? []).contains("debugger") }
        let id = try XCTUnwrap(gw.deviceIds.first)
        gw.sendOffer(deviceId: id)
        await H110.waitUntil(10, "blocked") { await e.stats["intent_blocked_degraded"] == 1 }
        XCTAssertEqual(gw.intents.count, 0)
        await e.shutdown()
    }

    func testNotEnforcedStillVotesWithBadSignature() async throws {
        // Debug/Dev: himoya o'chirilgan: code_sig invalid bo'lsa ham ovoz imzolanadi (dasturchi yig'masi)
        let gw = try MockGateway()
        defer { gw.stop() }
        let probe = FakeProbe()
        probe.codeSig = "untrusted_root"
        let e = H110.engine(gw, probe: probe)
        await e.start()
        await H110.waitUntil(20, "online") { await e.state == .online }
        gw.sendOffer(deviceId: try XCTUnwrap(gw.deviceIds.first))
        await H110.waitUntil(10, "intent") { gw.intents.count == 1 }
        await e.shutdown()
    }

    func testHealthyEnforcedVotes() async throws {
        let gw = try MockGateway()
        defer { gw.stop() }
        let e = H110.engine(gw, guardian: SecurityGuard(enforced: true))
        await e.start()
        await H110.waitUntil(20, "online") { await e.state == .online }
        gw.sendOffer(deviceId: try XCTUnwrap(gw.deviceIds.first))
        await H110.waitUntil(10, "intent") { gw.intents.count == 1 }
        XCTAssertTrue(gw.passed("ws_hello"), "hello tamper bilan ham qabul qilinadi")
        await e.shutdown()
    }
}

enum H110 {
    static func waitUntil(_ seconds: Double, _ what: String, _ cond: @escaping () async -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if await cond() { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("timeout: \(what)")
    }

    static func engine(_ gw: MockGateway, probe: FakeProbe = FakeProbe(), ws: WSConnector? = nil, store: MemoryStore = MemoryStore(),
                       attester: FakeAttester = FakeAttester(), signer: SoftwareSigner = SoftwareSigner(), guardian: SecurityGuard = SecurityGuard(enforced: false),
                       secureLog: SecureLog? = nil, sealer: DiagSealer = HybridDiagSealer(), extended: Bool = false) -> Engine {
        var c = EngineConfig(app: AppInfo(version: "1.1.0", build: "h110"), bootstrap: gw.base, prod: false, allowHTTP: true, allowHTTPOrigins: false,
                             srvKeys: [gw.srvKid: gw.srvPublic], relKeys: [gw.relKid: gw.relPublic], defaultOrigins: ["https://openbudget.test"],
                             extendedTamperFlags: extended)
        c.pauseSliceMs = 100
        return Engine(config: c, http: PosixHTTP(), ws: ws ?? PosixWSConnector(), attester: attester, probe: probe, store: store, signer: signer,
                      guardian: guardian, secureLog: secureLog, sealer: sealer)
    }
}
