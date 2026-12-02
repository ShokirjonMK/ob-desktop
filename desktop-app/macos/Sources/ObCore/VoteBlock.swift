// 1.1.2: server ovozni tamper/tezlik signali sababli bloklaganda menyuda ODDIY sabab + yechim + kutish vaqti (oyna yo'q).
// Manba: hb_ack `vote_block {until, signals?}` va `403 tamper_blocked` `details.{signals, until}` (spec TAMPER §3, §5; docs/14 DK-VOTE-1).
// Xavfsizlik: foydalanuvchiga SIGNAL NOMI ko'rsatilmaydi (hujumchiga yo'l-yo'riq bermaslik): faqat o'z yechimi, DK-VOTE-1 kodi va muddat.
// Toza funksiyalar (Linux'da testlanadi); StatusMenu faqat MenuModel natijasini chizadi.
import Foundation

public struct VoteBlockInfo: Equatable, Sendable {
    public var signals: [String]
    /// Mahalliy soat bo'yicha blok tugash vaqti (ms, 1970 dan)
    public var untilLocalMs: Int64
    public init(signals: [String], untilLocalMs: Int64) { self.signals = signals; self.untilLocalMs = untilLocalMs }
}

public enum VoteBlockGroup: String, CaseIterable, Sendable {
    // ustuvorlik tartibida (eng muhim yechim birinchi)
    case integrity, debug, remote, automation, browser, speed, generic
}

public enum VoteBlockText {
    /// signal nomi -> yechim guruhi. Noma'lum = `generic`.
    public static func group(of signal: String) -> VoteBlockGroup {
        switch signal {
        case "remote_control", "remote_session": return .remote
        case "automation_tool", "injected_input": return .automation
        case "debugger", "hook", "preload", "injected_module": return .debug
        case "integrity_fail", "bin_unknown", "code_sig": return .integrity
        case "browser_debug": return .browser
        case "vote_speed", "vote_rhythm": return .speed
        default: return signal.hasPrefix("ip_") ? .speed : .generic
        }
    }

    /// Serverdan kelgan signal ro'yxatini tozalaydi (faqat [a-z0-9_], <= 40 belgi, <= 16 ta).
    public static func sanitize(_ raw: [String]) -> [String] {
        // regex `$` oxirgi yangi qatorni o'tkazib yuboradi: bayt darajasida tekshiriladi
        Array(raw.filter { s in
            let u = Array(s.utf8)
            return (1...40).contains(u.count) && u.allSatisfy { ($0 >= 97 && $0 <= 122) || ($0 >= 48 && $0 <= 57) || $0 == 95 }
        }.prefix(16))
    }

    /// Takrorsiz guruhlar, ustuvorlik tartibida; signal yo'q yoki hammasi noma'lum = [.generic].
    public static func groups(signals: [String]) -> [VoteBlockGroup] {
        let g = Set(sanitize(signals).map(group(of:)))
        let specific = VoteBlockGroup.allCases.filter { g.contains($0) && $0 != .generic }
        return specific.isEmpty ? [.generic] : specific
    }

    /// Yechim matni (signal nomisiz). Bir nechta guruh bo'lsa ustuvorlik tartibida (eng ko'pi 2 ta) bo'sh joy bilan.
    public static func solution(signals: [String], lang: String) -> String {
        groups(signals: signals).prefix(2).map { text("vb_" + $0.rawValue, lang: lang) }.joined(separator: " ")
    }

    /// "14:35 gacha (qoldi 4:32)"; blok tugagan (until <= now) = nil.
    public static func wait(lang: String, untilLocalMs: Int64, nowMs: Int64, tz: TimeZone = .current) -> String? {
        let rem = untilLocalMs - nowMs
        guard rem > 0 else { return nil }
        return text("vb_wait", lang: lang)
            .replacingOccurrences(of: "{0}", with: HoldClock.hhmm(ms: untilLocalMs, tz: tz))
            .replacingOccurrences(of: "{1}", with: duration(ms: rem))
    }

    /// mm:ss (soatdan oshsa h:mm:ss), yuqoriga yaxlitlanadi
    public static func duration(ms: Int64) -> String {
        let total = Int((max(0, ms) + 999) / 1000)
        let h = total / 3600, m = (total % 3600) / 60, s = total % 60
        return h > 0 ? String(format: "%d:%02d:%02d", h, m, s) : String(format: "%d:%02d", m, s)
    }

    /// Menyu satrlari: `reason` (qisqa sabab, DK kod bilan), `solution`, `wait` (blok tugagan bo'lsa nil).
    public static func lines(info: VoteBlockInfo, nowMs: Int64, lang: String, tz: TimeZone = .current)
        -> (reason: String, solution: String, wait: String?) {
        (text("vb_reason", lang: lang) + " (DK-VOTE-1)", solution(signals: info.signals, lang: lang),
         wait(lang: lang, untilLocalMs: info.untilLocalMs, nowMs: nowMs, tz: tz))
    }

    static func text(_ key: String, lang: String) -> String { table[lang]?[key] ?? table["uz"]?[key] ?? key }

    static let table: [String: [String: String]] = [
        "uz": [
            "vb_reason": "Ovoz vaqtincha bloklangan",
            "vb_remote": "Masofaviy boshqaruv dasturini yoping.",
            "vb_automation": "Avtomatlashtirish/ekran boshqaruv dasturini yoping.",
            "vb_debug": "Nosozliklarni tuzatuvchi yoki kod kiritish vositasini yoping va ilovani qayta ishga tushiring.",
            "vb_integrity": "Ilova fayli o'zgargan: rasmiy saytdan qayta o'rnating.",
            "vb_browser": "Brauzerni nosozlik rejimisiz oching.",
            "vb_speed": "Juda tez ovoz: keyinroq urining.",
            "vb_generic": "Ovoz vaqtincha cheklangan: keyinroq urinib ko'ring.",
            "vb_wait": "{0} gacha (qoldi {1})",
        ],
        "oz": [
            "vb_reason": "Овоз вақтинча блокланган",
            "vb_remote": "Масофавий бошқарув дастурини ёпинг.",
            "vb_automation": "Автоматлаштириш/экран бошқарув дастурини ёпинг.",
            "vb_debug": "Носозликларни тузатувчи ёки код киритиш воситасини ёпинг ва иловани қайта ишга туширинг.",
            "vb_integrity": "Илова файли ўзгарган: расмий сайтдан қайта ўрнатинг.",
            "vb_browser": "Браузерни носозлик режимисиз очинг.",
            "vb_speed": "Жуда тез овоз: кейинроқ уринг.",
            "vb_generic": "Овоз вақтинча чекланган: кейинроқ уриниб кўринг.",
            "vb_wait": "{0} гача (қолди {1})",
        ],
        "ru": [
            "vb_reason": "Голосование временно заблокировано",
            "vb_remote": "Закройте программу удалённого управления.",
            "vb_automation": "Закройте программу автоматизации или управления экраном.",
            "vb_debug": "Закройте отладчик или средство внедрения кода и перезапустите приложение.",
            "vb_integrity": "Файл приложения изменён: переустановите его с официального сайта.",
            "vb_browser": "Откройте браузер без режима отладки.",
            "vb_speed": "Слишком быстрое голосование: попробуйте позже.",
            "vb_generic": "Голосование временно ограничено: попробуйте позже.",
            "vb_wait": "до {0} (осталось {1})",
        ],
        "en": [
            "vb_reason": "Voting is temporarily blocked",
            "vb_remote": "Close the remote-control program.",
            "vb_automation": "Close the automation or screen-control program.",
            "vb_debug": "Close the debugger or code-injection tool and restart the app.",
            "vb_integrity": "The app file has changed: reinstall it from the official site.",
            "vb_browser": "Open the browser without debug mode.",
            "vb_speed": "Voting too fast: try again later.",
            "vb_generic": "Voting is temporarily limited: try again later.",
            "vb_wait": "until {0} ({1} left)",
        ],
        "kp": [
            "vb_reason": "Dawıs waqıtsha bloklang'an",
            "vb_remote": "Qashıqtan basqarıw bag'darlamasın jabın'.",
            "vb_automation": "Avtomatlastırıw/ekran basqarıw bag'darlamasın jabın'.",
            "vb_debug": "Qátelerdi tu'zetiwshi yamasa kod kirgiziw quralın jabın' ha'm qosımshanı qayta iske tu'sirin'.",
            "vb_integrity": "Qosımsha fayli o'zgergen: rásmiy saytdan qayta ornatın'.",
            "vb_browser": "Brauzerdi nasazlıq rejimisiz ashın'.",
            "vb_speed": "Dawıs ju'da tez: keyinirek urınıp ko'rin'.",
            "vb_generic": "Dawıs waqıtsha sheklengen: keyinirek urınıp ko'rin'.",
            "vb_wait": "{0} ge deyin ({1} qaldı)",
        ],
    ]
}
