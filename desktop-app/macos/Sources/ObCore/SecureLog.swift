// 1.1.0 (P3): xavfsiz jurnal. Diskka YOZILMAYDI (fayl API'si yo'q): faqat xotiradagi halqa-bufer. Har yozuv HMAC-SHA256 + xesh-zanjir
// (har MAC oldingi MAC'ni o'z ichiga oladi): o'chirish, qayta tartiblash, o'zgartirish, oxirdan kesish aniqlanadi. HMAC kaliti jarayon xotirasida
// (tasodifiy 32 bayt, jarayon umri bilan; diskka/Keychain'ga yozilmaydi).
//
// Tarkib FAQAT hodisa kodi + bosqich + vaqt: PII, token, nonce, imzo, hisob, tashabbus, xom IP, seriya, device_id YO'Q. `LogFilter` allowlist
// (kichik harf/raqam/_/. ) + sir naqshlari (uzun hex/base64, IPv4, 5+ raqam, taqiqlangan so'zlar) bo'yicha rad etadi: rad etilgan yozuv
// "redacted" bo'lib qoladi (qiymat saqlanmaydi, faqat hisoblagich).
//
// Cheklov (rost): qurilma egasi runtime xotirani dump qila oladi (kalit ham, yozuvlar ham xotirada). Zanjir "diskda va tashishda jim buzib
// bo'lmaydi" ni ta'minlaydi, "xotirada ko'rinmaydi" ni EMAS. Shuning uchun jurnalda sirli hech narsa yo'q.
import Foundation

public enum LogFilter {
    public static let redacted = "redacted"
    public static let maxCodeLen = 40
    /// Ruxsat etilgan bosqich nomlari (boshqasi "x" ga almashtiriladi).
    public static let stages: Set<String> = ["", "boot", "check", "register", "connect", "online", "vote", "diag", "guard", "power", "net", "ui"]
    static let denied = ["token", "secret", "password", "passwd", "bearer", "cookie", "nonce", "signature", "private", "pinfl", "passport",
                         "phone", "email", "serial", "uuid", "device_id", "reg_number", "initiative", "tashabbus", "hisob", "authorization"]

    /// true = kod jurnalga yozilishi mumkin.
    public static func isSafe(_ s: String) -> Bool {
        let u = Array(s.utf8)
        guard !u.isEmpty, u.count <= maxCodeLen, (0x61...0x7a).contains(u[0]) else { return false }
        var digitRun = 0, alnumRun = 0, hexRun = 0
        for c in u {
            let isDigit = (0x30...0x39).contains(c), isLower = (0x61...0x7a).contains(c)
            guard isDigit || isLower || c == 0x5f || c == 0x2e else { return false } // faqat [a-z0-9_.]
            digitRun = isDigit ? digitRun + 1 : 0
            alnumRun = (isDigit || isLower) ? alnumRun + 1 : 0
            hexRun = (isDigit || (0x61...0x66).contains(c)) ? hexRun + 1 : 0
            if digitRun >= 5 || alnumRun >= 21 || hexRun >= 12 { return false } // vaqt belgisi, port, telefon, PINFL, xesh, token
        }
        if regexMatch("[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}", s) != nil { return false }
        for d in denied where s.contains(d) { return false }
        return true
    }

    /// Yozuvga tayyorlash: xavfsiz bo'lmasa kod "redacted".
    static func clean(code: String, stage: String) -> (code: String, stage: String, redacted: Bool) {
        let st = stages.contains(stage) ? stage : "x"
        return isSafe(code) ? (code, st, false) : (redacted, st, true)
    }
}

public enum LogVerdict: Equatable, Sendable {
    case ok
    /// `at` = bufer indeksi (0 dan): MAC mos kelmadi, seq oralig'i buzildi yoki tartib o'zgardi
    case tampered(at: Int)
    /// zanjir oxiri (`headMac`/`headSeq`) mos emas: oxiridagi yozuvlar o'chirilgan/qo'shilgan
    case truncated
}

public final class SecureLog: @unchecked Sendable {
    public struct Entry: Equatable, Sendable {
        public var seq: UInt64
        public var tMs: Int64
        public var stage: String
        public var code: String
        public var mac: Data
    }

    public struct Snapshot: Equatable, Sendable {
        public var key: Data
        /// bufer boshidagi yozuvdan oldingi MAC (halqa to'lib eskilari tushganda = tushgan oxirgi yozuv MAC'i; boshida = genesis)
        public var anchor: Data
        public var entries: [Entry]
        /// keyingi yozuv raqami (= jami yozilgan yozuvlar soni)
        public var headSeq: UInt64
        public var headMac: Data
        public var redacted: Int

        /// Eng yangi `n` ta yozuv (eskilari tashlanadi; anchor shunga mos suriladi) — hajm chegarasi uchun. Zanjir tekshiruvi saqlanadi.
        public func trimmed(keepLast n: Int) -> Snapshot {
            guard n >= 0, entries.count > n else { return self }
            let drop = entries.count - n
            var s = self
            s.anchor = entries[drop - 1].mac
            s.entries = Array(entries.suffix(n))
            return s
        }

        /// Shifrlanadigan diagnostika hujjati uchun JSON (kalit ham ichida: konvert faqat server yopiq kaliti bilan ochiladi).
        public var json: JSON {
            .object(["key": .string(B64U.encode(key)), "anchor": .string(B64U.encode(anchor)), "head_seq": .int(Int64(headSeq)),
                     "head_mac": .string(B64U.encode(headMac)), "redacted": .int(Int64(redacted)),
                     "entries": .array(entries.map { .object(["s": .int(Int64($0.seq)), "t": .int($0.tMs), "g": .string($0.stage), "c": .string($0.code),
                                                              "m": .string(B64U.encode($0.mac))]) })])
        }
    }

    static let genesis = Hash.sha256("ob.dk.log.genesis.v1")
    let lock = NSLock()
    let capacity: Int
    var key: Data
    var entries: [Entry] = []
    var anchor = SecureLog.genesis
    var nextSeq: UInt64 = 0
    var headMac = SecureLog.genesis
    var redactedCount = 0

    /// `capacity`: halqa hajmi (standart 96: shifrlangan konvert ~16 KiB); panel kaliti `log_ring_size` (8..512) Engine orqali beriladi.
    public init(capacity: Int = 96, key: Data? = nil) {
        self.capacity = min(512, max(8, capacity))
        self.key = key ?? SecureRandom.bytes(32)
    }

    static func mac(key: Data, seq: UInt64, tMs: Int64, stage: String, code: String, prev: Data) -> Data {
        var m = Data("ob.dk.log.v1".utf8)
        m.append(0)
        withUnsafeBytes(of: seq.bigEndian) { m.append(contentsOf: $0) }
        withUnsafeBytes(of: tMs.bigEndian) { m.append(contentsOf: $0) }
        m.append(contentsOf: Array(stage.utf8)); m.append(0)
        m.append(contentsOf: Array(code.utf8)); m.append(0)
        m.append(prev)
        return Hash.hmacSHA256(key: key, m)
    }

    /// true = kod aynan shu holda yozildi; false = sir naqshi/yaroqsiz: "redacted" yozildi (qiymat saqlanmaydi).
    @discardableResult
    public func append(_ code: String, stage: String = "", tMs: Int64) -> Bool {
        let c = LogFilter.clean(code: code, stage: stage)
        lock.lock(); defer { lock.unlock() }
        if c.redacted { redactedCount += 1 }
        let m = SecureLog.mac(key: key, seq: nextSeq, tMs: tMs, stage: c.stage, code: c.code, prev: headMac)
        entries.append(Entry(seq: nextSeq, tMs: tMs, stage: c.stage, code: c.code, mac: m))
        nextSeq += 1
        headMac = m
        if entries.count > capacity {
            anchor = entries[0].mac
            entries.removeFirst()
        }
        return !c.redacted
    }

    public var count: Int { lock.withLock { entries.count } }

    public func snapshot() -> Snapshot {
        lock.withLock { Snapshot(key: key, anchor: anchor, entries: entries, headSeq: nextSeq, headMac: headMac, redacted: redactedCount) }
    }

    /// Zanjirni qayta hisoblaydi: o'zgartirish, o'chirish, qo'shish, qayta tartiblash, oxirdan kesish.
    public static func verify(_ s: Snapshot) -> LogVerdict {
        guard s.headSeq >= UInt64(s.entries.count) else { return .tampered(at: 0) }
        var expect = s.headSeq - UInt64(s.entries.count)
        var prev = s.anchor
        for (i, e) in s.entries.enumerated() {
            guard e.seq == expect else { return .tampered(at: i) }
            let m = mac(key: s.key, seq: e.seq, tMs: e.tMs, stage: e.stage, code: e.code, prev: prev)
            guard SecureRandom.constantTimeEqual(m, e.mac) else { return .tampered(at: i) }
            prev = e.mac
            expect += 1
        }
        return SecureRandom.constantTimeEqual(prev, s.headMac) ? .ok : .truncated
    }

    public func verify() -> LogVerdict { SecureLog.verify(snapshot()) }

    /// Chiqishda/uninstall'da: xotirani tozalash (kalit ham almashtiriladi).
    public func clear() {
        lock.withLock {
            entries.removeAll(); anchor = SecureLog.genesis; headMac = SecureLog.genesis; nextSeq = 0; redactedCount = 0
            key = SecureRandom.bytes(32)
        }
    }
}
