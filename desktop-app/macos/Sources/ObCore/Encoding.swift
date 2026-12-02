// base64url (paddingsiz, qat'iy: CRYPTO.md §3), hex (kichik harf), xavfsiz tasodifiy baytlar.
import Foundation

public enum B64U {
    public static func encode(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Qat'iy: faqat [A-Za-z0-9_-], `=`/`+`/`/`/bo'shliq rad, uzunlik % 4 != 1.
    public static func decode(_ s: String) -> Data? {
        let u = Array(s.utf8)
        if u.count % 4 == 1 { return nil }
        for c in u where !((0x41...0x5a).contains(c) || (0x61...0x7a).contains(c) || (0x30...0x39).contains(c) || c == 0x2d || c == 0x5f) {
            return nil
        }
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.utf8.count % 4 != 0 { t += "=" }
        guard let d = Data(base64Encoded: t) else { return nil }
        // kanonik: qayta kodlash bir xil bo'lsin (ortiqcha bitlar yo'q)
        return encode(d) == s ? d : nil
    }

    /// Apple keyId (standart base64, padding bilan) -> base64url.
    public static func fromStandard(_ s: String) -> String? {
        guard let d = Data(base64Encoded: s) else { return nil }
        return encode(d)
    }
}

public enum Hex {
    public static func encode(_ d: Data) -> String {
        let digits = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        out.reserveCapacity(d.count * 2)
        for b in d { out.append(digits[Int(b >> 4)]); out.append(digits[Int(b & 15)]) }
        return String(decoding: out, as: UTF8.self)
    }

    public static func decode(_ s: String) -> Data? {
        let u = Array(s.utf8)
        guard u.count % 2 == 0 else { return nil }
        var out = Data(capacity: u.count / 2)
        var i = 0
        func nib(_ c: UInt8) -> UInt8? {
            switch c {
            case 0x30...0x39: return c - 0x30
            case 0x61...0x66: return c - 0x61 + 10
            case 0x41...0x46: return c - 0x41 + 10
            default: return nil
            }
        }
        while i < u.count {
            guard let h = nib(u[i]), let l = nib(u[i + 1]) else { return nil }
            out.append(h << 4 | l)
            i += 2
        }
        return out
    }
}

public enum SecureRandom {
    /// OS CSPRNG (Darwin: arc4random_buf = SecRandom manbasi; Linux: getrandom orqali SystemRandomNumberGenerator).
    public static func bytes(_ n: Int) -> Data {
        var g = SystemRandomNumberGenerator()
        var d = Data(count: n)
        for i in 0..<n { d[i] = UInt8.random(in: 0...255, using: &g) }
        return d
    }

    public static func nonce16() -> String { B64U.encode(bytes(16)) }
    public static func nonce32() -> String { B64U.encode(bytes(32)) }

    /// Doimiy vaqtli solishtirish (CRYPTO.md §11).
    public static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var r: UInt8 = 0
        for (x, y) in zip(a, b) { r |= x ^ y }
        return r == 0
    }
}
