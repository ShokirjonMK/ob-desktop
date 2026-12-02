using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace ObCompanion.Core.Util
{
    /// <summary>Hex, base64url, SHA-256 yordamchilari.</summary>
    public static class Codec
    {
        private static readonly UTF8Encoding Utf8Strict = new UTF8Encoding(false, true);

        public static byte[] Utf8(string s) => Utf8Strict.GetBytes(s);
        public static string FromUtf8(byte[] b) => Utf8Strict.GetString(b);
        public static string FromUtf8(byte[] b, int offset, int count) => Utf8Strict.GetString(b, offset, count);

        public static string Hex(byte[] data)
        {
            var sb = new StringBuilder(data.Length * 2);
            foreach (byte b in data) sb.Append(b.ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }

        public static byte[] FromHex(string hex)
        {
            if (hex == null || hex.Length % 2 != 0) throw new FormatException("hex uzunligi noto'g'ri");
            var r = new byte[hex.Length / 2];
            for (int i = 0; i < r.Length; i++)
            {
                int hi = Nib(hex[2 * i]), lo = Nib(hex[2 * i + 1]);
                if (hi < 0 || lo < 0) throw new FormatException("hex belgisi noto'g'ri");
                r[i] = (byte)((hi << 4) | lo);
            }
            return r;
        }

        private static int Nib(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        public static string B64(byte[] data) => Convert.ToBase64String(data);
        public static byte[] FromB64(string s) => Convert.FromBase64String(s);

        public static string B64Url(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        public static byte[] FromB64Url(string s)
        {
            if (s == null) throw new ArgumentNullException(nameof(s));
            foreach (char c in s)
            {
                bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
                if (!ok) throw new FormatException("base64url belgisi noto'g'ri");
            }
            string t = s.Replace('-', '+').Replace('_', '/');
            switch (t.Length % 4)
            {
                case 0: break;
                case 2: t += "=="; break;
                case 3: t += "="; break;
                default: throw new FormatException("base64url uzunligi noto'g'ri");
            }
            return Convert.FromBase64String(t);
        }

        public static byte[] Sha256(byte[] data)
        {
            using (var h = SHA256.Create()) return h.ComputeHash(data);
        }

        public static byte[] Sha256(string s) => Sha256(Utf8(s));

        public static string Sha256Hex(byte[] data) => Hex(Sha256(data));

        public static byte[] HmacSha256(byte[] key, byte[] data)
        {
            using (var h = new HMACSHA256(key)) return h.ComputeHash(data);
        }

        /// <summary>Doimiy vaqtli taqqoslash (sir/imzo solishtirish uchun).</summary>
        public static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int d = 0;
            for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
            return d == 0;
        }

        public static byte[] Random(int n)
        {
            var b = new byte[n];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            return b;
        }
    }
}
