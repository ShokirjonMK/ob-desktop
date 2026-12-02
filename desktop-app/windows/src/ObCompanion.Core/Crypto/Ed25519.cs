using System;
using System.Numerics;
using System.Security.Cryptography;

namespace ObCompanion.Core.Crypto
{
    /// <summary>
    /// Ed25519 imzo TEKSHIRUVI (RFC 8032 §5.1.7), faqat verify: .NET Framework 4.8 da Ed25519 yo'q,
    /// shuning uchun kichik boshqariladigan amalga oshirish (BigInteger, kengaytirilgan koordinatalar).
    /// Faqat ochiq ma'lumot (imzo, ochiq kalit) bilan ishlaydi, shuning uchun vaqtga sezgirlik muammo emas.
    /// Qat'iy: S &lt; L, kanonik bo'lmagan A/R (y &gt;= p) rad etiladi; kofaktorsiz tenglama [S]B = R + [k]A.
    /// </summary>
    public static class Ed25519
    {
        private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
        private static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493", System.Globalization.CultureInfo.InvariantCulture);
        private static readonly BigInteger D = Mod(-121665 * Inv(121666));
        private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
        private static readonly Point B = BasePoint();

        private struct Point
        {
            public BigInteger X, Y, Z, T;
            public Point(BigInteger x, BigInteger y, BigInteger z, BigInteger t) { X = x; Y = y; Z = z; T = t; }
        }

        public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
        {
            if (publicKey == null || publicKey.Length != 32 || signature == null || signature.Length != 64 || message == null) return false;
            var rBytes = new byte[32];
            var sBytes = new byte[32];
            Buffer.BlockCopy(signature, 0, rBytes, 0, 32);
            Buffer.BlockCopy(signature, 32, sBytes, 0, 32);
            var s = FromLe(sBytes);
            if (s >= L) return false;
            if (!Decode(publicKey, out var a)) return false;
            if (!Decode(rBytes, out var r)) return false;
            byte[] h;
            using (var sha = SHA512.Create())
            {
                var buf = new byte[64 + message.Length];
                Buffer.BlockCopy(rBytes, 0, buf, 0, 32);
                Buffer.BlockCopy(publicKey, 0, buf, 32, 32);
                Buffer.BlockCopy(message, 0, buf, 64, message.Length);
                h = sha.ComputeHash(buf);
            }
            var k = Mod(FromLe(h), L);
            var left = Mul(B, s);
            var right = Add(r, Mul(a, k));
            return Equal(left, right);
        }

        private static BigInteger Mod(BigInteger x) => Mod(x, P);

        private static BigInteger Mod(BigInteger x, BigInteger m)
        {
            var r = BigInteger.Remainder(x, m);
            return r.Sign < 0 ? r + m : r;
        }

        private static BigInteger Inv(BigInteger x) => BigInteger.ModPow(Mod(x), P - 2, P);

        private static BigInteger FromLe(byte[] le)
        {
            var b = new byte[le.Length + 1];
            Buffer.BlockCopy(le, 0, b, 0, le.Length);
            return new BigInteger(b);
        }

        private static Point BasePoint()
        {
            var y = Mod(4 * Inv(5));
            var x = RecoverX(y, 0) ?? throw new InvalidOperationException("ed25519 base");
            return new Point(x, y, 1, Mod(x * y));
        }

        private static BigInteger? RecoverX(BigInteger y, int sign)
        {
            if (y >= P) return null;
            var y2 = y * y % P;
            var u = Mod(y2 - 1);
            var v = Mod(D * y2 + 1);
            var x2 = u * Inv(v) % P;
            if (x2.IsZero) return sign == 1 ? (BigInteger?)null : BigInteger.Zero;
            var x = BigInteger.ModPow(x2, (P + 3) / 8, P);
            if (Mod(x * x - x2) != 0) x = x * SqrtM1 % P;
            if (Mod(x * x - x2) != 0) return null;
            if ((int)(x & 1) != sign) x = P - x;
            return x;
        }

        private static bool Decode(byte[] enc, out Point p)
        {
            p = default;
            var b = (byte[])enc.Clone();
            int sign = b[31] >> 7;
            b[31] &= 0x7F;
            var y = FromLe(b);
            var x = RecoverX(y, sign);
            if (x == null) return false;
            p = new Point(x.Value, y, 1, Mod(x.Value * y));
            return true;
        }

        // Kengaytirilgan koordinatalarda qo'shish (RFC 8032 §5.1.4)
        private static Point Add(Point p, Point q)
        {
            var a = Mod((p.Y - p.X) * (q.Y - q.X));
            var b = Mod((p.Y + p.X) * (q.Y + q.X));
            var c = Mod(2 * p.T * q.T * D);
            var d = Mod(2 * p.Z * q.Z);
            var e = Mod(b - a);
            var f = Mod(d - c);
            var g = Mod(d + c);
            var h = Mod(b + a);
            return new Point(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
        }

        private static Point Mul(Point p, BigInteger s)
        {
            var q = new Point(0, 1, 1, 0);
            var bytes = s.ToByteArray();
            for (int i = bytes.Length * 8 - 1; i >= 0; i--)
            {
                q = Add(q, q);
                if (((bytes[i >> 3] >> (i & 7)) & 1) == 1) q = Add(q, p);
            }
            return q;
        }

        private static bool Equal(Point p, Point q)
            => Mod(p.X * q.Z - q.X * p.Z) == 0 && Mod(p.Y * q.Z - q.Y * p.Z) == 0;
    }
}
