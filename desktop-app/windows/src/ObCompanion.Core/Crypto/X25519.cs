using System;
using System.Numerics;

namespace ObCompanion.Core.Crypto
{
    /// <summary>
    /// X25519 (RFC 7748, Montgomery narvon). Faqat bir martalik (ephemeral) kalit bilan diagnostika konverti uchun: kalit bir marta ishlatiladi,
    /// shuning uchun doimiy-vaqt talab qilinmaydi (BigInteger). net48 da X25519 yo'q.
    /// </summary>
    public static class X25519
    {
        private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
        private static readonly BigInteger A24 = 121665;

        public static byte[] PublicKey(byte[] priv)
        {
            var nine = new byte[32];
            nine[0] = 9;
            return ScalarMult(priv, nine);
        }

        public static byte[] ScalarMult(byte[] scalar, byte[] u)
        {
            if (scalar == null || scalar.Length != 32) throw new ArgumentException("scalar 32 bayt", nameof(scalar));
            if (u == null || u.Length != 32) throw new ArgumentException("u 32 bayt", nameof(u));
            var k = (byte[])scalar.Clone();
            k[0] &= 248; k[31] &= 127; k[31] |= 64;
            var uc = (byte[])u.Clone();
            uc[31] &= 127;
            BigInteger kn = Decode(k), x1 = Decode(uc) % P;
            BigInteger x2 = 1, z2 = 0, x3 = x1, z3 = 1;
            bool swap = false;
            for (int t = 254; t >= 0; t--)
            {
                bool kt = !((kn >> t) & 1).IsZero;
                if (swap != kt) { var a = x2; x2 = x3; x3 = a; a = z2; z2 = z3; z3 = a; }
                swap = kt;
                BigInteger A = (x2 + z2) % P, AA = A * A % P, B = Mod(x2 - z2), BB = B * B % P, E = Mod(AA - BB);
                BigInteger C = (x3 + z3) % P, D = Mod(x3 - z3), DA = D * A % P, CB = C * B % P;
                BigInteger s = (DA + CB) % P, d = Mod(DA - CB);
                x3 = s * s % P;
                z3 = x1 * (d * d % P) % P;
                x2 = AA * BB % P;
                z2 = E * ((AA + A24 * E) % P) % P;
            }
            if (swap) { var a = x2; x2 = x3; x3 = a; a = z2; z2 = z3; z3 = a; }
            BigInteger r = x2 * BigInteger.ModPow(z2, P - 2, P) % P;
            return Encode(r);
        }

        private static BigInteger Mod(BigInteger v) { var r = v % P; return r.Sign < 0 ? r + P : r; }

        private static BigInteger Decode(byte[] le)
        {
            var b = new byte[33];
            Array.Copy(le, b, 32);
            return new BigInteger(b);
        }

        private static byte[] Encode(BigInteger v)
        {
            var b = v.ToByteArray();
            var r = new byte[32];
            Array.Copy(b, r, Math.Min(32, b.Length));
            return r;
        }
    }
}
