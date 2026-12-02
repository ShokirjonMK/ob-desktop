using System;
using System.Security.Cryptography;

namespace ObCompanion.Core.Crypto
{
    /// <summary>
    /// RS256 (RSASSA-PKCS1-v1_5 / SHA-256) tekshiruvi SPKI DER ochiq kalit bilan. Ilova o'z TPM imzosini yuborishdan oldin
    /// tekshiradi (noto'g'ri imzo serverga ketmasin) va testlarda vektorlarni tekshirish uchun.
    /// </summary>
    public static class Rs256
    {
        public static bool Verify(byte[] spki, byte[] message, byte[] signature) => Verify(spki, message, signature, HashAlgorithmName.SHA256);

        /// <summary>TPM2 attest imzosi: xesh TPM_ALG_ID bo'yicha (0x000B SHA-256, 0x0004 SHA-1: Windows PCP AIK).</summary>
        public static bool VerifyTpm(byte[] spki, byte[] message, byte[] signature, ushort tpmHashAlg)
            => Verify(spki, message, signature, tpmHashAlg == 0x0004 ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA256);

        public static bool Verify(byte[] spki, byte[] message, byte[] signature, HashAlgorithmName hash)
        {
            if (!TryParseRsaSpki(spki, out var p)) return false;
            using (var rsa = RSA.Create())
            {
                rsa.ImportParameters(p);
                try { return rsa.VerifyData(message, signature, hash, RSASignaturePadding.Pkcs1); }
                catch (CryptographicException) { return false; }
            }
        }

        /// <summary>RSA SubjectPublicKeyInfo DER -> modul va eksponent (qat'iy, minimal tahlil).</summary>
        public static bool TryParseRsaSpki(byte[] der, out RSAParameters p)
        {
            p = default;
            try
            {
                int o = 0;
                var spki = ReadTlv(der, ref o, 0x30);
                if (o != der.Length) return false;
                int i = 0;
                var algo = ReadTlv(spki, ref i, 0x30);
                int a = 0;
                var oid = ReadTlv(algo, ref a, 0x06);
                if (Convert.ToBase64String(oid) != "KoZIhvcNAQEB") return false; // 1.2.840.113549.1.1.1
                var bits = ReadTlv(spki, ref i, 0x03);
                if (bits.Length < 2 || bits[0] != 0) return false;
                var inner = new byte[bits.Length - 1];
                Buffer.BlockCopy(bits, 1, inner, 0, inner.Length);
                int k = 0;
                var seq = ReadTlv(inner, ref k, 0x30);
                int s = 0;
                var n = Unsigned(ReadTlv(seq, ref s, 0x02));
                var e = Unsigned(ReadTlv(seq, ref s, 0x02));
                if (n.Length < 256 || n.Length > 512) return false; // RSA-2048..4096
                p = new RSAParameters { Modulus = n, Exponent = e };
                return true;
            }
            catch (FormatException) { return false; }
            catch (IndexOutOfRangeException) { return false; }
        }

        private static byte[] Unsigned(byte[] v)
        {
            int z = 0;
            while (z < v.Length - 1 && v[z] == 0) z++;
            var r = new byte[v.Length - z];
            Buffer.BlockCopy(v, z, r, 0, r.Length);
            return r;
        }

        private static byte[] ReadTlv(byte[] b, ref int o, byte tag)
        {
            if (o + 2 > b.Length || b[o] != tag) throw new FormatException("DER tegi");
            o++;
            int len = b[o++];
            if (len >= 0x80)
            {
                int n = len & 0x7F;
                if (n == 0 || n > 3) throw new FormatException("DER uzunligi");
                len = 0;
                for (int i = 0; i < n; i++) len = (len << 8) | b[o++];
            }
            if (o + len > b.Length) throw new FormatException("DER qisqa");
            var r = new byte[len];
            Buffer.BlockCopy(b, o, r, 0, len);
            o += len;
            return r;
        }
    }
}
