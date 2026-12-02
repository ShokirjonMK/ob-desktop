using System;
using System.Security.Cryptography;

namespace ObCompanion.Core.Crypto
{
    /// <summary>
    /// AES-256-GCM (NIST SP 800-38D), faqat shifrlash, 96-bit nonce, 128-bit teg. net48 da AesGcm yo'q; blok shifri sifatida tizim AES (ECB),
    /// GHASH qo'lda. Hajm kichik (diagnostika, 256 KiB gacha), shuning uchun oddiy bit-bit ko'paytirish yetarli.
    /// </summary>
    public static class AesGcmManaged
    {
        /// <summary>Qaytaradi: shifrlangan matn || 16 bayt teg.</summary>
        public static byte[] Encrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext)
        {
            if (key.Length != 32) throw new ArgumentException("kalit 32 bayt", nameof(key));
            if (nonce.Length != 12) throw new ArgumentException("nonce 12 bayt", nameof(nonce));
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                using (var enc = aes.CreateEncryptor())
                {
                    var h = Block(enc, new byte[16]);
                    var j0 = new byte[16];
                    Array.Copy(nonce, j0, 12);
                    j0[15] = 1;
                    var ct = new byte[plaintext.Length];
                    var ctr = (byte[])j0.Clone();
                    for (int off = 0; off < plaintext.Length; off += 16)
                    {
                        Inc32(ctr);
                        var ks = Block(enc, ctr);
                        int n = Math.Min(16, plaintext.Length - off);
                        for (int i = 0; i < n; i++) ct[off + i] = (byte)(plaintext[off + i] ^ ks[i]);
                    }
                    var s = GHash(h, aad, ct);
                    var ek = Block(enc, j0);
                    var res = new byte[ct.Length + 16];
                    Array.Copy(ct, res, ct.Length);
                    for (int i = 0; i < 16; i++) res[ct.Length + i] = (byte)(s[i] ^ ek[i]);
                    return res;
                }
            }
        }

        private static byte[] Block(ICryptoTransform enc, byte[] input) => enc.TransformFinalBlock(input, 0, 16);

        private static void Inc32(byte[] b)
        {
            for (int i = 15; i >= 12; i--) { if (++b[i] != 0) break; }
        }

        private static byte[] GHash(byte[] h, byte[] aad, byte[] ct)
        {
            var y = new byte[16];
            Absorb(y, h, aad);
            Absorb(y, h, ct);
            var lens = new byte[16];
            ulong a = (ulong)aad.Length * 8, c = (ulong)ct.Length * 8;
            for (int i = 0; i < 8; i++) { lens[7 - i] = (byte)(a >> (8 * i)); lens[15 - i] = (byte)(c >> (8 * i)); }
            Xor(y, lens);
            return Mul(y, h);
        }

        private static void Absorb(byte[] y, byte[] h, byte[] data)
        {
            for (int off = 0; off < data.Length; off += 16)
            {
                var blk = new byte[16];
                Array.Copy(data, off, blk, 0, Math.Min(16, data.Length - off));
                Xor(y, blk);
                var m = Mul(y, h);
                Array.Copy(m, y, 16);
            }
        }

        private static void Xor(byte[] a, byte[] b) { for (int i = 0; i < 16; i++) a[i] ^= b[i]; }

        /// <summary>GF(2^128) ko'paytirish (SP 800-38D, 1-algoritm).</summary>
        private static byte[] Mul(byte[] x, byte[] y)
        {
            var z = new byte[16];
            var v = (byte[])y.Clone();
            for (int i = 0; i < 128; i++)
            {
                if (((x[i / 8] >> (7 - i % 8)) & 1) != 0) Xor(z, v);
                bool lsb = (v[15] & 1) != 0;
                for (int j = 15; j > 0; j--) v[j] = (byte)((v[j] >> 1) | (v[j - 1] << 7));
                v[0] >>= 1;
                if (lsb) v[0] ^= 0xE1;
            }
            return z;
        }
    }
}
