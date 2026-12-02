using System;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Tpm
{
    /// <summary>
    /// TPM2_MakeCredential dasturiy (spec/CRYPTO.md §6.1, server `Desktop\Protocol\Tpm\Credential::make` bilan bayt-bayt bir xil) va
    /// dasturiy ActivateCredential (faqat testlar/soxta TPM). Ilova o'zi MakeCredential qilmaydi: bu probe va testlar uchun.
    /// </summary>
    public static class TpmCredential
    {
        public static readonly byte[] Label = Encoding.ASCII.GetBytes("IDENTITY\0");

        public static byte[] Kdfa(byte[] key, string label, byte[] u, byte[] v, int bits)
        {
            var outp = new byte[bits / 8];
            int len = 0;
            using (var h = new HMACSHA256(key))
            {
                for (uint i = 1; len < outp.Length; i++)
                {
                    var blk = h.ComputeHash(new TpmWriter().U32(i).Bytes(Encoding.ASCII.GetBytes(label)).U8(0).Bytes(u).Bytes(v).U32((uint)bits).ToArray());
                    int n = Math.Min(blk.Length, outp.Length - len);
                    Buffer.BlockCopy(blk, 0, outp, len, n);
                    len += n;
                }
            }
            return outp;
        }

        /// <summary>AES-128-CFB (to'liq blokli qayta aloqa, IV = 0), shifrlash yoki ochish.</summary>
        public static byte[] AesCfb(byte[] key, byte[] data, bool encrypt)
        {
            var outp = new byte[data.Length];
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                using (var e = aes.CreateEncryptor())
                {
                    var fb = new byte[16];
                    var ks = new byte[16];
                    for (int o = 0; o < data.Length; o += 16)
                    {
                        e.TransformBlock(fb, 0, 16, ks, 0);
                        int n = Math.Min(16, data.Length - o);
                        for (int i = 0; i < n; i++) outp[o + i] = (byte)(data[o + i] ^ ks[i]);
                        Buffer.BlockCopy(encrypt ? outp : data, o, fb, 0, n);
                    }
                }
            }
            return outp;
        }

        private static byte[] Mgf1(byte[] seed, int len)
        {
            var o = new byte[len];
            int p = 0;
            for (uint c = 0; p < len; c++)
            {
                var h = Codec.Sha256(new TpmWriter().Bytes(seed).U32(c).ToArray());
                int n = Math.Min(h.Length, len - p);
                Buffer.BlockCopy(h, 0, o, p, n);
                p += n;
            }
            return o;
        }

        public static byte[] OaepEncode(byte[] msg, int k, byte[] label, byte[] oaepSeed)
        {
            const int hLen = 32;
            if (msg.Length > k - 2 * hLen - 2 || oaepSeed.Length != hLen) throw new ArgumentException("OAEP: xabar uzun yoki seed noto'g'ri");
            var db = new byte[k - hLen - 1];
            Buffer.BlockCopy(Codec.Sha256(label), 0, db, 0, hLen);
            db[db.Length - msg.Length - 1] = 1;
            Buffer.BlockCopy(msg, 0, db, db.Length - msg.Length, msg.Length);
            var dbMask = Mgf1(oaepSeed, db.Length);
            for (int i = 0; i < db.Length; i++) db[i] ^= dbMask[i];
            var seedMask = Mgf1(db, hLen);
            var ms = new byte[hLen];
            for (int i = 0; i < hLen; i++) ms[i] = (byte)(oaepSeed[i] ^ seedMask[i]);
            var em = new byte[k];
            Buffer.BlockCopy(ms, 0, em, 1, hLen);
            Buffer.BlockCopy(db, 0, em, 1 + hLen, db.Length);
            return em;
        }

        public static byte[]? OaepDecode(byte[] em, byte[] label)
        {
            const int hLen = 32;
            if (em.Length < 2 * hLen + 2 || em[0] != 0) return null;
            var ms = new byte[hLen];
            var db = new byte[em.Length - hLen - 1];
            Buffer.BlockCopy(em, 1, ms, 0, hLen);
            Buffer.BlockCopy(em, 1 + hLen, db, 0, db.Length);
            var sm = Mgf1(db, hLen);
            for (int i = 0; i < hLen; i++) ms[i] ^= sm[i];
            var dm = Mgf1(ms, db.Length);
            for (int i = 0; i < db.Length; i++) db[i] ^= dm[i];
            var lh = new byte[hLen];
            Buffer.BlockCopy(db, 0, lh, 0, hLen);
            if (!Codec.FixedTimeEquals(lh, Codec.Sha256(label))) return null;
            int p = hLen;
            while (p < db.Length && db[p] == 0) p++;
            if (p >= db.Length || db[p] != 1) return null;
            var m = new byte[db.Length - p - 1];
            Buffer.BlockCopy(db, p + 1, m, 0, m.Length);
            return m;
        }

        private static BigInteger Big(byte[] be)
        {
            var le = new byte[be.Length + 1];
            for (int i = 0; i < be.Length; i++) le[i] = be[be.Length - 1 - i];
            return new BigInteger(le);
        }

        private static byte[] Bytes(BigInteger v, int k)
        {
            var le = v.ToByteArray();
            var be = new byte[k];
            for (int i = 0; i < k && i < le.Length; i++) be[k - 1 - i] = le[i];
            return be;
        }

        /// <summary>Xom RSA: m^e mod n (k bayt).</summary>
        public static byte[] RsaRaw(byte[] modulus, byte[] exponentOrD, byte[] block)
            => Bytes(BigInteger.ModPow(Big(block), Big(exponentOrD), Big(modulus)), modulus.Length);

        /// <summary>MakeCredential natijasi: TPM2B_ID_OBJECT va TPM2B_ENCRYPTED_SECRET (2 baytli prefiks bilan, sim formati).</summary>
        public static (byte[] credentialBlob, byte[] encryptedSecret) Make(byte[] ekTpmtPublic, byte[] akName, byte[] secret, byte[]? seed = null, byte[]? oaepSeed = null)
        {
            var ek = Tpm2.ParsePublic(ekTpmtPublic);
            if (ek.NameAlg != TpmStructs.AlgSha256 || ek.Symmetric != Tpm2.AlgAes || ek.SymBits != 128) throw new FormatException("EK: SHA-256 + AES-128 kutilgan");
            seed ??= Codec.Random(32);
            oaepSeed ??= Codec.Random(32);
            uint e = ek.Exponent == 0 ? 65537 : ek.Exponent;
            var encSeed = RsaRaw(ek.Modulus, TpmStructs.BigEndianTrim(new TpmWriter().U32(e).ToArray()), OaepEncode(seed, ek.Modulus.Length, Label, oaepSeed));
            var symKey = Kdfa(seed, "STORAGE", akName, Array.Empty<byte>(), 128);
            var encIdentity = AesCfb(symKey, new TpmWriter().B2(secret).ToArray(), true);
            var hmacKey = Kdfa(seed, "INTEGRITY", Array.Empty<byte>(), Array.Empty<byte>(), 256);
            byte[] outer = Codec.HmacSha256(hmacKey, new TpmWriter().Bytes(encIdentity).Bytes(akName).ToArray());
            var blob = new TpmWriter().B2(new TpmWriter().B2(outer).Bytes(encIdentity).ToArray()).ToArray();
            return (blob, new TpmWriter().B2(encSeed).ToArray());
        }

        /// <summary>Dasturiy ActivateCredential (soxta TPM): EK maxfiy kaliti (n, d), AK nomi, ikki blob (TPM2B ichki qismi). Butunlik xatosi: null.</summary>
        public static byte[]? Activate(byte[] ekModulus, byte[] ekD, byte[] akName, byte[] credentialBlobBody, byte[] encSeed)
        {
            var seed = OaepDecode(RsaRaw(ekModulus, ekD, encSeed), Label);
            if (seed == null) return null;
            var r = new TpmReader(credentialBlobBody);
            var outer = r.B2();
            var encIdentity = r.Bytes(credentialBlobBody.Length - r.Pos);
            var hmacKey = Kdfa(seed, "INTEGRITY", Array.Empty<byte>(), Array.Empty<byte>(), 256);
            if (!Codec.FixedTimeEquals(outer, Codec.HmacSha256(hmacKey, new TpmWriter().Bytes(encIdentity).Bytes(akName).ToArray()))) return null;
            var plain = AesCfb(Kdfa(seed, "STORAGE", akName, Array.Empty<byte>(), 128), encIdentity, false);
            return new TpmReader(plain).B2();
        }
    }
}
