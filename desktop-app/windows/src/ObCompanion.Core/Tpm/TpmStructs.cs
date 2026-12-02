using System;
using System.Collections.Generic;
using System.IO;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Tpm
{
    /// <summary>
    /// TPM 2.0 tuzilmalari va Windows PCP bloblarini tahlil qilish (platformadan mustaqil, test qilinadi).
    /// Manbalar: TPM 2.0 Library Part 2 (Structures); go-attestation attest/pcp_windows.go (IDBINDING tartibi);
    /// windows-docs-rs NCRYPT_TPM_PLATFORM_ATTESTATION_STATEMENT.
    /// </summary>
    public static class TpmStructs
    {
        public const ushort AlgRsa = 0x0001, AlgSha1 = 0x0004, AlgSha256 = 0x000B, AlgSha384 = 0x000C, AlgNull = 0x0010, AlgEcc = 0x0023;

        /// <summary>PCP_TPM12_IDBINDING (TPM 2.0): TPM2B_PUBLIC, TPM2B_CREATION_DATA, TPM2B_ATTEST (har biri u16 BE prefiksli), qolgani TPMT_SIGNATURE.</summary>
        public static (byte[] pub, byte[] creation, byte[] attest, byte[] sig) ParseIdBinding(byte[] blob)
        {
            if (blob == null || blob.Length < 6) throw new FormatException("IDBINDING juda qisqa");
            if (blob[0] == 1 && blob[1] == 1 && blob[2] == 0 && blob[3] == 0) throw new NotSupportedException("TPM 1.2 IDBINDING qo'llab-quvvatlanmaydi");
            int p = 0;
            byte[] pub = Tpm2B(blob, ref p, includePrefix: true);
            byte[] cr = Tpm2B(blob, ref p, includePrefix: true);
            byte[] at = Tpm2B(blob, ref p, includePrefix: true);
            var sig = new byte[blob.Length - p];
            Buffer.BlockCopy(blob, p, sig, 0, sig.Length);
            if (sig.Length < 4) throw new FormatException("IDBINDING imzosi yo'q");
            return (pub, cr, at, sig);
        }

        private static byte[] Tpm2B(byte[] b, ref int p, bool includePrefix)
        {
            if (p + 2 > b.Length) throw new FormatException("TPM2B prefiksi yo'q");
            int n = (b[p] << 8) | b[p + 1];
            if (p + 2 + n > b.Length) throw new FormatException("TPM2B uzunligi noto'g'ri");
            int start = includePrefix ? p : p + 2;
            int len = includePrefix ? n + 2 : n;
            var r = new byte[len];
            Buffer.BlockCopy(b, start, r, 0, len);
            p += 2 + n;
            return r;
        }

        private static ushort U16(byte[] b, ref int p)
        {
            if (p + 2 > b.Length) throw new FormatException("tuzilma qisqa");
            ushort v = (ushort)((b[p] << 8) | b[p + 1]);
            p += 2;
            return v;
        }

        private static uint U32(byte[] b, ref int p)
        {
            if (p + 4 > b.Length) throw new FormatException("tuzilma qisqa");
            uint v = (uint)((b[p] << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3]);
            p += 4;
            return v;
        }

        /// <summary>TPMT_PUBLIC (TPM2B_PUBLIC dan prefiks olib tashlangan) qismi.</summary>
        public static byte[] PublicAreaBody(byte[] tpm2bPublic)
        {
            int p = 0;
            return Tpm2B(tpm2bPublic, ref p, includePrefix: false);
        }

        /// <summary>TPM nomi: nameAlg (2 bayt) || H_nameAlg(TPMT_PUBLIC).</summary>
        public static byte[] ComputeName(byte[] tpm2bPublic)
        {
            var body = PublicAreaBody(tpm2bPublic);
            int p = 2;
            ushort nameAlg = U16(body, ref p);
            byte[] h;
            switch (nameAlg)
            {
                case AlgSha256: h = Codec.Sha256(body); break;
                case AlgSha1:
                    using (var s = System.Security.Cryptography.SHA1.Create()) h = s.ComputeHash(body);
                    break;
                case AlgSha384:
                    using (var s = System.Security.Cryptography.SHA384.Create()) h = s.ComputeHash(body);
                    break;
                default: throw new NotSupportedException("nameAlg qo'llab-quvvatlanmaydi");
            }
            var name = new byte[2 + h.Length];
            name[0] = (byte)(nameAlg >> 8);
            name[1] = (byte)nameAlg;
            Buffer.BlockCopy(h, 0, name, 2, h.Length);
            return name;
        }

        /// <summary>TPMT_PUBLIC (RSA yoki ECC P-256) -> SubjectPublicKeyInfo DER.</summary>
        public static byte[] PublicAreaToSpki(byte[] tpm2bPublic)
        {
            var b = PublicAreaBody(tpm2bPublic);
            int p = 0;
            ushort type = U16(b, ref p);
            U16(b, ref p); // nameAlg
            U32(b, ref p); // objectAttributes
            Tpm2B(b, ref p, false); // authPolicy
            ushort sym = U16(b, ref p);
            if (sym != AlgNull) { U16(b, ref p); U16(b, ref p); }
            ushort scheme = U16(b, ref p);
            if (scheme != AlgNull) U16(b, ref p);
            if (type == AlgRsa)
            {
                ushort bits = U16(b, ref p);
                uint exp = U32(b, ref p);
                var mod = Tpm2B(b, ref p, false);
                if (mod.Length * 8 != bits) throw new FormatException("RSA modul uzunligi mos emas");
                if (exp == 0) exp = 65537;
                var e = BigEndianTrim(new[] { (byte)(exp >> 24), (byte)(exp >> 16), (byte)(exp >> 8), (byte)exp });
                return Der.RsaSpki(mod, e);
            }
            if (type == AlgEcc)
            {
                ushort curve = U16(b, ref p);
                ushort kdf = U16(b, ref p);
                if (kdf != AlgNull) U16(b, ref p);
                var x = Tpm2B(b, ref p, false);
                var y = Tpm2B(b, ref p, false);
                if (curve != 0x0003) throw new NotSupportedException("faqat NIST P-256");
                return Der.EcP256Spki(LeftPad(x, 32), LeftPad(y, 32));
            }
            throw new NotSupportedException("kalit turi qo'llab-quvvatlanmaydi");
        }

        /// <summary>BCRYPT_RSAPUBLIC_BLOB ("RSA1") -> SubjectPublicKeyInfo DER. PCP_EKPUB shu formatda qaytadi.</summary>
        public static byte[] BcryptRsaPublicToSpki(byte[] blob)
        {
            if (blob == null || blob.Length < 24) throw new FormatException("BCRYPT blob qisqa");
            uint magic = BitConverter.ToUInt32(blob, 0);
            if (magic != 0x31415352) throw new FormatException("RSA1 magic emas");
            int bitLen = (int)BitConverter.ToUInt32(blob, 4);
            int cbExp = (int)BitConverter.ToUInt32(blob, 8);
            int cbMod = (int)BitConverter.ToUInt32(blob, 12);
            if (cbExp <= 0 || cbExp > 8 || cbMod <= 0 || cbMod > 1024 || 24 + cbExp + cbMod > blob.Length) throw new FormatException("BCRYPT blob o'lchami noto'g'ri");
            if (bitLen > cbMod * 8) throw new FormatException("BCRYPT bit uzunligi noto'g'ri");
            var e = new byte[cbExp];
            var n = new byte[cbMod];
            Buffer.BlockCopy(blob, 24, e, 0, cbExp);
            Buffer.BlockCopy(blob, 24 + cbExp, n, 0, cbMod);
            return Der.RsaSpki(n, BigEndianTrim(e));
        }

        /// <summary>TCG EK Credential Profile, shablon L-1 (RSA-2048) EK authPolicy.</summary>
        public static readonly byte[] EkPolicyL1 = Codec.FromHex("837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa");

        /// <summary>
        /// EK TPMT_PUBLIC ni L-1 shabloni + modul bo'yicha quradi (CRYPTO.md §4: ek_pub = TPMT_PUBLIC, prefikssiz).
        /// Windows PCP EK ni BCRYPT blob ko'rinishida beradi; shablon qat'iy bo'lgani uchun TPMT_PUBLIC bir xil baytlarga ega [T: real TPM'da
        /// TPM2_ReadPublic natijasi bilan solishtirilsin; exponent 0 deb faraz qilinadi].
        /// </summary>
        public static byte[] EkTemplateL1(byte[] modulus)
        {
            if (modulus.Length != 256) throw new FormatException("EK RSA-2048 kutilgan");
            return new TpmWriter().U16(AlgRsa).U16(AlgSha256).U32(0x000300B2).B2(EkPolicyL1)
                .U16(0x0006).U16(128).U16(0x0043) // AES-128-CFB
                .U16(AlgNull).U16(2048).U32(0).B2(modulus).ToArray();
        }

        /// <summary>RSA SPKI DER -> modul (Rs256.TryParseRsaSpki orqali).</summary>
        public static byte[] RsaModulus(byte[] spki)
        {
            if (!Crypto.Rs256.TryParseRsaSpki(spki, out var p) || p.Modulus == null) throw new FormatException("RSA SPKI emas");
            return p.Modulus;
        }

        /// <summary>
        /// PCP "OpaqueKeyBlob" (PCP_KEY_BLOB_WIN8: magic 'MPCK', cbHeader @4, cbPublic @16 ...) dan TPMT_PUBLIC (prefikssiz).
        /// Manba: Microsoft PCPTool TpmAtt.h tuzilmasi; go-attestation decodeKeyBlob.
        /// </summary>
        public static byte[] PcpBlobPublic(byte[] blob)
        {
            if (blob == null || blob.Length < 24) throw new FormatException("PCP blob qisqa");
            uint magic = BitConverter.ToUInt32(blob, 0);
            if (magic != 0x4D504350 && magic != 0x4B43504D) throw new FormatException("PCP blob magic emas: " + Codec.Hex(blob).Substring(0, Math.Min(blob.Length, 64) * 2) + " len=" + blob.Length); // haqiqiy Windows 11: "PCPM" (0x4D504350 LE); "MPCK" eski/taxminiy
            int header = (int)BitConverter.ToUInt32(blob, 4);
            int cbPublic = (int)BitConverter.ToUInt32(blob, 16); // PCP_KEY_BLOB_WIN8: magic,cbHeader,pcpType,flags,cbPublic,cbPrivate,...
            if (header < 24 || cbPublic < 4 || header + cbPublic > blob.Length) throw new FormatException("PCP blob o'lchami");
            var pub = new byte[cbPublic];
            Buffer.BlockCopy(blob, header, pub, 0, cbPublic);
            int inner = (pub[0] << 8) | pub[1];
            if (inner == cbPublic - 2)
            {
                var b = new byte[inner];
                Buffer.BlockCopy(pub, 2, b, 0, inner);
                return b;
            }
            return pub;
        }

        /// <summary>TPMT_PUBLIC (prefikssiz) uchun nom: 0x000B || SHA-256(TPMT_PUBLIC).</summary>
        public static byte[] NameOfBody(byte[] tpmtPublic) => ComputeName(new TpmWriter().B2(tpmtPublic).ToArray());

        /// <summary>TPMT_PUBLIC (prefikssiz) -> SPKI.</summary>
        public static byte[] SpkiOfBody(byte[] tpmtPublic) => PublicAreaToSpki(new TpmWriter().B2(tpmtPublic).ToArray());

        /// <summary>BCRYPT_ECCPUBLIC_BLOB (ECS1/ECK1, P-256) -> SPKI DER.</summary>
        public static byte[] BcryptEccP256PublicToSpki(byte[] blob)
        {
            if (blob == null || blob.Length < 8 + 64) throw new FormatException("ECC blob qisqa");
            uint magic = BitConverter.ToUInt32(blob, 0);
            if (magic != 0x31534345 && magic != 0x314B4345) throw new FormatException("P-256 ECC magic emas");
            int cb = (int)BitConverter.ToUInt32(blob, 4);
            if (cb != 32 || blob.Length < 8 + 64) throw new FormatException("ECC o'lcham noto'g'ri");
            var x = new byte[32];
            var y = new byte[32];
            Buffer.BlockCopy(blob, 8, x, 0, 32);
            Buffer.BlockCopy(blob, 40, y, 0, 32);
            return Der.EcP256Spki(x, y);
        }

        /// <summary>
        /// NCRYPT_TPM_PLATFORM_ATTESTATION_STATEMENT: sarlavha 6 x u32 LE (Magic, Version, pcrAlg, cbSignature, cbQuote, cbPcrs),
        /// keyin imzo, quote, PCR'lar (tartib sarlavha maydonlari tartibida deb faraz qilingan [T]: real TPM'da tekshirilsin).
        /// </summary>
        public static QuoteParts ParsePlatformStatement(byte[] raw)
        {
            if (raw == null || raw.Length < 24) throw new FormatException("platforma bayonoti qisqa");
            uint magic = BitConverter.ToUInt32(raw, 0);
            uint version = BitConverter.ToUInt32(raw, 4);
            uint pcrAlg = BitConverter.ToUInt32(raw, 8);
            int cbSig = (int)BitConverter.ToUInt32(raw, 12);
            int cbQuote = (int)BitConverter.ToUInt32(raw, 16);
            int cbPcrs = (int)BitConverter.ToUInt32(raw, 20);
            long total = 24L + cbSig + cbQuote + cbPcrs;
            if (cbSig < 0 || cbQuote < 0 || cbPcrs < 0 || total > raw.Length) throw new FormatException("platforma bayonoti o'lchami noto'g'ri");
            var sig = Slice(raw, 24, cbSig);
            var q = Slice(raw, 24 + cbSig, cbQuote);
            var pcrs = Slice(raw, 24 + cbSig + cbQuote, cbPcrs);
            return new QuoteParts(magic, version, pcrAlg, sig, q, pcrs);
        }

        public readonly struct QuoteParts
        {
            public uint Magic { get; }
            public uint Version { get; }
            public uint PcrAlg { get; }
            public byte[] Signature { get; }
            public byte[] Quote { get; }
            public byte[] Pcrs { get; }
            public QuoteParts(uint m, uint v, uint a, byte[] s, byte[] q, byte[] p) { Magic = m; Version = v; PcrAlg = a; Signature = s; Quote = q; Pcrs = p; }
        }

        private static byte[] Slice(byte[] b, int off, int len)
        {
            var r = new byte[len];
            Buffer.BlockCopy(b, off, r, 0, len);
            return r;
        }

        /// <summary>PCR raqamlari -> 24 bitli niqob (PCP NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK).</summary>
        public static uint PcrMask(IEnumerable<int> pcrs)
        {
            uint m = 0;
            foreach (int i in pcrs)
            {
                if (i < 0 || i > 23) throw new ArgumentOutOfRangeException(nameof(pcrs), "PCR 0..23");
                m |= 1u << i;
            }
            return m;
        }

        public static byte[] BigEndianTrim(byte[] b)
        {
            int i = 0;
            while (i < b.Length - 1 && b[i] == 0) i++;
            return Slice(b, i, b.Length - i);
        }

        public static byte[] LeftPad(byte[] b, int n)
        {
            if (b.Length == n) return b;
            if (b.Length > n) throw new FormatException("koordinata juda uzun");
            var r = new byte[n];
            Buffer.BlockCopy(b, 0, r, n - b.Length, b.Length);
            return r;
        }
    }

    /// <summary>Minimal DER kodlovchi (SPKI uchun yetarli).</summary>
    public static class Der
    {
        private static readonly byte[] OidRsa = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
        private static readonly byte[] OidEcPublicKey = { 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
        private static readonly byte[] OidP256 = { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
        private static readonly byte[] Null = { 0x05, 0x00 };

        public static byte[] RsaSpki(byte[] modulus, byte[] exponent)
        {
            var rsaKey = Tlv(0x30, Concat(Integer(modulus), Integer(exponent)));
            var algo = Tlv(0x30, Concat(OidRsa, Null));
            return Tlv(0x30, Concat(algo, BitString(rsaKey)));
        }

        public static byte[] EcP256Spki(byte[] x, byte[] y)
        {
            var point = new byte[65];
            point[0] = 0x04;
            Buffer.BlockCopy(x, 0, point, 1, 32);
            Buffer.BlockCopy(y, 0, point, 33, 32);
            var algo = Tlv(0x30, Concat(OidEcPublicKey, OidP256));
            return Tlv(0x30, Concat(algo, BitString(point)));
        }

        public static byte[] Integer(byte[] unsignedBigEndian)
        {
            var v = TpmStructs.BigEndianTrim(unsignedBigEndian);
            if ((v[0] & 0x80) != 0) v = Concat(new byte[] { 0 }, v);
            return Tlv(0x02, v);
        }

        public static byte[] BitString(byte[] content) => Tlv(0x03, Concat(new byte[] { 0 }, content));

        public static byte[] Tlv(byte tag, byte[] content)
        {
            using (var ms = new MemoryStream())
            {
                ms.WriteByte(tag);
                int n = content.Length;
                if (n < 0x80) ms.WriteByte((byte)n);
                else if (n <= 0xFF) { ms.WriteByte(0x81); ms.WriteByte((byte)n); }
                else if (n <= 0xFFFF) { ms.WriteByte(0x82); ms.WriteByte((byte)(n >> 8)); ms.WriteByte((byte)n); }
                else { ms.WriteByte(0x83); ms.WriteByte((byte)(n >> 16)); ms.WriteByte((byte)(n >> 8)); ms.WriteByte((byte)n); }
                ms.Write(content, 0, n);
                return ms.ToArray();
            }
        }

        public static byte[] Concat(params byte[][] parts)
        {
            int n = 0;
            foreach (var p in parts) n += p.Length;
            var r = new byte[n];
            int o = 0;
            foreach (var p in parts) { Buffer.BlockCopy(p, 0, r, o, p.Length); o += p.Length; }
            return r;
        }
    }
}
