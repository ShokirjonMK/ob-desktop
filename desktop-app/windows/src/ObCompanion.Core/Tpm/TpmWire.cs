using System;
using System.Collections.Generic;
using System.IO;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Tpm
{
    /// <summary>TPMS_ATTEST tahlili (TPM 2.0 Part 2 §10.12).</summary>
    public sealed class TpmsAttest
    {
        public const uint Magic = 0xff544347;
        public const ushort StAttestQuote = 0x8018;
        public const ushort StAttestCertify = 0x8017;

        public ushort Type;
        public byte[] QualifiedSigner = Array.Empty<byte>();
        public byte[] ExtraData = Array.Empty<byte>();
        public ulong Clock;
        public uint ResetCount, RestartCount;
        public bool Safe;
        public ulong FirmwareVersion;
        // quote
        public ushort PcrHash;
        public List<int> Pcrs = new List<int>();
        public byte[] PcrDigest = Array.Empty<byte>();
        // certify
        public byte[] CertifiedName = Array.Empty<byte>();
        public byte[] CertifiedQualifiedName = Array.Empty<byte>();

        public static TpmsAttest Parse(byte[] b)
        {
            var r = new TpmReader(b);
            if (r.U32() != Magic) throw new FormatException("TPMS_ATTEST magic");
            var a = new TpmsAttest { Type = r.U16() };
            a.QualifiedSigner = r.B2();
            a.ExtraData = r.B2();
            a.Clock = r.U64();
            a.ResetCount = r.U32();
            a.RestartCount = r.U32();
            a.Safe = r.U8() != 0;
            a.FirmwareVersion = r.U64();
            if (a.Type == StAttestQuote)
            {
                uint count = r.U32();
                if (count != 1) throw new FormatException("bitta PCR banki kutilgan");
                a.PcrHash = r.U16();
                int size = r.U8();
                var sel = r.Bytes(size);
                for (int i = 0; i < size * 8; i++) if ((sel[i / 8] & (1 << (i % 8))) != 0) a.Pcrs.Add(i);
                a.PcrDigest = r.B2();
            }
            else if (a.Type == StAttestCertify)
            {
                a.CertifiedName = r.B2();
                a.CertifiedQualifiedName = r.B2();
            }
            else throw new FormatException("kutilmagan attest turi");
            if (!r.End) throw new FormatException("TPMS_ATTEST oxirida ortiqcha bayt");
            return a;
        }
    }

    /// <summary>Katta-endian TPM o'quvchi.</summary>
    public sealed class TpmReader
    {
        private readonly byte[] _b;
        private int _p;
        public TpmReader(byte[] b, int offset = 0) { _b = b; _p = offset; }
        public int Pos => _p;
        public bool End => _p == _b.Length;
        private void Need(int n) { if (_p + n > _b.Length) throw new FormatException("TPM tuzilmasi qisqa"); }
        public byte U8() { Need(1); return _b[_p++]; }
        public ushort U16() { Need(2); var v = (ushort)((_b[_p] << 8) | _b[_p + 1]); _p += 2; return v; }
        public uint U32() { Need(4); var v = (uint)((_b[_p] << 24) | (_b[_p + 1] << 16) | (_b[_p + 2] << 8) | _b[_p + 3]); _p += 4; return v; }
        public ulong U64() { ulong hi = U32(); return (hi << 32) | U32(); }
        public byte[] Bytes(int n) { Need(n); var r = new byte[n]; Buffer.BlockCopy(_b, _p, r, 0, n); _p += n; return r; }
        public byte[] B2() => Bytes(U16());
    }

    /// <summary>Katta-endian TPM yozuvchi.</summary>
    public sealed class TpmWriter
    {
        private readonly MemoryStream _m = new MemoryStream();
        public TpmWriter U8(byte v) { _m.WriteByte(v); return this; }
        public TpmWriter U16(ushort v) { _m.WriteByte((byte)(v >> 8)); _m.WriteByte((byte)v); return this; }
        public TpmWriter U32(uint v) { U16((ushort)(v >> 16)); return U16((ushort)v); }
        public TpmWriter Bytes(byte[] b) { _m.Write(b, 0, b.Length); return this; }
        public TpmWriter B2(byte[] b) { U16((ushort)b.Length); return Bytes(b); }
        public byte[] ToArray() => _m.ToArray();
    }

    /// <summary>
    /// TPM2 buyruqlari (Quote, Certify, PCR_Read) va javob tahlili. Kalit avtorizatsiyasi: bo'sh parolli
    /// TPM_RS_PW sessiyasi (PCP PIN'siz kalitlari uchun [T]: real TPM'da tekshirilsin).
    /// </summary>
    public static class TpmCmd
    {
        public const uint RsPw = 0x40000009;
        public const uint CcQuote = 0x00000158, CcCertify = 0x00000148, CcPcrRead = 0x0000017E;
        public const ushort AlgRsassa = 0x0014;

        private static byte[] PwSession() => new TpmWriter().U32(RsPw).B2(Array.Empty<byte>()).U8(0).B2(Array.Empty<byte>()).ToArray();

        private static byte[] Command(uint cc, uint[] handles, int sessions, byte[] parameters)
        {
            var body = new TpmWriter();
            foreach (var h in handles) body.U32(h);
            if (sessions > 0)
            {
                var auth = new TpmWriter();
                for (int i = 0; i < sessions; i++) auth.Bytes(PwSession());
                var a = auth.ToArray();
                body.U32((uint)a.Length).Bytes(a);
            }
            body.Bytes(parameters);
            var b = body.ToArray();
            return new TpmWriter().U16(sessions > 0 ? (ushort)0x8002 : (ushort)0x8001).U32((uint)(10 + b.Length)).U32(cc).Bytes(b).ToArray();
        }

        public static byte[] PcrSelection(IEnumerable<int> pcrs)
        {
            var sel = new byte[3];
            foreach (int i in pcrs) sel[i / 8] |= (byte)(1 << (i % 8));
            return new TpmWriter().U32(1).U16(TpmStructs.AlgSha256).U8(3).Bytes(sel).ToArray();
        }

        public static byte[] Quote(uint akHandle, byte[] qualifyingData, IEnumerable<int> pcrs, ushort scheme = AlgRsassa)
        {
            var p = new TpmWriter().B2(qualifyingData).U16(scheme).Bytes(SchemeHash(scheme)).Bytes(PcrSelection(pcrs)).ToArray();
            return Command(CcQuote, new[] { akHandle }, 1, p);
        }

        public const ushort AlgNullScheme = 0x0010;

        /// <summary>TPMT_SIG_SCHEME: RSASSA bo'lsa SHA-256 xesh bilan; NULL bo'lsa xeshsiz (imzolovchi kalit shablonidagi sxema ishlatiladi).</summary>
        private static byte[] SchemeHash(ushort scheme) => scheme == AlgNullScheme ? Array.Empty<byte>() : new TpmWriter().U16(TpmStructs.AlgSha256).ToArray();

        public static byte[] Certify(uint objectHandle, uint akHandle, byte[] qualifyingData, ushort scheme = AlgRsassa)
        {
            var p = new TpmWriter().B2(qualifyingData).U16(scheme).Bytes(SchemeHash(scheme)).ToArray();
            return Command(CcCertify, new[] { objectHandle, akHandle }, 2, p);
        }

        public static byte[] PcrRead(IEnumerable<int> pcrs) => Command(CcPcrRead, Array.Empty<uint>(), 0, PcrSelection(pcrs));

        /// <summary>Javob sarlavhasi: rc tekshiriladi, parametrlar boshiga o'quvchi qaytadi.</summary>
        public static TpmReader Response(byte[] resp, int len, bool sessions)
        {
            if (len < 10) throw new FormatException("TPM javobi qisqa");
            var b = new byte[len];
            Buffer.BlockCopy(resp, 0, b, 0, len);
            var r = new TpmReader(b);
            r.U16();
            uint size = r.U32();
            uint rc = r.U32();
            if (rc != 0) throw new TpmException(rc);
            if (size != len) throw new FormatException("TPM javob o'lchami mos emas");
            if (sessions) r.U32(); // parameterSize
            return r;
        }

        /// <summary>Quote/Certify javobi: (TPMS_ATTEST, xom RSA imzo).</summary>
        public static (byte[] attest, byte[] sig) ParseSigned(byte[] resp, int len) { var r = ParseSignedEx(resp, len); return (r.attest, r.sig); }

        /// <summary>Quote/Certify javobi + imzo xeshi (AK sxemasidan: PCP AIK = SHA-1).</summary>
        public static (byte[] attest, byte[] sig, ushort hash) ParseSignedEx(byte[] resp, int len)
        {
            var r = Response(resp, len, true);
            var attest = r.B2();
            ushort alg = r.U16();
            if (alg != AlgRsassa) throw new FormatException("RSASSA imzo kutilgan");
            ushort hash = r.U16();
            if (hash != TpmStructs.AlgSha256 && hash != TpmStructs.AlgSha1) throw new FormatException("SHA-256/SHA-1 kutilgan");
            var sig = r.B2();
            return (attest, sig, hash);
        }

        /// <summary>PCR_Read javobi: tanlangan PCR raqamlari va qiymatlari (bir chaqiruvda ko'pi bilan 8 ta).</summary>
        public static List<KeyValuePair<int, byte[]>> ParsePcrRead(byte[] resp, int len)
        {
            var r = Response(resp, len, false);
            r.U32(); // pcrUpdateCounter
            uint banks = r.U32();
            var got = new List<int>();
            for (uint i = 0; i < banks; i++)
            {
                r.U16();
                int size = r.U8();
                var sel = r.Bytes(size);
                for (int k = 0; k < size * 8; k++) if ((sel[k / 8] & (1 << (k % 8))) != 0) got.Add(k);
            }
            uint n = r.U32();
            if (n != got.Count) throw new FormatException("PCR soni mos emas");
            var res = new List<KeyValuePair<int, byte[]>>();
            for (int i = 0; i < n; i++) res.Add(new KeyValuePair<int, byte[]>(got[i], r.B2()));
            return res;
        }

        /// <summary>PCR digest (quote ichidagi) = SHA-256(qiymatlar tartib bilan qo'shilgan).</summary>
        public static byte[] PcrDigest(IList<byte[]> values, ushort hashAlg = TpmStructs.AlgSha256)
        {
            var w = new TpmWriter();
            foreach (var v in values) w.Bytes(v);
            // TPM2_Quote: pcrDigest = H(imzo sxemasi xeshi)(PCR qiymatlari); PCP AIK = SHA-1 (haqiqiy TPM'da topildi)
            if (hashAlg == TpmStructs.AlgSha1) using (var s = System.Security.Cryptography.SHA1.Create()) return s.ComputeHash(w.ToArray());
            return Codec.Sha256(w.ToArray());
        }
    }

    public sealed class TpmException : Exception
    {
        public uint ResponseCode { get; }
        /// <summary>Windows TBS buyruqni bloklagan (javob kodi 0x80280400): huquq yetmaydi, LocalSystem xizmatida bajarilishi kerak.</summary>
        public bool TbsBlocked => ResponseCode == 0x80280400;
        public TpmException(uint rc) : base("TPM rc=0x" + rc.ToString("X", System.Globalization.CultureInfo.InvariantCulture)) { ResponseCode = rc; }
        public TpmException() : base("TPM") { }
        public TpmException(string message) : base(message) { }
        public TpmException(string message, Exception inner) : base(message, inner) { }
    }
}
