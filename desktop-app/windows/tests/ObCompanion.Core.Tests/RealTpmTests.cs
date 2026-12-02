using System;
using System.Linq;
using System.Security.Cryptography;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Tpm;
using ObCompanion.Core.Util;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>Haqiqiy TPM (Intel PTT, Windows 11) da topilgan xatti-harakatlar: PCP "PCPM" blob, SHA-1 AIK sxemasi.</summary>
    public class RealTpmTests
    {
        // Haqiqiy NCryptExportKey("OpaqueKeyBlob") sarlavhasi (56 bayt) + TPM2B_PUBLIC (RSA-2048, scheme NULL): maxfiy qism yo'q
        private static byte[] PcpBlob(byte[] tpmt, uint magic = 0x4D504350)
        {
            var w = new System.IO.MemoryStream();
            void U32(uint v) => w.Write(BitConverter.GetBytes(v), 0, 4);
            U32(magic); U32(56); U32(2); U32(2); U32((uint)tpmt.Length + 2); U32(224); U32(0); U32(0); U32(176);
            for (int i = 0; i < 5; i++) U32(0);
            w.WriteByte((byte)(tpmt.Length >> 8)); w.WriteByte((byte)tpmt.Length); w.Write(tpmt, 0, tpmt.Length);
            w.Write(new byte[224 + 176], 0, 224 + 176);
            return w.ToArray();
        }

        private static byte[] Tpmt(ushort scheme, ushort schemeHash, byte[] n)
        {
            var w = new TpmWriter().U16(TpmStructs.AlgRsa).U16(TpmStructs.AlgSha256).U32(0x00040472).B2(new byte[32]).U16(TpmStructs.AlgNull).U16(scheme);
            if (scheme != TpmStructs.AlgNull) w.U16(schemeHash);
            return w.U16(2048).U32(0).B2(n).ToArray();
        }

        [Fact]
        public void Pcp_blob_pcpm_magic_and_header_give_tpmt_public()
        {
            var n = Codec.Random(256); n[0] |= 0x80;
            var tpmt = Tpmt(TpmStructs.AlgNull, 0, n);
            Assert.Equal(tpmt, TpmStructs.PcpBlobPublic(PcpBlob(tpmt)));
            Assert.Equal(tpmt, TpmStructs.PcpBlobPublic(PcpBlob(tpmt, 0x4B43504D))); // eski taxminiy "MPCK" ham
            Assert.Throws<FormatException>(() => TpmStructs.PcpBlobPublic(PcpBlob(tpmt, 0x12345678)));
        }

        [Fact]
        public void Null_scheme_certify_and_quote_have_no_hash_field()
        {
            var q256 = TpmCmd.Quote(0x80000001, new byte[32], new[] { 0 });
            var qNull = TpmCmd.Quote(0x80000001, new byte[32], new[] { 0 }, TpmCmd.AlgNullScheme);
            Assert.Equal(q256.Length - 2, qNull.Length);
            var c256 = TpmCmd.Certify(0x80000002, 0x80000001, new byte[32]);
            var cNull = TpmCmd.Certify(0x80000002, 0x80000001, new byte[32], TpmCmd.AlgNullScheme);
            Assert.Equal(c256.Length - 2, cNull.Length);
        }

        [Fact]
        public void Signed_response_with_sha1_scheme_parses_and_verifies()
        {
            using (var rsa = RSA.Create(2048))
            {
                var attest = Codec.Random(133);
                var sig = rsa.SignData(attest, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
                var param = new TpmWriter().B2(attest).U16(TpmCmd.AlgRsassa).U16(TpmStructs.AlgSha1).B2(sig).ToArray();
                var resp = new TpmWriter().U16(0x8002).U32((uint)(10 + 4 + param.Length)).U32(0).U32((uint)param.Length).Bytes(param).ToArray();
                var (a, s, h) = TpmCmd.ParseSignedEx(resp, resp.Length);
                Assert.Equal(TpmStructs.AlgSha1, h);
                var spki = rsa.ExportSubjectPublicKeyInfo();
                Assert.True(Rs256.VerifyTpm(spki, a, s, h));
                Assert.False(Rs256.VerifyTpm(spki, a, s, TpmStructs.AlgSha256));
            }
        }

        [Fact]
        public void Quote_pcr_digest_uses_scheme_hash()
        {
            var vals = Enumerable.Range(0, 3).Select(i => Codec.Sha256(new[] { (byte)i })).ToList();
            var cat = vals.SelectMany(x => x).ToArray();
            using (var s1 = SHA1.Create()) Assert.Equal(s1.ComputeHash(cat), TpmCmd.PcrDigest(vals, TpmStructs.AlgSha1));
            Assert.Equal(Codec.Sha256(cat), TpmCmd.PcrDigest(vals));
        }
    }
}
