using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Tpm;
using ObCompanion.Core.Util;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>
    /// Xom TPM2 qatlami (PCP'siz): buyruq marshallingi, MakeCredential spec vektori, va <see cref="RawTpmAttestor"/> to'liq oqimi
    /// soxta TPM transporti ustida (buyruqlarni baytlardan tahlil qilib, dasturiy RSA bilan javob beradi).
    /// Haqiqiy Intel PTT natijalari: ob-docs/hisobot/2026-11-27-desktop-windows-tpm-qatlami.md.
    /// </summary>
    public class RawTpmTests
    {
        [Fact]
        public void Make_credential_matches_spec_vector_and_software_activation()
        {
            var v = Spec.Vectors("credential.json");
            var i = v.Obj("inputs");
            var (blob, sec) = TpmCredential.Make(Codec.FromB64Url(i.Str("ek_tpmt_public_b64u")), Codec.FromHex(i.Str("ak_name_hex")),
                Codec.FromHex(i.Str("secret_hex")), Codec.FromHex(i.Str("seed_hex")), Codec.FromHex(i.Str("oaep_seed_hex")));
            Assert.Equal(v.Obj("expect").Str("credential_blob_hex"), Codec.Hex(blob));
            Assert.Equal(v.Obj("expect").Str("encrypted_secret_hex"), Codec.Hex(sec));
            Assert.Equal(v.Obj("intermediate").Obj("kdfa_example").Str("out_hex"),
                Codec.Hex(TpmCredential.Kdfa(Codec.FromHex(i.Str("seed_hex")), "STORAGE", Codec.FromHex(i.Str("ak_name_hex")), Array.Empty<byte>(), 128)));

            using var ek = ObCompanion.Testing.SoftTpm.FromJwk(Spec.Vectors("keys.json").Obj("ek").Obj("private_jwk_TEST_ONLY"));
            var p = ek.ExportParameters(true);
            var got = TpmCredential.Activate(p.Modulus!, p.D!, Codec.FromHex(i.Str("ak_name_hex")), blob.Skip(2).ToArray(), sec.Skip(2).ToArray());
            Assert.Equal(i.Str("secret_hex"), Codec.Hex(got!));
            Assert.Null(TpmCredential.Activate(p.Modulus!, p.D!, Codec.FromHex(v.Obj("negative").Str("activation_with_other_name_hex")), blob.Skip(2).ToArray(), sec.Skip(2).ToArray()));
        }

        [Fact]
        public void Command_bytes_are_exact()
        {
            // StartAuthSession(NULL, NULL, nonce 16x00, salt bo'sh, policy, sym NULL, SHA-256)
            Assert.Equal("80010000002b00000176" + "4000000740000007" + "0010" + new string('0', 32) + "0000" + "01" + "0010" + "000b",
                Codec.Hex(Tpm2.StartPolicySession(new byte[16])));
            // PolicySecret(ENDORSEMENT, session; pw auth) nonceTPM/cpHash/policyRef bo'sh, expiration 0
            Assert.Equal("80020000002900000151" + "4000000b03000000" + "00000009" + "400000090000000000" + "000000000000" + "00000000",
                Codec.Hex(Tpm2.PolicySecretEndorsement(0x03000000)));
            // ActivateCredential(AK, EK; pw + policy(continueSession=0)), cred = 01 02, secret = 03
            Assert.Equal("80020000002f00000147" + "8000000181010001" + "00000012" + "400000090000000000" + "030000000000000000" + "00020102" + "000103",
                Codec.Hex(Tpm2.ActivateCredential(0x80000001, 0x81010001, 0x03000000, new byte[] { 1, 2 }, new byte[] { 3 })));
            // Sign: digest, inScheme NULL, validation = TPMT_TK_HASHCHECK(NULL)
            Assert.EndsWith("0002aabb" + "0010" + "8024" + "40000007" + "0000", Codec.Hex(Tpm2.Sign(0x80000002, new byte[] { 0xaa, 0xbb })), StringComparison.Ordinal);
            // AK shabloni: RSA, SHA-256, 0x00050472, RSASSA/SHA-256, 2048, e=0, unique bo'sh
            Assert.Equal("0001" + "000b" + "00050472" + "0000" + "0010" + "0014" + "000b" + "0800" + "00000000" + "0000", Codec.Hex(Tpm2.SigningTemplate(true)));
            Assert.Equal(0x00040472u, Tpm2.ParsePublic(Tpm2.SigningTemplate(false)).Attributes);
        }

        [Fact]
        public void Rc_names()
        {
            Assert.Equal("TPM_RC_INTEGRITY", Tpm2.RcName(0x9F));
            Assert.Equal("TPM_RC_INTEGRITY", Tpm2.RcName(0x1DF)); // parametr 1
            Assert.Equal("TPM_RC_HANDLE", Tpm2.RcName(0x18B));
            Assert.Equal("TPM_RC_RETRY", Tpm2.RcName(0x922));
            Assert.Equal("TBS_0x80280400", Tpm2.RcName(0x80280400));
            Assert.True(new TpmException(0x80280400).TbsBlocked);
        }

        [Fact]
        public void Full_flow_on_fake_tpm()
        {
            using var fake = new FakeTpm();
            using var att = new RawTpmAttestor(fake, () => (new List<byte[]> { new byte[] { 0x30, 0x03, 1, 2, 3 } }, "os_store"));
            var reg = att.Register();
            Assert.True(reg.Ek.Persistent);
            Assert.Equal("os_store", reg.Ek.CertSource); // NV bo'sh -> fallback
            Assert.Equal(fake.EkPublic, reg.Ek.Public);
            Assert.Equal(Tpm2.AkAttributes, Tpm2.ParsePublic(reg.Ak.Public).Attributes);
            Assert.Equal(0x000b, (reg.Ak.Name[0] << 8) | reg.Ak.Name[1]);
            Assert.Equal(Codec.Sha256(reg.Ak.Public), reg.Ak.Name.Skip(2).ToArray());

            // server tomoni: MakeCredential -> ilova: ActivateCredential
            var secret = Codec.Random(32);
            var (cb, es) = TpmCredential.Make(reg.Ek.Public, reg.Ak.Name, secret);
            Assert.Equal(secret, att.ActivateCredential(reg.Ak, cb, es));
            var other = (byte[])reg.Ak.Name.Clone(); other[5] ^= 1;
            var (cb2, es2) = TpmCredential.Make(reg.Ek.Public, other, secret);
            var ex = Assert.Throws<TpmException>(() => att.ActivateCredential(reg.Ak, cb2, es2));
            Assert.Equal(0x9Fu, ex.ResponseCode);
            Assert.Throws<ArgumentException>(() => att.ActivateCredential(reg.Ak, cb.Skip(2).ToArray(), es));

            var qd = Codec.Random(32);
            var c = att.Certify(reg.Dsk, reg.Ak, qd);
            var ca = TpmsAttest.Parse(c.Attest);
            Assert.Equal(reg.Dsk.Name, ca.CertifiedName);
            Assert.Equal(qd, ca.ExtraData);
            Assert.True(Rs256.VerifyTpm(reg.Ak.Spki, c.Attest, c.Signature, c.SigHash));

            var q = att.Quote(reg.Ak, qd, new[] { 7, 0, 1, 2, 3, 4, 5, 6, 8 });
            var qa = TpmsAttest.Parse(q.Attest);
            Assert.Equal(Enumerable.Range(0, 9), qa.Pcrs);
            Assert.Equal(9, q.PcrValues.Count);
            Assert.Equal(TpmCmd.PcrDigest(q.PcrValues), qa.PcrDigest);

            var msg = Codec.Utf8("ob.dk.req.v1\0{}");
            Assert.True(Rs256.Verify(reg.Dsk.Spki, msg, att.SignRs256(reg.Dsk, msg)));

            // diskdan qayta yuklash (xizmat qayta ishga tushdi)
            var dsk2 = RawTpmKey.Deserialize(reg.Dsk.Serialize());
            Assert.Equal(reg.Dsk.Name, dsk2.Name);
            Assert.True(Rs256.Verify(dsk2.Spki, msg, att.SignRs256(dsk2, msg)));
            Assert.Equal(0, fake.LoadedObjects); // hammasi flush qilingan
            Assert.Equal(0, fake.OpenSessions);
        }

        [Fact]
        public void Key_under_other_srk_is_lost()
        {
            RawTpmKey dsk;
            using (var f1 = new FakeTpm())
            using (var a1 = new RawTpmAttestor(f1)) dsk = a1.CreateDsk();
            using var f2 = new FakeTpm(); // boshqa SRK (TPM tozalangan)
            using var a2 = new RawTpmAttestor(f2);
            Assert.Throws<TpmKeyLostException>(() => a2.SignRs256(dsk, new byte[1]));
            Assert.Throws<FormatException>(() => RawTpmKey.Deserialize(new byte[] { 1, 2, 3, 4 }));
        }

        [Fact]
        public void Tbs_blocked_activate_surfaces_rc()
        {
            using var fake = new FakeTpm { BlockActivate = true };
            using var att = new RawTpmAttestor(fake);
            var ek = att.ReadEk();
            var ak = att.CreateAk();
            var (cb, es) = TpmCredential.Make(ek.Public, ak.Name, new byte[32]);
            var ex = Assert.Throws<TpmException>(() => att.ActivateCredential(ak, cb, es));
            Assert.True(ex.TbsBlocked);
            Assert.Equal(0, fake.OpenSessions); // muvaffaqiyatsiz sessiya flush qilingan
            Assert.Equal(0, fake.LoadedObjects);
        }

        /// <summary>
        /// Soxta TPM: buyruq baytlarini tahlil qiladi (sarlavha, handle'lar, auth maydoni, parametrlar) va TPM 2.0 Part 3 bo'yicha javob
        /// tuzadi. EK/AK/DSK dasturiy RSA. Faqat <see cref="RawTpmAttestor"/> ishlatadigan buyruqlar.
        /// </summary>
        private sealed class FakeTpm : ITpmTransport, IDisposable
        {
            private readonly RSA _ek = RSA.Create(2048);
            private readonly byte[] _srkPub;
            private readonly Dictionary<string, RSA> _keys = new Dictionary<string, RSA>();
            private readonly Dictionary<uint, (byte[] pub, RSA rsa)> _loaded = new Dictionary<uint, (byte[], RSA)>();
            private readonly Dictionary<uint, bool> _sessions = new Dictionary<uint, bool>();
            private readonly byte[][] _pcrs = Enumerable.Range(0, 24).Select(i => Codec.Sha256(new[] { (byte)i })).ToArray();
            private uint _next = 0x80000000, _nextSession = 0x03000000;
            public bool BlockActivate { get; set; }
            public byte[] EkPublic { get; }
            public int LoadedObjects => _loaded.Count;
            public int OpenSessions => _sessions.Count;

            public FakeTpm()
            {
                EkPublic = TpmStructs.EkTemplateL1(TpmStructs.LeftPad(_ek.ExportParameters(false).Modulus!, 256));
                var m = Codec.Random(256);
                _srkPub = new TpmWriter().U16(TpmStructs.AlgRsa).U16(TpmStructs.AlgSha256).U32(Tpm2.SrkAttributes).B2(Array.Empty<byte>())
                    .U16(Tpm2.AlgAes).U16(128).U16(Tpm2.AlgCfb).U16(TpmStructs.AlgNull).U16(2048).U32(0).B2(m).ToArray();
            }

            private static readonly Dictionary<uint, int> Handles = new Dictionary<uint, int>
            {
                [Tpm2.CcReadPublic] = 1, [Tpm2.CcCreate] = 1, [Tpm2.CcLoad] = 1, [Tpm2.CcFlushContext] = 0, [Tpm2.CcStartAuthSession] = 2,
                [Tpm2.CcPolicySecret] = 2, [Tpm2.CcActivateCredential] = 2, [Tpm2.CcCertify] = 2, [Tpm2.CcQuote] = 1, [Tpm2.CcPcrRead] = 0,
                [Tpm2.CcSign] = 1, [Tpm2.CcNvReadPublic] = 1, [Tpm2.CcCreatePrimary] = 1,
            };

            private static byte[] Rc(uint rc) => new TpmWriter().U16(Tpm2.StNoSessions).U32(10).U32(rc).ToArray();

            private static byte[] Ok(bool sessions, int nSessions, byte[] parameters, params uint[] handles)
            {
                var w = new TpmWriter();
                foreach (var h in handles) w.U32(h);
                if (sessions) w.U32((uint)parameters.Length);
                w.Bytes(parameters);
                if (sessions) for (int i = 0; i < nSessions; i++) w.B2(Array.Empty<byte>()).U8(0).B2(Array.Empty<byte>());
                var b = w.ToArray();
                return new TpmWriter().U16(sessions ? Tpm2.StSessions : Tpm2.StNoSessions).U32((uint)(10 + b.Length)).U32(0).Bytes(b).ToArray();
            }

            private static byte[] Name(byte[] pub) => TpmStructs.NameOfBody(pub);

            public byte[] Submit(byte[] cmd)
            {
                var r = new TpmReader(cmd);
                ushort tag = r.U16();
                Assert.Equal((uint)cmd.Length, r.U32());
                uint cc = r.U32();
                var h = new uint[Handles[cc]];
                for (int i = 0; i < h.Length; i++) h[i] = r.U32();
                bool s = tag == Tpm2.StSessions;
                var auths = new List<uint>();
                if (s)
                {
                    var a = new TpmReader(r.Bytes((int)r.U32()));
                    while (!a.End) { auths.Add(a.U32()); a.B2(); a.U8(); a.B2(); }
                }
                switch (cc)
                {
                    case Tpm2.CcReadPublic:
                        if (h[0] == Tpm2.SrkHandle) return Ok(false, 0, new TpmWriter().B2(_srkPub).B2(Name(_srkPub)).B2(new byte[34]).ToArray());
                        if (h[0] == Tpm2.EkHandle) return Ok(false, 0, new TpmWriter().B2(EkPublic).B2(Name(EkPublic)).B2(new byte[34]).ToArray());
                        return Rc(0x18B);
                    case Tpm2.CcNvReadPublic: return Rc(0x18B);
                    case Tpm2.CcCreate:
                    {
                        Assert.Equal(Tpm2.SrkHandle, h[0]);
                        Assert.Equal(new uint[] { Tpm2.RsPw }, auths);
                        r.B2(); // inSensitive
                        var t = Tpm2.ParsePublic(r.B2());
                        var rsa = RSA.Create(2048);
                        var pub = new TpmWriter().U16(t.Type).U16(t.NameAlg).U32(t.Attributes).B2(t.AuthPolicy).U16(TpmStructs.AlgNull)
                            .U16(t.Scheme).U16(t.SchemeHash).U16(2048).U32(0).B2(TpmStructs.LeftPad(rsa.ExportParameters(false).Modulus!, 256)).ToArray();
                        var priv = Codec.Random(16);
                        _keys[Codec.Hex(_srkPub) + Codec.Hex(priv)] = rsa;
                        var p = new TpmWriter().B2(priv).B2(pub).B2(Array.Empty<byte>()).B2(Array.Empty<byte>()).U16(0x8021).U32(Tpm2.RhOwner).B2(Array.Empty<byte>()).ToArray();
                        return Ok(true, 1, p);
                    }
                    case Tpm2.CcLoad:
                    {
                        var priv = r.B2();
                        var pub = r.B2();
                        if (!_keys.TryGetValue(Codec.Hex(_srkPub) + Codec.Hex(priv), out var rsa)) return Rc(0x9F);
                        uint nh = _next++;
                        _loaded[nh] = (pub, rsa);
                        return Ok(true, 1, new TpmWriter().B2(Name(pub)).ToArray(), nh);
                    }
                    case Tpm2.CcFlushContext:
                    {
                        uint fh = r.U32();
                        if (_loaded.Remove(fh) || _sessions.Remove(fh)) return Ok(false, 0, Array.Empty<byte>());
                        return Rc(0x18B);
                    }
                    case Tpm2.CcStartAuthSession:
                    {
                        Assert.Equal(16, r.B2().Length);
                        r.B2();
                        Assert.Equal(Tpm2.SePolicy, r.U8());
                        uint sh = _nextSession++;
                        _sessions[sh] = false;
                        return Ok(false, 0, new TpmWriter().B2(new byte[16]).ToArray(), sh);
                    }
                    case Tpm2.CcPolicySecret:
                        Assert.Equal(Tpm2.RhEndorsement, h[0]);
                        _sessions[h[1]] = true;
                        return Ok(true, 1, new TpmWriter().B2(Array.Empty<byte>()).U16(0x8022).U32(Tpm2.RhEndorsement).B2(Array.Empty<byte>()).ToArray());
                    case Tpm2.CcActivateCredential:
                    {
                        if (BlockActivate) return Rc(0x80280400);
                        Assert.Equal(Tpm2.EkHandle, h[1]);
                        Assert.Equal(2, auths.Count);
                        Assert.Equal(Tpm2.RsPw, auths[0]);
                        if (!_sessions.TryGetValue(auths[1], out bool sat) || !sat) return Rc(0x99D);
                        var ak = _loaded[h[0]];
                        var cred = r.B2();
                        var enc = r.B2();
                        var p = _ek.ExportParameters(true);
                        var secret = TpmCredential.Activate(TpmStructs.LeftPad(p.Modulus!, 256), p.D!, Name(ak.pub), cred, enc);
                        if (secret == null) return Rc(0x9F);
                        _sessions.Remove(auths[1]); // continueSession = 0
                        return Ok(true, 2, new TpmWriter().B2(secret).ToArray());
                    }
                    case Tpm2.CcCertify:
                    {
                        var obj = _loaded[h[0]];
                        var signer = _loaded[h[1]];
                        var qd = r.B2();
                        Assert.Equal(TpmStructs.AlgNull, r.U16());
                        var attest = Attest(TpmsAttest.StAttestCertify, qd, new TpmWriter().B2(Name(obj.pub)).B2(Name(obj.pub)).ToArray());
                        return Ok(true, 2, Signed(signer.rsa, attest));
                    }
                    case Tpm2.CcQuote:
                    {
                        var signer = _loaded[h[0]];
                        var qd = r.B2();
                        Assert.Equal(TpmStructs.AlgNull, r.U16());
                        var sel = Selection(r);
                        var digest = TpmCmd.PcrDigest(sel.Select(i => _pcrs[i]).ToList());
                        var attest = Attest(TpmsAttest.StAttestQuote, qd, new TpmWriter().Bytes(TpmCmd.PcrSelection(sel)).B2(digest).ToArray());
                        return Ok(true, 1, Signed(signer.rsa, attest));
                    }
                    case Tpm2.CcPcrRead:
                    {
                        var sel = Selection(r).Take(8).ToList(); // haqiqiy TPM kabi: bir chaqiruvda <= 8
                        var w = new TpmWriter().U32(1).Bytes(TpmCmd.PcrSelection(sel)).U32((uint)sel.Count);
                        foreach (var i in sel) w.B2(_pcrs[i]);
                        return Ok(false, 0, w.ToArray());
                    }
                    case Tpm2.CcSign:
                    {
                        var key = _loaded[h[0]];
                        var digest = r.B2();
                        Assert.Equal(TpmStructs.AlgNull, r.U16());
                        Assert.Equal(Tpm2.StHashCheck, r.U16());
                        if ((Tpm2.ParsePublic(key.pub).Attributes & Tpm2.AttrRestricted) != 0) return Rc(0x2D6); // TPM_RC_TICKET
                        var sig = key.rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                        return Ok(true, 1, new TpmWriter().U16(Tpm2.AlgRsassa).U16(TpmStructs.AlgSha256).B2(sig).ToArray());
                    }
                    default: return Rc(0x143);
                }
            }

            private static List<int> Selection(TpmReader r)
            {
                Assert.Equal(1u, r.U32());
                Assert.Equal(TpmStructs.AlgSha256, r.U16());
                var bm = r.Bytes(r.U8());
                var l = new List<int>();
                for (int i = 0; i < bm.Length * 8; i++) if ((bm[i / 8] & (1 << (i % 8))) != 0) l.Add(i);
                return l;
            }

            private static byte[] Attest(ushort type, byte[] qd, byte[] attested)
                => new TpmWriter().U32(TpmsAttest.Magic).U16(type).B2(new byte[34]).B2(qd).U32(0).U32(1000).U32(1).U32(0).U8(1).U32(0).U32(7)
                    .Bytes(attested).ToArray();

            private static byte[] Signed(RSA rsa, byte[] attest)
                => new TpmWriter().B2(attest).U16(Tpm2.AlgRsassa).U16(TpmStructs.AlgSha256)
                    .B2(rsa.SignData(attest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)).ToArray();

            public void Dispose()
            {
                _ek.Dispose();
                foreach (var k in _keys.Values) k.Dispose();
            }
        }
    }
}
