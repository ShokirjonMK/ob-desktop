using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Json;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.Tpm;
using ObCompanion.Core.Util;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>Yagona spetsifikatsiya test vektorlari (desktop-app/spec/test-vectors). Ular yo'q bo'lsa test xato beradi.</summary>
    internal static class Spec
    {
        public static string Dir
        {
            get
            {
                var env = Environment.GetEnvironmentVariable("OB_SPEC_DIR");
                if (!string.IsNullOrEmpty(env)) return env!;
                var d = new DirectoryInfo(AppContext.BaseDirectory);
                while (d != null)
                {
                    var c = Path.Combine(d.FullName, "spec", "test-vectors");
                    if (Directory.Exists(c)) return Path.Combine(d.FullName, "spec");
                    d = d.Parent;
                }
                throw new DirectoryNotFoundException("spec/test-vectors topilmadi (OB_SPEC_DIR o'rnating)");
            }
        }

        public static JsonObject Vectors(string file) => JsonParser.ParseObject(File.ReadAllText(Path.Combine(Dir, "test-vectors", file)), 64, 1 << 24);

        public static IEnumerable<JsonObject> Cases(string file, string key = "cases") => Vectors(file).ArrOrNull(key)!.Select(x => x.AsObject());

        public static byte[] B64u(JsonObject o, string k) => Codec.FromB64Url(o.Str(k));
    }

    public class CanonicalVectorTests
    {
        [Fact]
        public void All_canonical_vectors()
        {
            int n = 0;
            foreach (var c in Spec.Cases("canonical.json"))
            {
                string name = c.Str("name");
                var expect = c.Get("expect")!;
                if (expect.Kind == JsonKind.String)
                {
                    var got = CanonicalJson.FromText(c.Str("input"));
                    Assert.True(expect.AsString() == got, name);
                    if (c.Has("expect_sha256")) Assert.Equal(c.Str("expect_sha256"), Codec.Sha256Hex(Codec.Utf8(got)));
                }
                else
                {
                    var code = expect.AsObject().Str("error");
                    var e = Assert.Throws<CanonicalJson.CanonicalException>(() => CanonicalJson.FromText(c.Str("input")));
                    Assert.True(code == e.Code, name + ": kutilgan " + code + ", olingan " + e.Code);
                }
                n++;
            }
            Assert.True(n >= 20);
        }
    }

    public class SignatureVectorTests
    {
        [Fact]
        public void Messages_and_signatures_verify()
        {
            var keys = Spec.Vectors("keys.json");
            int n = 0;
            foreach (var c in Spec.Cases("signatures.json"))
            {
                string name = c.Str("name");
                var doc = c.Obj("doc");
                var msg = CanonicalJson.Message(c.Str("label"), doc);
                Assert.True(c.Str("message_hex") == Codec.Hex(msg), name + " xabar");
                Assert.Equal(c.Str("canonical"), CanonicalJson.Encode(JsonValue.Obj(doc)));
                var sig = Codec.FromB64Url(c.Str("sig_b64u"));
                var key = keys.Obj(c.Str("key"));
                bool ok = c.Str("alg") == "rs256"
                    ? Rs256.Verify(Codec.FromB64Url(key.Str("spki_der_b64u")), msg, sig)
                    : Ed25519.Verify(Codec.FromB64Url(key.Str("public_raw_b64u")), msg, sig);
                Assert.True(ok, name + " imzo");
                n++;
            }
            Assert.True(n >= 7);
        }

        [Fact]
        public void Negative_signature_cases_fail()
        {
            var v = Spec.Vectors("signatures.json");
            var keys = v.ArrOrNull("negative");
            if (keys == null) return;
            var k = Spec.Vectors("keys.json");
            foreach (var x in keys.Select(j => j.AsObject()))
            {
                if (!x.Has("doc") || !x.Has("sig_b64u") || !x.Has("label")) continue;
                var msg = CanonicalJson.Message(x.Str("label"), x.Obj("doc"));
                var sig = Codec.FromB64Url(x.Str("sig_b64u"));
                var key = k.Obj(x.StrOrNull("key") ?? "server_ed25519");
                bool ok = (x.StrOrNull("alg") ?? "ed25519") == "rs256"
                    ? Rs256.Verify(Codec.FromB64Url(key.Str("spki_der_b64u")), msg, sig)
                    : Ed25519.Verify(Codec.FromB64Url(key.Str("public_raw_b64u")), msg, sig);
                Assert.False(ok, x.StrOrNull("name") ?? "negative");
            }
        }
    }

    public class KeyVectorTests
    {
        [Fact]
        public void Tpm_public_to_spki_and_name()
        {
            var keys = Spec.Vectors("keys.json");
            foreach (var role in new[] { "ek", "ak", "dsk" })
            {
                var k = keys.Obj(role);
                var body = Codec.FromB64Url(k.Str("tpmt_public_b64u"));
                var tpm2b = new TpmWriter().B2(body).ToArray();
                Assert.Equal(k.Str("spki_der_b64u"), Codec.B64Url(TpmStructs.PublicAreaToSpki(tpm2b)));
                Assert.Equal(k.Str("tpm_name_hex"), Codec.Hex(TpmStructs.ComputeName(tpm2b)));
                Assert.Equal(k.Str("key_hash"), Codec.Sha256Hex(Codec.FromB64Url(k.Str("spki_der_b64u"))));
            }
        }
    }

    public class AttestationVectorTests
    {
        [Fact]
        public void Quotes_and_certify_parse_and_verify()
        {
            var v = Spec.Vectors("attestation.json");
            var akSpki = TpmStructs.PublicAreaToSpki(new TpmWriter().B2(Codec.FromB64Url(v.Str("ak_tpmt_public_b64u"))).ToArray());
            // qualifyingData = SHA-256(M(label, doc))
            Assert.Equal(v.Str("reg_extra_hex"), Codec.Sha256Hex(CanonicalJson.Message(v.Str("reg_binding_label"), v.Obj("reg_binding_doc"))));
            Assert.Equal(v.Str("certify_extra_hex"), Codec.Sha256Hex(CanonicalJson.Message(v.Str("certify_label"), v.Obj("certify_doc"))));
            foreach (var q in v.ArrOrNull("quotes")!.Select(x => x.AsObject()))
            {
                string name = q.Str("name");
                var attest = Spec.B64u(q, "attest_b64u");
                var sig = Spec.B64u(q, "sig_b64u");
                bool sigOk = Rs256.Verify(akSpki, attest, sig);
                bool ok = sigOk;
                try
                {
                    var a = TpmsAttest.Parse(attest);
                    ok &= a.Type == TpmsAttest.StAttestQuote && Codec.Hex(a.ExtraData) == q.Str("expected_extra_hex");
                    var pcrsObj = q.ObjOrNull("pcrs");
                    if (pcrsObj != null)
                    {
                        var vals = a.Pcrs.Select(i => pcrsObj.Get(i.ToString(System.Globalization.CultureInfo.InvariantCulture))).ToList();
                        ok &= vals.All(x => x != null) && Codec.FixedTimeEquals(a.PcrDigest, TpmCmd.PcrDigest(vals.Select(x => Codec.FromHex(x!.AsString())).ToList()));
                        var req = v.ArrOrNull("required_pcrs")!.Select(x => (int)x.AsLong()).ToList();
                        ok &= req.All(a.Pcrs.Contains);
                    }
                }
                catch (FormatException) { ok = false; }
                Assert.True((q.Str("expect") == "ok") == ok, name);
            }
            foreach (var c in v.ArrOrNull("certify")!.Select(x => x.AsObject()))
            {
                string name = c.Str("name");
                var attest = Spec.B64u(c, "attest_b64u");
                bool ok = Rs256.Verify(akSpki, attest, Spec.B64u(c, "sig_b64u"));
                try
                {
                    var a = TpmsAttest.Parse(attest);
                    var subj = new TpmWriter().B2(Spec.B64u(c, "subject_tpmt_public_b64u")).ToArray();
                    ok &= a.Type == TpmsAttest.StAttestCertify && Codec.Hex(a.ExtraData) == c.Str("expected_extra_hex")
                          && Codec.FixedTimeEquals(a.CertifiedName, TpmStructs.ComputeName(subj));
                }
                catch (FormatException) { ok = false; }
                Assert.True((c.Str("expect") == "ok") == ok, name);
            }
        }

        [Fact]
        public void Activation_blob_is_credential_then_secret()
        {
            var v = Spec.Vectors("credential.json");
            var cred = Codec.FromHex(v.Obj("expect").Str("credential_blob_hex"));
            var sec = Codec.FromHex(v.Obj("expect").Str("encrypted_secret_hex"));
            // ikkalasi ham 2 baytli o'lcham prefiksi bilan (TPM2B): PCP_TPM12_IDACTIVATION shu ketma-ketlikni oladi
            Assert.Equal(cred.Length - 2, (cred[0] << 8) | cred[1]);
            Assert.Equal(sec.Length - 2, (sec[0] << 8) | sec[1]);
            var blob = Protocol.Registration.ActivationBlob(Codec.Hex(cred), Codec.Hex(sec));
            Assert.Equal(cred.Concat(sec).ToArray(), blob);
        }
    }

    public class MiscVectorTests
    {
        [Fact]
        public void Version_skew_origin_host()
        {
            var v = Spec.Vectors("misc.json");
            foreach (var c in v.ArrOrNull("version_compare")!.Select(x => x.AsObject()))
            {
                var e = c.Get("expect")!;
                bool okA = AppVersion.TryParse(c.Str("a"), out var a), okB = AppVersion.TryParse(c.Str("b"), out var b);
                if (e.Kind == JsonKind.String) Assert.False(okA && okB);
                else Assert.Equal(e.AsLong(), Math.Sign(a.CompareTo(b)));
            }
            foreach (var c in v.ArrOrNull("clock_skew")!.Select(x => x.AsObject()))
                Assert.Equal(c.BoolOr("ok", false), Rules.ClockOk(c.Long("ts"), c.Long("now"), (int)c.Long("skew_s")));
            foreach (var c in v.ArrOrNull("local_origin")!.Select(x => x.AsObject()))
                Assert.Equal(c.BoolOr("ok", false), Rules.OriginAllowed(c.StrOrNull("origin"), c.StrList("allow")));
            foreach (var c in v.ArrOrNull("local_host")!.Select(x => x.AsObject()))
                Assert.Equal(c.BoolOr("ok", false), Rules.HostAllowed(c.StrOrNull("host"), (int)c.Long("port")));
        }

        [Fact]
        public void Reg_number_validity()
        {
            foreach (var c in Spec.Cases("reg_number.json", "validity"))
                Assert.True(c.BoolOr("valid", false) == Rules.RegNumberValid(c.Str("reg_number")), c.Str("reg_number"));
            foreach (var c in Spec.Cases("reg_number.json"))
                Assert.True(Rules.RegNumberValid(c.Str("reg_number")));
        }
    }
}

namespace ObCompanion.Core.Tests
{
    public class SoftTpmVectorTests
    {
        [Fact]
        public void Activate_credential_vector_with_test_ek()
        {
            var keys = Spec.Vectors("keys.json");
            var v = Spec.Vectors("credential.json");
            using var ek = ObCompanion.Testing.SoftTpm.FromJwk(keys.Obj("ek").Obj("private_jwk_TEST_ONLY"));
            var cred = Codec.FromHex(v.Obj("expect").Str("credential_blob_hex"));
            var sec = Codec.FromHex(v.Obj("expect").Str("encrypted_secret_hex"));
            var akName = Codec.FromHex(v.Obj("inputs").Str("ak_name_hex"));
            var r = new TpmReader(cred); var idObj = r.B2();
            var r2 = new TpmReader(sec); var encSeed = r2.B2();
            var secret = ObCompanion.Testing.SoftTpm.Activate(ek, akName, idObj, encSeed);
            Assert.Equal(v.Obj("inputs").Str("secret_hex"), Codec.Hex(secret));
            Assert.Equal(v.Obj("intermediate").Obj("kdfa_example").Str("out_hex"),
                Codec.Hex(ObCompanion.Testing.SoftTpm.KdfA(Codec.FromHex(v.Obj("inputs").Str("seed_hex")), "STORAGE", akName, System.Array.Empty<byte>(), 128)));
            var other = Codec.FromHex(v.Obj("negative").Str("activation_with_other_name_hex"));
            Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => ObCompanion.Testing.SoftTpm.Activate(ek, other, idObj, encSeed));
        }

        [Fact]
        public void Ek_template_matches_test_ek()
        {
            var k = Spec.Vectors("keys.json").Obj("ek");
            var mod = TpmStructs.RsaModulus(Codec.FromB64Url(k.Str("spki_der_b64u")));
            Assert.Equal(k.Str("tpmt_public_b64u"), Codec.B64Url(TpmStructs.EkTemplateL1(mod)));
        }

        [Fact]
        public void Soft_ak_dsk_publics_match_spec_templates()
        {
            var keys = Spec.Vectors("keys.json");
            foreach (var (role, restricted) in new[] { ("ak", true), ("dsk", false) })
            {
                var k = keys.Obj(role);
                var mod = TpmStructs.RsaModulus(Codec.FromB64Url(k.Str("spki_der_b64u")));
                Assert.Equal(k.Str("tpmt_public_b64u"), Codec.B64Url(ObCompanion.Testing.SoftTpm.RsaSigningPublic(mod, restricted)));
            }
        }
    }
}
