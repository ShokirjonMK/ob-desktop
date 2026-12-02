using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Tpm;
using ObCompanion.Core.Util;
using ObCompanion.Windows;

namespace ObCompanion.Probe
{
    /// <summary>
    /// Haqiqiy TPM probe (xom TBS):
    ///   rawtpm-probe prepare  DIR   EK/SRK, AK+DSK yaratish, Certify, Quote, Sign, qayta yuklash; DIR/state.txt, DIR/ak.key, DIR/dsk.key
    ///   rawtpm-probe activate DIR   DIR/creds.txt (label|cred_hex|sec_hex|secret_hex|expect) + o'zi yasagan credential bilan ActivateCredential
    /// Chiqish: konsol + DIR/MODE.log. Hech qanday doimiy TPM obyekti yaratilmaydi (faqat transient; kalit bloblari DIR da).
    /// </summary>
    internal static class Program
    {
        private static StreamWriter? _log;

        private static void P(string s)
        {
            Console.WriteLine(s);
            _log?.WriteLine(s);
            _log?.Flush();
        }

        private static int Main(string[] args)
        {
            if (args.Length < 2) { Console.WriteLine("usage: rawtpm-probe prepare|activate DIR"); return 2; }
            string mode = args[0], dir = args[1];
            Directory.CreateDirectory(dir);
            using (_log = new StreamWriter(Path.Combine(dir, mode + ".log"), false))
            {
                bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
                P("rawtpm-probe " + mode + " user=" + WindowsIdentity.GetCurrent().Name + " elevated=" + admin + " " + DateTime.Now.ToString("s"));
                try
                {
                    return mode == "prepare" ? Prepare(dir) : mode == "activate" ? Activate(dir) : mode == "ekchain" ? EkChainDump(dir) : 2;
                }
                catch (Exception e)
                {
                    P("FATAL " + Describe(e));
                    return 1;
                }
            }
        }

        private static string Describe(Exception e)
        {
            if (e is TpmException t && t.ResponseCode != 0) return "TPM rc=0x" + t.ResponseCode.ToString("X") + " " + Tpm2.RcName(t.ResponseCode);
            return e.GetType().Name + ": " + e.Message;
        }

        private static T Step<T>(string name, Func<T> f, Func<T, string>? show = null)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                var r = f();
                P("  OK   " + name + " (" + sw.ElapsedMilliseconds + " ms)" + (show != null ? " " + show(r) : ""));
                return r;
            }
            catch (Exception e)
            {
                P("  FAIL " + name + " (" + sw.ElapsedMilliseconds + " ms) " + Describe(e));
                throw;
            }
        }

        private static bool Try(string name, Action a)
        {
            try { a(); return true; }
            catch (Exception) { P("       (" + name + " davom etmaydi)"); return false; }
        }

        /// <summary>ekchain DIR: ilova yuboradigan EK zanjirini (ReadEk, faqat o'qish) DIR/ek-N.cer ga yozadi.</summary>
        private static int EkChainDump(string dir)
        {
            using (var tbs = new TbsTransport())
            {
                var ek = new RawTpmAttestor(tbs).ReadEk();
                P("source=" + ek.CertSource + " count=" + ek.Certificates.Count);
                for (int i = 0; i < ek.Certificates.Count; i++)
                {
                    File.WriteAllBytes(Path.Combine(dir, "ek-" + i + ".cer"), ek.Certificates[i]);
                    P("ek-" + i + " " + ek.Certificates[i].Length + " B");
                }
                File.WriteAllBytes(Path.Combine(dir, "ek-public.bin"), ek.Public);
                return ek.Certificates.Count > 1 ? 0 : 1;
            }
        }

        private static int Prepare(string dir)
        {
            int fails = 0;
            using (var tbs = new TbsTransport())
            {
                // 1. doimiy handle'lar
                foreach (uint h in new[] { Tpm2.SrkHandle, Tpm2.EkHandle })
                {
                    var r = tbs.Submit(Tpm2.ReadPublic(h));
                    uint rc = Tpm2.ResponseCode(r);
                    if (rc != 0) { P("  ReadPublic 0x" + h.ToString("X8") + " rc=0x" + rc.ToString("X") + " " + Tpm2.RcName(rc)); continue; }
                    var (pub, name) = Tpm2.ParseReadPublic(r);
                    var pi = Tpm2.ParsePublic(pub);
                    P("  ReadPublic 0x" + h.ToString("X8") + " rc=0 nameAlg=0x" + pi.NameAlg.ToString("X4") + " attrs=0x" + pi.Attributes.ToString("X8")
                        + " sym=0x" + pi.Symmetric.ToString("X4") + " scheme=0x" + pi.Scheme.ToString("X4") + " name=" + Codec.Hex(name).Substring(0, 16) + "..");
                }
                // EK policy sessiyasi alohida (qaysi buyruqni TBS bloklashini aniqlash uchun)
                var sr = tbs.Submit(Tpm2.StartPolicySession(Codec.Random(16)));
                uint src = Tpm2.ResponseCode(sr);
                P("  StartAuthSession(policy) rc=0x" + src.ToString("X") + " " + Tpm2.RcName(src));
                if (src == 0)
                {
                    uint s = Tpm2.ParseStartAuthSession(sr);
                    uint prc = Tpm2.ResponseCode(tbs.Submit(Tpm2.PolicySecretEndorsement(s)));
                    P("  PolicySecret(TPM_RH_ENDORSEMENT) rc=0x" + prc.ToString("X") + " " + Tpm2.RcName(prc));
                    tbs.Submit(Tpm2.FlushContext(s));
                }
            }

            var att = TbsTransport.OpenAttestor();
            RawTpmKey? ak = null, dsk = null;
            EkInfo? ek = null;
            try
            {
                ek = Step("ReadEk", () => att.ReadEk(), e => "persistent=" + e.Persistent + " certs=" + e.Certificates.Count + " source=" + e.CertSource
                    + " ek_hash=" + Codec.Sha256Hex(e.Spki).Substring(0, 16) + "..");
                P("  EK TPMT_PUBLIC == L-1 shablon(modul): " + Codec.FixedTimeEquals(TpmStructs.EkTemplateL1(Tpm2.ParsePublic(ek.Public).Modulus), ek.Public));
                if (ek.Certificates.Count > 0)
                {
                    using (var c = new System.Security.Cryptography.X509Certificates.X509Certificate2(ek.Certificates[0]))
                    {
                        var certSpki = TpmStructs.RsaModulus(ek.Spki);
                        P("  EK cert subject/issuer: '" + c.Subject + "' / '" + c.Issuer + "'; modulus == EK: "
                            + c.GetPublicKey().Skip(9).Take(256).SequenceEqual(certSpki));
                    }
                }

                ak = Step("CreateAk (restricted RSASSA-SHA256, nameAlg SHA-256)", () => att.CreateAk(), k => "attrs=0x" + Tpm2.ParsePublic(k.Public).Attributes.ToString("X8") + " name=" + Codec.Hex(k.Name));
                dsk = Step("CreateDsk (RS256)", () => att.CreateDsk(), k => "name=" + Codec.Hex(k.Name).Substring(0, 16) + "..");
                File.WriteAllBytes(Path.Combine(dir, "ak.key"), ak.Serialize());
                File.WriteAllBytes(Path.Combine(dir, "dsk.key"), dsk.Serialize());

                var qd = Codec.Random(32);
                if (!Try("certify", () =>
                {
                    var c = Step("Certify(DSK by AK)", () => att.Certify(dsk, ak, qd), s => "sigHash=0x" + s.SigHash.ToString("X4") + " attest=" + s.Attest.Length + "B");
                    var pa = TpmsAttest.Parse(c.Attest);
                    P("       certify: type=0x" + pa.Type.ToString("X4") + " extraData==qd " + Codec.FixedTimeEquals(pa.ExtraData, qd) + " name==dsk " + Codec.FixedTimeEquals(pa.CertifiedName, dsk.Name)
                        + " RS256(ak) " + Rs256.VerifyTpm(ak.Spki, c.Attest, c.Signature, c.SigHash));
                })) fails++;

                var pcrs = Enumerable.Range(0, 8).ToArray();
                if (!Try("quote", () =>
                {
                    var q = Step("Quote(AK, sha256 PCR 0..7)", () => att.Quote(ak, qd, pcrs), s => "sigHash=0x" + s.SigHash.ToString("X4") + " pcrs=" + s.PcrValues.Count);
                    var pa = TpmsAttest.Parse(q.Attest);
                    P("       quote: type=0x" + pa.Type.ToString("X4") + " bank=0x" + pa.PcrHash.ToString("X4") + " pcrs=" + string.Join(",", pa.Pcrs) + " digest ok="
                        + Codec.FixedTimeEquals(pa.PcrDigest, TpmCmd.PcrDigest(q.PcrValues, q.SigHash)) + " RS256(ak) " + Rs256.VerifyTpm(ak.Spki, q.Attest, q.Signature, q.SigHash)
                        + " reset=" + pa.ResetCount + " restart=" + pa.RestartCount);
                })) fails++;

                var msg = Codec.Utf8("ob.dk.req.v1\0{\"probe\":1}");
                if (!Try("sign", () =>
                {
                    var sig = Step("Sign(DSK, RS256)", () => att.SignRs256(dsk, msg), s => s.Length + "B");
                    P("       sign: RS256(dsk) verify " + Rs256.Verify(dsk.Spki, msg, sig));
                })) fails++;
            }
            catch (Exception) { fails++; }
            finally { att.Dispose(); }

            if (ak == null || dsk == null || ek == null) return 1;

            // 2. xizmat qayta ishga tushgandek: yangi TBS konteksti, bloblardan yuklash
            using (var att2 = TbsTransport.OpenAttestor())
            {
                if (!Try("reload", () =>
                {
                    var ak2 = RawTpmKey.Deserialize(File.ReadAllBytes(Path.Combine(dir, "ak.key")));
                    var dsk2 = RawTpmKey.Deserialize(File.ReadAllBytes(Path.Combine(dir, "dsk.key")));
                    var sig = Step("Reload (yangi TBS konteksti) + Sign", () => att2.SignRs256(dsk2, Codec.Utf8("x")), s => "verify " + Rs256.Verify(dsk2.Spki, Codec.Utf8("x"), s));
                    Step("Reload + Quote", () => att2.Quote(ak2, new byte[32], new[] { 0, 7 }), s => "ok");
                })) fails++;
            }

            // 3. ActivateCredential (oddiy foydalanuvchida TBS bloklashi kutiladi)
            using (var att3 = TbsTransport.OpenAttestor())
            {
                var secret = Codec.Random(32);
                var (cb, es) = TpmCredential.Make(ek.Public, ak.Name, secret);
                try
                {
                    var got = att3.ActivateCredential(ak, cb, es);
                    P("  ActivateCredential (C# MakeCredential): rc=0 secret match " + Codec.FixedTimeEquals(got, secret));
                }
                catch (Exception e) { P("  ActivateCredential (C# MakeCredential): " + Describe(e) + (e is TpmException t && t.TbsBlocked ? " (TBS bloklagan: xizmat/admin kerak)" : "")); }
            }

            File.WriteAllText(Path.Combine(dir, "state.txt"),
                "ek_pub_hex=" + Codec.Hex(ek.Public) + "\nek_n_hex=" + Codec.Hex(Tpm2.ParsePublic(ek.Public).Modulus) + "\nak_pub_hex=" + Codec.Hex(ak.Public)
                + "\nak_name_hex=" + Codec.Hex(ak.Name) + "\n");
            P("prepare: yiqilgan qadamlar = " + fails);
            return fails;
        }

        private static int Activate(string dir)
        {
            var ak = RawTpmKey.Deserialize(File.ReadAllBytes(Path.Combine(dir, "ak.key")));
            var cases = new List<string[]>();
            var path = Path.Combine(dir, "creds.txt");
            if (File.Exists(path))
                foreach (var line in File.ReadAllLines(path))
                    if (line.Trim().Length > 0 && !line.StartsWith("#", StringComparison.Ordinal)) cases.Add(line.Trim().Split('|'));
            int fails = 0;
            using (var att = TbsTransport.OpenAttestor())
            {
                var ek = Step("ReadEk", () => att.ReadEk(), e => "persistent=" + e.Persistent);
                var secret = Codec.Random(32);
                var (cb, es) = TpmCredential.Make(ek.Public, ak.Name, secret);
                cases.Insert(0, new[] { "csharp", Codec.Hex(cb), Codec.Hex(es), Codec.Hex(secret), "ok" });
                var other = (byte[])ak.Name.Clone(); other[33] ^= 1;
                var (cb2, es2) = TpmCredential.Make(ek.Public, other, secret);
                cases.Add(new[] { "csharp-wrong-name", Codec.Hex(cb2), Codec.Hex(es2), Codec.Hex(secret), "integrity" });
                foreach (var c in cases)
                {
                    string label = c[0], expect = c[4];
                    var want = Codec.FromHex(c[3]);
                    var sw = Stopwatch.StartNew();
                    try
                    {
                        var got = att.ActivateCredential(ak, Codec.FromHex(c[1]), Codec.FromHex(c[2]));
                        bool match = Codec.FixedTimeEquals(got, want);
                        bool ok = expect == "ok" && match;
                        if (!ok) fails++;
                        P("  " + (ok ? "OK  " : "FAIL") + " ActivateCredential[" + label + "] rc=0x0 TPM_RC_SUCCESS secret match=" + match + " (" + sw.ElapsedMilliseconds + " ms)");
                    }
                    catch (Exception e)
                    {
                        bool ok = expect == "integrity" && e is TpmException t && Tpm2.RcName(t.ResponseCode) == "TPM_RC_INTEGRITY";
                        if (!ok) fails++;
                        P("  " + (ok ? "OK  " : "FAIL") + " ActivateCredential[" + label + "] " + Describe(e) + " (kutilgan: " + expect + ")");
                    }
                }
            }
            P("activate: yiqilgan = " + fails);
            return fails;
        }
    }
}
