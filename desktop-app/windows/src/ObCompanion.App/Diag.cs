#if OB_DEBUG
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using ObCompanion.Core.Inventory;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;
using ObCompanion.Windows;
using ObCompanion.Core.Platform;

namespace ObCompanion.App
{
    /// <summary>
    /// <c>ObOvoz.exe --diag [--tpm] [--out FILE]</c>: inventar va TPM holati JSON. FAQAT mahalliy fayl/konsol;
    /// serverga hech narsa yuborilmaydi. <c>--tpm</c>: vaqtinchalik AK yaratib (keyin o'chiriladi) PCP zanjirini to'liq sinaydi.
    /// Fayl xom seriyalarni o'z ichiga oladi: faqat egasi/qo'llab-quvvatlash bilan, o'z xohishi bilan ulashiladi.
    /// </summary>
    internal static class Diag
    {
        private static readonly ILog NullLogInstance = NullLog.Instance;
        public static int Run(string[] args)
        {
            bool tpm = Array.IndexOf(args, "--tpm") >= 0;
            string? outFile = null;
            int i = Array.IndexOf(args, "--out");
            if (i >= 0 && i + 1 < args.Length) outFile = args[i + 1];
            string json = Build(tpm);
            string path = outFile ?? DefaultPath();
            File.WriteAllText(path, json, new System.Text.UTF8Encoding(false));
            if (ObCompanion.Windows.Native.AttachConsole(ObCompanion.Windows.Native.AttachParentProcess))
            {
                try
                {
                    var o = new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true };
                    o.WriteLine();
                    o.WriteLine(json);
                    o.WriteLine("# saqlandi: " + path);
                }
                catch (IOException) { }
            }
            return 0;
        }

        /// <summary><c>--dump-ek-cert FILE</c>: TPM EK leaf sertifikati (NV/OS ombori) DER fayli. Qurilmaga xos: repoga kiritilmaydi.</summary>
        public static int DumpEkCert(string[] args)
        {
            if (args.Length < 2) return 2;
            var certs = new PcpAttestor().GetEkCertificates(out string src);
            if (certs.Count == 0) return 3;
            File.WriteAllBytes(args[1], certs[0]);
            return 0;
        }

        public static string WriteFile(bool includeTpmKeys)
        {
            string path = DefaultPath();
            File.WriteAllText(path, Build(includeTpmKeys), new System.Text.UTF8Encoding(false));
            return path;
        }

        private static string DefaultPath()
            => Path.Combine(AppPaths.DataDir, "diag-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".json");

        public static string Build(bool tpmFull)
        {
            var sw = Stopwatch.StartNew();
            var root = new JsonObject();
            root.Set("schema", "ob-diag-1");
            root.Set("note", "Mahalliy diagnostika. Serverga yuborilmagan. Xom seriyalar bor: faqat o'z xohishingiz bilan ulashing.");
            root.Set("app", new JsonObject()
                .Set("version", EngineFactory.AppVersionString)
                .Set("framework", Environment.Version.ToString())
                .Set("process_64bit", Environment.Is64BitProcess)
                .Set("exe_sha256", SafeExeHash())
                .Wrap());
            root.Set("tamper", TamperSection());
            root.Set("tpm", Tpm(tpmFull));
            JsonObject inv;
            try { inv = RawInventoryJson.Build(new WindowsInventory().Collect()); }
            catch (Exception e) when (!(e is OutOfMemoryException)) { inv = new JsonObject().Set("error", e.GetType().Name); }
            root.Set("inventory", JsonValue.Obj(inv));
            root.Set("elapsed_ms", sw.ElapsedMilliseconds);
            return Pretty(JsonValue.Obj(root), 0);
        }

        private static JsonValue Tpm(bool full)
        {
            var o = new JsonObject();
            var att = new PcpAttestor();
            var p = att.Probe();
            o.Set("present", p.Present).Opt("spec", p.SpecVersion).Opt("manufacturer", p.Manufacturer).Opt("firmware", p.FirmwareVersion)
             .Set("kind", p.Kind).Opt("error", p.Error).Opt("error_detail", p.ErrorDetail).Set("usable", p.Usable);
            o.Set("verdict", p.Usable ? "ok" : "TPM topilmadi: bu kompyuterdan ovoz berib bo'lmaydi");
            if (!p.Present) return o.Wrap();
            Step(o, "ek", () =>
            {
                var tpmt = att.GetEkPublic();
                var spki = ObCompanion.Core.Tpm.TpmStructs.SpkiOfBody(tpmt);
                return new JsonObject().Set("ek_hash", Codec.Sha256Hex(spki)).Set("tpmt_len", tpmt.Length).Wrap();
            });
            Step(o, "ek_certs", () =>
            {
                var list = new List<JsonValue>();
                var certs = att.GetEkCertificates(out string src);
                foreach (var der in certs)
                {
                    var c = new JsonObject().Set("sha256", Codec.Sha256Hex(der)).Set("len", der.Length);
                    try
                    {
                        using (var x = new X509Certificate2(der))
                            c.Set("issuer", x.Issuer).Set("subject", x.Subject).Set("not_after", x.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
                    }
                    catch (System.Security.Cryptography.CryptographicException) { c.Set("parse", "failed"); }
                    list.Add(c.Wrap());
                }
                return new JsonObject().Set("source", src).Set("certs", JsonValue.Arr(list)).Wrap();
            });
            o.Set("tcg_log_len", PcpAttestor.TcgLogLength());
            if (!full) return o.Wrap();
            // To'liq PCP zanjiri: vaqtinchalik AK va DSK (keyin o'chiriladi); serverga hech narsa yuborilmaydi
            const string ak = "ObOvoz-diag-ak", dsk = "ObOvoz-diag-dsk";
            try
            {
                ObCompanion.Core.Platform.TpmKey? akKey = null, dskKey = null;
                Step(o, "ak", () =>
                {
                    akKey = att.EnsureAk(ak, recreate: true);
                    return new JsonObject().Set("name_hex", Codec.Hex(akKey.Name)).Set("tpmt_len", akKey.Public.Length).Set("tpmt_hex", Codec.Hex(akKey.Public)).Wrap();
                });
                Step(o, "dsk", () =>
                {
                    dskKey = att.EnsureDsk(dsk, recreate: true);
                    return new JsonObject().Set("name_hex", Codec.Hex(dskKey.Name)).Set("tpmt_len", dskKey.Public.Length).Wrap();
                });
                Step(o, "certify", () =>
                {
                    var c = att.Certify(dsk, ak, Codec.Random(32));
                    bool ok = akKey != null && ObCompanion.Core.Crypto.Rs256.VerifyTpm(akKey.Spki, c.Attest, c.Signature, c.SigHash);
                    return new JsonObject().Set("attest_len", c.Attest.Length).Set("sig_hash", c.SigHash == 4 ? "sha1" : "sha256").Set("sig_ok", ok).Wrap();
                });
                Step(o, "quote", () =>
                {
                    var q = att.Quote(ak, Codec.Random(32), new[] { 0, 1, 2, 3, 4, 5, 6, 7 });
                    bool ok = akKey != null && ObCompanion.Core.Crypto.Rs256.VerifyTpm(akKey.Spki, q.Attest, q.Signature, q.SigHash);
                    return new JsonObject().Set("attest_len", q.Attest.Length).Set("sig_hash", q.SigHash == 4 ? "sha1" : "sha256").Set("pcr_count", q.PcrValues.Count).Set("sig_ok", ok).Wrap();
                });
                Step(o, "sign", () =>
                {
                    var m = Codec.Utf8("ob-diag");
                    var sig = att.SignRs256(dsk, m);
                    return new JsonObject().Set("sig_len", sig.Length).Set("sig_ok", dskKey != null && ObCompanion.Core.Crypto.Rs256.Verify(dskKey.Spki, m, sig)).Wrap();
                });
            }
            finally { att.DeleteKey(ak); att.DeleteKey(dsk); }
            return o.Wrap();
        }

        /// <summary>
        /// TAMPER: serverga ketadigan hisobot aynan shu ko'rinishda + imzolovchi imzolangan config'dagi code_signers ro'yxatidami
        /// ("rasmiy nusxa"). Faqat ko'rsatish: ilova hech narsani bloklamaydi.
        /// </summary>
        private static JsonValue TamperSection()
        {
            var o = new JsonObject();
            try
            {
                var r = new WindowsTamperProbe().Collect(true);
                o.Set("report", JsonValue.Obj(r.ToJson()));
                var signers = CodeSigners(out string source);
                o.Set("code_signers_source", source);
                if (signers != null)
                {
                    bool listed = r.Signer != null && signers.Contains(r.Signer);
                    o.Set("code_signers_count", signers.Count).Set("signer_in_code_signers", listed).Set("official_copy", listed && r.CodeSig == "valid");
                }
            }
            catch (Exception e) when (!(e is OutOfMemoryException)) { o.Set("error", e.GetType().Name); }
            return o.Wrap();
        }

        /// <summary>Saqlangan (DPAPI) imzolangan config'dan settings.code_signers; imzo bootstrap kaliti bilan tekshiriladi.</summary>
        private static List<string>? CodeSigners(out string source)
        {
            source = "none";
            var st = EngineFactory.CreateStore(NullLogInstance).Read("state");
            if (st == null) return null;
            var cfg = JsonParser.ParseObject(st).StrOrNull("config");
            if (cfg == null) return null;
            var doc = JsonParser.ParseObject(cfg);
            var verifier = new ObCompanion.Core.Protocol.ServerDocVerifier(EngineFactory.LoadBootstrap());
            if (verifier.Verify(doc, ObCompanion.Core.Protocol.ServerDocVerifier.LabelConfig, "dk-config-1", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()) != null)
            {
                source = "unverified_config";
                return null;
            }
            var s = ObCompanion.Core.Protocol.Settings.FromJson(doc.Obj("settings"));
            source = s.CodeSigners.Count > 0 ? "config" : "config_without_code_signers";
            return s.CodeSigners;
        }

        private static void Step(JsonObject o, string key, Func<JsonValue> f)
        {
            try { o.Set(key, f()); }
            catch (Exception e) when (!(e is OutOfMemoryException))
            {
                o.Set(key, new JsonObject().Set("error", e.GetType().Name).Set("message", e.Message).Wrap());
            }
        }

        private static string SafeExeHash()
        {
            try { return Codec.Sha256Hex(File.ReadAllBytes(Assembly.GetExecutingAssembly().Location)); }
            catch (IOException) { return ""; }
        }

        /// <summary>O'qish uchun chiroyli JSON (diagnostika fayli).</summary>
        private static string Pretty(JsonValue v, int ind)
        {
            string pad = new string(' ', ind * 2), pad1 = new string(' ', (ind + 1) * 2);
            switch (v.Kind)
            {
                case JsonKind.Object:
                    var items = v.AsObject().Items;
                    if (items.Count == 0) return "{}";
                    var sb = new System.Text.StringBuilder("{\n");
                    for (int k = 0; k < items.Count; k++)
                    {
                        sb.Append(pad1).Append(JsonWriter.Write(JsonValue.Str(items[k].Key))).Append(": ").Append(Pretty(items[k].Value, ind + 1));
                        sb.Append(k + 1 < items.Count ? ",\n" : "\n");
                    }
                    return sb.Append(pad).Append('}').ToString();
                case JsonKind.Array:
                    var a = v.AsArray();
                    if (a.Count == 0) return "[]";
                    var sa = new System.Text.StringBuilder("[\n");
                    for (int k = 0; k < a.Count; k++) sa.Append(pad1).Append(Pretty(a[k], ind + 1)).Append(k + 1 < a.Count ? ",\n" : "\n");
                    return sa.Append(pad).Append(']').ToString();
                default:
                    return JsonWriter.Write(v);
            }
        }
    }
}
#endif
