using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Tamper
{
    /// <summary>
    /// dk-tamper-1 (spec/TAMPER.md §2): ilova o'zi haqida kuzatganlari. Faqat maslahat: qaror serverda, ilova signal sababli
    /// o'zini BLOKLAMAYDI. flags va mods bayt bo'yicha (ordinal) saralangan va takrorsiz; mods bo'sh bo'lsa yuborilmaydi; har biri &lt;= 16.
    /// </summary>
    public sealed class TamperReport
    {
        public const int MaxItems = 16;

        /// <summary>§3 mijoz signallari katalogi (v1). Ilova faqat shu nomlarni yuboradi.</summary>
        public static readonly IReadOnlyList<string> ClientFlags = new[]
        {
            "automation_tool", "bin_location", "browser_debug", "debugger", "hook", "injected_input", "integrity_fail", "preload", "remote_control", "remote_session",
        };

        public static readonly IReadOnlyList<string> CodeSigValues = new[] { "valid", "untrusted_root", "invalid", "unsigned", "unsupported", "error" };

        public string BinSha256 { get; }
        public string CodeSig { get; }
        public string? Signer { get; }
        public IReadOnlyList<string> Flags { get; }
        public IReadOnlyList<string> Mods { get; }

        private TamperReport(string bin, string codeSig, string? signer, List<string> flags, List<string> mods)
        {
            BinSha256 = bin;
            CodeSig = codeSig;
            Signer = signer;
            Flags = flags;
            Mods = mods;
        }

        /// <summary>
        /// Hisobotni quradi: noto'g'ri xesh -&gt; 64 nol (server bin_unknown qiladi), noma'lum code_sig -&gt; error, noto'g'ri signer tashlanadi,
        /// katalogdan tashqari flag tashlanadi, mods nomi sxemaga moslanadi; saralash + takrorsiz + 16 dan ortig'i kesiladi.
        /// </summary>
        public static TamperReport Create(string? binSha256, string? codeSig, string? signer, IEnumerable<string>? flags, IEnumerable<string>? mods)
        {
            string bin = IsHex64(binSha256) ? binSha256! : new string('0', 64);
            string cs = codeSig != null && Contains(CodeSigValues, codeSig) ? codeSig : "error";
            string? sg = IsHex64(signer) ? signer : null;
            var f = new List<string>();
            foreach (var x in flags ?? Array.Empty<string>()) if (x != null && Contains(ClientFlags, x)) f.Add(x);
            var m = new List<string>();
            foreach (var x in mods ?? Array.Empty<string>()) { var n = ModuleClassifier.SafeName(x); if (n != null) m.Add(n); }
            return new TamperReport(bin, cs, sg, SortUnique(f), SortUnique(m));
        }

        /// <summary>Shu hisobot + bitta qo'shimcha flag (masalan intentda injected_input).</summary>
        public TamperReport WithFlag(string flag)
        {
            var f = new List<string>(Flags) { flag };
            return Create(BinSha256, CodeSig, Signer, f, Mods);
        }

        public JsonObject ToJson()
        {
            var o = new JsonObject().Set("v", 1).Set("bin_sha256", BinSha256).Set("code_sig", CodeSig);
            if (Signer != null) o.Set("signer", Signer);
            o.Set("flags", StrArr(Flags));
            if (Mods.Count > 0) o.Set("mods", StrArr(Mods));
            return o;
        }

        private static JsonValue StrArr(IReadOnlyList<string> l)
        {
            var a = new List<JsonValue>(l.Count);
            foreach (var s in l) a.Add(JsonValue.Str(s));
            return JsonValue.Arr(a);
        }

        /// <summary>Ordinal saralash, takrorsiz, &lt;= 16.</summary>
        public static List<string> SortUnique(IEnumerable<string> items)
        {
            var l = new List<string>(items);
            l.Sort(StringComparer.Ordinal);
            var r = new List<string>();
            foreach (var s in l)
            {
                if (r.Count > 0 && string.Equals(r[r.Count - 1], s, StringComparison.Ordinal)) continue;
                if (r.Count == MaxItems) break;
                r.Add(s);
            }
            return r;
        }

        /// <summary>
        /// Sxema shakli (common.json#/$defs/tamper) + tartib/takror (server qoidasi). Xato bo'lsa "bad_schema", aks holda null.
        /// Mock server va testlar uchun ham shu qoida.
        /// </summary>
        public static string? Validate(JsonObject t)
        {
            try
            {
                foreach (var kv in t.Items)
                    if (!(kv.Key == "v" || kv.Key == "bin_sha256" || kv.Key == "code_sig" || kv.Key == "signer" || kv.Key == "flags" || kv.Key == "mods")) return "bad_schema";
                if (t.Long("v") != 1) return "bad_schema";
                if (!IsHex64(t.Str("bin_sha256"))) return "bad_schema";
                if (!Contains(CodeSigValues, t.Str("code_sig"))) return "bad_schema";
                if (t.Has("signer") && !IsHex64(t.Str("signer"))) return "bad_schema";
                var flags = t.ArrOrNull("flags");
                if (flags == null || !SortedUniqueValid(flags, true)) return "bad_schema";
                if (t.Has("mods"))
                {
                    var mods = t.ArrOrNull("mods");
                    if (mods == null || mods.Count == 0 || !SortedUniqueValid(mods, false)) return "bad_schema";
                }
                return null;
            }
            catch (JsonException) { return "bad_schema"; }
            catch (FormatException) { return "bad_schema"; }
        }

        private static bool SortedUniqueValid(List<JsonValue> a, bool flagNames)
        {
            if (a.Count > MaxItems) return false;
            string? prev = null;
            foreach (var v in a)
            {
                string s = v.AsString();
                if (flagNames ? !IsTamperName(s) : ModuleClassifier.SafeName(s) != s) return false;
                if (prev != null && string.CompareOrdinal(prev, s) >= 0) return false;
                prev = s;
            }
            return true;
        }

        /// <summary>common.json tamper_name: ^[a-z][a-z0-9_]{1,31}$.</summary>
        public static bool IsTamperName(string? s)
        {
            if (s == null || s.Length < 2 || s.Length > 32 || s[0] < 'a' || s[0] > 'z') return false;
            foreach (char c in s) if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
            return true;
        }

        public static bool IsHex64(string? s)
        {
            if (s == null || s.Length != 64) return false;
            foreach (char c in s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            return true;
        }

        private static bool Contains(IReadOnlyList<string> l, string s)
        {
            foreach (var x in l) if (string.Equals(x, s, StringComparison.Ordinal)) return true;
            return false;
        }

        /// <summary>
        /// Fayl SHA-256 (o'z bufferimiz bilan, keyin tozalanadi). Xato bo'lsa null. Fayl boshqa jarayon yozayotgan bo'lsa ham o'qiladi.
        /// </summary>
        public static string? Sha256OfFile(string path)
        {
            var buf = new byte[64 * 1024];
            try
            {
                using (var sha = SHA256.Create())
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan))
                {
                    int n;
                    while ((n = fs.Read(buf, 0, buf.Length)) > 0) sha.TransformBlock(buf, 0, n, null, 0);
                    sha.TransformFinalBlock(buf, 0, 0);
                    return Codec.Hex(sha.Hash!);
                }
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            catch (ArgumentException) { return null; }
            catch (NotSupportedException) { return null; }
            finally { Array.Clear(buf, 0, buf.Length); }
        }
    }

    /// <summary>WinVerifyTrust HRESULT -&gt; code_sig (TAMPER.md §2). Sof funksiya.</summary>
    public static class CodeSignature
    {
        public const int TrustENoSignature = unchecked((int)0x800B0100);
        public const int TrustESubjectFormUnknown = unchecked((int)0x800B0003);
        public const int CertEUntrustedRoot = unchecked((int)0x800B0109);
        public const int CertEChaining = unchecked((int)0x800B010A);
        public const int TrustEBadDigest = unchecked((int)0x80096010);
        public const int CertERevoked = unchecked((int)0x800B010C);
        public const int TrustEExplicitDistrust = unchecked((int)0x800B0111);
        public const int TrustECertSignature = unchecked((int)0x80096004);

        public static string FromHResult(int hr)
        {
            switch (hr)
            {
                case 0: return "valid";
                case TrustENoSignature: case TrustESubjectFormUnknown: return "unsigned";
                case CertEUntrustedRoot: case CertEChaining: return "untrusted_root";
                case TrustEBadDigest: case CertERevoked: case TrustEExplicitDistrust: case TrustECertSignature: return "invalid";
                default: return "error";
            }
        }

        /// <summary>signer faqat imzo o'qilgan holatlarda yuboriladi.</summary>
        public static bool SignerApplies(string codeSig) => codeSig == "valid" || codeSig == "untrusted_root" || codeSig == "invalid";
    }

    /// <summary>Inline hook naqshlari (TAMPER.md §3, x86/x64). Sof funksiya: faqat baytlarga qaraydi.</summary>
    public enum HookPattern
    {
        None,
        /// <summary>E9 rel32: manzil = funksiya + 5 + rel32.</summary>
        JmpRel32,
        /// <summary>EB rel8 (hotpatch uslubidagi qisqa sakrash ham).</summary>
        JmpRel8,
        /// <summary>FF 25 / 48 FF 25: jmp [mem] (x64 da RIP-nisbiy uyacha).</summary>
        JmpIndirect,
        /// <summary>68 imm32 C3: push + ret.</summary>
        PushRet,
        /// <summary>48 B8 imm64 FF E0: mov rax, imm64; jmp rax.</summary>
        MovRaxJmp,
        /// <summary>CC: int3 (dasturiy to'xtash nuqtasi).</summary>
        Int3,
    }

    public static class HookDetector
    {
        /// <summary>
        /// Funksiya boshidagi baytlar (&gt;= 12 tavsiya) bo'yicha naqsh. Boshida bitta <c>8B FF</c> (mov edi,edi: x86 hotpatch NOP) yoki
        /// <c>66 90</c> (2 baytli NOP) o'tkazib yuboriladi: ular hook EMAS. <paramref name="offset"/> = naqsh boshlangan joy.
        /// </summary>
        public static HookPattern Classify(byte[] code, out int offset)
        {
            offset = 0;
            if (code == null || code.Length == 0) return HookPattern.None;
            int p = 0;
            if (code.Length >= 2 && ((code[0] == 0x8B && code[1] == 0xFF) || (code[0] == 0x66 && code[1] == 0x90))) p = 2;
            offset = p;
            int left = code.Length - p;
            if (left <= 0) return HookPattern.None;
            byte b = code[p];
            if (b == 0xCC) return HookPattern.Int3;
            if (b == 0xE9 && left >= 5) return HookPattern.JmpRel32;
            if (b == 0xEB && left >= 2) return HookPattern.JmpRel8;
            if (b == 0xFF && left >= 2 && code[p + 1] == 0x25) return HookPattern.JmpIndirect;
            if (b == 0x48 && left >= 3 && code[p + 1] == 0xFF && code[p + 2] == 0x25) return HookPattern.JmpIndirect;
            if (b == 0x68 && left >= 6 && code[p + 5] == 0xC3) return HookPattern.PushRet;
            if (b == 0x48 && left >= 12 && code[p + 1] == 0xB8 && code[p + 10] == 0xFF && code[p + 11] == 0xE0) return HookPattern.MovRaxJmp;
            return HookPattern.None;
        }

        /// <summary>
        /// Sakrash manzili (faqat JmpRel32 va x64 RIP-nisbiy JmpIndirect uchun): JmpRel32 -&gt; maqsad manzil; JmpIndirect -&gt; ko'rsatkich
        /// uyachasi manzili (platforma qatlami u yerdagi 8 baytni o'qiydi). Boshqalarda null.
        /// </summary>
        public static long? Target(byte[] code, int offset, long functionAddress, bool is64)
        {
            var pat = Classify(code, out int o);
            if (o != offset) return null;
            if (pat == HookPattern.JmpRel32) return functionAddress + o + 5 + BitConverter.ToInt32(code, o + 1);
            if (pat == HookPattern.JmpIndirect && is64)
            {
                int len = code[o] == 0x48 ? 7 : 6;
                if (code.Length < o + len) return null;
                return functionAddress + o + len + BitConverter.ToInt32(code, o + len - 4);
            }
            if (pat == HookPattern.JmpIndirect && !is64 && code[o] == 0xFF && code.Length >= o + 6)
                return BitConverter.ToUInt32(code, o + 2); // x86: FF 25 abs32 (uyacha mutlaq manzili)
            return null;
        }

        /// <summary>
        /// Hukm: naqsh yo'q -&gt; hook emas. jmp (rel32 yoki indirect) maqsadi ishonchli tizim moduli ichida bo'lsa (masalan kernel32
        /// stub'lari, export forwarder, IAT orqali tail-call) -&gt; hook emas. Qolgan naqshlar (rel8, push/ret, mov rax/jmp, int3,
        /// noma'lum xotiraga jmp) -&gt; hook.
        /// </summary>
        public static bool IsHook(HookPattern pattern, bool targetInTrustedModule)
        {
            switch (pattern)
            {
                case HookPattern.None: return false;
                case HookPattern.JmpRel32:
                case HookPattern.JmpIndirect: return !targetInTrustedModule;
                default: return true;
            }
        }
    }

    /// <summary>Modul yo'li -&gt; ishonchli joymi (TAMPER.md §3 mods). Sof funksiya.</summary>
    public static class ModuleClassifier
    {
        private static readonly string[] SystemSubdirs = { "System32", "SysWOW64", "WinSxS", "Microsoft.NET", "assembly" };

        /// <summary>
        /// Modul %SystemRoot% ning System32, SysWOW64, WinSxS, Microsoft.NET, assembly papkalarida yoki ilova papkasida bo'lsa null;
        /// aks holda kichik harfli fayl nomi (yo'lsiz, sxemaga moslangan).
        /// </summary>
        public static string? Untrusted(string? path, string? systemRoot, string? appDir)
        {
            if (string.IsNullOrEmpty(path)) return null;
            if (IsTrustedSystem(path, systemRoot) || Under(path!, appDir)) return null;
            return SafeName(BaseName(path!));
        }

        public static bool IsTrustedSystem(string? path, string? systemRoot)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(systemRoot)) return false;
            foreach (var d in SystemSubdirs)
                if (Under(path!, systemRoot!.TrimEnd('\\', '/') + "\\" + d)) return true;
            return false;
        }

        private static string Norm(string p)
        {
            var s = p.Replace('/', '\\');
            if (s.StartsWith("\\\\?\\", StringComparison.Ordinal)) s = s.Substring(4);
            else if (s.StartsWith("\\??\\", StringComparison.Ordinal)) s = s.Substring(4);
            return s;
        }

        /// <summary>path dir ichida (katta-kichik harfga befarq, ".." bilan chiqib ketish rad).</summary>
        public static bool Under(string path, string? dir)
        {
            if (string.IsNullOrEmpty(dir)) return false;
            string p = Norm(path), d = Norm(dir!).TrimEnd('\\') + "\\";
            if (p.IndexOf("\\..\\", StringComparison.Ordinal) >= 0 || p.EndsWith("\\..", StringComparison.Ordinal)) return false;
            return p.StartsWith(d, StringComparison.OrdinalIgnoreCase);
        }

        public static string BaseName(string path)
        {
            var p = Norm(path);
            int i = p.LastIndexOf('\\');
            return i >= 0 ? p.Substring(i + 1) : p;
        }

        /// <summary>Nom -&gt; ^[a-z0-9][a-z0-9._+-]{0,63}$ (kichik harf, boshqa belgi '_', boshi harf/raqam bo'lmasa 'm' qo'shiladi); bo'sh -&gt; null.</summary>
        public static string? SafeName(string? name)
        {
            if (string.IsNullOrEmpty(name)) return null;
            var sb = new System.Text.StringBuilder(name!.Length + 1);
            foreach (char ch in name.ToLowerInvariant())
            {
                bool ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '+' || ch == '-';
                sb.Append(ok ? ch : '_');
            }
            if (!((sb[0] >= 'a' && sb[0] <= 'z') || (sb[0] >= '0' && sb[0] <= '9'))) sb.Insert(0, 'm');
            var r = sb.ToString();
            return r.Length > 64 ? r.Substring(0, 64) : r;
        }
    }

    /// <summary>Jarayon nomi -&gt; remote_control / automation_tool (TAMPER.md §3). Katta-kichik harfga befarq; ".exe" va bo'shliqlar e'tiborsiz.</summary>
    public static class ProcessMatcher
    {
        // "*" = prefiks, aks holda aniq nom
        private static readonly string[] Remote =
        {
            "teamviewer*", "tv_w32", "tv_x64", "anydesk*", "rustdesk*", "ammyy*", "aa_v3", "rutserv", "winvnc*", "tvnserver",
            "screenconnect*", "splashtop*", "srserver", "srservice", "msra",
        };

        private static readonly string[] Automation = { "autohotkey*", "autoit3*", "pyautogui", "tinytask*", "macrorecorder*" };

        public static string? Classify(string? processName)
        {
            if (string.IsNullOrEmpty(processName)) return null;
            string n = processName!.Trim().ToLowerInvariant().Replace(" ", "");
            if (n.EndsWith(".exe", StringComparison.Ordinal)) n = n.Substring(0, n.Length - 4);
            if (Match(Remote, n)) return "remote_control";
            if (Match(Automation, n)) return "automation_tool";
            return null;
        }

        private static bool Match(string[] rules, string n)
        {
            foreach (var r in rules)
            {
                if (r.EndsWith("*", StringComparison.Ordinal) ? n.StartsWith(r.Substring(0, r.Length - 1), StringComparison.Ordinal) : n == r) return true;
            }
            return false;
        }

        /// <summary>Ro'yxat bo'yicha topilgan flaglar (takrorsiz).</summary>
        public static List<string> FlagsFor(IEnumerable<string> processNames)
        {
            var r = new List<string>();
            foreach (var p in processNames)
            {
                var f = Classify(p);
                if (f != null && !r.Contains(f)) r.Add(f);
            }
            return r;
        }
    }

    /// <summary>Tasdiq tugmasini bosgan kirish xabari (GetCurrentInputMessageSource) haqida yozuv.</summary>
    public sealed class InputCapture
    {
        /// <summary>INPUT_MESSAGE_DEVICE_TYPE: 0 unavailable, 1 keyboard, 2 mouse, 4 touch, 8 pen, 16 touchpad.</summary>
        public int DeviceType { get; set; }
        /// <summary>INPUT_MESSAGE_ORIGIN_ID: 0 unavailable, 1 hardware, 2 injected, 4 system.</summary>
        public int OriginId { get; set; }
        /// <summary>API mavjud va muvaffaqiyatli (Windows 8+).</summary>
        public bool ApiAvailable { get; set; }
        /// <summary>Environment.TickCount yozilgan payt.</summary>
        public int Tick { get; set; }
    }

    public static class InputDecision
    {
        public const int ImoInjected = 0x2;
        public const int MaxAgeMs = 1500;

        /// <summary>
        /// Bosish dasturiy (injected_input)mi: oldin haqiqiy kirish xabari yo'q (BM_CLICK, UI Automation Invoke, PerformClick) yoki eskirgan
        /// -&gt; ha; originId = IMO_INJECTED (SendInput) -&gt; ha; manba ham, qurilma ham noma'lum (Post/SendMessage bilan soxta xabar) -&gt; ha;
        /// API yo'q (Windows 7) -&gt; aniqlab bo'lmaydi -&gt; yo'q (server boshqa signallar bilan hal qiladi).
        /// </summary>
        public static bool IsInjected(InputCapture? capture, int clickTick)
        {
            if (capture == null) return true;
            if (unchecked(clickTick - capture.Tick) > MaxAgeMs || unchecked(clickTick - capture.Tick) < 0) return true;
            if (!capture.ApiAvailable) return false;
            if (capture.OriginId == ImoInjected) return true;
            if (capture.OriginId == 0 && capture.DeviceType == 0) return true;
            return false;
        }
    }

    /// <summary>Heartbeat oralig'i (TAMPER.md §6.1): hb_s * 1000 * U, U ~ [0.80, 1.00] tekis.</summary>
    public static class HeartbeatJitter
    {
        /// <param name="u01">[0, 1) tasodifiy son (Random.NextDouble).</param>
        public static long NextMs(int hbS, double u01)
        {
            if (u01 < 0 || double.IsNaN(u01)) u01 = 0;
            if (u01 > 1) u01 = 1;
            return (long)Math.Round(hbS * 1000.0 * (0.80 + 0.20 * u01));
        }
    }

    /// <summary>Server bildirgan ovoz bloki (hb_ack.vote_block yoki 403 tamper_blocked details).</summary>
    public sealed class VoteBlockInfo
    {
        public IReadOnlyList<string> Signals { get; }
        public long UntilMs { get; }

        public VoteBlockInfo(IReadOnlyList<string> signals, long untilMs) { Signals = signals; UntilMs = untilMs; }

        /// <summary>{signals:[...], until} -&gt; ob'ekt; noto'g'ri bo'lsa null.</summary>
        public static VoteBlockInfo? Parse(JsonObject? o)
        {
            if (o == null) return null;
            try
            {
                var l = new List<string>();
                foreach (var s in o.ArrOrNull("signals") ?? new List<JsonValue>())
                {
                    var n = s.AsString();
                    if (TamperReport.IsTamperName(n) && !l.Contains(n) && l.Count < 32) l.Add(n);
                }
                long until = o.LongOr("until", 0);
                return l.Count == 0 && until == 0 ? null : new VoteBlockInfo(l, until);
            }
            catch (JsonException) { return null; }
            catch (FormatException) { return null; }
        }

        /// <summary>Signal -&gt; foydalanuvchi yo'riqnomasi kaliti (takrorsiz, signal tartibida).</summary>
        public List<string> HintKeys()
        {
            var r = new List<string>();
            foreach (var s in Signals)
            {
                var k = HintKey(s);
                if (!r.Contains(k)) r.Add(k);
            }
            if (r.Count == 0) r.Add(HintKey(""));
            return r;
        }

        public static string HintKey(string signal)
        {
            switch (signal)
            {
                case "remote_session": case "remote_control": return "tamper_hint_remote";
                case "debugger": return "tamper_hint_debugger";
                case "automation_tool": return "tamper_hint_automation";
                case "injected_input": return "tamper_hint_injected_input";
                default: return "tamper_hint_generic";
            }
        }
    }
}
