using System;
using System.Collections.Generic;
using System.Net;

namespace ObCompanion.Core.Local
{
    /// <summary>
    /// Mahalliy portga ulangan jarayon haqida platforma bergan ma'lumot (W-01). Windows: GetExtendedTcpTable -&gt; PID -&gt;
    /// QueryFullProcessImageName + WinVerifyTrust + imzolovchi sertifikat (O=). Maydonlar platforma tomonidan to'ldiriladi;
    /// qaror <see cref="CallerPolicy.Decide"/> da (sof mantiq, testlanadi).
    /// </summary>
    public sealed class LocalCaller
    {
        public int Pid { get; set; }
        /// <summary>To'liq obraz yo'li (QueryFullProcessImageName, Win32 shakli).</summary>
        public string? ImagePath { get; set; }
        /// <summary>Jarayon sessiyasi (ProcessIdToSessionId); -1 = noma'lum.</summary>
        public int SessionId { get; set; } = -1;
        /// <summary>Ichki Authenticode imzosi WinVerifyTrust bo'yicha haqiqiy (ishonchli ildizga zanjir, buzilmagan).</summary>
        public bool SignatureValid { get; set; }
        /// <summary>Imzolovchi (leaf) sertifikat subject'idagi O= qiymati.</summary>
        public string? SignerOrg { get; set; }
        /// <summary>Brauzer (yoki uning asosiy jarayoni) buyruq qatorida --remote-debugging-port / --remote-debugging-pipe bor (W9).</summary>
        public bool DebugPort { get; set; }
    }

    /// <summary>Platforma qatlami: TCP ulanishning narigi uchidagi jarayonni aniqlaydi. Aniqlab bo'lmasa null (= rad).</summary>
    public interface ILocalCallerVerifier
    {
        /// <param name="client">ulangan mijozning manzili (Socket.RemoteEndPoint)</param>
        /// <param name="server">bizning tinglovchi manzil (Socket.LocalEndPoint)</param>
        LocalCaller? Identify(IPEndPoint client, IPEndPoint server);
    }

    /// <summary>
    /// W-01 qarori: faqat ma'lum brauzer obrazi (fayl nomi) VA haqiqiy Authenticode imzosi VA imzolovchi tashkiloti shu brauzer
    /// ishlab chiqaruvchisi VA interaktiv sessiya (0 emas). Qolgan hamma narsa (aniqlanmagan PID, imzosiz, boshqa imzolovchi,
    /// noma'lum obraz) = rad, imzolash yo'q (fail-closed). Ro'yxat ataylab kichik; yangi brauzer faqat kod o'zgarishi bilan qo'shiladi.
    /// Qoldiq xavf (hujjatlangan): bir xil foydalanuvchi huquqidagi zararli dastur brauzer jarayoniga kod kiritsa (injection,
    /// per-user o'rnatishda DLL side-loading) bu tekshiruvdan o'tadi; to'xtatish uchun server tomoni limitlari (S-01) kerak.
    /// </summary>
    public static class CallerPolicy
    {
        /// <summary>Obraz fayl nomi (kichik harf) -&gt; ruxsat etilgan imzolovchi O= qiymatlari (aniq, katta-kichik harf farqli).</summary>
        public static readonly IReadOnlyDictionary<string, string[]> Browsers = new Dictionary<string, string[]>(StringComparer.Ordinal)
        {
            ["chrome.exe"] = new[] { "Google LLC" },
            ["msedge.exe"] = new[] { "Microsoft Corporation" },
            ["firefox.exe"] = new[] { "Mozilla Corporation" },
            ["brave.exe"] = new[] { "Brave Software, Inc." },
            ["opera.exe"] = new[] { "Opera Norway AS" },
            ["vivaldi.exe"] = new[] { "Vivaldi Technologies AS" },
            ["browser.exe"] = new[] { "YANDEX LLC" }, // Yandex Browser (O= qiymati real qurilmada tasdiqlanishi kerak)
        };

        /// <summary>Ok bo'lsa (true, "ok"); aks holda (false, sabab) — sabab jurnal uchun (PII yo'q, faqat kod).</summary>
        public static (bool Ok, string Reason) Decide(LocalCaller? c)
        {
            if (c == null) return (false, "caller_unknown");
            if (c.Pid <= 4) return (false, "caller_system");
            if (string.IsNullOrEmpty(c.ImagePath)) return (false, "caller_image");
            string name = FileName(c.ImagePath!);
            if (!Browsers.TryGetValue(name, out var orgs)) return (false, "caller_not_browser");
            if (c.SessionId <= 0) return (false, "caller_session");
            if (!c.SignatureValid) return (false, "caller_unsigned");
            if (c.SignerOrg == null || Array.IndexOf(orgs, c.SignerOrg) < 0) return (false, "caller_signer");
            // W9: haqiqiy imzolangan brauzer ham tashqaridan boshqariladigan rejimda (CDP) ishga tushirilgan bo'lsa, sahifani zararli dastur boshqarishi mumkin
            if (c.DebugPort) return (false, "caller_debug");
            return (true, "ok");
        }

        private static readonly string[] DebugArgs =
        {
            "-remote-debugging-port", "-remote-debugging-pipe", "-remote-debugging-address", "-remote-allow-origins",
            "-enable-automation", "-marionette", "-remote-allow-system-access",
        };

        /// <summary>Buyruq qatorida masofaviy tuzatish/avtomatlashtirish rejimi argumenti bormi (katta-kichik harf farqsiz; Firefox bitta tire ham).</summary>
        public static bool HasDebugArgs(string? commandLine)
        {
            if (string.IsNullOrEmpty(commandLine)) return false;
            foreach (var a in DebugArgs)
                if (commandLine!.IndexOf(a, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        /// <summary>
        /// W4: Chromium brauzerining foydalanuvchi ma'lumotlar papkasi: buyruq qatoridagi --user-data-dir=... (qo'shtirnoqli ham) yoki
        /// brauzer standarti (%LOCALAPPDATA%\...\User Data). Chromium masofaviy tuzatish yoqilganda shu papkaga DevToolsActivePort yozadi.
        /// Firefox/noma'lum brauzer yoki papka aniqlanmasa null.
        /// </summary>
        public static string? UserDataDir(string? commandLine, string imageFileName, string? localAppData)
        {
            const string Flag = "--user-data-dir=";
            if (!string.IsNullOrEmpty(commandLine))
            {
                int i = commandLine!.IndexOf(Flag, StringComparison.OrdinalIgnoreCase);
                if (i >= 0)
                {
                    string rest = commandLine.Substring(i + Flag.Length);
                    string v;
                    if (rest.StartsWith("\"", StringComparison.Ordinal))
                    {
                        int e = rest.IndexOf('"', 1);
                        v = e < 0 ? rest.Substring(1) : rest.Substring(1, e - 1);
                    }
                    else
                    {
                        int e = rest.IndexOf(' ');
                        v = e < 0 ? rest : rest.Substring(0, e);
                    }
                    if (v.Length > 0) return v;
                }
            }
            if (string.IsNullOrEmpty(localAppData)) return null;
            string? sub;
            switch (imageFileName)
            {
                case "chrome.exe": sub = @"Google\Chrome\User Data"; break;
                case "msedge.exe": sub = @"Microsoft\Edge\User Data"; break;
                case "brave.exe": sub = @"BraveSoftware\Brave-Browser\User Data"; break;
                case "vivaldi.exe": sub = @"Vivaldi\User Data"; break;
                case "browser.exe": sub = @"Yandex\YandexBrowser\User Data"; break;
                default: sub = null; break;
            }
            return sub == null ? null : localAppData!.TrimEnd((char)92) + "\\" + sub;
        }

        /// <summary>Yo'lning oxirgi qismi, kichik harf (invariant). "\\?\" va "/" ham qo'llanadi.</summary>
        public static string FileName(string path)
        {
            int i = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/'));
            return (i >= 0 ? path.Substring(i + 1) : path).Trim().ToLowerInvariant();
        }

        /// <summary>
        /// X500DistinguishedName.Decode(UseNewLines | DoNotUseQuotes) natijasidan O= qiymati (birinchisi). Yo'q bo'lsa null.
        /// </summary>
        public static string? OrgFromSubject(string? decoded)
        {
            if (string.IsNullOrEmpty(decoded)) return null;
            foreach (var raw in decoded!.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string line = raw.Trim();
                if (line.StartsWith("O=", StringComparison.Ordinal))
                {
                    string v = line.Substring(2).Trim();
                    if (v.Length >= 2 && v[0] == '"' && v[v.Length - 1] == '"') v = v.Substring(1, v.Length - 2);
                    return v.Length == 0 ? null : v;
                }
            }
            return null;
        }
    }
}
