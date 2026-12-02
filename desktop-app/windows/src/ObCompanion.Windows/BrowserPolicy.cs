using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using ObCompanion.Core.Platform;

namespace ObCompanion.Windows
{
    /// <summary>
    /// "Fuqaro hech qanday oyna ko'rmasin" (egasi qarori 2026-11-30): rasmiy sayt(lar) brauzer so'rovisiz ilovaning mahalliy portiga ulanadi va
    /// obvote:// havolasi "Ochish?" oynasisiz ochiladi. Ikkalasi ham brauzerning KORPORATIV SIYOSATI orqali (HKLM, faqat xizmat/SYSTEM yozadi):
    ///   LoopbackNetworkAllowedForUrls (Chrome/Edge 146+, "bu qurilmadagi boshqa ilovalarga kirish"), LocalNetworkAccessAllowedForUrls (142+),
    ///   AutoLaunchProtocolsFromOrigins (obvote).
    /// Ro'yxat manbasi: serverdan kelgan IMZOLANGAN config `local_origins` (panel: desktop.local.origins) - ilovaning Origin allowlist'i bilan AYNAN bir xil;
    /// hech qanday boshqa sayt qo'shilmaydi. Bizning yozuvlar HKLM\SOFTWARE\ObOvoz\Policy da qayd etiladi; boshqa (korporativ) yozuvlarga tegilmaydi.
    /// Kamchilik: brauzer menyusida "Tashkilot tomonidan boshqariladi" yozuvi chiqadi (egasi bilganicha qabul qilgan).
    /// </summary>
    public static class BrowserPolicy
    {
        private static readonly string[] Roots = { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Microsoft\Edge" };
        private static readonly string[] Lists = { "LoopbackNetworkAllowedForUrls", "LocalNetworkAccessAllowedForUrls" };
        private const string AutoName = "AutoLaunchProtocolsFromOrigins";
        private const string MineKey = @"SOFTWARE\ObOvoz\Policy";
        private static readonly Regex OriginRe = new Regex("^https?://[a-z0-9.-]{1,253}(:[0-9]{1,5})?$", RegexOptions.CultureInvariant);

        /// <summary>Faqat tekshirilgan Origin'lar o'tadi (siyosat/JSON'ga begona belgi tushmaydi).</summary>
        internal static List<string> Clean(IEnumerable<string> origins) =>
            origins.Where(o => o != null && o.Length <= 270 && OriginRe.IsMatch(o)).Distinct(StringComparer.Ordinal).Take(20).ToList();

        internal static string AutoLaunchJson(IList<string> origins)
        {
            var sb = new StringBuilder("[{\"allowed_origins\":[");
            for (int i = 0; i < origins.Count; i++) sb.Append(i > 0 ? "," : "").Append('"').Append(origins[i]).Append('"');
            return sb.Append("],\"protocol\":\"obvote\"}]").ToString();
        }

        /// <summary>origins bo'sh = bizning yozuvlarni olib tashlash (o'chirish). Natija: qisqa matn (jurnal uchun).</summary>
        public static string Sync(IEnumerable<string> origins, ILog log)
        {
            var want = Clean(origins);
            using (var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var mine = hklm.CreateSubKey(MineKey))
            {
                var prev = new HashSet<string>(((mine?.GetValue("origins") as string[]) ?? new string[0]), StringComparer.Ordinal);
                string? prevAuto = mine?.GetValue("auto") as string;
                string json = want.Count > 0 ? AutoLaunchJson(want) : "";
                int touched = 0;
                foreach (var root in Roots)
                {
                    foreach (var list in Lists)
                    {
                        try { touched += SyncList(hklm, root + "\\" + list, want, prev); }
                        catch (Exception e) when (e is UnauthorizedAccessException || e is System.Security.SecurityException || e is System.IO.IOException)
                        { log.Write(LogLevel.Warn, "policy: " + list + ": " + e.GetType().Name); }
                    }
                    try { touched += SyncAuto(hklm, root, json, prevAuto, log); }
                    catch (Exception e) when (e is UnauthorizedAccessException || e is System.Security.SecurityException || e is System.IO.IOException)
                    { log.Write(LogLevel.Warn, "policy: auto: " + e.GetType().Name); }
                }
                if (want.Count == 0) { hklm.DeleteSubKeyTree(MineKey, false); }
                else { mine!.SetValue("origins", want.ToArray(), RegistryValueKind.MultiString); mine.SetValue("auto", json, RegistryValueKind.String); }
                return want.Count + " origin, " + touched + " yozuv";
            }
        }

        public static void Remove(ILog log) => Sync(new string[0], log);

        private static int SyncList(RegistryKey hklm, string path, List<string> want, HashSet<string> prevOurs)
        {
            var existing = new List<string>();
            using (var k = hklm.OpenSubKey(path))
                if (k != null)
                    foreach (var n in k.GetValueNames().OrderBy(x => int.TryParse(x, out var i) ? i : int.MaxValue))
                        if (k.GetValue(n) is string v) existing.Add(v);
            var foreign = existing.Where(v => !prevOurs.Contains(v)).ToList();   // korporativ / boshqa yozuvlar: saqlanadi
            var desired = new List<string>(foreign);
            foreach (var o in want) if (!desired.Contains(o, StringComparer.Ordinal)) desired.Add(o);
            if (desired.SequenceEqual(existing, StringComparer.Ordinal)) return 0;
            if (desired.Count == 0) { hklm.DeleteSubKeyTree(path, false); return 1; }
            using (var k = hklm.CreateSubKey(path))
            {
                foreach (var n in k!.GetValueNames()) k.DeleteValue(n, false);
                for (int i = 0; i < desired.Count; i++) k.SetValue((i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture), desired[i], RegistryValueKind.String);
            }
            return 1;
        }

        private static int SyncAuto(RegistryKey hklm, string root, string json, string? prevAuto, ILog log)
        {
            using (var k = hklm.OpenSubKey(root, true) ?? (json.Length > 0 ? hklm.CreateSubKey(root) : null))
            {
                if (k == null) return 0;
                var cur = k.GetValue(AutoName) as string;
                if (cur != null && cur != prevAuto) { if (cur != json) log.Write(LogLevel.Info, "policy: " + AutoName + " boshqa egada, tegilmadi"); return 0; }
                if (json.Length == 0) { if (cur == null) return 0; k.DeleteValue(AutoName, false); return 1; }
                if (cur == json) return 0;
                k.SetValue(AutoName, json, RegistryValueKind.String);
                return 1;
            }
        }
    }
}
