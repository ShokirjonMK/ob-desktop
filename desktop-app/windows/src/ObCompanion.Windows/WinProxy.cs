using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using ObCompanion.Core.Net;
using ObCompanion.Core.Platform;

namespace ObCompanion.Windows
{
    /// <summary>
    /// Tizim proksisi (K9), W-03 qattiqlashtirilgan (2026-11-28). Tartib: (1) HKLM\SOFTWARE\OpenBudget\ObOvoz "Proxy" (administrator
    /// siyosati: "direct" yoki "host:port", "ProxyBypass"); (2) WinHTTP mashina sozlamasi (`netsh winhttp set proxy`, faqat administrator);
    /// (3) to'g'ridan-to'g'ri. Foydalanuvchi (HKCU/HKU) proksisi, PAC URL va WPAD avtomatik aniqlash ATAYLAB o'qilmaydi: LocalSystem
    /// xizmatini oddiy foydalanuvchi yoki LAN'dagi WPAD javobchisi o'z hostiga yo'naltira olmasin. Proksiga credential yuborilmaydi
    /// (ResolverWebProxy.Credentials = null, avtomatik logon yo'q). Natija 5 daqiqa keshlanadi.
    /// </summary>
    public sealed class WinHttpProxyResolver : IProxyResolver
    {
        private const long TtlMs = 5 * 60_000L;
        private readonly ILog _log;
        private readonly object _lock = new object();
        private readonly Dictionary<string, (Uri? proxy, long at)> _cache = new Dictionary<string, (Uri?, long)>(StringComparer.Ordinal);
        private string _lastSource = "";

        public WinHttpProxyResolver(ILog log) { _log = log; }

        public void Invalidate() { lock (_lock) _cache.Clear(); }

        public Uri? ProxyFor(Uri target)
        {
            string key = target.Scheme + "://" + target.Host + ":" + target.Port;
            long now = Environment.TickCount & int.MaxValue;
            lock (_lock)
                if (_cache.TryGetValue(key, out var c) && now - c.at < TtlMs && now >= c.at) return c.proxy;
            Uri? p;
            string src;
            try { (p, src) = Resolve(target); }
            catch (Exception e) when (!(e is OutOfMemoryException)) { p = null; src = "error:" + e.GetType().Name; }
            lock (_lock)
            {
                _cache[key] = (p, now);
                if (src != _lastSource) { _lastSource = src; _log.Write(LogLevel.Info, "proksi: " + src + (p != null ? " -> " + p.Host + ":" + p.Port : "")); }
            }
            return p;
        }

        private static (Uri? proxy, string source) Resolve(Uri target)
        {
            using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var k = b.OpenSubKey(@"SOFTWARE\OpenBudget\ObOvoz"))
            {
                if (k?.GetValue("Proxy") is string pol && pol.Length > 0)
                {
                    if (pol.Equals("direct", StringComparison.OrdinalIgnoreCase)) return (null, "policy:direct");
                    return (ProxyList.Pick(pol, k.GetValue("ProxyBypass") as string, target), "policy");
                }
            }
            if (ProxyList.IsLoopback(target.Host)) return (null, "loopback");
            var info = new WinHttpProxyInfo();
            if (WinHttpNative.WinHttpGetDefaultProxyConfiguration(ref info))
            {
                try
                {
                    if (info.dwAccessType == WinHttpNative.AccessTypeNamedProxy && info.lpszProxy != IntPtr.Zero)
                        return (ProxyList.Pick(Marshal.PtrToStringUni(info.lpszProxy), info.lpszProxyBypass != IntPtr.Zero ? Marshal.PtrToStringUni(info.lpszProxyBypass) : null, target), "winhttp");
                }
                finally { info.Free(); }
            }
            return (null, "direct");
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct WinHttpProxyInfo
    {
        public uint dwAccessType;
        public IntPtr lpszProxy;
        public IntPtr lpszProxyBypass;

        public void Free()
        {
            if (lpszProxy != IntPtr.Zero) { WinHttpNative.GlobalFree(lpszProxy); lpszProxy = IntPtr.Zero; }
            if (lpszProxyBypass != IntPtr.Zero) { WinHttpNative.GlobalFree(lpszProxyBypass); lpszProxyBypass = IntPtr.Zero; }
        }
    }

    internal static class WinHttpNative
    {
        internal const uint AccessTypeNamedProxy = 3;

        [DllImport("winhttp.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool WinHttpGetDefaultProxyConfiguration(ref WinHttpProxyInfo pProxyInfo);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr GlobalFree(IntPtr hMem);
    }
}
