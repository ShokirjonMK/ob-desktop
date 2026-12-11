using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Tamper;
using ObCompanion.Core.Util;

namespace ObCompanion.Windows
{
    /// <summary>
    /// Windows buzishga qarshi signallari (spec/TAMPER.md §3). HAMMASI faqat o'qish so'rovlari: anti-debug tuzog'i, o'z kodini o'zgartirish,
    /// packer, WH_*_LL hook YO'Q. Har tekshiruv alohida try/catch: ishlamasa flag qo'shmaydi, ilova to'xtamaydi va o'zini bloklamaydi.
    /// Kesh: xesh + Authenticode ishga tushishda va refreshAll da; hook/jarayon/modul skani ko'pi bilan 60 s da bir marta;
    /// debugger, preload, remote_session har heartbeatda (arzon).
    /// </summary>
    public sealed class WindowsTamperProbe : ITamperProbe
    {
        private const long SlowTtlMs = 60_000;

        /// <summary>Kuzatiladigan export'lar (§3). kernel32!IsDebuggerPresent jmp-stub bo'lgani uchun kernelbase dagi asl kod tekshiriladi.</summary>
        private static readonly string[][] Watched =
        {
            new[] { "wintrust.dll", "WinVerifyTrust" }, new[] { "ncrypt.dll", "NCryptSignHash" }, new[] { "tbs.dll", "Tbsip_Submit_Command" },
            new[] { "ntdll.dll", "NtQueryInformationProcess" }, new[] { "kernelbase.dll", "IsDebuggerPresent" },
            new[] { "user32.dll", "GetCurrentInputMessageSource" }, new[] { "bcrypt.dll", "BCryptHash" },
        };

        private readonly object _lock = new object();
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private readonly ILog _log;
        private bool _haveStatic, _haveSlow;
        private long _slowAt;
        private string? _exePath, _appDir, _sysRoot, _bin, _signer;
        private string _codeSig = "error";
        private List<string> _slowFlags = new List<string>();
        private List<string> _mods = new List<string>();

        public WindowsTamperProbe(ILog? log = null) { _log = log ?? NullLog.Instance; }

        public string? ExePath { get { lock (_lock) return _exePath; } }

        public TamperReport Collect(bool refreshAll)
        {
            lock (_lock)
            {
                try
                {
                    if (!_haveStatic || refreshAll) RefreshStatic();
                    if (!_haveSlow || refreshAll || _clock.ElapsedMilliseconds - _slowAt >= SlowTtlMs) RefreshSlow();
                    var flags = new List<string>(_slowFlags);
                    if (Try("debugger", DebuggerPresent)) flags.Add("debugger");
                    if (TamperSignals.BrowserDebugActive) flags.Add("browser_debug");
                    if (Try("integrity", SelfFileChanged)) flags.Add("integrity_fail");
                    if (Try("preload", AppInitPreload)) flags.Add("preload");
                    if (TryClosed("remote_session", RemoteSession)) flags.Add("remote_session"); // W-07: xato = remote (fail-closed)
                    return TamperReport.Create(_bin, _codeSig, CodeSignature.SignerApplies(_codeSig) ? _signer : null, flags, _mods);
                }
                catch (Exception e) when (!(e is OutOfMemoryException))
                {
                    _log.Write(LogLevel.Warn, "tamper probe: " + e.GetType().Name);
                    return TamperReport.Create(_bin, "error", null, null, null);
                }
            }
        }

        private string? _startBin;
        private long _startLen, _startStamp;
        private bool _integrityBroken;

        /// <summary>
        /// O'z-yaxlitlik: ishga tushgandagi exe xeshi eslab qolinadi; keyin fayl o'lchami/vaqti o'zgarsa xesh qayta hisoblanadi, farq bo'lsa bayroq
        /// (xizmat qayta ishga tushguncha saqlanadi; qonuniy yangilashda MSI xizmatni almashtirishdan oldin to'xtatadi). Crash yo'q: server qaror qiladi.
        /// </summary>
        private bool SelfFileChanged()
        {
            if (_integrityBroken) return true;
            string? exe = _exePath ?? SelfPath();
            if (exe == null) return false;
            var fi = new FileInfo(exe);
            if (!fi.Exists) { _integrityBroken = _startBin != null; return _integrityBroken; }
            if (_startBin == null)
            {
                _startBin = TamperReport.Sha256OfFile(exe);
                _startLen = fi.Length;
                _startStamp = fi.LastWriteTimeUtc.Ticks;
                return false;
            }
            if (fi.Length == _startLen && fi.LastWriteTimeUtc.Ticks == _startStamp) return false;
            string? now = TamperReport.Sha256OfFile(exe);
            if (now == null) return false; // vaqtincha o'qib bo'lmadi (antivirus): keyingi safar
            _integrityBroken = now != _startBin;
            if (!_integrityBroken) { _startLen = fi.Length; _startStamp = fi.LastWriteTimeUtc.Ticks; }
            return _integrityBroken;
        }

        private bool Try(string what, Func<bool> f)
        {
            try { return f(); }
            catch (Exception e) when (!(e is OutOfMemoryException))
            {
                _log.Write(LogLevel.Debug, "tamper " + what + ": " + e.GetType().Name);
                return false;
            }
        }

        private bool TryClosed(string what, Func<bool> f)
        {
            try { return f(); }
            catch (Exception e) when (!(e is OutOfMemoryException))
            {
                _log.Write(LogLevel.Debug, "tamper " + what + ": " + e.GetType().Name);
                return true;
            }
        }

        // ------------------------------------------------------------ xesh, Authenticode, signer
        private void RefreshStatic()
        {
            _haveStatic = true;
            _sysRoot = Environment.GetEnvironmentVariable("SystemRoot") is string sr && sr.Length > 0 ? sr : Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string? exe = SelfPath();
            _exePath = exe;
            _appDir = exe != null ? Path.GetDirectoryName(exe) : null;
            if (exe == null) { _bin = null; _codeSig = "error"; _signer = null; return; }
            string path = exe;
            _bin = TamperReport.Sha256OfFile(path);
            string cs = "error";
            Try("authenticode", () => { cs = VerifyAuthenticode(path); return false; });
            _codeSig = cs;
            _signer = LeafSha256(path);
        }

        /// <summary>GetModuleFileNameW(NULL): ishlayotgan .exe yo'li.</summary>
        internal static string? SelfPath()
        {
            var buf = new char[32768];
            uint n = TamperNative.GetModuleFileNameW(IntPtr.Zero, buf, (uint)buf.Length);
            return n == 0 || n >= buf.Length ? null : new string(buf, 0, (int)n);
        }

        internal static string VerifyAuthenticode(string path) => CodeSignature.FromHResult(WinTrust(path, false));

        /// <summary>Yuklab olingan yangilanish uchun: zanjir bekor qilinganligi (CRL/OCSP) ham tekshiriladi. Bekor qilingan = rad; tarmoqsiz
        /// holatda (javob olib bo'lmadi) oddiy tekshiruvga qaytadi (manifest imzosi va imzolovchi pini baribir majburiy).</summary>
        internal static string VerifyUpdateAuthenticode(string path)
        {
            int hr = WinTrust(path, true);
            const int NoRevocationCheck = unchecked((int)0x80092012), RevocationOffline = unchecked((int)0x80092013), RevocationFailure = unchecked((int)0x800B010E);
            return hr == NoRevocationCheck || hr == RevocationOffline || hr == RevocationFailure ? VerifyAuthenticode(path) : CodeSignature.FromHResult(hr);
        }

        private static int WinTrust(string path, bool revocation)
        {
            var info = new TamperNative.WinTrustFileInfo { cbStruct = (uint)Marshal.SizeOf<TamperNative.WinTrustFileInfo>(), pcwszFilePath = path };
            IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf<TamperNative.WinTrustFileInfo>());
            Marshal.StructureToPtr(info, pFile, false);
            try
            {
                var data = new TamperNative.WinTrustData
                {
                    cbStruct = (uint)Marshal.SizeOf<TamperNative.WinTrustData>(),
                    dwUIChoice = TamperNative.WtdUiNone,
                    fdwRevocationChecks = revocation ? TamperNative.WtdRevokeWholeChain : TamperNative.WtdRevokeNone,
                    dwUnionChoice = TamperNative.WtdChoiceFile,
                    pFile = pFile,
                    dwStateAction = TamperNative.WtdStateActionIgnore,
                    dwProvFlags = revocation ? TamperNative.WtdRevocationCheckChainExcludeRoot : TamperNative.WtdCacheOnlyUrlRetrieval | TamperNative.WtdRevocationCheckNone,
                };
                return TamperNative.WinVerifyTrust(new IntPtr(-1), TamperNative.GenericVerifyV2, ref data);
            }
            finally
            {
                Marshal.DestroyStructure<TamperNative.WinTrustFileInfo>(pFile);
                Marshal.FreeHGlobal(pFile);
            }
        }

        /// <summary>Microsoft ildiz CA'lari (SHA-1 thumbprint): Root CA 2001, 2010, 2011.</summary>
        private static readonly HashSet<string> MicrosoftRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CDD4EEAE6000AC7F40C3802C171E30148030C072",
            "3B1EFD3A66EA28B16697394703A72CA340A05BD5",
            "8F43288AD272F3103B6FB1428485EA3014C0BCFE",
        };

        private static readonly Dictionary<string, bool> MsSignedCache = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Fayl ichki Authenticode imzosi WinVerifyTrust bo'yicha haqiqiy VA zanjir Microsoft ildiz CA'siga boradimi (kesh: yo'l + o'lcham + vaqt).
        /// Har qanday xato = false (shubhali deb qoladi, fail-closed).
        /// </summary>
        internal static bool MicrosoftSigned(string path)
        {
            string key;
            try
            {
                var fi = new FileInfo(path);
                if (!fi.Exists) return false;
                key = path + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks;
            }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException || e is ArgumentException || e is NotSupportedException) { return false; }
            lock (MsSignedCache)
                if (MsSignedCache.TryGetValue(key, out bool hit)) return hit;
            bool ok = false;
            try
            {
                if (VerifyAuthenticode(path) == "valid")
                {
                    using (var leaf = new X509Certificate2(X509Certificate.CreateFromSignedFile(path)))
                    using (var chain = new X509Chain())
                    {
                        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;
                        if (chain.Build(leaf) && chain.ChainElements.Count > 1)
                            ok = MicrosoftRoots.Contains(chain.ChainElements[chain.ChainElements.Count - 1].Certificate.Thumbprint ?? "");
                        foreach (var el in chain.ChainElements) el.Certificate.Dispose();
                    }
                }
            }
            catch (Exception e) when (e is CryptographicException || e is IOException || e is UnauthorizedAccessException || e is ArgumentException) { ok = false; }
            lock (MsSignedCache) { if (MsSignedCache.Count > 512) MsSignedCache.Clear(); MsSignedCache[key] = ok; }
            return ok;
        }

        /// <summary>Imzolovchi leaf sertifikat DER SHA-256 (o'qib bo'lmasa null).</summary>
        internal static string? LeafSha256(string path)
        {
            try
            {
                using (var c = X509Certificate.CreateFromSignedFile(path))
                {
                    var raw = c.GetRawCertData();
                    return raw == null || raw.Length == 0 ? null : Codec.Sha256Hex(raw);
                }
            }
            catch (CryptographicException) { return null; }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            catch (ArgumentException) { return null; }
        }

        // ------------------------------------------------------------ sekin skan (60 s kesh)
        private void RefreshSlow()
        {
            _haveSlow = true;
            _slowAt = _clock.ElapsedMilliseconds;
            var f = new List<string>();
            if (Try("hook", HooksPresent)) f.Add("hook");
            try { f.AddRange(ProcessFlags(ProcessNames())); }
            catch (Exception e) when (!(e is OutOfMemoryException)) { _log.Write(LogLevel.Debug, "tamper processes: " + e.GetType().Name); }
            _slowFlags = f;
            try { _mods = UntrustedModules(); }
            catch (Exception e) when (!(e is OutOfMemoryException)) { _log.Write(LogLevel.Debug, "tamper modules: " + e.GetType().Name); _mods = new List<string>(); }
        }

        private const long AutomationMinMs = 20_000;
        private long _automationSince = -1;

        /// <summary>
        /// Jarayon nomlaridan flaglar. automation_tool faqat jarayon kamida 20 s DAVOMLI ko'rinsa qo'yiladi (bir martalik/qisqa jarayon yolg'on blokka olib kelmasin);
        /// aniqlangan jarayon nomi jurnalga yoziladi (diagnostikada ko'rinadi, serverga ketmaydi).
        /// </summary>
        private List<string> ProcessFlags(List<string> names)
        {
            var flags = new List<string>();
            string? autoName = null;
            foreach (var n in names)
            {
                var fl = ProcessMatcher.Classify(n);
                if (fl == null) continue;
                if (fl == "automation_tool") { autoName ??= n; continue; }
                if (!flags.Contains(fl)) flags.Add(fl);
            }
            if (autoName == null) { _automationSince = -1; }
            else
            {
                long now = _clock.ElapsedMilliseconds;
                if (_automationSince < 0) { _automationSince = now; _log.Write(LogLevel.Info, "tamper: automation jarayoni ko'rindi: " + autoName); }
                if (now - _automationSince >= AutomationMinMs) { flags.Add("automation_tool"); }
            }
            return flags;
        }

        private static List<string> ProcessNames()
        {
            var r = new List<string>();
            foreach (var p in Process.GetProcesses())
            {
                try { r.Add(p.ProcessName); }
                catch (InvalidOperationException) { }
                finally { p.Dispose(); }
            }
            return r;
        }

        private List<string> UntrustedModules()
        {
            var r = new List<string>();
            IntPtr self = TamperNative.GetCurrentProcess();
            var mods = new IntPtr[1024];
            if (!TamperNative.K32EnumProcessModules(self, mods, (uint)(mods.Length * IntPtr.Size), out uint needed)) return r;
            int count = Math.Min((int)(needed / (uint)IntPtr.Size), mods.Length);
            var buf = new char[32768];
            for (int i = 0; i < count; i++)
            {
                uint n = TamperNative.K32GetModuleFileNameExW(self, mods[i], buf, (uint)buf.Length);
                if (n == 0 || n >= buf.Length) continue;
                string path = new string(buf, 0, (int)n);
                var name = ModuleClassifier.Untrusted(path, _sysRoot, _appDir);
                // Windows papkasidan tashqaridagi, lekin Microsoft ildiziga zanjirli Authenticode imzoli modul (Defender AMSI: mpoav.dll,
                // ProgramData\Microsoft\Windows Defender\Platform) begona emas. Nom bo'yicha emas, imzo bo'yicha: nomni soxtalashtirish yordam bermaydi.
                if (name != null && !r.Contains(name) && !MicrosoftSigned(path)) r.Add(name);
            }
            return r;
        }

        /// <summary>Kuzatiladigan export'larning xotiradagi birinchi 16 bayti (faqat yuklangan modullar; ARM64 jarayonda o'tkazib yuboriladi).</summary>
        private bool HooksPresent()
        {
            var arch = RuntimeInformation.ProcessArchitecture;
            if (arch != Architecture.X64 && arch != Architecture.X86) return false;
            bool is64 = IntPtr.Size == 8;
            foreach (var w in Watched)
            {
                IntPtr mod = TamperNative.GetModuleHandleW(w[0]);
                if (mod == IntPtr.Zero && w[0] == "kernelbase.dll") mod = TamperNative.GetModuleHandleW("kernel32.dll");
                if (mod == IntPtr.Zero) continue; // yuklanmagan: tekshirilmaydi (LoadLibrary qilinmaydi)
                IntPtr fn = TamperNative.GetProcAddress(mod, Encoding.ASCII.GetBytes(w[1] + "\0"));
                if (fn == IntPtr.Zero) continue;
                var code = ReadSelf(fn, 16);
                if (code == null) continue;
                var pat = HookDetector.Classify(code, out int off);
                if (pat == HookPattern.None) continue;
                bool trusted = false;
                long? t = HookDetector.Target(code, off, fn.ToInt64(), is64);
                if (pat == HookPattern.JmpIndirect && t != null)
                {
                    var slot = ReadSelf(new IntPtr(t.Value), IntPtr.Size);
                    t = slot == null ? (long?)null : is64 ? BitConverter.ToInt64(slot, 0) : BitConverter.ToUInt32(slot, 0);
                }
                if (t != null) trusted = ModuleClassifier.IsTrustedSystem(ModulePathOf(new IntPtr(t.Value)), _sysRoot);
                if (HookDetector.IsHook(pat, trusted))
                {
                    _log.Write(LogLevel.Warn, "tamper: hook naqshi " + w[1] + " " + pat);
                    return true;
                }
            }
            return false;
        }

        /// <summary>O'z jarayoni xotirasidan o'qish (ReadProcessMemory: noto'g'ri manzilda istisno emas, false).</summary>
        private static byte[]? ReadSelf(IntPtr addr, int n)
        {
            var b = new byte[n];
            return TamperNative.ReadProcessMemory(TamperNative.GetCurrentProcess(), addr, b, new IntPtr(n), out IntPtr read) && read.ToInt64() == n ? b : null;
        }

        private static string? ModulePathOf(IntPtr addr)
        {
            if (!TamperNative.GetModuleHandleExW(TamperNative.GetModuleHandleExFlagFromAddress | TamperNative.GetModuleHandleExFlagUnchangedRefcount, addr, out IntPtr h) || h == IntPtr.Zero)
                return null;
            var buf = new char[32768];
            uint n = TamperNative.GetModuleFileNameW(h, buf, (uint)buf.Length);
            return n == 0 || n >= buf.Length ? null : new string(buf, 0, (int)n);
        }

        // ------------------------------------------------------------ arzon tekshiruvlar (har hb)
        internal static bool DebuggerPresent()
        {
            if (Debugger.IsAttached) return true;
            if (TamperNative.IsDebuggerPresent()) return true;
            IntPtr self = TamperNative.GetCurrentProcess();
            if (TamperNative.CheckRemoteDebuggerPresent(self, out bool remote) && remote) return true;
            if (TamperNative.NtQueryInformationProcess(self, TamperNative.ProcessDebugPort, out IntPtr port, IntPtr.Size, out _) == 0 && port != IntPtr.Zero) return true;
            if (TamperNative.NtQueryInformationProcess(self, TamperNative.ProcessDebugObjectHandle, out IntPtr dbgObj, IntPtr.Size, out _) == 0)
            {
                if (dbgObj != IntPtr.Zero) _ = TamperNative.CloseHandle(dbgObj);
                return true;
            }
            if (TamperNative.NtQueryInformationProcessUInt(self, TamperNative.ProcessDebugFlags, out uint flags, 4, out _) == 0 && flags == 0) return true;
            return false;
        }

        internal static bool AppInitPreload()
        {
            using (var k = Registry.LocalMachine.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", false))
            {
                if (k == null) return false;
                bool load = k.GetValue("LoadAppInit_DLLs") is int v && v == 1;
                return load && k.GetValue("AppInit_DLLs") is string s && s.Trim().Length > 0;
            }
        }

        /// <summary>
        /// W-07: xizmat sessiya 0 da: GetSystemMetrics u yerda doim 0. Barcha WTS sessiyalari ko'riladi (WTSClientProtocolType, WTSIsRemoteSession):
        /// faol/ulangan sessiyalardan birortasi RDP/ICA bo'lsa = remote (RemoteSessions.AnyRemote, ro'yxat olinmasa = remote). Interaktiv
        /// sessiyada (dev/tray) GetSystemMetrics ham qo'shimcha tekshiriladi.
        /// </summary>
        internal static bool RemoteSession()
        {
            if (RemoteSessions.AnyRemote(EnumerateSessions())) return true;
            return TamperNative.GetSystemMetrics(TamperNative.SmRemoteSession) != 0 || TamperNative.GetSystemMetrics(TamperNative.SmRemoteControl) != 0;
        }

        /// <summary>WTSEnumerateSessionsW + har sessiya uchun protokol va masofaviylik; xato = null (fail-closed: remote).</summary>
        internal static List<WtsSession>? EnumerateSessions()
        {
            if (!TamperNative.WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out IntPtr list, out uint count)) return null;
            try
            {
                var r = new List<WtsSession>();
                int size = Marshal.SizeOf<TamperNative.WtsSessionInfo>();
                for (int i = 0; i < count; i++)
                {
                    var si = Marshal.PtrToStructure<TamperNative.WtsSessionInfo>(new IntPtr(list.ToInt64() + i * size));
                    bool live = si.State == 0 || si.State == 1 || si.State == 3;
                    int proto = live ? QueryUShort(si.SessionId, TamperNative.WtsClientProtocolType) : 0;
                    bool? remote = live ? QueryBool(si.SessionId, TamperNative.WtsIsRemoteSession) : (bool?)null;
                    r.Add(new WtsSession(si.State, proto, remote));
                }
                return r;
            }
            finally { TamperNative.WTSFreeMemory(list); }
        }

        private static int QueryUShort(uint session, int cls)
        {
            if (!TamperNative.WTSQuerySessionInformationW(IntPtr.Zero, session, cls, out IntPtr buf, out uint n)) return -1;
            try { return n >= 2 ? (ushort)Marshal.ReadInt16(buf) : -1; }
            finally { TamperNative.WTSFreeMemory(buf); }
        }

        private static bool? QueryBool(uint session, int cls)
        {
            if (!TamperNative.WTSQuerySessionInformationW(IntPtr.Zero, session, cls, out IntPtr buf, out uint n)) return null; // Windows 7: sinf yo'q
            try { return n >= 1 ? Marshal.ReadByte(buf) != 0 : (bool?)null; }
            finally { TamperNative.WTSFreeMemory(buf); }
        }
    }

    /// <summary>
    /// Tasdiq tugmasi uchun kirish manbai (user32 GetCurrentInputMessageSource, Windows 8+). Xabar ishlov berilayotgan paytda chaqiriladi.
    /// </summary>
    public static class InputSource
    {
        public static InputCapture Capture()
        {
            var c = new InputCapture { Tick = Environment.TickCount };
            try
            {
                if (TamperNative.GetCurrentInputMessageSource(out var src))
                {
                    c.ApiAvailable = true;
                    c.DeviceType = src.deviceType;
                    c.OriginId = src.originId;
                }
            }
            catch (EntryPointNotFoundException) { }
            catch (DllNotFoundException) { }
            return c;
        }
    }

    internal static class TamperNative
    {
        internal const int WtsClientProtocolType = 16;
        internal const int WtsIsRemoteSession = 29;

        [StructLayout(LayoutKind.Sequential)]
        internal struct WtsSessionInfo
        {
            public uint SessionId;
            public IntPtr pWinStationName;
            public int State;
        }

        [DllImport("wtsapi32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool WTSEnumerateSessionsW(IntPtr hServer, uint reserved, uint version, out IntPtr ppSessionInfo, out uint pCount);

        [DllImport("wtsapi32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool WTSQuerySessionInformationW(IntPtr hServer, uint sessionId, int wtsInfoClass, out IntPtr ppBuffer, out uint pBytesReturned);

        [DllImport("wtsapi32.dll", ExactSpelling = true)]
        internal static extern void WTSFreeMemory(IntPtr pMemory);

        internal const int SmRemoteSession = 0x1000;
        internal const int SmRemoteControl = 0x2001;
        internal const int ProcessDebugPort = 7;
        internal const int ProcessDebugObjectHandle = 0x1E;
        internal const int ProcessDebugFlags = 0x1F;
        internal const uint GetModuleHandleExFlagUnchangedRefcount = 0x2;
        internal const uint GetModuleHandleExFlagFromAddress = 0x4;

        internal const uint WtdUiNone = 2;
        internal const uint WtdRevokeNone = 0;
        internal const uint WtdChoiceFile = 1;
        internal const uint WtdStateActionIgnore = 0;
        internal const uint WtdRevocationCheckNone = 0x10;
        internal const uint WtdRevokeWholeChain = 1;
        internal const uint WtdRevocationCheckChainExcludeRoot = 0x80;
        internal const uint WtdCacheOnlyUrlRetrieval = 0x1000;
        internal static readonly Guid GenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct WinTrustFileInfo
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct WinTrustData
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct InputMessageSource
        {
            public int deviceType;
            public int originId;
        }

        [DllImport("wintrust.dll", ExactSpelling = true)]
        internal static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WinTrustData pWVTData);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        internal static extern uint GetModuleFileNameW(IntPtr hModule, [Out] char[] lpFilename, uint nSize);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        internal static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetModuleHandleExW(uint dwFlags, IntPtr lpModuleName, out IntPtr phModule);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        internal static extern IntPtr GetProcAddress(IntPtr hModule, byte[] lpProcName);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        internal static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, [Out] byte[] lpBuffer, IntPtr nSize, out IntPtr lpNumberOfBytesRead);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool K32EnumProcessModules(IntPtr hProcess, [Out] IntPtr[] lphModule, uint cb, out uint lpcbNeeded);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        internal static extern uint K32GetModuleFileNameExW(IntPtr hProcess, IntPtr hModule, [Out] char[] lpFilename, uint nSize);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool IsDebuggerPresent();

        [DllImport("kernel32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CheckRemoteDebuggerPresent(IntPtr hProcess, [MarshalAs(UnmanagedType.Bool)] out bool pbDebuggerPresent);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr h);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        internal static extern int NtQueryInformationProcess(IntPtr processHandle, int processInformationClass, out IntPtr processInformation, int processInformationLength, out int returnLength);

        [DllImport("ntdll.dll", ExactSpelling = true, EntryPoint = "NtQueryInformationProcess")]
        internal static extern int NtQueryInformationProcessUInt(IntPtr processHandle, int processInformationClass, out uint processInformation, int processInformationLength, out int returnLength);

        [DllImport("user32.dll", ExactSpelling = true)]
        internal static extern int GetSystemMetrics(int index);

        [DllImport("user32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetCurrentInputMessageSource(out InputMessageSource inputMessageSource);
    }
}
