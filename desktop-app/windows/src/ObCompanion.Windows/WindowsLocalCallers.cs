using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ObCompanion.Core.Local;
using ObCompanion.Core.Platform;

namespace ObCompanion.Windows
{
    /// <summary>
    /// W-01: mahalliy portga ulangan jarayonni aniqlash. GetExtendedTcpTable (IPv4 + IPv6, TCP_TABLE_OWNER_PID_CONNECTIONS) dan
    /// mijoz uchining (local = mijoz manzili, remote = bizning tinglovchi) egasi PID -&gt; QueryFullProcessImageNameW, ProcessIdToSessionId,
    /// WinVerifyTrust (WindowsTamperProbe.VerifyAuthenticode) va imzolovchi leaf sertifikat O= qiymati. Qaror Core'da (CallerPolicy).
    /// Har qanday xato = null (rad). Imzo natijasi yo'l + o'lcham + vaqt bo'yicha keshlanadi (har ulanishda WinVerifyTrust emas).
    /// </summary>
    public sealed class WindowsLocalCallers : ILocalCallerVerifier
    {
        private readonly ILog _log;
        private readonly Dictionary<string, (bool valid, string? org)> _sigCache = new Dictionary<string, (bool, string?)>(StringComparer.OrdinalIgnoreCase);

        public WindowsLocalCallers(ILog log) { _log = log; }

        public LocalCaller? Identify(IPEndPoint client, IPEndPoint server)
        {
            int pid = OwnerPid(client, server);
            if (pid <= 0) return null;
            var c = new LocalCaller { Pid = pid };
            c.ImagePath = ImagePath(pid);
            if (CallNative.ProcessIdToSessionId((uint)pid, out uint sid)) c.SessionId = (int)sid;
            if (c.ImagePath == null) return c;
            // obraz nomi ro'yxatda bo'lmasa imzo tekshirilmaydi (arzon rad)
            if (!CallerPolicy.Browsers.ContainsKey(CallerPolicy.FileName(c.ImagePath))) return c;
            var (valid, org) = Signature(c.ImagePath);
            c.SignatureValid = valid;
            c.SignerOrg = org;
            // W9: ulanish brauzerning tarmoq/yordamchi jarayonidan keladi (--type=...), --remote-debugging-* esa asosiy jarayon buyruq qatorida: ota-jarayonga ko'tariladi
            try { c.DebugPort = HasDebugPort(pid); }
            catch (Exception e) when (e is System.ComponentModel.Win32Exception || e is InvalidOperationException) { }
            if (c.DebugPort) TamperSignals.MarkBrowserDebug();
            return c;
        }

        private (bool valid, string? org) Signature(string path)
        {
            string key;
            try
            {
                var fi = new FileInfo(path);
                if (!fi.Exists) return (false, null);
                key = path + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks;
            }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException || e is ArgumentException || e is NotSupportedException) { return (false, null); }
            lock (_sigCache)
                if (_sigCache.TryGetValue(key, out var hit)) return hit;
            bool valid = false;
            string? org = null;
            try
            {
                if (WindowsTamperProbe.VerifyAuthenticode(path) == "valid")
                {
                    using (var leaf = new X509Certificate2(X509Certificate.CreateFromSignedFile(path)))
                    {
                        org = CallerPolicy.OrgFromSubject(leaf.SubjectName.Decode(X500DistinguishedNameFlags.UseNewLines | X500DistinguishedNameFlags.DoNotUseQuotes));
                        valid = org != null;
                    }
                }
            }
            catch (Exception e) when (e is CryptographicException || e is IOException || e is UnauthorizedAccessException || e is ArgumentException)
            {
                _log.Write(LogLevel.Debug, "local caller sig: " + e.GetType().Name);
                valid = false;
                org = null;
            }
            lock (_sigCache)
            {
                if (_sigCache.Count > 64) _sigCache.Clear();
                _sigCache[key] = (valid, org);
            }
            return (valid, org);
        }

        private static bool HasDebugPort(int pid)
        {
            for (int hop = 0; hop < 3 && pid > 4; hop++)
            {
                string? cmd = CommandLine(pid, out int parent);
                if (CallerPolicy.HasDebugArgs(cmd)) return true;
                if (cmd == null || cmd.IndexOf(" --type=", StringComparison.Ordinal) < 0)
                {
                    // asosiy jarayon: yuqoriga chiqmaymiz; W4: DevToolsActivePort shu jarayon ishga tushgandan keyin yozilgan bo'lsa tuzatish yoqilgan
                    return DevToolsActivePortSince(pid, cmd);
                }
                pid = parent;
            }
            return false;
        }

        private static bool DevToolsActivePortSince(int pid, string? cmd)
        {
            try
            {
                string? img = ImagePath(pid);
                if (img == null) return false;
                string? dir = CallerPolicy.UserDataDir(cmd, CallerPolicy.FileName(img), Environment.GetEnvironmentVariable("LOCALAPPDATA"));
                if (dir == null) return false;
                string f = Path.Combine(dir, "DevToolsActivePort");
                if (!File.Exists(f)) return false;
                DateTime started;
                using (var p = System.Diagnostics.Process.GetProcessById(pid)) started = p.StartTime.ToUniversalTime();
                return File.GetLastWriteTimeUtc(f) >= started.AddSeconds(-2);
            }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException || e is ArgumentException || e is InvalidOperationException
                || e is NotSupportedException || e is System.ComponentModel.Win32Exception) { return false; }
        }

        /// <summary>Jarayon buyruq qatori (PEB -&gt; ProcessParameters; faqat 64-bit). O'qib bo'lmasa null. Qaytaradi: ota PID.</summary>
        internal static string? CommandLine(int pid, out int parentPid)
        {
            parentPid = 0;
            if (IntPtr.Size != 8) return null;
            IntPtr h = CallNative.OpenProcess(CallNative.ProcessQueryLimitedInformation | CallNative.ProcessVmRead, false, (uint)pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var pbi = new CallNative.ProcessBasicInformation();
                if (CallNative.NtQueryInformationProcess(h, 0, ref pbi, Marshal.SizeOf<CallNative.ProcessBasicInformation>(), out _) != 0 || pbi.PebBaseAddress == IntPtr.Zero) return null;
                parentPid = (int)pbi.InheritedFromUniqueProcessId.ToInt64();
                var ptr = new byte[8];
                if (!CallNative.ReadProcessMemory(h, new IntPtr(pbi.PebBaseAddress.ToInt64() + 0x20), ptr, 8, out IntPtr n1) || n1.ToInt64() != 8) return null;
                long pars = BitConverter.ToInt64(ptr, 0);
                var us = new byte[16];
                if (pars == 0 || !CallNative.ReadProcessMemory(h, new IntPtr(pars + 0x70), us, 16, out IntPtr n2) || n2.ToInt64() != 16) return null;
                int len = BitConverter.ToUInt16(us, 0);
                long buf = BitConverter.ToInt64(us, 8);
                if (len <= 0 || len > 32768 || buf == 0) return null;
                var data = new byte[len];
                if (!CallNative.ReadProcessMemory(h, new IntPtr(buf), data, len, out IntPtr n3) || n3.ToInt64() != len) return null;
                return System.Text.Encoding.Unicode.GetString(data);
            }
            finally { CallNative.CloseHandle(h); }
        }

        private static string? ImagePath(int pid)
        {
            IntPtr h = CallNative.OpenProcess(CallNative.ProcessQueryLimitedInformation, false, (uint)pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var buf = new char[32768];
                int n = buf.Length;
                return CallNative.QueryFullProcessImageNameW(h, 0, buf, ref n) && n > 0 && n < buf.Length ? new string(buf, 0, n) : null;
            }
            finally { CallNative.CloseHandle(h); }
        }

        /// <summary>Mijoz uchi (local = client, remote = server) egasining PID'i; topilmasa 0.</summary>
        internal static int OwnerPid(IPEndPoint client, IPEndPoint server)
        {
            bool v6 = client.AddressFamily == AddressFamily.InterNetworkV6;
            if (v6 != (server.AddressFamily == AddressFamily.InterNetworkV6)) return 0;
            byte[]? table = Table(v6 ? CallNative.AfInet6 : CallNative.AfInet);
            if (table == null || table.Length < 4) return 0;
            int count = BitConverter.ToInt32(table, 0);
            int rowSize = v6 ? 56 : 24;
            if (count < 0 || 4L + (long)count * rowSize > table.Length) return 0;
            byte[] ca = client.Address.GetAddressBytes(), sa = server.Address.GetAddressBytes();
            int found = 0;
            for (int i = 0; i < count; i++)
            {
                int o = 4 + i * rowSize;
                bool match;
                int pid;
                if (v6)
                {
                    // ucLocalAddr[16], dwLocalScopeId, dwLocalPort, ucRemoteAddr[16], dwRemoteScopeId, dwRemotePort, dwState, dwOwningPid
                    match = Eq(table, o, ca) && Port(table, o + 20) == client.Port && Eq(table, o + 24, sa) && Port(table, o + 44) == server.Port;
                    pid = BitConverter.ToInt32(table, o + 52);
                }
                else
                {
                    // dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid
                    match = Eq(table, o + 4, ca) && Port(table, o + 8) == client.Port && Eq(table, o + 12, sa) && Port(table, o + 16) == server.Port;
                    pid = BitConverter.ToInt32(table, o + 20);
                }
                if (!match) continue;
                if (found != 0 && found != pid) return 0; // bir xil to'rtlik ikki egada: noaniq = rad
                found = pid;
            }
            return found;
        }

        private static bool Eq(byte[] t, int o, byte[] addr)
        {
            for (int i = 0; i < addr.Length; i++) if (t[o + i] != addr[i]) return false;
            return true;
        }

        /// <summary>Port DWORD ning past 16 biti tarmoq tartibida.</summary>
        private static int Port(byte[] t, int o) => (t[o] << 8) | t[o + 1];

        private static byte[]? Table(int af)
        {
            int size = 0;
            for (int attempt = 0; attempt < 5; attempt++)
            {
                IntPtr buf = size > 0 ? Marshal.AllocHGlobal(size) : IntPtr.Zero;
                try
                {
                    uint r = CallNative.GetExtendedTcpTable(buf, ref size, false, af, CallNative.TcpTableOwnerPidConnections, 0);
                    if (r == 0 && buf != IntPtr.Zero)
                    {
                        var b = new byte[size];
                        Marshal.Copy(buf, b, 0, size);
                        return b;
                    }
                    if (r != CallNative.ErrorInsufficientBuffer) return null;
                    size += 4096; // jadval chaqiruvlar orasida o'sishi mumkin
                }
                finally { if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf); }
            }
            return null;
        }
    }

    internal static class CallNative
    {
        internal const int AfInet = 2, AfInet6 = 23;
        internal const int TcpTableOwnerPidConnections = 4;
        internal const uint ErrorInsufficientBuffer = 122;
        internal const uint ProcessQueryLimitedInformation = 0x1000, ProcessVmRead = 0x0010;

        [StructLayout(LayoutKind.Sequential)]
        internal struct ProcessBasicInformation
        {
            public IntPtr ExitStatus, PebBaseAddress, AffinityMask, BasePriority, UniqueProcessId, InheritedFromUniqueProcessId;
        }

        [DllImport("ntdll.dll", ExactSpelling = true)]
        internal static extern int NtQueryInformationProcess(IntPtr h, int infoClass, ref ProcessBasicInformation info, int size, out int returned);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ReadProcessMemory(IntPtr h, IntPtr baseAddress, [Out] byte[] buffer, int size, out IntPtr read);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        internal static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, [MarshalAs(UnmanagedType.Bool)] bool bOrder, int ulAf, int tableClass, uint reserved);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        internal static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint flags, [Out] char[] exeName, ref int size);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ProcessIdToSessionId(uint pid, out uint sessionId);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr h);
    }
}
