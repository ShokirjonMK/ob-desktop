using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using ObCompanion.Core.Engine;
using ObCompanion.Core.Platform;

namespace ObCompanion.Windows
{
    /// <summary>
    /// Avtomatik yangilanishning Windows qismi (K7): yuklash papkasi %ProgramData%\ObOvoz\update (meros ACL: faqat SYSTEM + Administrators),
    /// Authenticode (WinVerifyTrust, MSI SIP) + imzolovchi leaf SHA-256, `msiexec /i FILE /qn /norestart /l*v LOG` (xizmat, LocalSystem).
    /// MSI o'zi tranzaksion: xato bo'lsa orqaga qaytaradi (eski versiya qoladi).
    /// </summary>
    public sealed class WindowsUpdatePlatform : IUpdatePlatform
    {
        private readonly ILog _log;
        public WindowsUpdatePlatform(ILog log) { _log = log; }

        public string StagingDir => AppPaths.Sub("update");

        public (string codeSig, string? signer) Verify(string path) => (WindowsTamperProbe.VerifyUpdateAuthenticode(path), WindowsTamperProbe.LeafSha256(path));

        public int Install(string path)
        {
            string log = Path.Combine(StagingDir, "install.log");
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"), "/i \"" + path + "\" /qn /norestart /l*v \"" + log + "\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = Environment.SystemDirectory,
            };
            using (var p = Process.Start(psi))
            {
                if (p == null) return -1;
                _log.Write(LogLevel.Info, "msiexec ishga tushdi (pid " + p.Id + ")");
                return p.WaitForExit(30 * 60_000) ? p.ExitCode : -2;
            }
        }
    }

    /// <summary>
    /// K4: o'rnatish/yangilash/qayta tiklashdan keyin tray avtomatik ko'rinsin. Xizmat (LocalSystem) ishga tushganda har faol foydalanuvchi
    /// sessiyasida `ObOvoz.exe --tray` ni o'sha foydalanuvchi nomidan ishga tushiradi (WTSQueryUserToken + CreateProcessAsUser). Tray o'zi
    /// sessiyada bitta nusxa (Local\ mutex): ortiqchasi darhol chiqadi. Oyna ochilmaydi.
    /// </summary>
    public static class TrayLauncher
    {
        /// <summary>
        /// Yangilash/qayta o'rnatishdan keyin ESKI tray jarayoni (eski kod) tirik qolsa, yangi tray (Local\ mutex) darhol chiqib ketadi va
        /// foydalanuvchi yangi belgi/menyuni ko'rmaydi. O'rnatilgan exe'dan OLDIN ishga tushgan har `--tray` jarayoni to'xtatiladi;
        /// keyin yangi tray ishga tushiriladi. Faqat xizmat (SYSTEM) chaqiradi.
        /// </summary>
        internal static int KillStaleTrays(string exePath, ILog log)
        {
            int killed = 0;
            DateTime installed;
            try { installed = File.GetLastWriteTimeUtc(exePath); }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException) { return 0; }
            int self = Process.GetCurrentProcess().Id;
            try
            {
                using (var q = new System.Management.ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name = 'ObOvoz.exe'"))
                using (var res = q.Get())
                    foreach (System.Management.ManagementBaseObject o in res)
                    {
                        int pid = Convert.ToInt32(o["ProcessId"], System.Globalization.CultureInfo.InvariantCulture);
                        string cmd = o["CommandLine"] as string ?? "";
                        o.Dispose();
                        if (pid == self || cmd.IndexOf("--tray", StringComparison.Ordinal) < 0) continue;
                        try
                        {
                            using (var p = Process.GetProcessById(pid))
                            {
                                if (p.StartTime.ToUniversalTime() >= installed) continue;   // allaqachon yangi tray
                                p.Kill();
                                killed++;
                            }
                        }
                        catch (Exception e) when (e is InvalidOperationException || e is System.ComponentModel.Win32Exception || e is ArgumentException) { }
                    }
            }
            catch (Exception e) when (e is System.Management.ManagementException || e is InvalidOperationException || e is UnauthorizedAccessException)
            {
                log.Write(LogLevel.Warn, "tray: eski tray'ni qidirish: " + e.GetType().Name);
            }
            if (killed > 0) log.Write(LogLevel.Info, "tray: eski tray to'xtatildi: " + killed);
            return killed;
        }

        /// <summary>Sessiyada ObOvoz.exe jarayoni (tray yoki qisqa umrli --url/--status) bormi.</summary>
        private static bool HasTray(int session)
        {
            foreach (var p in Process.GetProcessesByName("ObOvoz"))
                using (p)
                    if (p.SessionId == session) return true;
            return false;
        }

        public static int EnsureInActiveSessions(string exePath, ILog log)
        {
            KillStaleTrays(exePath, log);
            int started = 0;
            if (!WtsNative.WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out IntPtr list, out uint count)) return 0;
            try
            {
                int size = Marshal.SizeOf<WtsSessionInfo>();
                for (int i = 0; i < count; i++)
                {
                    var si = Marshal.PtrToStructure<WtsSessionInfo>(new IntPtr(list.ToInt64() + i * size));
                    if (si.State != 0 || si.SessionId == 0) continue; // faqat WTSActive, 0 = xizmatlar sessiyasi
                    if (HasTray((int)si.SessionId)) continue;          // bu sessiyada tray allaqachon bor: qayta ishga tushirilmaydi
                    if (Launch(si.SessionId, exePath)) started++;
                    else log.Write(LogLevel.Warn, "tray: sessiya " + si.SessionId + " da ishga tushmadi (" + Marshal.GetLastWin32Error() + ")");
                }
            }
            finally { WtsNative.WTSFreeMemory(list); }
            return started;
        }

        private static bool Launch(uint session, string exe)
        {
            if (!WtsNative.WTSQueryUserToken(session, out IntPtr user)) return false;
            IntPtr primary = IntPtr.Zero, env = IntPtr.Zero;
            try
            {
                if (!WtsNative.DuplicateTokenEx(user, 0x02000000 /* MAXIMUM_ALLOWED */, IntPtr.Zero, 2 /* Impersonation */, 1 /* TokenPrimary */, out primary)) return false;
                WtsNative.CreateEnvironmentBlock(out env, primary, false);
                var si = new StartupInfo { cb = Marshal.SizeOf<StartupInfo>(), lpDesktop = "winsta0\\default" };
                const uint CreateUnicodeEnvironment = 0x400, CreateNoWindow = 0x08000000;
                bool ok = WtsNative.CreateProcessAsUserW(primary, exe, "\"" + exe + "\" --tray", IntPtr.Zero, IntPtr.Zero, false,
                    CreateUnicodeEnvironment | CreateNoWindow, env, Path.GetDirectoryName(exe), ref si, out ProcessInformation pi);
                if (ok) { WtsNative.CloseHandle(pi.hThread); WtsNative.CloseHandle(pi.hProcess); }
                return ok;
            }
            finally
            {
                if (env != IntPtr.Zero) WtsNative.DestroyEnvironmentBlock(env);
                if (primary != IntPtr.Zero) WtsNative.CloseHandle(primary);
                WtsNative.CloseHandle(user);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WtsSessionInfo
        {
            public uint SessionId;
            public IntPtr pWinStationName;
            public int State;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct StartupInfo
        {
            public int cb;
            public string? lpReserved;
            public string? lpDesktop;
            public string? lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2;
            public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInformation
        {
            public IntPtr hProcess, hThread;
            public int dwProcessId, dwThreadId;
        }

        private static class WtsNative
        {
            [DllImport("wtsapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool WTSEnumerateSessionsW(IntPtr hServer, uint reserved, uint version, out IntPtr ppSessionInfo, out uint pCount);

            [DllImport("wtsapi32.dll")]
            internal static extern void WTSFreeMemory(IntPtr pMemory);

            [DllImport("wtsapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

            [DllImport("advapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int impersonationLevel, int tokenType, out IntPtr phNewToken);

            [DllImport("userenv.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, [MarshalAs(UnmanagedType.Bool)] bool bInherit);

            [DllImport("userenv.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

            [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool CreateProcessAsUserW(IntPtr hToken, string lpApplicationName, string lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,
                [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string? lpCurrentDirectory, ref StartupInfo lpStartupInfo, out ProcessInformation lpProcessInformation);

            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool CloseHandle(IntPtr h);
        }
    }
}
