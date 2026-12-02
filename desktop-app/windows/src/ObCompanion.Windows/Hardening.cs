using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace ObCompanion.Windows
{
    /// <summary>
    /// %ProgramData%\ObOvoz (W-05, 2026-11-28): egasi SYSTEM, DACL faqat SYSTEM + Administrators (to'liq, OI|CI), meros o'chirilgan.
    /// MSI (`--prepare-data`, SYSTEM, deferred) va har xizmat ishga tushishida qo'llanadi. Qoidalar:
    /// * papka yo'li bo'yicha emas, HANDLE bo'yicha (FILE_FLAG_OPEN_REPARSE_POINT): junction/symlink hech qachon kuzatilmaydi (TOCTOU yo'q);
    /// * papkaning o'zi reparse point bo'lsa: faqat havola o'chiriladi (RemoveDirectory nishonga tegmaydi) va papka qayta yaratiladi;
    ///   bo'lmasa (o'chmasa) = rad (IOException, xizmat bu papkani ishlatmaydi: fail-closed);
    /// * ACL har safar handle orqali qayta qo'yiladi (SetKernelObjectSecurity: bolalarga tarqatilmaydi, havolalar orqali o'tmaydi);
    /// * ichidagi yozuvlar: reparse point, bir nechta hard link'li fayl yoki egasi SYSTEM/Administrators bo'lmagan har narsa o'chiriladi
    ///   (havola o'zi, nishoni emas); begona yozuvga ACL qo'yilmaydi. O'chirib bo'lmasa = rad.
    /// </summary>
    public static class SecureDirectory
    {
        /// <summary>SYSTEM egasi, himoyalangan DACL: SY + BA to'liq (meros: papka va fayllar).</summary>
        public const string Sddl = "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

        public static void Ensure(string dir)
        {
            if (!IsSystem()) { Directory.CreateDirectory(dir); return; } // tray/diag foydalanuvchi sifatida ACL o'zgartirmaydi (dev)
            for (int attempt = 0; ; attempt++)
            {
                if (attempt >= 3) throw new IOException("data dir: reparse point olib tashlanmadi");
                if (!DirNative.CreateSecure(dir) && !Directory.Exists(dir) && !File.Exists(dir)) throw new IOException("data dir: yaratilmadi");
                using (var h = DirNative.OpenNoFollow(dir, DirNative.ReadControl | DirNative.WriteDac | DirNative.WriteOwner | DirNative.FileReadAttributes))
                {
                    if (h.IsInvalid) throw new IOException("data dir: ochilmadi " + Marshal.GetLastWin32Error().ToString(System.Globalization.CultureInfo.InvariantCulture));
                    var info = DirNative.Info(h);
                    if (info.reparse || !info.directory)
                    {
                        h.Close();
                        // havolaning o'zini o'chirish (junction/symlink nishoniga tegmaydi); oddiy fayl ham shu nomni egallagan bo'lishi mumkin
                        if (!(info.directory ? DirNative.RemoveDirectoryW(dir) : DirNative.DeleteFileW(dir)))
                            throw new IOException("data dir: begona yozuv o'chmadi " + Marshal.GetLastWin32Error().ToString(System.Globalization.CultureInfo.InvariantCulture));
                        continue;
                    }
                    DirNative.SetSddl(h, Sddl);
                }
                break;
            }
            CleanChildren(dir, 0);
        }

        /// <summary>Ichki papka (state, keys, logs, update): yaratadi (merosli ACL) va reparse point emasligini tekshiradi.</summary>
        public static string EnsureSub(string parent, string name)
        {
            string d = Path.Combine(parent, name);
            Directory.CreateDirectory(d);
            if (IsSystem() && (File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) throw new IOException("data dir: ichki reparse point");
            return d;
        }

        private static void CleanChildren(string dir, int depth)
        {
            if (depth > 8) throw new IOException("data dir: juda chuqur");
            foreach (var path in Directory.EnumerateFileSystemEntries(dir))
            {
                bool keep, isDir;
                using (var h = DirNative.OpenNoFollow(path, DirNative.ReadControl | DirNative.FileReadAttributes))
                {
                    if (h.IsInvalid) throw new IOException("data dir: yozuv ochilmadi");
                    var info = DirNative.Info(h);
                    isDir = info.directory && !info.reparse;
                    keep = !info.reparse && (info.directory || info.links <= 1) && DirNative.OwnerTrusted(h);
                }
                if (keep)
                {
                    if (isDir) CleanChildren(path, depth + 1);
                    continue;
                }
                RemoveNoFollow(path, depth);
            }
        }

        /// <summary>Havolalarni kuzatmay o'chirish: reparse/fayl = o'zi; oddiy papka = ichidagilar, keyin o'zi.</summary>
        private static void RemoveNoFollow(string path, int depth)
        {
            if (depth > 8) throw new IOException("data dir: juda chuqur");
            var attr = File.GetAttributes(path);
            bool ok;
            if ((attr & FileAttributes.Directory) != 0 && (attr & FileAttributes.ReparsePoint) == 0)
            {
                foreach (var c in Directory.EnumerateFileSystemEntries(path)) RemoveNoFollow(c, depth + 1);
                ok = DirNative.RemoveDirectoryW(path);
            }
            else if ((attr & FileAttributes.Directory) != 0) ok = DirNative.RemoveDirectoryW(path);
            else
            {
                if ((attr & FileAttributes.ReadOnly) != 0 && (attr & FileAttributes.ReparsePoint) == 0) File.SetAttributes(path, attr & ~FileAttributes.ReadOnly);
                ok = DirNative.DeleteFileW(path);
            }
            if (!ok) throw new IOException("data dir: begona yozuv o'chmadi " + Marshal.GetLastWin32Error().ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        /// <summary>To'liq o'chirish (--uninstall): havolalar kuzatilmaydi. Papkaning o'zi havola bo'lsa faqat havola o'chadi.</summary>
        public static void DeleteTree(string dir)
        {
            if (!Directory.Exists(dir) && !File.Exists(dir)) return;
            RemoveNoFollow(dir, 0);
        }

        public static bool IsSystem()
        {
            using (var id = WindowsIdentity.GetCurrent()) return id.User != null && id.User.IsWellKnown(WellKnownSidType.LocalSystemSid);
        }
    }

    internal static class DirNative
    {
        internal const uint ReadControl = 0x00020000, WriteDac = 0x00040000, WriteOwner = 0x00080000, FileReadAttributes = 0x80;
        private const uint ShareAll = 0x7, OpenExisting = 3, FlagBackupSemantics = 0x02000000, FlagOpenReparsePoint = 0x00200000;
        private const uint AttrDirectory = 0x10, AttrReparse = 0x400;
        private const uint OwnerSecurityInformation = 0x1, DaclSecurityInformation = 0x4, ProtectedDaclSecurityInformation = 0x80000000;

        internal static SafeFileHandle OpenNoFollow(string path, uint access)
            => CreateFileW(path, access, ShareAll, IntPtr.Zero, OpenExisting, FlagBackupSemantics | FlagOpenReparsePoint, IntPtr.Zero);

        /// <summary>Papkani darhol qat'iy SD bilan yaratadi (CreateDirectoryW + SECURITY_ATTRIBUTES). Mavjud bo'lsa false.</summary>
        internal static bool CreateSecure(string dir)
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(SecureDirectory.Sddl, 1, out IntPtr sd, IntPtr.Zero)) return false;
            try
            {
                var sa = new SecurityAttributes { nLength = Marshal.SizeOf<SecurityAttributes>(), lpSecurityDescriptor = sd, bInheritHandle = 0 };
                return CreateDirectoryW(dir, ref sa);
            }
            finally { LocalFree(sd); }
        }

        internal static (bool directory, bool reparse, uint links) Info(SafeFileHandle h)
        {
            if (!GetFileInformationByHandle(h, out var fi)) throw new IOException("data dir: atributlar o'qilmadi");
            return ((fi.dwFileAttributes & AttrDirectory) != 0, (fi.dwFileAttributes & AttrReparse) != 0, fi.nNumberOfLinks);
        }

        /// <summary>Egasi SYSTEM yoki Administrators.</summary>
        internal static bool OwnerTrusted(SafeFileHandle h)
        {
            if (GetSecurityInfo(h, 1 /* SE_FILE_OBJECT */, OwnerSecurityInformation, out IntPtr owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out IntPtr sd) != 0) return false;
            try
            {
                var sid = new SecurityIdentifier(owner);
                return sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
            }
            finally { LocalFree(sd); }
        }

        /// <summary>Egasi + himoyalangan DACL faqat shu handle obyektiga (bolalarga avtomatik tarqatish yo'q).</summary>
        internal static void SetSddl(SafeFileHandle h, string sddl)
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out IntPtr sd, IntPtr.Zero)) throw new IOException("data dir: sddl");
            try
            {
                if (!SetKernelObjectSecurity(h, OwnerSecurityInformation | DaclSecurityInformation | ProtectedDaclSecurityInformation, sd))
                    throw new IOException("data dir: ACL qo'yilmadi " + Marshal.GetLastWin32Error().ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            finally { LocalFree(sd); }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct ByHandleFileInformation
        {
            public uint dwFileAttributes;
            public long ftCreationTime, ftLastAccessTime, ftLastWriteTime;
            public uint dwVolumeSerialNumber, nFileSizeHigh, nFileSizeLow, nNumberOfLinks, nFileIndexHigh, nFileIndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateDirectoryW(string path, ref SecurityAttributes sa);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool RemoveDirectoryW(string path);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool DeleteFileW(string path);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle h, out ByHandleFileInformation info);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern uint GetSecurityInfo(SafeHandle handle, int objectType, uint securityInfo, out IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr sd);

        [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetKernelObjectSecurity(SafeHandle handle, uint securityInformation, IntPtr sd);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr sd, IntPtr size);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr h);
    }

    /// <summary>Jarayon himoyasi: crash dump yo'q (WER exclusion), mitigation siyosatlari, jarayon DACL.</summary>
    public static class Hardening
    {
        private const string SettingsKey = @"SOFTWARE\OpenBudget\ObOvoz";

        /// <summary>WER: ObOvoz.exe istisno (dump va hisobot yo'q) + xato oynasi yo'q. Exclusion HKLM ga yozadi (SYSTEM/admin).</summary>
        public static string DisableCrashDumps()
        {
            SetErrorMode(0x0001 | 0x0002 | 0x8000); // SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
            try
            {
                int hr = WerAddExcludedApplication("ObOvoz.exe", true);
                return hr == 0 ? "wer_excluded" : "wer_hr_" + hr.ToString("x8", System.Globalization.CultureInfo.InvariantCulture);
            }
            catch (EntryPointNotFoundException) { return "wer_na"; }
            catch (DllNotFoundException) { return "wer_na"; }
        }

        /// <summary>
        /// Imzosiz DLL taqiqi (faqat Microsoft imzolagan modullar) standart YOQIQ. Antivirus moduli bilan ziddiyat bo'lsa administrator
        /// HKLM\SOFTWARE\OpenBudget\ObOvoz\SignedDllOnly = 0 (DWORD) qo'yadi.
        /// </summary>
        public static bool SignedDllOnlyEnabled()
        {
            try
            {
                using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var k = b.OpenSubKey(SettingsKey))
                    return !(k?.GetValue("SignedDllOnly") is int v && v == 0);
            }
            catch (System.Security.SecurityException) { return true; }
        }

        /// <summary>SetProcessMitigationPolicy: kengaytma nuqtalari (AppInit, eski hook'lar) o'chiq, masofaviy/past darajali tasvirlar taqiq, System32 ustun; ixtiyoriy faqat MS imzoli DLL.</summary>
        public static List<string> ApplyMitigations(bool signedOnly)
        {
            var r = new List<string>();
            r.Add(Set(6, 1, "extension_points"));      // ProcessExtensionPointDisablePolicy: DisableExtensionPoints
            r.Add(Set(10, 1 | 2 | 4, "image_load"));   // ProcessImageLoadPolicy: NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images
            if (signedOnly) r.Add(Set(8, 1, "signed_only")); // ProcessSignaturePolicy: MicrosoftSignedOnly
            return r;
        }

        private static string Set(int policy, uint flags, string name)
        {
            try { return SetProcessMitigationPolicy(policy, ref flags, 4) ? name : name + "_err" + Marshal.GetLastWin32Error(); }
            catch (EntryPointNotFoundException) { return name + "_na"; }
        }

        /// <summary>Jarayon DACL: faqat SYSTEM to'liq; Administrators faqat so'rov/sinxronizatsiya (xotira o'qish, kod kiritish yo'q). Tray: + joriy foydalanuvchi.</summary>
        public static bool RestrictProcessDacl(bool service)
        {
            string sddl = "D:P(A;;0x1fffff;;;SY)(A;;0x101000;;;BA)";
            if (!service)
            {
                using (var id = WindowsIdentity.GetCurrent()) sddl += "(A;;0x1fffff;;;" + id.User!.Value + ")";
            }
            var sd = new RawSecurityDescriptor(sddl);
            var dacl = new byte[sd.DiscretionaryAcl!.BinaryLength];
            sd.DiscretionaryAcl.GetBinaryForm(dacl, 0);
            // DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            return SetSecurityInfo(GetCurrentProcess(), 6, 0x00000004 | 0x80000000, IntPtr.Zero, IntPtr.Zero, dacl, IntPtr.Zero) == 0;
        }

        /// <summary>Majburiy modullarni mitigation'dan OLDIN yuklaydi (keyin faqat MS imzoli DLL yuklanadi).</summary>
        public static void Preload(params Type[] types)
        {
            foreach (var t in types) System.Runtime.CompilerServices.RuntimeHelpers.RunClassConstructor(t.TypeHandle);
        }

        [DllImport("kernel32.dll")]
        private static extern uint SetErrorMode(uint mode);

        [DllImport("wer.dll", CharSet = CharSet.Unicode)]
        private static extern int WerAddExcludedApplication(string exeName, [MarshalAs(UnmanagedType.Bool)] bool allUsers);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetProcessMitigationPolicy(int policy, ref uint buffer, int length);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll")]
        private static extern uint SetSecurityInfo(IntPtr handle, int objectType, uint securityInfo, IntPtr owner, IntPtr group, byte[] dacl, IntPtr sacl);
    }

    /// <summary>Xizmatni crash'da qayta tiklash (SCM failure actions): 5 s, 10 s, 60 s; hisoblagich 1 kunda nollanadi.</summary>
    public static class ServiceRecovery
    {
        public const string ServiceName = "ObOvozSvc";

        public static bool Configure()
        {
            IntPtr scm = OpenSCManager(null, null, 0x0001); // SC_MANAGER_CONNECT
            if (scm == IntPtr.Zero) return false;
            try
            {
                IntPtr svc = OpenService(scm, ServiceName, 0x0002 | 0x0010); // SERVICE_CHANGE_CONFIG | SERVICE_START (restart action uchun)
                if (svc == IntPtr.Zero) return false;
                try
                {
                    int n = 3, sz = Marshal.SizeOf(typeof(ScAction));
                    IntPtr arr = Marshal.AllocHGlobal(sz * n);
                    try
                    {
                        uint[] delays = { 5000, 10000, 60000 };
                        for (int i = 0; i < n; i++) Marshal.StructureToPtr(new ScAction { Type = 1, Delay = delays[i] }, arr + i * sz, false); // SC_ACTION_RESTART
                        var fa = new ServiceFailureActions { ResetPeriod = 86400, Actions = n, LpsaActions = arr };
                        bool ok = ChangeServiceConfig2(svc, 2, ref fa); // SERVICE_CONFIG_FAILURE_ACTIONS
                        var flag = new FailureActionsFlag { FailureActionsOnNonCrashFailures = 1 };
                        ok &= ChangeServiceConfig2Flag(svc, 4, ref flag); // SERVICE_CONFIG_FAILURE_ACTIONS_FLAG
                        return ok;
                    }
                    finally { Marshal.FreeHGlobal(arr); }
                }
                finally { CloseServiceHandle(svc); }
            }
            finally { CloseServiceHandle(scm); }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ScAction { public int Type; public uint Delay; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ServiceFailureActions
        {
            public int ResetPeriod;
            public string? RebootMsg;
            public string? Command;
            public int Actions;
            public IntPtr LpsaActions;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FailureActionsFlag { public int FailureActionsOnNonCrashFailures; }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManager(string? machine, string? db, uint access);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenService(IntPtr scm, string name, uint access);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "ChangeServiceConfig2W")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ChangeServiceConfig2(IntPtr svc, int level, ref ServiceFailureActions info);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "ChangeServiceConfig2W")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ChangeServiceConfig2Flag(IntPtr svc, int level, ref FailureActionsFlag info);

        [DllImport("advapi32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseServiceHandle(IntPtr h);
    }

    /// <summary>
    /// Tray'larni to'xtatish signali (MSI yangilash/o'chirish): Global\ hodisa. Xizmat yaratadi (Interactive: SYNCHRONIZE), tray kutadi,
    /// `--quit-tray` / `--uninstall` (SYSTEM) o'rnatadi.
    /// </summary>
    public static class TrayQuitSignal
    {
        public const string Name = "Global\\ObOvoz-TrayQuit-v1";

        public static EventWaitHandle CreateForService()
        {
            var sec = new EventWaitHandleSecurity();
            sec.AddAccessRule(new EventWaitHandleAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), EventWaitHandleRights.FullControl, AccessControlType.Allow));
            sec.AddAccessRule(new EventWaitHandleAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), EventWaitHandleRights.FullControl, AccessControlType.Allow));
            sec.AddAccessRule(new EventWaitHandleAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), EventWaitHandleRights.Synchronize, AccessControlType.Allow));
            var h = new EventWaitHandle(false, EventResetMode.ManualReset, Name, out _, sec);
            h.Reset();
            return h;
        }

        public static EventWaitHandle? OpenForTray()
        {
            try { return EventWaitHandle.OpenExisting(Name, EventWaitHandleRights.Synchronize); }
            catch (WaitHandleCannotBeOpenedException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }

        public static void Signal()
        {
            try { using (var h = EventWaitHandle.OpenExisting(Name, EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize)) h.Set(); }
            catch (WaitHandleCannotBeOpenedException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
