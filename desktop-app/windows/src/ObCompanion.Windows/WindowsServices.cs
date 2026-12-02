using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using ObCompanion.Core.Platform;

namespace ObCompanion.Windows
{
    /// <summary>
    /// FAQAT dev build (bootstrap <c>dev_allow_self_signed = true</c>) da: muhit o'zgaruvchisi <c>OB_DEV_INSTANCE=nom</c> ikkinchi, to'liq ajratilgan
    /// nusxani beradi (alohida ma'lumot papkasi, Mutex, TPM kalit nomlari). Prod build'da bootstrap bunga yo'l qo'ymaydi: e'tiborsiz.
    /// Maqsad: haqiqiy TPM'da E2E sinov ishlayotgan (o'rnatilgan) nusxaga tegmasin.
    /// </summary>
    public static class DevInstance
    {
        public static string Tag { get; private set; } = "";

        public static void Init(bool devBuild)
        {
            if (!devBuild) return;
            var v = Environment.GetEnvironmentVariable("OB_DEV_INSTANCE");
            if (v != null && System.Text.RegularExpressions.Regex.IsMatch(v, "^[a-z0-9]{1,16}$")) Tag = v;
        }

        public static string Suffix => Tag.Length == 0 ? "" : "-" + Tag;
    }

    /// <summary>
    /// Xizmat papkalari: %ProgramData%\ObOvoz (holat; dev build'da jurnallar). ACL: faqat SYSTEM + Administrators, meros o'chirilgan
    /// (<see cref="SecureDirectory"/>). O'rnatish joyi alohida (%ProgramFiles%\ObOvoz).
    /// </summary>
    public static class AppPaths
    {
        public static string DataDirPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ObOvoz" + DevInstance.Suffix);

        private static readonly object Gate = new object();
        private static string? _ready;

        /// <summary>
        /// Papkani yaratadi va ACL ni qat'iy qiladi (xizmat, SYSTEM; W-05: reparse point kuzatilmaydi, begona yozuvlar o'chiriladi).
        /// Jarayonda bir marta (muvaffaqiyatli bo'lsa); rad etilsa IOException (xizmat holat saqlamaydi = ishlamaydi, fail-closed).
        /// </summary>
        public static string DataDir
        {
            get
            {
                lock (Gate)
                {
                    if (_ready != null) return _ready;
                    var d = DataDirPath;
                    SecureDirectory.Ensure(d);
                    _ready = d;
                    return d;
                }
            }
        }

        /// <summary>Ichki papka (merosli qat'iy ACL, reparse point emas).</summary>
        public static string Sub(string name) => SecureDirectory.EnsureSub(DataDir, name);

        public static string StateDir => Sub("state");

        public static string KeysDir => Sub("keys");

        public static string LogDir => Sub("logs");
    }

    /// <summary>DPAPI LocalMachine: boshqa kompyuterda ochilmaydi; papka ACL i bilan birga faqat SYSTEM/Administrators o'qiydi.</summary>
    public sealed class DpapiMachineProtector : ObCompanion.Core.State.IDataProtector
    {
        public byte[] Protect(byte[] plain, byte[] entropy) => ProtectedData.Protect(plain, entropy, DataProtectionScope.LocalMachine);

        public byte[]? Unprotect(byte[] blob, byte[] entropy)
        {
            try { return ProtectedData.Unprotect(blob, entropy, DataProtectionScope.LocalMachine); }
            catch (CryptographicException) { return null; }
        }

        /// <summary>Kompyuter bog'lovchisi: MachineGuid + ma'lumot papkasi (holat boshqa kompyuter/papkaga ko'chirilsa ochilmaydi).</summary>
        public static string Binding(string dir)
        {
            string guid = "";
            try
            {
                using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var k = b.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography"))
                    guid = k?.GetValue("MachineGuid") as string ?? "";
            }
            catch (System.Security.SecurityException) { }
            return guid.ToLowerInvariant() + "|" + dir.ToLowerInvariant();
        }
    }

    /// <summary>Tray: sessiyaga xos bitta nusxa (Local\ mutex). Xizmat SCM tomonidan bitta.</summary>
    public sealed class SingleInstance : IDisposable
    {
        private readonly Mutex _mutex;
        public bool IsFirst { get; }

        public SingleInstance(string name)
        {
            _mutex = new Mutex(true, "Local\\" + name + DevInstance.Suffix, out bool created);
            IsFirst = created;
        }

        public void Dispose()
        {
            if (IsFirst)
            {
                try { _mutex.ReleaseMutex(); }
                catch (ApplicationException) { }
            }
            _mutex.Dispose();
        }
    }

    /// <summary>Kunlik aylanuvchi fayl jurnali (7 kun), PII yozilmaydi.</summary>
    public sealed class FileLog : ILog, IDisposable
    {
        private readonly object _lock = new object();
        private readonly string _dir;
        private StreamWriter? _w;
        private string _day = "";

        public FileLog(string dir)
        {
            _dir = dir;
            try
            {
                foreach (var f in Directory.GetFiles(dir, "ob-*.log"))
                    if (File.GetLastWriteTimeUtc(f) < DateTime.UtcNow.AddDays(-7)) File.Delete(f);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        public void Write(LogLevel level, string message)
        {
            lock (_lock)
            {
                try
                {
                    var now = DateTime.UtcNow;
                    string day = now.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture);
                    if (_w == null || day != _day)
                    {
                        _w?.Dispose();
                        _day = day;
                        _w = new StreamWriter(new FileStream(Path.Combine(_dir, "ob-" + day + ".log"), FileMode.Append, FileAccess.Write, FileShare.ReadWrite), new UTF8Encoding(false)) { AutoFlush = true };
                    }
                    _w.WriteLine(now.ToString("HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture) + " " + level.ToString().ToUpperInvariant() + " " + message.Replace('\r', ' ').Replace('\n', ' '));
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }

        public void Dispose()
        {
            lock (_lock) { _w?.Dispose(); _w = null; }
        }
    }
}
