using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using ObCompanion.Core.Engine;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.State;
using ObCompanion.Core.Tpm;
using ObCompanion.Windows;

namespace ObCompanion.App
{
    /// <summary>Dvigatelni Windows platforma qatlami bilan yig'adi (xizmat ichida, LocalSystem).</summary>
    internal static class EngineFactory
    {
        public static string AkKey => "ak" + DevInstance.Suffix;
        public static string DskKey => "dsk" + DevInstance.Suffix;
        public static string[] KeyNames => new[] { AkKey, DskKey };

#if OB_ALLOW_HTTP
        public const bool HttpBuild = true;
#else
        public const bool HttpBuild = false;
#endif

        public static string AppVersionString
        {
            get
            {
                var v = Assembly.GetExecutingAssembly().GetName().Version ?? new Version(1, 0, 0);
                return v.Major + "." + v.Minor + "." + v.Build;
            }
        }

        public static string BuildId
            => Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion is string s && s.IndexOf('+') > 0
                ? Sanitize(s.Substring(s.IndexOf('+') + 1)) : "b" + AppVersionString;

        private static string Sanitize(string s)
        {
            var sb = new System.Text.StringBuilder();
            foreach (char c in s) if (char.IsLetterOrDigit(c) || c == '.' || c == '_' || c == '-') sb.Append(c);
            var r = sb.ToString();
            return r.Length == 0 ? "b" : r.Length > 40 ? r.Substring(0, 40) : r;
        }

        public static string ReadResource(string name)
        {
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (s == null) return "";
                using (var r = new StreamReader(s, System.Text.Encoding.UTF8)) return r.ReadToEnd();
            }
        }

        public static Bootstrap LoadBootstrap() => Bootstrap.Parse(ReadResource("ObOvoz.bootstrap.json"), HttpBuild);

        public static string Arch()
        {
            try
            {
                if (Native.IsWow64Process2(Native.GetCurrentProcess(), out _, out ushort native))
                    return native == 0xAA64 ? "arm64" : "x64";
            }
            catch (EntryPointNotFoundException) { }
            return RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64";
        }

        public static string OsBuild()
        {
            using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var k = b.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
            {
                var build = k?.GetValue("CurrentBuildNumber") as string ?? "";
                return k?.GetValue("UBR") is int ubr ? build + "." + ubr : build;
            }
        }

        /// <summary>Muhrlangan holat: %ProgramData%\ObOvoz\state, DPAPI LocalMachine + HMAC + kompyuter bog'lovchisi.</summary>
        public static SealedStore CreateStore(ILog log)
        {
            string dir = AppPaths.StateDir;
            return new SealedStore(dir, new DpapiMachineProtector(), DpapiMachineProtector.Binding(dir), log);
        }

        /// <summary>
        /// TPM: xom TBS qatlami (AK SHA-256, ActivateCredential EK+PolicySecret faqat LocalSystem'da, DSK, Certify, Quote).
        /// Probe va EK sertifikati zaxirasi (NV bo'sh bo'lsa) PCP orqali (faqat o'qish; PCP kalitlari yaratilmaydi).
        /// </summary>
        public static RawAttestorAdapter CreateAttestor()
        {
            var pcp = new PcpAttestor();
            return new RawAttestorAdapter(
                () => TbsTransport.OpenAttestor(() => { var c = pcp.GetEkCertificates(out var s); return (c, s); }),
                pcp.Probe,
                new FileKeyStore(AppPaths.KeysDir),
                pcp.GetTcgLog);
        }

        public static CompanionEngine Create(ILog log, RawAttestorAdapter attestor)
        {
            var boot = LoadBootstrap();
            return Create(log, attestor, boot);
        }

        private static CompanionEngine Create(ILog log, RawAttestorAdapter attestor, Bootstrap boot) => new CompanionEngine(new EngineOptions
        {
            Bootstrap = boot,
            Proxy = new WinHttpProxyResolver(log),
            // K7: faqat bootstrap update.enabled (ROOT + imzolovchi pini bilan) bo'lsa; aks holda brauzer orqali yangilash
            Update = boot.UpdateEnabled ? new WindowsUpdatePlatform(log) : null,
            AppVersion = AppVersionString,
            Build = BuildId,
            Platform = "windows",
            Arch = Arch(),
            OsBuild = OsBuild(),
            Attestor = attestor,
            Inventory = new WindowsInventory(),
            Store = CreateStore(log),
            Log = log,
            Tamper = new WindowsTamperProbe(log),
            // W-01: mahalliy portga faqat imzolangan ma'lum brauzer (TCP jadvali -> PID -> Authenticode + imzolovchi)
            LocalCallers = new WindowsLocalCallers(log),
            AkKeyName = AkKey,
            DskKeyName = DskKey,
        });
    }

    /// <summary>AK/DSK bloblari: %ProgramData%\ObOvoz\keys\&lt;nom&gt;.key (TpmKeyStore: DPAPI SYSTEM; papka ACL: SYSTEM + Administrators).</summary>
    internal sealed class FileKeyStore : IRawKeyStore
    {
        private readonly string _dir;
        public FileKeyStore(string dir) { _dir = dir; }
        private string PathOf(string name) => Path.Combine(_dir, name + ".key");
        public RawTpmKey? Load(string name) => TpmKeyStore.Load(PathOf(name));
        public void Save(string name, RawTpmKey key) => TpmKeyStore.Save(PathOf(name), key);
        public void Delete(string name) => TpmKeyStore.Delete(PathOf(name));
    }
}
