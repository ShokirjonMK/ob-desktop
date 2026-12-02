using System;
using System.Collections.Generic;

namespace ObCompanion.Core.Platform
{
    /// <summary>TPM holati (faqat o'qish natijasi). Hech qachon istisno tashlamaydigan Probe() dan qaytadi.</summary>
    public sealed class TpmInfo
    {
        public bool Present { get; set; }
        /// <summary>"2.0" yoki "1.2"; noma'lum bo'lsa null.</summary>
        public string? SpecVersion { get; set; }
        /// <summary>TCG ishlab chiqaruvchi ID (masalan "IFX", "INTC", "AMD", "MSFT", "STM", "NTC").</summary>
        public string? Manufacturer { get; set; }
        public string? FirmwareVersion { get; set; }
        public string? VendorString { get; set; }
        public int? SpecRevision { get; set; }
        /// <summary>discrete|firmware|virtual|unknown (taxmin; server baribir EK zanjiriga tayanadi).</summary>
        public string Kind { get; set; } = "unknown";
        /// <summary>Xato kodi (masalan "tpm_not_found", "tpm12_unsupported", "pcp_unavailable"); hammasi joyida bo'lsa null.</summary>
        public string? Error { get; set; }
        public string? ErrorDetail { get; set; }

        /// <summary>Ovoz uchun yaroqli: TPM 2.0 bor va PCP ishlaydi.</summary>
        public bool Usable => Present && SpecVersion == "2.0" && Error == null;
    }

    /// <summary>TPM'dagi kalitning ochiq qismi.</summary>
    public sealed class TpmKey
    {
        /// <summary>TPMT_PUBLIC (TPM2B prefiksisiz).</summary>
        public byte[] Public { get; set; } = Array.Empty<byte>();
        /// <summary>Nom: 0x000B || SHA-256(TPMT_PUBLIC).</summary>
        public byte[] Name { get; set; } = Array.Empty<byte>();
        /// <summary>SubjectPublicKeyInfo DER.</summary>
        public byte[] Spki { get; set; } = Array.Empty<byte>();
    }

    /// <summary>TPM2_Quote / TPM2_Certify natijasi: TPMS_ATTEST va xom RSA imzo.</summary>
    public sealed class SignedAttest
    {
        public byte[] Attest { get; set; } = Array.Empty<byte>();
        public byte[] Signature { get; set; } = Array.Empty<byte>();
        /// <summary>RSASSA imzo xesh algoritmi (TPM_ALG_ID) = AK shablonidagi sxema xeshi. 0x000B = SHA-256 (spec), 0x0004 = SHA-1 (Windows PCP AIK: haqiqiy TPM'da topildi).</summary>
        public ushort SigHash { get; set; } = 0x000B;
        /// <summary>Faqat quote: so'ralgan PCR'lar qiymati (SHA-256 banki), o'sish tartibida.</summary>
        public List<byte[]> PcrValues { get; } = new List<byte[]>();
    }

    /// <summary>
    /// TPM bilan ishlash (spec/CRYPTO.md §4-6). Windows: NCrypt PCP + PCP bergan TBS konteksti; standart foydalanuvchi huquqida.
    /// Kalit nomlari ilovaga xos (AK, DSK). Barcha usullar (Probe'dan tashqari) xatoda istisno tashlaydi.
    /// </summary>
    /// <summary>W4: TCG measured-boot jurnali (WBCL, xom bayt). Yo'q/o'qilmadi = null (ro'yxatda maydon yuborilmaydi). HECH QACHON istisno tashlamaydi.</summary>
    public interface ITcgLogSource
    {
        byte[]? GetTcgLog();
    }

    public interface IAttestor
    {
        /// <summary>TPM borligi va versiyasi. HECH QACHON istisno tashlamaydi.</summary>
        TpmInfo Probe();
        /// <summary>EK TPMT_PUBLIC (RSA-2048, L-1).</summary>
        byte[] GetEkPublic();
        /// <summary>EK sertifikatlari (DER, barg birinchi) va manba: nv | os_store | none.</summary>
        IList<byte[]> GetEkCertificates(out string source);
        /// <summary>AK (restricted signing, RSASSA-SHA256) ni yaratadi yoki mavjudini ochadi.</summary>
        TpmKey EnsureAk(string keyName, bool recreate);
        /// <summary>DSK (non-restricted signing, RS256) ni yaratadi yoki mavjudini ochadi.</summary>
        TpmKey EnsureDsk(string keyName, bool recreate);
        /// <summary>TPM2 ActivateCredential: blob = TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET. Qaytaradi: sir (32 bayt).</summary>
        byte[] ActivateCredential(string akName, byte[] blob);
        /// <summary>TPM2_Certify(object = DSK, sign = AK, qualifyingData).</summary>
        SignedAttest Certify(string dskName, string akName, byte[] qualifyingData);
        /// <summary>TPM2_Quote(AK, SHA-256 banki, pcrs, qualifyingData) + PCR qiymatlari.</summary>
        SignedAttest Quote(string akName, byte[] qualifyingData, int[] pcrs);
        /// <summary>DSK bilan RS256 (RSASSA-PKCS1-v1_5 / SHA-256) imzo, xabar ustidan.</summary>
        byte[] SignRs256(string dskName, byte[] message);
        /// <summary>Ilova kalitini o'chiradi (toza o'chirish / revoke / qayta ro'yxat).</summary>
        void DeleteKey(string keyName);
    }

    /// <summary>Xom inventar (faqat o'qilgan qiymatlar). Qaysi maydon xom/xesh bo'lib ketishini Core hal qiladi.</summary>
    public sealed class RawInventory
    {
        public string OsFamily { get; set; } = "windows";
        public string? OsVersion { get; set; }      // 10.0.26100
        public string? OsBuild { get; set; }        // 26100.1
        public string? OsEdition { get; set; }
        public string? OsName { get; set; }         // "Windows 11 Pro"
        public string? Kernel { get; set; }
        public string? Arch { get; set; }            // x64 | arm64 | x86
        public string? Emulation { get; set; }       // none|prism|wow64

        public string? FirmwareVendor { get; set; }
        public string? FirmwareVersion { get; set; }
        public string? FirmwareDate { get; set; }
        public bool? Uefi { get; set; }
        public bool? SecureBoot { get; set; }
        public string? SmbiosUuid { get; set; }
        public string? SystemManufacturer { get; set; }
        public string? SystemProduct { get; set; }
        public string? SystemSerial { get; set; }
        public string? SystemFamily { get; set; }

        public string? BoardVendor { get; set; }
        public string? BoardModel { get; set; }
        public string? BoardSerial { get; set; }
        public string? BoardVersion { get; set; }
        public string? ChassisType { get; set; }

        public string? CpuVendor { get; set; }
        public string? CpuModel { get; set; }
        public string? CpuFms { get; set; }          // family-model-stepping (diagnostika)
        public int? CpuFamily { get; set; }
        public int? CpuModelId { get; set; }
        public int? CpuStepping { get; set; }
        public string? CpuId { get; set; }           // ProcessorId (WMI) yoki CPUID imzo
        public int? CpuCores { get; set; }
        public int? CpuThreads { get; set; }
        public bool? HypervisorBit { get; set; }
        public string? HypervisorVendor { get; set; }
        /// <summary>CPUID 0x40000003 EBX bit0 (CreatePartitions): host/root partition (VBS/Hyper-V/WSL2), mehmon VM emas. null = noma'lum.</summary>
        public bool? HvRootPartition { get; set; }
        public bool? Container { get; set; }
        public bool? Wsl { get; set; }

        public long? RamTotalMb { get; set; }
        public List<RamModule> RamModules { get; } = new List<RamModule>();
        public List<GpuInfo> Gpus { get; } = new List<GpuInfo>();
        public List<DiskInfo> Disks { get; } = new List<DiskInfo>();
        public List<NetAdapter> Adapters { get; } = new List<NetAdapter>();
        public List<LanAddress> Lan { get; } = new List<LanAddress>();
        public List<DisplayInfo> Displays { get; } = new List<DisplayInfo>();
        public List<Peripheral> Peripherals { get; } = new List<Peripheral>();

        public string? MachineGuid { get; set; }
        public bool? RemoteSession { get; set; }
        public string? VendorClass { get; set; }     // oem|vm|unknown (SMBIOS bo'yicha)

        /// <summary>Yig'ishda xato bo'lgan bo'limlar (diagnostika uchun; xom xato matni emas, faqat bo'lim nomi va kod).</summary>
        public List<string> Errors { get; } = new List<string>();
    }

    public sealed class RamModule { public string? Slot; public string? Manufacturer; public string? Part; public long? SizeMb; public int? Speed; public string? Serial; }
    public sealed class GpuInfo { public string? VendorId; public string? DeviceId; public string? SubsysId; public string? Name; public long? VramMb; public string? Pnp; }
    public sealed class DiskInfo { public int Index; public bool System; public string? Type; public string? Bus; public string? Model; public long? SizeGb; public string? Serial; public string? Wwn; }
    public sealed class NetAdapter { public string Kind = "ethernet"; public string? Mac; public string? PermMac; public bool Up; public bool Virtual; }
    public sealed class LanAddress { public string Ip = ""; public int Prefix; }
    public sealed class DisplayInfo { public string? Manufacturer; public string? Product; public string? ProductCode; public string? Serial; public string? Resolution; public int? WidthCm; public int? HeightCm; public bool? Internal; }
    public sealed class Peripheral { public string Bus = "usb"; public string? Class; public string? Vid; public string? Pid; public string? Serial; }

    public interface IInventoryProvider
    {
        /// <summary>Inventarni yig'adi. Bo'lim xatosi butun yig'ishni to'xtatmaydi (Errors ga yoziladi).</summary>
        RawInventory Collect();
    }

    /// <summary>
    /// Buzishga qarshi signallar (spec/TAMPER.md §3). Faqat o'qish so'rovlari; HECH QACHON istisno tashlamaydi (ishlamagan tekshiruv
    /// shunchaki flag qo'shmaydi). Qimmat qismlar (xesh, Authenticode, modul/hook/jarayon skani) ichkarida keshlanadi.
    /// </summary>
    public interface ITamperProbe
    {
        /// <param name="refreshAll">true: o'z xeshi va kod imzosini ham qayta hisoblash (inventar oralig'ida).</param>
        ObCompanion.Core.Tamper.TamperReport Collect(bool refreshAll);
    }

    /// <summary>Mahalliy maxfiy saqlash (Windows: DPAPI CurrentUser bilan shifrlangan fayl).</summary>
    public interface ISecureStore
    {
        string? Read(string name);
        void Write(string name, string value);
        void Delete(string name);
    }

    public interface IClock
    {
        DateTime UtcNow { get; }
    }

    public sealed class SystemClock : IClock
    {
        public DateTime UtcNow => DateTime.UtcNow;
    }

    public enum LogLevel { Debug, Info, Warn, Error }

    /// <summary>Jurnal: PII yozilmaydi (xom seriya, IP, kod yozilmaydi).</summary>
    public interface ILog
    {
        void Write(LogLevel level, string message);
    }

    public sealed class NullLog : ILog
    {
        public static readonly NullLog Instance = new NullLog();
        public void Write(LogLevel level, string message) { }
    }
}
