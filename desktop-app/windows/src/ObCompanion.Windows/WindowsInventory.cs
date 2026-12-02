using System;
using System.Collections.Generic;
using System.Globalization;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using ObCompanion.Core.Platform;

namespace ObCompanion.Windows
{
    /// <summary>
    /// Apparat inventari: FAQAT O'QISH, administrator huquqisiz. Har bo'lim alohida try/catch: bitta bo'lim xatosi
    /// qolganlarini to'xtatmaydi. Hostname, foydalanuvchi nomi, yo'llar, SSID yig'ilmaydi.
    /// </summary>
    public sealed class WindowsInventory : IInventoryProvider
    {
        public RawInventory Collect()
        {
            var inv = new RawInventory();
            Section(inv, "os", () => ReadOs(inv));
            Section(inv, "smbios", () => ReadSmbios(inv));
            Section(inv, "firmware", () => ReadFirmware(inv));
            Section(inv, "cpu", () => ReadCpu(inv));
            Section(inv, "gpu", () => ReadGpu(inv));
            Section(inv, "disk", () => ReadDisks(inv));
            Section(inv, "net", () => ReadNetwork(inv));
            Section(inv, "display", () => ReadDisplays(inv));
            Section(inv, "usb", () => ReadPeripherals(inv));
            Section(inv, "ids", () => ReadIds(inv));
            inv.VendorClass = Smbios.VendorClass(inv.SystemManufacturer, inv.SystemProduct, inv.FirmwareVendor);
            return inv;
        }

        private static void Section(RawInventory inv, string name, Action a)
        {
            try { a(); }
            catch (Exception e) when (!(e is OutOfMemoryException))
            {
                inv.Errors.Add(name + ":" + e.GetType().Name);
            }
        }

        // ------------------------------------------------------------------ OS
        private static void ReadOs(RawInventory inv)
        {
            var v = new Native.OsVersionInfoEx { dwOSVersionInfoSize = Marshal.SizeOf(typeof(Native.OsVersionInfoEx)), szCSDVersion = "" };
            if (Native.RtlGetVersion(ref v) == 0)
                inv.OsVersion = string.Format(CultureInfo.InvariantCulture, "{0}.{1}.{2}", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber);
            using (var k = Hklm("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"))
            {
                inv.OsEdition = k?.GetValue("EditionID") as string;
                object? ubr = k?.GetValue("UBR");
                if (ubr is int u)
                {
                    inv.OsBuild = string.Format(CultureInfo.InvariantCulture, "{0}.{1}", v.dwBuildNumber, u);
                    inv.Kernel = inv.OsVersion + "." + u.ToString(CultureInfo.InvariantCulture);
                }
                string? name = k?.GetValue("ProductName") as string;
                // Windows 11 registrda ham "Windows 10 ..." deb yozadi: build bo'yicha tuzatiladi
                if (name != null && v.dwBuildNumber >= 22000) name = name.Replace("Windows 10", "Windows 11");
                inv.OsName = name;
            }
            using (var lx = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Lxss"))
                inv.Wsl = lx != null && lx.GetSubKeyNames().Length > 0;
            inv.Container = false;
            inv.OsFamily = v.dwBuildNumber >= 22000 ? "windows-11" : "windows-10";
            try
            {
                if (Native.IsWow64Process2(Native.GetCurrentProcess(), out ushort proc, out ushort native))
                {
                    inv.Arch = native == 0xAA64 ? "arm64" : native == 0x8664 ? "x64" : native == 0x014C ? "x86" : "other";
                    // proc==0: jarayon WOW64 ostida emas; ARM64 da x64 jarayon (emulyatsiya) uchun ham 0 qaytishi mumkin
                    inv.Emulation = proc != 0 ? "wow64" : (native == 0xAA64 && RuntimeInformation.ProcessArchitecture != Architecture.Arm64 ? "prism" : "none");
                }
            }
            catch (EntryPointNotFoundException)
            {
                inv.Arch = Environment.Is64BitOperatingSystem ? "x64" : "x86";
                inv.Emulation = "none";
            }
            inv.RemoteSession = Native.GetSystemMetrics(Native.SmRemoteSession) != 0;
        }

        // ------------------------------------------------------------------ SMBIOS (GetSystemFirmwareTable 'RSMB')
        private static void ReadSmbios(RawInventory inv)
        {
            uint size = Native.GetSystemFirmwareTable(Native.Rsmb, 0, null, 0);
            if (size == 0 || size > 1 << 20) throw new InvalidOperationException("RSMB");
            var buf = new byte[size];
            if (Native.GetSystemFirmwareTable(Native.Rsmb, 0, buf, size) != size) throw new InvalidOperationException("RSMB");
            long totalMb = 0;
            foreach (var s in Smbios.ParseRaw(buf))
            {
                switch (s.Type)
                {
                    case 0:
                        inv.FirmwareVendor = s.Str(0x04);
                        inv.FirmwareVersion = s.Str(0x05);
                        inv.FirmwareDate = s.Str(0x08);
                        break;
                    case 1:
                        inv.SystemManufacturer = s.Str(0x04);
                        inv.SystemProduct = s.Str(0x05);
                        inv.SystemSerial = s.Str(0x07);
                        inv.SystemFamily = s.Str(0x1A);
                        inv.SmbiosUuid = Smbios.Uuid(s);
                        break;
                    case 2:
                        if (inv.BoardVendor == null)
                        {
                            inv.BoardVendor = s.Str(0x04);
                            inv.BoardModel = s.Str(0x05);
                            inv.BoardVersion = s.Str(0x06);
                            inv.BoardSerial = s.Str(0x07);
                        }
                        break;
                    case 3:
                        inv.ChassisType ??= Smbios.ChassisName(s.Byte(0x05));
                        break;
                    case 4:
                        if (inv.CpuModel == null)
                        {
                            inv.CpuModel = s.Str(0x10);
                            inv.CpuVendor = s.Str(0x07);
                            var cores = s.Byte(0x23);
                            var threads = s.Byte(0x25);
                            if (cores != null && cores.Value != 0 && cores.Value != 0xFF) inv.CpuCores = cores.Value;
                            if (threads != null && threads.Value != 0 && threads.Value != 0xFF) inv.CpuThreads = threads.Value;
                        }
                        break;
                    case 17:
                        var mb = Smbios.MemoryModuleSizeMb(s);
                        if (mb == null || mb.Value == 0) break;
                        totalMb += mb.Value;
                        var speed = s.Word(0x15);
                        inv.RamModules.Add(new RamModule
                        {
                            Slot = s.Str(0x10),
                            Manufacturer = s.Str(0x17),
                            Part = s.Str(0x1A),
                            Serial = s.Str(0x18),
                            SizeMb = mb,
                            Speed = speed == null || speed.Value == 0 || speed.Value == 0xFFFF ? (int?)null : speed.Value,
                        });
                        break;
                }
            }
            if (totalMb > 0) inv.RamTotalMb = totalMb;
        }

        private static void ReadFirmware(RawInventory inv)
        {
            try { if (Native.GetFirmwareType(out uint ft)) inv.Uefi = ft == 2; }
            catch (EntryPointNotFoundException) { }
            // Confirm-SecureBootUEFI ekvivalenti (admin talab qilmaydigan): registr
            using (var k = Hklm("SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State"))
            {
                object? v = k?.GetValue("UEFISecureBootEnabled");
                if (v is int i) inv.SecureBoot = i == 1;
                else if (inv.Uefi == false) inv.SecureBoot = false;
            }
        }

        // ------------------------------------------------------------------ CPU (WMI Win32_Processor; CPUID P/Invoke ishlatilmaydi)
        private static void ReadCpu(RawInventory inv)
        {
            foreach (var o in Wmi("root\\cimv2", "SELECT Manufacturer, Name, ProcessorId, Family, Description, NumberOfCores, NumberOfLogicalProcessors FROM Win32_Processor"))
            {
                inv.CpuVendor ??= Str(o, "Manufacturer");
                inv.CpuModel = Str(o, "Name") ?? inv.CpuModel;
                inv.CpuId = Str(o, "ProcessorId");
                inv.CpuCores ??= Int(o, "NumberOfCores");
                inv.CpuThreads ??= Int(o, "NumberOfLogicalProcessors");
                // Description: "Intel64 Family 6 Model 186 Stepping 2" -> "6-186-2"
                inv.CpuFms = Fms(Str(o, "Description"));
                if (inv.CpuFms != null)
                {
                    var f = inv.CpuFms.Split('-');
                    if (int.TryParse(f[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out int fa)) inv.CpuFamily = fa;
                    if (f.Length > 1 && int.TryParse(f[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out int mo)) inv.CpuModelId = mo;
                    if (f.Length > 2 && int.TryParse(f[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out int st)) inv.CpuStepping = st;
                }
                break;
            }
            foreach (var o in Wmi("root\\cimv2", "SELECT HypervisorPresent FROM Win32_ComputerSystem"))
            {
                inv.HypervisorBit = Bool(o, "HypervisorPresent");
                break;
            }
            ReadHypervisorDetail(inv);
            if (inv.CpuVendor == null)
            {
                using (var k = Hklm("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0"))
                {
                    inv.CpuVendor = k?.GetValue("VendorIdentifier") as string;
                    inv.CpuModel ??= (k?.GetValue("ProcessorNameString") as string)?.Trim();
                }
            }
        }

        internal static string? Fms(string? desc)
        {
            if (desc == null) return null;
            string? f = null, m = null, s = null;
            var t = desc.Split(' ');
            for (int i = 0; i + 1 < t.Length; i++)
            {
                if (t[i] == "Family") f = t[i + 1];
                else if (t[i] == "Model") m = t[i + 1];
                else if (t[i] == "Stepping") s = t[i + 1];
            }
            return f == null ? null : f + "-" + (m ?? "?") + "-" + (s ?? "?");
        }

        /// <summary>
        /// CPUID gipervizor barglari (shellcode'siz): NtQuerySystemInformation(SystemHypervisorDetailInformation = 159) yadro to'plagan
        /// leaf 0x40000000 (maks. barg + vendor, masalan "Microsoft Hv") va leaf 0x40000003 (HvFeatures) ni qaytaradi.
        /// hv_root_partition = maks. barg &gt;= 0x40000003 va EBX bit0 (CreatePartitions): Windows host/root partition
        /// (VBS, Hyper-V, WSL2 yoqilgan oddiy kompyuter), mehmon VM emas. Xato bo'lsa maydonlar null (yuborilmaydi).
        /// </summary>
        internal static void ReadHypervisorDetail(RawInventory inv)
        {
            var buf = new uint[28]; // 7 x HV_DETAILS (har biri EAX, EBX, ECX, EDX)
            try
            {
                if (NtQuerySystemInformation(159, buf, buf.Length * 4, out _) != 0) return;
            }
            catch (EntryPointNotFoundException) { return; }
            uint maxLeaf = buf[0];
            if (maxLeaf < 0x40000000u || maxLeaf > 0x4000FFFFu) return; // gipervizor yo'q
            var vb = new byte[12];
            Buffer.BlockCopy(buf, 4, vb, 0, 12); // EBX, ECX, EDX
            var vendor = System.Text.Encoding.ASCII.GetString(vb).TrimEnd('\0', ' ');
            bool printable = vendor.Length > 0;
            foreach (char c in vendor) if (c < 0x20 || c > 0x7E) printable = false;
            if (printable) inv.HypervisorVendor ??= vendor;
            if (maxLeaf >= 0x40000003u) inv.HvRootPartition = (buf[3 * 4 + 1] & 1u) != 0; // HvFeatures.EBX bit0
        }

        [DllImport("ntdll.dll")]
        private static extern int NtQuerySystemInformation(int infoClass, [Out] uint[] info, int length, out int returnLength);

        /// <summary>Tez hypervisor tekshiruvi (TPM turi taxmini uchun).</summary>
        internal static bool HypervisorPresentQuick()
        {
            try
            {
                foreach (var o in Wmi("root\\cimv2", "SELECT HypervisorPresent FROM Win32_ComputerSystem"))
                    return Bool(o, "HypervisorPresent") == true;
            }
            catch (ManagementException) { }
            catch (COMException) { }
            return false;
        }

        // ------------------------------------------------------------------ GPU
        private static void ReadGpu(RawInventory inv)
        {
            foreach (var o in Wmi("root\\cimv2", "SELECT Name, PNPDeviceID, AdapterRAM FROM Win32_VideoController"))
            {
                string? pnp = Str(o, "PNPDeviceID");
                var g = new GpuInfo { Name = Str(o, "Name"), Pnp = pnp };
                if (pnp != null)
                {
                    g.VendorId = Between(pnp, "VEN_", 4);
                    g.DeviceId = Between(pnp, "DEV_", 4);
                    g.SubsysId = Between(pnp, "SUBSYS_", 8);
                }
                long? ram = Long(o, "AdapterRAM");
                if (ram != null && ram.Value > 0) g.VramMb = ram.Value / (1024 * 1024);
                inv.Gpus.Add(g);
            }
        }

        internal static string? Between(string s, string tag, int len)
        {
            int i = s.IndexOf(tag, StringComparison.OrdinalIgnoreCase);
            if (i < 0 || i + tag.Length + len > s.Length) return null;
            return s.Substring(i + tag.Length, len).ToLowerInvariant();
        }

        // ------------------------------------------------------------------ Disklar (MSFT_PhysicalDisk, zaxira Win32_DiskDrive)
        private static void ReadDisks(RawInventory inv)
        {
            int systemDisk = SystemDiskNumber();
            bool any = false;
            try
            {
                foreach (var o in Wmi("root\\Microsoft\\Windows\\Storage", "SELECT DeviceId, FriendlyName, SerialNumber, MediaType, BusType, Size FROM MSFT_PhysicalDisk"))
                {
                    any = true;
                    int idx = int.TryParse(Str(o, "DeviceId"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int d) ? d : -1;
                    int media = Int(o, "MediaType") ?? 0;   // 3 HDD, 4 SSD, 5 SCM
                    int bus = Int(o, "BusType") ?? 0;       // 7 USB, 11 SATA, 17 NVMe, 15 FileBackedVirtual
                    string busName = BusName(bus);
                    inv.Disks.Add(new DiskInfo
                    {
                        Index = idx,
                        System = idx == systemDisk,
                        Model = Str(o, "FriendlyName"),
                        Serial = Str(o, "SerialNumber"),
                        Bus = busName,
                        Type = bus == 7 ? "usb" : bus == 15 || bus == 14 ? "virtual" : bus == 17 ? "nvme" : media == 4 ? "ssd" : media == 3 ? "hdd" : "unknown",
                        SizeGb = Long(o, "Size") / 1_000_000_000,
                    });
                }
            }
            catch (ManagementException) { any = false; }
            if (any) return;
            foreach (var o in Wmi("root\\cimv2", "SELECT Index, Model, SerialNumber, InterfaceType, Size FROM Win32_DiskDrive"))
            {
                int idx = Int(o, "Index") ?? -1;
                string? iface = Str(o, "InterfaceType");
                inv.Disks.Add(new DiskInfo
                {
                    Index = idx,
                    System = idx == systemDisk,
                    Model = Str(o, "Model"),
                    Serial = Str(o, "SerialNumber"),
                    Bus = iface?.ToLowerInvariant(),
                    Type = string.Equals(iface, "USB", StringComparison.OrdinalIgnoreCase) ? "usb" : "unknown",
                    SizeGb = Long(o, "Size") / 1_000_000_000,
                });
            }
        }

        private static string BusName(int b)
        {
            switch (b)
            {
                case 1: return "scsi";
                case 3: return "ata";
                case 7: return "usb";
                case 8: return "raid";
                case 10: return "sas";
                case 11: return "sata";
                case 12: return "sd";
                case 13: return "mmc";
                case 14: return "virtual";
                case 15: return "filebackedvirtual";
                case 17: return "nvme";
                default: return "other";
            }
        }

        /// <summary>Tizim diski raqami: %SystemDrive% hajmini 0 huquq bilan ochib IOCTL_STORAGE_GET_DEVICE_NUMBER (admin shart emas).</summary>
        private static int SystemDiskNumber()
        {
            string drive = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\');
            using (var h = Native.CreateFileW("\\\\.\\" + drive, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (h.IsInvalid) return -1;
                if (Native.DeviceIoControl(h, Native.IoctlStorageGetDeviceNumber, IntPtr.Zero, 0, out var num, (uint)Marshal.SizeOf(typeof(Native.StorageDeviceNumber)), out _, IntPtr.Zero))
                    return (int)num.DeviceNumber;
            }
            return -1;
        }

        // ------------------------------------------------------------------ Tarmoq (MAC, ichki IP; shlyuz/DNS/SSID yo'q)
        private static void ReadNetwork(RawInventory inv)
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                var t = ni.NetworkInterfaceType;
                if (t == NetworkInterfaceType.Loopback || t == NetworkInterfaceType.Tunnel) continue;
                string desc = (ni.Description ?? "").ToLowerInvariant();
                bool virt = desc.Contains("virtual") || desc.Contains("vmware") || desc.Contains("hyper-v") || desc.Contains("vpn")
                            || desc.Contains("tap-") || desc.Contains("wintun") || desc.Contains("wireguard") || desc.Contains("loopback") || desc.Contains("pseudo");
                string kind = virt ? (desc.Contains("vpn") || desc.Contains("tap-") || desc.Contains("wintun") || desc.Contains("wireguard") ? "vpn" : "virtual")
                    : t == NetworkInterfaceType.Wireless80211 ? "wifi"
                    : desc.Contains("bluetooth") ? "bluetooth" : "ethernet";
                var macBytes = ni.GetPhysicalAddress().GetAddressBytes();
                inv.Adapters.Add(new NetAdapter
                {
                    Kind = kind,
                    Mac = macBytes.Length == 6 ? BitConverter.ToString(macBytes).Replace("-", ":").ToLowerInvariant() : null,
                    Up = ni.OperationalStatus == OperationalStatus.Up,
                    Virtual = virt,
                });
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    var ip = ua.Address;
                    if (!ObCompanion.Core.Inventory.LanFilter.IsLan(ip)) continue;
                    int prefix = 0;
                    if (ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        var m = ua.IPv4Mask?.GetAddressBytes();
                        if (m != null) foreach (var b in m) for (int i = 7; i >= 0; i--) if ((b & (1 << i)) != 0) prefix++;
                    }
                    else prefix = 64;
                    inv.Lan.Add(new LanAddress { Ip = ip.ToString().Split('%')[0], Prefix = prefix });
                }
            }
        }

        // ------------------------------------------------------------------ Ekranlar (WmiMonitorID, zaxira registr EDID)
        private static void ReadDisplays(RawInventory inv)
        {
            var screens = System.Windows.Forms.Screen.AllScreens;
            bool fromWmi = false;
            try
            {
                foreach (var o in Wmi("root\\wmi", "SELECT ManufacturerName, ProductCodeID, SerialNumberID, UserFriendlyName, Active FROM WmiMonitorID"))
                {
                    if (Bool(o, "Active") == false) continue;
                    fromWmi = true;
                    inv.Displays.Add(new DisplayInfo
                    {
                        Manufacturer = U16Str(o["ManufacturerName"]),
                        Product = U16Str(o["UserFriendlyName"]),
                        ProductCode = U16Str(o["ProductCodeID"]),
                        Serial = U16Str(o["SerialNumberID"]),
                    });
                }
            }
            catch (ManagementException) { }
            catch (UnauthorizedAccessException) { }
            if (!fromWmi)
            {
                // registrdagi faol monitorlar (Control\DeviceClasses o'rniga oddiy: Enum\DISPLAY, faqat EDID bor yozuvlar)
                using (var root = Hklm("SYSTEM\\CurrentControlSet\\Enum\\DISPLAY"))
                {
                    if (root != null)
                    {
                        foreach (var model in root.GetSubKeyNames())
                        {
                            using (var mk = root.OpenSubKey(model))
                            {
                                if (mk == null) continue;
                                foreach (var inst in mk.GetSubKeyNames())
                                {
                                    using (var pk = mk.OpenSubKey(inst + "\\Device Parameters"))
                                    {
                                        if (pk?.GetValue("EDID") is byte[] edid)
                                        {
                                            var d = Edid.Parse(edid);
                                            if (d != null) inv.Displays.Add(d);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if (inv.Displays.Count > screens.Length * 4) inv.Displays.RemoveRange(screens.Length * 4, inv.Displays.Count - screens.Length * 4);
            }
            for (int i = 0; i < inv.Displays.Count && i < screens.Length; i++)
                inv.Displays[i].Resolution = screens[i].Bounds.Width.ToString(CultureInfo.InvariantCulture) + "x" + screens[i].Bounds.Height.ToString(CultureInfo.InvariantCulture);
        }

        private static string? U16Str(object? v)
        {
            if (!(v is ushort[] a)) return null;
            var chars = new List<char>();
            foreach (var c in a) if (c != 0) chars.Add((char)c);
            var s = new string(chars.ToArray()).Trim();
            return s.Length == 0 ? null : s;
        }

        // ------------------------------------------------------------------ USB qurilmalar (faqat VID/PID + seriya; nomlar yo'q)
        private static void ReadPeripherals(RawInventory inv)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var o in Wmi("root\\cimv2", "SELECT PNPDeviceID, PNPClass, Present FROM Win32_PnPEntity WHERE PNPDeviceID LIKE 'USB\\\\VID_%'"))
            {
                if (Bool(o, "Present") == false) continue;
                string? id = Str(o, "PNPDeviceID");
                if (id == null) continue;
                string? vid = Between(id, "VID_", 4), pid = Between(id, "PID_", 4);
                if (vid == null || pid == null) continue;
                if (id.IndexOf("&MI_", StringComparison.OrdinalIgnoreCase) >= 0) continue; // kompozit qurilma interfeyslari
                string inst = id.Substring(id.LastIndexOf('\\') + 1);
                string? serial = inst.IndexOf('&') >= 0 ? null : inst;
                string key = vid + pid + serial;
                if (!seen.Add(key)) continue;
                if (vid == "1d6b" || vid == "8087" && pid == "0029") continue; // root hub va ichki bluetooth (shovqin)
                inv.Peripherals.Add(new Peripheral { Bus = "usb", Class = null, Vid = vid, Pid = pid, Serial = serial });
                if (inv.Peripherals.Count >= 64) break;
            }
        }

        private static void ReadIds(RawInventory inv)
        {
            using (var k = Hklm("SOFTWARE\\Microsoft\\Cryptography"))
                inv.MachineGuid = k?.GetValue("MachineGuid") as string;
        }

        // ------------------------------------------------------------------ yordamchilar
        private static RegistryKey? Hklm(string path)
        {
            using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                return b.OpenSubKey(path, false);
        }

        private static IEnumerable<ManagementBaseObject> Wmi(string ns, string query)
        {
            var scope = new ManagementScope(ns);
            var opts = new EnumerationOptions { Timeout = TimeSpan.FromSeconds(10), ReturnImmediately = true, Rewindable = false };
            using (var s = new ManagementObjectSearcher(scope, new ObjectQuery(query), opts))
            using (var r = s.Get())
            {
                foreach (var o in r)
                {
                    using (o) yield return o;
                }
            }
        }

        private static string? Str(ManagementBaseObject o, string p)
        {
            var s = (o[p] as string)?.Trim();
            return string.IsNullOrEmpty(s) ? null : s;
        }

        private static int? Int(ManagementBaseObject o, string p)
        {
            object? v = o[p];
            if (v == null) return null;
            try { return Convert.ToInt32(v, CultureInfo.InvariantCulture); }
            catch (FormatException) { return null; }
            catch (OverflowException) { return null; }
            catch (InvalidCastException) { return null; }
        }

        private static long? Long(ManagementBaseObject o, string p)
        {
            object? v = o[p];
            if (v == null) return null;
            try { return Convert.ToInt64(v, CultureInfo.InvariantCulture); }
            catch (FormatException) { return null; }
            catch (OverflowException) { return null; }
            catch (InvalidCastException) { return null; }
        }

        private static bool? Bool(ManagementBaseObject o, string p) => o[p] is bool b ? b : (bool?)null;
    }
}
