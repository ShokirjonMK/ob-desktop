using System;
using System.Collections.Generic;
using System.Globalization;
using ObCompanion.Core.Json;
using ObCompanion.Core.Platform;

namespace ObCompanion.Core.Inventory
{
    /// <summary>Panel yoqgan ixtiyoriy bo'limlar (config settings.inventory). Ro'yxatda yo'q bo'lim yig'ilmaydi (standart = eng kam).</summary>
    public sealed class InventorySections
    {
        public bool Gpu, Ram, Network, Lan, Displays, Peripherals, Ids;

        /// <summary>
        /// Panel bo'limlari (PANEL-SETTINGS: har biri standart TRUE, "to'liq inventar = eng qattiq"). Config yo'q (register/begin, INVENTORY §8
        /// "to'liq inventar") yoki kalit yo'q = yoqiq. Avval null = o'chiq edi: ro'yxatda gpu/ram/net/... bo'sh ketib, keyingi hisobotda
        /// to'lgani serverda "soft_burst" karantiniga olib kelgan (2026-11-27 real sinov).
        /// </summary>
        public static InventorySections FromSettings(JsonObject? inv)
        {
            var s = new InventorySections();
            s.Gpu = inv?.BoolOr("gpu", true) ?? true;
            s.Ram = inv?.BoolOr("ram", true) ?? true;
            s.Network = inv?.BoolOr("network", true) ?? true;
            s.Lan = inv?.BoolOr("lan", true) ?? true;
            s.Displays = inv?.BoolOr("displays", true) ?? true;
            s.Peripherals = inv?.BoolOr("peripherals", true) ?? true;
            s.Ids = inv?.BoolOr("ids", true) ?? true;
            return s;
        }
    }

    /// <summary>
    /// Windows xom inventari (RawInventory) + TPM ma'lumoti -&gt; spec "raw" obyekti (gen_vectors RAW formati),
    /// so'ng <see cref="Wire.ToWire"/> bilan dk-inv-1. Majburiy bo'limlar har doim; ixtiyoriylari panel bo'yicha.
    /// </summary>
    public static class InventoryBuilder
    {
        public static JsonObject BuildRaw(RawInventory i, TpmInfo tpm, InventorySections sec, long collectedAtMs)
        {
            var r = new JsonObject();
            r.Set("collected_at", collectedAtMs);
            r.Set("platform", O()
                .Set("os", "windows")
                .Set("os_name", S(i.OsName))
                .Set("os_version", S(i.OsVersion))
                .Set("os_build", S(i.OsBuild))
                .Set("arch", S(i.Arch == "x64" || i.Arch == "arm64" ? i.Arch : null))
                .Set("kernel", S(i.Kernel)).W());
            r.Set("tpm", O()
                .Set("present", tpm.Present)
                .Set("spec", S(tpm.SpecVersion))
                .Set("manufacturer", S(tpm.Manufacturer))
                .Set("vendor_string", S(tpm.VendorString))
                .Set("fw_version", S(tpm.FirmwareVersion))
                .Set("kind", tpm.Kind).W());
            r.Set("firmware", O()
                .Set("vendor", S(i.FirmwareVendor))
                .Set("version", S(i.FirmwareVersion))
                .Set("date", S(IsoDate(i.FirmwareDate)))
                .Set("uefi", B(i.Uefi))
                .Set("secure_boot", B(i.SecureBoot))
                .Set("smbios_uuid", S(i.SmbiosUuid)).W());
            r.Set("system", O()
                .Set("manufacturer", S(i.SystemManufacturer))
                .Set("product", S(i.SystemProduct))
                .Set("family", S(i.SystemFamily))
                .Set("serial", S(i.SystemSerial))
                .Set("chassis", Chassis(i.ChassisType)).W());
            r.Set("board", O()
                .Set("vendor", S(i.BoardVendor))
                .Set("product", S(i.BoardModel))
                .Set("version", S(i.BoardVersion))
                .Set("serial", S(i.BoardSerial)).W());
            r.Set("cpu", JsonValue.Arr(O()
                .Set("vendor", S(i.CpuVendor))
                .Set("model", S(i.CpuModel))
                .Set("family", N(i.CpuFamily))
                .Set("model_id", N(i.CpuModelId))
                .Set("stepping", N(i.CpuStepping))
                .Set("cores", N(i.CpuCores))
                .Set("threads", N(i.CpuThreads))
                .Set("id", S(i.CpuId)).W()));
            var st = new List<JsonValue>();
            foreach (var d in i.Disks)
                st.Add(O().Set("system", d.System).Set("type", Enum(d.Type, "nvme", "ssd", "hdd", "usb", "virtual")).Set("bus", S(d.Bus))
                    .Set("model", S(d.Model)).Set("size_gb", N(d.SizeGb)).Set("serial", S(d.Serial)).Set("wwn", S(d.Wwn)).W());
            r.Set("storage", JsonValue.Arr(st));
            var virt = O();
            // 2026-12-01: har doim yuboriladi (server: null/yo'q = mehmon VM deb hisoblanadi, fail-closed); noma'lum = false, vendor bo'sh = ""
            virt.Set("hv_root_partition", i.HvRootPartition ?? false);
            r.Set("virt", virt
                .Set("hypervisor_bit", B(i.HypervisorBit))
                .Set("hypervisor_vendor", JsonValue.Str(i.HypervisorVendor ?? ""))
                .Set("vm_vendor_class", Enum(i.VendorClass, "oem", "vm"))
                .Set("container", B(i.Container ?? false))
                .Set("wsl", B(i.Wsl))
                .Set("remote_session", B(i.RemoteSession))
                .Set("emulation", i.Emulation == "prism" ? JsonValue.Str("prism") : i.Emulation == "none" ? JsonValue.Str("none") : i.Emulation == null ? JsonValue.Null : JsonValue.Str("other")).W());

            if (sec.Gpu)
            {
                var g = new List<JsonValue>();
                foreach (var x in i.Gpus)
                {
                    if (x.VendorId == null || x.DeviceId == null) continue;
                    if (x.VendorId == "1414" && x.DeviceId == "008c") continue; // Microsoft Basic Render Driver (dasturiy)
                    g.Add(O().Set("vendor_id", x.VendorId).Set("device_id", x.DeviceId).Set("subsys_id", S(x.SubsysId)).Set("name", S(x.Name)).Set("vram_mb", N(x.VramMb)).Set("serial", JsonValue.Null).W());
                }
                r.Set("gpu", JsonValue.Arr(g));
            }
            if (sec.Ram)
            {
                var ram = O().Set("total_mb", N(i.RamTotalMb));
                if (i.RamModules.Count > 0)
                {
                    var m = new List<JsonValue>();
                    foreach (var x in i.RamModules)
                        m.Add(O().Set("slot", S(x.Slot)).Set("manufacturer", S(x.Manufacturer)).Set("part", S(x.Part)).Set("size_mb", N(x.SizeMb)).Set("speed_mts", N(x.Speed)).Set("serial", S(x.Serial)).W());
                    ram.Set("modules", JsonValue.Arr(m));
                }
                r.Set("ram", ram.W());
            }
            if (sec.Network || sec.Lan)
            {
                var net = O();
                if (sec.Network)
                {
                    var a = new List<JsonValue>();
                    foreach (var x in i.Adapters)
                        a.Add(O().Set("kind", EnumOr(x.Kind, "other", "ethernet", "wifi", "bluetooth", "cellular", "virtual", "vpn")).Set("virtual", x.Virtual).Set("up", x.Up)
                            .Set("mac", S(x.Mac)).Set("perm_mac", S(x.PermMac)).W());
                    net.Set("adapters", JsonValue.Arr(a));
                }
                if (sec.Lan)
                {
                    var l = new List<JsonValue>();
                    foreach (var x in i.Lan) l.Add(O().Set("ip", x.Ip).Set("prefix", x.Prefix).W());
                    net.Set("lan", JsonValue.Arr(l));
                }
                r.Set("network", net.W());
            }
            if (sec.Displays)
            {
                var d = new List<JsonValue>();
                foreach (var x in i.Displays)
                {
                    JsonValue size = x.WidthCm != null && x.HeightCm != null ? JsonValue.Arr(JsonValue.Num(x.WidthCm.Value), JsonValue.Num(x.HeightCm.Value)) : JsonValue.Null;
                    d.Add(O().Set("manufacturer", S(x.Manufacturer)).Set("product_code", S(x.ProductCode)).Set("size_cm", size).Set("resolution", S(x.Resolution))
                        .Set("internal", B(x.Internal)).Set("serial", S(x.Serial)).W());
                }
                r.Set("displays", JsonValue.Arr(d));
            }
            if (sec.Peripherals)
            {
                var p = new List<JsonValue>();
                foreach (var x in i.Peripherals)
                    if (x.Vid != null && x.Pid != null)
                        p.Add(O().Set("bus", x.Bus).Set("class", S(x.Class)).Set("vid", x.Vid).Set("pid", x.Pid).Set("serial", S(x.Serial)).W());
                r.Set("peripherals", JsonValue.Arr(p));
            }
            if (sec.Ids) r.Set("ids", O().Set("machine_guid", S(i.MachineGuid)).Set("machine_id", JsonValue.Null).W());
            return r;
        }

        /// <summary>SMBIOS BIOS sanasi "MM/DD/YYYY" -&gt; "YYYY-MM-DD"; boshqa format o'zgarishsiz.</summary>
        public static string? IsoDate(string? d)
        {
            if (d == null) return null;
            if (DateTime.TryParseExact(d.Trim(), new[] { "MM/dd/yyyy", "M/d/yyyy", "MM/dd/yy" }, CultureInfo.InvariantCulture, DateTimeStyles.None, out var t))
                return t.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            return d;
        }

        private static JsonValue Chassis(string? c)
        {
            switch (c)
            {
                case "desktop": case "laptop": case "tablet": case "server": case "other": return JsonValue.Str(c);
                case "all-in-one": return JsonValue.Str("desktop");
                case "handheld": return JsonValue.Str("tablet");
                case null: return JsonValue.Str("unknown");
                default: return JsonValue.Str("other");
            }
        }

        private static JsonValue Enum(string? v, params string[] allowed) => EnumOr(v, "unknown", allowed);

        private static JsonValue EnumOr(string? v, string fallback, params string[] allowed)
        {
            if (v != null) foreach (var a in allowed) if (a == v) return JsonValue.Str(v);
            return JsonValue.Str(fallback);
        }

        private static JsonObject O() => new JsonObject();
        private static JsonValue W(this JsonObject o) => JsonValue.Obj(o);
        private static JsonValue S(string? s) => s == null ? JsonValue.Null : JsonValue.Str(s);
        private static JsonValue B(bool? b) => b == null ? JsonValue.Null : JsonValue.Bool(b.Value);
        private static JsonValue N(long? n) => n == null ? JsonValue.Null : JsonValue.Num(n.Value);
        private static JsonValue N(int? n) => n == null ? JsonValue.Null : JsonValue.Num(n.Value);
    }
}
