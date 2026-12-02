using System.Collections.Generic;
using ObCompanion.Core.Json;
using ObCompanion.Core.Platform;

namespace ObCompanion.Core.Inventory
{
    /// <summary>
    /// Xom inventarni JSON ga (faqat MAHALLIY diagnostika uchun: <c>ObOvoz.exe --diag</c>). Serverga hech qachon yuborilmaydi;
    /// serverga ketadigan shakl spetsifikatsiyadagi xeshlangan inventar.
    /// </summary>
    public static class RawInventoryJson
    {
        public static JsonObject Build(RawInventory i)
        {
            var o = new JsonObject();
            o.Set("os", new JsonObject().Opt("family", i.OsFamily).Opt("version", i.OsVersion).Opt("build", i.OsBuild).Opt("edition", i.OsEdition).Opt("arch", i.Arch).Opt("emulation", i.Emulation).Wrap());
            o.Set("firmware", new JsonObject().Opt("vendor", i.FirmwareVendor).Opt("version", i.FirmwareVersion).Opt("date", i.FirmwareDate).Opt("uefi", i.Uefi).Opt("secure_boot", i.SecureBoot).Opt("smbios_uuid", i.SmbiosUuid).Wrap());
            o.Set("system", new JsonObject().Opt("manufacturer", i.SystemManufacturer).Opt("product", i.SystemProduct).Opt("serial", i.SystemSerial).Opt("vendor_class", i.VendorClass).Wrap());
            o.Set("board", new JsonObject().Opt("vendor", i.BoardVendor).Opt("model", i.BoardModel).Opt("serial", i.BoardSerial).Opt("chassis", i.ChassisType).Wrap());
            o.Set("cpu", new JsonObject().Opt("vendor", i.CpuVendor).Opt("model", i.CpuModel).Opt("fms", i.CpuFms).Opt("id", i.CpuId).Opt("cores", i.CpuCores).Opt("threads", i.CpuThreads).Opt("hypervisor", i.HypervisorBit).Wrap());
            var ram = new List<JsonValue>();
            foreach (var m in i.RamModules) ram.Add(new JsonObject().Opt("slot", m.Slot).Opt("mfr", m.Manufacturer).Opt("part", m.Part).Opt("size_mb", m.SizeMb).Opt("speed", m.Speed).Opt("serial", m.Serial).Wrap());
            o.Set("ram", new JsonObject().Opt("total_mb", i.RamTotalMb).Set("modules", JsonValue.Arr(ram)).Wrap());
            var gpus = new List<JsonValue>();
            foreach (var g in i.Gpus) gpus.Add(new JsonObject().Opt("vendor_id", g.VendorId).Opt("device_id", g.DeviceId).Opt("name", g.Name).Opt("vram_mb", g.VramMb).Wrap());
            o.Set("gpu", JsonValue.Arr(gpus));
            var disks = new List<JsonValue>();
            foreach (var d in i.Disks) disks.Add(new JsonObject().Set("idx", d.Index).Set("system", d.System).Opt("type", d.Type).Opt("bus", d.Bus).Opt("model", d.Model).Opt("size_gb", d.SizeGb).Opt("serial", d.Serial).Wrap());
            o.Set("storage", JsonValue.Arr(disks));
            var ad = new List<JsonValue>();
            foreach (var a in i.Adapters) ad.Add(new JsonObject().Set("kind", a.Kind).Opt("mac", a.Mac).Set("up", a.Up).Set("virtual", a.Virtual).Wrap());
            var lan = new List<JsonValue>();
            foreach (var l in i.Lan) lan.Add(new JsonObject().Set("ip", l.Ip).Set("prefix", l.Prefix).Wrap());
            o.Set("network", new JsonObject().Set("adapters", JsonValue.Arr(ad)).Set("lan", JsonValue.Arr(lan)).Wrap());
            var disp = new List<JsonValue>();
            foreach (var d in i.Displays) disp.Add(new JsonObject().Opt("mfr", d.Manufacturer).Opt("product", d.Product).Opt("serial", d.Serial).Opt("res", d.Resolution).Opt("w_cm", d.WidthCm).Opt("h_cm", d.HeightCm).Wrap());
            o.Set("displays", JsonValue.Arr(disp));
            var per = new List<JsonValue>();
            foreach (var p in i.Peripherals) per.Add(new JsonObject().Set("bus", p.Bus).Opt("class", p.Class).Opt("vid", p.Vid).Opt("pid", p.Pid).Opt("serial", p.Serial).Wrap());
            o.Set("peripherals", JsonValue.Arr(per));
            o.Set("ids", new JsonObject().Opt("machine_guid", i.MachineGuid).Wrap());
            o.Set("signals", new JsonObject().Opt("remote_session", i.RemoteSession).Opt("hypervisor_bit", i.HypervisorBit).Opt("vendor_class", i.VendorClass).Wrap());
            var err = new List<JsonValue>();
            foreach (var e in i.Errors) err.Add(JsonValue.Str(e));
            o.Set("errors", JsonValue.Arr(err));
            return o;
        }
    }

    /// <summary>JsonObject uchun qisqa yordamchilar (null qiymatlar tashlab ketiladi).</summary>
    public static class JsonObjectExt
    {
        public static JsonObject Opt(this JsonObject o, string k, string? v) { if (v != null) o.Set(k, v); return o; }
        public static JsonObject Opt(this JsonObject o, string k, long? v) { if (v != null) o.Set(k, v.Value); return o; }
        public static JsonObject Opt(this JsonObject o, string k, int? v) { if (v != null) o.Set(k, (long)v.Value); return o; }
        public static JsonObject Opt(this JsonObject o, string k, bool? v) { if (v != null) o.Set(k, v.Value); return o; }
        public static JsonValue Wrap(this JsonObject o) => JsonValue.Obj(o);
    }
}
