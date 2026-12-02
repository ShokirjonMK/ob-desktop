using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace ObCompanion.Core.Platform
{
    /// <summary>
    /// SMBIOS jadval tahlilchisi (DMTF DSP0134). Windows'da <c>GetSystemFirmwareTable('RSMB')</c> natijasi:
    /// 8 baytli RawSMBIOSData sarlavhasi (Used20CallingMethod, Major, Minor, DmiRevision, Length u32 LE) + jadval.
    /// Faqat o'qish; platformadan mustaqil (testlanadi).
    /// </summary>
    public static class Smbios
    {
        public sealed class Structure
        {
            public byte Type;
            public byte[] Formatted = Array.Empty<byte>();
            public List<string> Strings = new List<string>();

            public string? Str(int offset)
            {
                if (offset >= Formatted.Length) return null;
                int idx = Formatted[offset];
                if (idx == 0 || idx > Strings.Count) return null;
                var s = Strings[idx - 1].Trim();
                return s.Length == 0 ? null : s;
            }

            public byte? Byte(int offset) => offset < Formatted.Length ? Formatted[offset] : (byte?)null;
            public ushort? Word(int offset) => offset + 1 < Formatted.Length ? (ushort)(Formatted[offset] | (Formatted[offset + 1] << 8)) : (ushort?)null;
            public uint? DWord(int offset) => offset + 3 < Formatted.Length ? BitConverter.ToUInt32(Formatted, offset) : (uint?)null;
        }

        public static List<Structure> ParseRaw(byte[] raw)
        {
            if (raw == null || raw.Length < 8) throw new FormatException("RawSMBIOSData qisqa");
            int len = (int)BitConverter.ToUInt32(raw, 4);
            if (len < 0 || 8 + len > raw.Length) throw new FormatException("SMBIOS uzunligi noto'g'ri");
            return ParseTable(raw, 8, len);
        }

        public static List<Structure> ParseTable(byte[] b, int offset, int length)
        {
            var list = new List<Structure>();
            int p = offset, end = offset + length;
            while (p + 4 <= end)
            {
                byte type = b[p];
                int flen = b[p + 1];
                if (flen < 4 || p + flen > end) break;
                var st = new Structure { Type = type, Formatted = new byte[flen] };
                Buffer.BlockCopy(b, p, st.Formatted, 0, flen);
                int s = p + flen;
                // satrlar to'plami: har biri NUL bilan tugaydi, to'plam qo'shimcha NUL bilan
                if (s + 1 < end && b[s] == 0 && b[s + 1] == 0) { p = s + 2; }
                else
                {
                    while (s < end)
                    {
                        int z = s;
                        while (z < end && b[z] != 0) z++;
                        if (z >= end) { s = end; break; }
                        st.Strings.Add(Encoding.ASCII.GetString(b, s, z - s));
                        s = z + 1;
                        if (s < end && b[s] == 0) { s++; break; }
                    }
                    p = s;
                }
                list.Add(st);
                if (type == 127) break;
            }
            return list;
        }

        /// <summary>Type 1 UUID (16 bayt, birinchi uch maydon little-endian, SMBIOS 2.6+). Bo'sh/FF bo'lsa null.</summary>
        public static string? Uuid(Structure t1)
        {
            if (t1.Formatted.Length < 0x18) return null;
            var u = new byte[16];
            Buffer.BlockCopy(t1.Formatted, 8, u, 0, 16);
            bool all0 = true, allF = true;
            foreach (var x in u) { if (x != 0) all0 = false; if (x != 0xFF) allF = false; }
            if (all0 || allF) return null;
            return string.Format(CultureInfo.InvariantCulture,
                "{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}-{8:X2}{9:X2}-{10:X2}{11:X2}{12:X2}{13:X2}{14:X2}{15:X2}",
                u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
        }

        /// <summary>Ma'nosiz seriya qiymatlari ("To be filled by O.E.M." va h.k.) null ga aylantiriladi.</summary>
        public static string? CleanSerial(string? s)
        {
            if (s == null) return null;
            var t = s.Trim();
            if (t.Length == 0) return null;
            string l = t.ToLowerInvariant();
            string[] junk = { "to be filled by o.e.m.", "to be filled by oem", "default string", "system serial number", "not specified", "none", "n/a", "na", "0", "00000000", "0000000000", "123456789", "serial", "invalid", "chassis serial number", "base board serial number", "oem", "unknown", "xxxxxxxxxx" };
            foreach (var j in junk) if (l == j) return null;
            bool allSame = true;
            foreach (char c in t) if (c != t[0]) { allSame = false; break; }
            if (allSame && t.Length > 3) return null;
            return t;
        }

        /// <summary>SMBIOS bo'yicha VM belgisi: "vm" | "oem" | "unknown".</summary>
        public static string VendorClass(string? manufacturer, string? product, string? biosVendor)
        {
            string all = ((manufacturer ?? "") + "|" + (product ?? "") + "|" + (biosVendor ?? "")).ToLowerInvariant();
            if (all.Trim('|').Length == 0) return "unknown";
            string[] vm = { "vmware", "virtualbox", "innotek", "qemu", "kvm", "xen", "parallels", "bochs", "virtual machine", "hvm domu", "bhyve", "amazon ec2", "google compute engine", "openstack", "apple virtualization" };
            foreach (var v in vm) if (all.Contains(v)) return "vm";
            return "oem";
        }

        /// <summary>Type 3 chassis turi -> qisqa nom.</summary>
        public static string? ChassisName(byte? code)
        {
            if (code == null) return null;
            switch (code.Value & 0x7F)
            {
                case 3: case 4: case 5: case 6: case 7: case 15: case 16: case 35: case 36: return "desktop";
                case 8: case 9: case 10: case 14: case 31: case 32: return "laptop";
                case 11: return "handheld";
                case 13: return "all-in-one";
                case 30: return "tablet";
                case 17: case 23: case 28: case 29: return "server";
                default: return "other";
            }
        }

        /// <summary>Type 17 xotira moduli hajmi (MB). 0 = o'rnatilmagan.</summary>
        public static long? MemoryModuleSizeMb(Structure t17)
        {
            var size = t17.Word(0x0C);
            if (size == null || size.Value == 0 || size.Value == 0xFFFF) return null;
            if (size.Value == 0x7FFF)
            {
                var ext = t17.DWord(0x1C);
                return ext == null ? (long?)null : (ext.Value & 0x7FFFFFFF);
            }
            long mb = size.Value & 0x7FFF;
            if ((size.Value & 0x8000) != 0) mb /= 1024; // KB birligida
            return mb;
        }
    }

    /// <summary>EDID (VESA E-EDID 1.3/1.4) qisqa tahlili: ishlab chiqaruvchi, mahsulot kodi, seriya, o'lcham.</summary>
    public static class Edid
    {
        public static DisplayInfo? Parse(byte[] e)
        {
            if (e == null || e.Length < 128) return null;
            byte[] hdr = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00 };
            for (int i = 0; i < 8; i++) if (e[i] != hdr[i]) return null;
            int m = (e[8] << 8) | e[9];
            var mfr = new string(new[] { (char)('A' - 1 + ((m >> 10) & 0x1F)), (char)('A' - 1 + ((m >> 5) & 0x1F)), (char)('A' - 1 + (m & 0x1F)) });
            int prod = e[10] | (e[11] << 8);
            uint serialNum = BitConverter.ToUInt32(e, 12);
            string? serial = serialNum != 0 && serialNum != 0x01010101 ? serialNum.ToString(CultureInfo.InvariantCulture) : null;
            string? name = null;
            for (int d = 54; d <= 108; d += 18)
            {
                if (e[d] == 0 && e[d + 1] == 0 && e[d + 2] == 0)
                {
                    string txt = Encoding.ASCII.GetString(e, d + 5, 13).Split('\n')[0].Trim();
                    if (e[d + 3] == 0xFF && txt.Length > 0) serial = txt;
                    else if (e[d + 3] == 0xFC && txt.Length > 0) name = txt;
                }
            }
            return new DisplayInfo
            {
                Manufacturer = mfr,
                Product = name,
                ProductCode = prod.ToString("X4", CultureInfo.InvariantCulture),
                Serial = serial,
                WidthCm = e[21] == 0 ? (int?)null : e[21],
                HeightCm = e[22] == 0 ? (int?)null : e[22],
            };
        }
    }
}
