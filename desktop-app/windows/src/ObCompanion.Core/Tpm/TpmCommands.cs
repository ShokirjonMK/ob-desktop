using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace ObCompanion.Core.Tpm
{
    /// <summary>Faqat O'QISH uchun TPM 2.0 buyrug'i: TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES). Marshal/unmarshal testlanadi.</summary>
    public static class TpmCommands
    {
        public const uint CcGetCapability = 0x0000017A;
        public const uint CapTpmProperties = 0x00000006;
        public const uint PtManufacturer = 0x00000105;
        public const uint PtVendorString1 = 0x00000106;
        public const uint PtFirmwareVersion1 = 0x0000010B;
        public const uint PtFirmwareVersion2 = 0x0000010C;

        public static byte[] GetCapability(uint capability, uint property, uint count)
        {
            var c = new byte[22];
            Put16(c, 0, 0x8001);            // TPM_ST_NO_SESSIONS
            Put32(c, 2, (uint)c.Length);
            Put32(c, 6, CcGetCapability);
            Put32(c, 10, capability);
            Put32(c, 14, property);
            Put32(c, 18, count);
            return c;
        }

        /// <summary>GetCapability javobidan TPM xususiyatlari (property -> value). rc != 0 bo'lsa istisno.</summary>
        public static Dictionary<uint, uint> ParseTpmProperties(byte[] r, int length)
        {
            if (r == null || length < 10 || length > r.Length) throw new FormatException("TPM javobi qisqa");
            uint rc = Get32(r, 6);
            if (rc != 0) throw new InvalidOperationException("TPM rc=0x" + rc.ToString("X", CultureInfo.InvariantCulture));
            if (length < 19) throw new FormatException("TPM javobi qisqa");
            uint cap = Get32(r, 11);
            if (cap != CapTpmProperties) throw new FormatException("kutilmagan capability");
            uint count = Get32(r, 15);
            var d = new Dictionary<uint, uint>();
            int p = 19;
            for (uint i = 0; i < count; i++)
            {
                if (p + 8 > length) throw new FormatException("TPM xususiyatlari qisqa");
                d[Get32(r, p)] = Get32(r, p + 4);
                p += 8;
            }
            return d;
        }

        /// <summary>TPM_PT_MANUFACTURER (4 ASCII belgi, masalan "IFX\0") -> "IFX".</summary>
        public static string ManufacturerText(uint v)
        {
            var b = new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
            var sb = new StringBuilder();
            foreach (var x in b) if (x >= 0x20 && x < 0x7F) sb.Append((char)x);
            return sb.ToString().Trim();
        }

        public static string FirmwareText(uint v1, uint v2)
            => string.Format(CultureInfo.InvariantCulture, "{0}.{1}.{2}.{3}", v1 >> 16, v1 & 0xFFFF, v2 >> 16, v2 & 0xFFFF);

        /// <summary>Ishlab chiqaruvchi bo'yicha TPM turi taxmini (server qaroriga asos emas).</summary>
        public static string KindOf(string? manufacturer, bool hypervisor)
        {
            switch ((manufacturer ?? "").ToUpperInvariant())
            {
                case "INTC": case "AMD": case "QCOM": case "ADI": return "firmware";
                case "IFX": case "STM": case "NTC": case "NTZ": case "ATML": case "NSM": case "SMSC": case "BRCM": case "ROCC": case "SNS": return "discrete";
                case "MSFT": return hypervisor ? "virtual" : "firmware";
                case "IBM": case "GOOG": return "virtual";
                default: return "unknown";
            }
        }

        private static void Put16(byte[] b, int o, ushort v) { b[o] = (byte)(v >> 8); b[o + 1] = (byte)v; }
        private static void Put32(byte[] b, int o, uint v) { b[o] = (byte)(v >> 24); b[o + 1] = (byte)(v >> 16); b[o + 2] = (byte)(v >> 8); b[o + 3] = (byte)v; }
        private static uint Get32(byte[] b, int o) => (uint)((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]);
    }
}
