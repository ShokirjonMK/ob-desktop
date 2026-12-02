using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Inventory
{
    /// <summary>
    /// Inventar normalizatsiyasi va dk-inv-1 sim shakli (spec/INVENTORY.md §3-4; bajariladigan ta'rif gen_vectors.mjs
    /// <c>nDisp/nText/nSerial/nUuid/nMac/nHexId</c>, <c>INV_SPEC</c>, <c>toWire</c>). Vektorlar: normalization.json, fingerprint.json.
    /// </summary>
    public static class Wire
    {
        // ------------------------------------------------------------------ normalizatsiya (§4)
        private static readonly int[][] SpaceRanges =
        {
            new[] { 0x0000, 0x0020 }, new[] { 0x007f, 0x00a0 }, new[] { 0x1680, 0x1680 }, new[] { 0x2000, 0x200a }, new[] { 0x2028, 0x2029 },
            new[] { 0x202f, 0x202f }, new[] { 0x205f, 0x205f }, new[] { 0x3000, 0x3000 }, new[] { 0xfeff, 0xfeff },
        };

        public static readonly string[] Invalid =
        {
            "0", "N/A", "NA", "NONE", "NULL", "NIL", "UNKNOWN", "INVALID", "EMPTY", "DEFAULT", "DEFAULT STRING", "NOT APPLICABLE", "NOT AVAILABLE",
            "NOT SPECIFIED", "NOT SETTABLE", "NOT DEFINED", "UNDEFINED", "TBD", "TO BE FILLED", "TO BE FILLED BY O.E.M.", "TO BE FILLED BY OEM",
            "FILL BY OEM", "OEM", "O.E.M.", "OEM DEFAULT", "SYSTEM SERIAL NUMBER", "SYSTEM PRODUCT NAME", "SYSTEM MANUFACTURER", "SYSTEM VERSION",
            "SYSTEM NAME", "BASE BOARD SERIAL NUMBER", "BASEBOARD SERIAL NUMBER", "BASE BOARD PRODUCT NAME", "BASE BOARD MANUFACTURER",
            "CHASSIS SERIAL NUMBER", "CHASSIS MANUFACTURE", "CHASSIS MANUFACTURER", "SERIAL", "SERIAL NUMBER", "SERIALNUMBER", "SN", "S/N",
            "ASSET TAG", "NO ASSET TAG", "ASSET-1234567890", "PLEASE CHANGE ME", "CHANGE ME", "ALL SERIES", "TYPE1PRODUCTCONFIGID",
            "0123456789", "123456789", "1234567890", "12345678", "1234567", "ABCDEFGHIJ", "XXXXXXXXXXXX", "INTEL CORPORATION SERIAL NUMBER",
        };

        public static readonly string[] BogusUuids = { "03000200-0400-0500-0006-000700080009", "00020003-0004-0005-0006-000700080009", "12345678-1234-5678-90AB-CDDEEFAABBCC" };

        private static readonly HashSet<string> InvalidSet = new HashSet<string>(Invalid, StringComparer.Ordinal);

        private static bool IsSpace(int cp)
        {
            foreach (var r in SpaceRanges) if (cp >= r[0] && cp <= r[1]) return true;
            return false;
        }

        public static string? NDisp(string? raw)
        {
            if (raw == null) return null;
            var sb = new StringBuilder(raw.Length);
            bool pending = false;
            for (int i = 0; i < raw.Length; i++)
            {
                int cp = raw[i];
                bool pair = char.IsHighSurrogate(raw[i]) && i + 1 < raw.Length && char.IsLowSurrogate(raw[i + 1]);
                if (!pair && IsSpace(cp)) { pending = true; continue; }
                if (pending && sb.Length > 0) sb.Append(' ');
                pending = false;
                sb.Append(raw[i]);
                if (pair) sb.Append(raw[++i]);
            }
            return sb.ToString();
        }

        private static string UpperAscii(string s)
        {
            var c = s.ToCharArray();
            for (int i = 0; i < c.Length; i++) if (c[i] >= 'a' && c[i] <= 'z') c[i] = (char)(c[i] - 32);
            return new string(c);
        }

        /// <summary>Simdagi R-matn: N_text null bo'lsa null, aks holda N_disp (§4.2).</summary>
        public static string? Display(string? raw) => NText(raw) == null ? null : NDisp(raw);

        public static string? NText(string? raw)
        {
            var d = NDisp(raw);
            if (string.IsNullOrEmpty(d)) return null;
            var u = UpperAscii(d!);
            return InvalidSet.Contains(u) ? null : u;
        }

        public static string? NSerial(string? raw)
        {
            var u = NText(raw);
            if (u == null) return null;
            var core = new StringBuilder();
            foreach (char ch in u) if (" -._:/".IndexOf(ch) < 0) core.Append(ch);
            var cps = CodePoints(core.ToString());
            if (cps.Count < 3) return null;
            bool same = true;
            foreach (var cp in cps) if (cp != cps[0]) { same = false; break; }
            return same ? null : u;
        }

        public static string? NUuid(string? raw)
        {
            var u = NText(raw);
            if (u == null) return null;
            string h = u;
            if (h.StartsWith("{", StringComparison.Ordinal)) h = h.Substring(1);
            if (h.EndsWith("}", StringComparison.Ordinal)) h = h.Substring(0, h.Length - 1);
            h = h.Replace("-", "");
            if (!IsHexUpper(h, 32) || AllChar(h, '0') || AllChar(h, 'F')) return null;
            string f = h.Substring(0, 8) + "-" + h.Substring(8, 4) + "-" + h.Substring(12, 4) + "-" + h.Substring(16, 4) + "-" + h.Substring(20);
            return Array.IndexOf(BogusUuids, f) >= 0 ? null : f;
        }

        public static string? NMac(string? raw)
        {
            var u = NText(raw);
            if (u == null) return null;
            var sb = new StringBuilder();
            foreach (char ch in u) if ("-:. ".IndexOf(ch) < 0) sb.Append(ch);
            var h = sb.ToString();
            if (!IsHexUpper(h, 12) || AllChar(h, '0') || AllChar(h, 'F')) return null;
            return h;
        }

        public static string? NHexId(string? raw)
        {
            var u = NText(raw);
            if (u == null) return null;
            return IsHexUpper(u, 32) && !AllChar(u, '0') ? u : null;
        }

        private static List<int> CodePoints(string s)
        {
            var r = new List<int>();
            for (int i = 0; i < s.Length; i++)
            {
                if (char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { r.Add(char.ConvertToUtf32(s[i], s[i + 1])); i++; }
                else r.Add(s[i]);
            }
            return r;
        }

        private static bool IsHexUpper(string s, int len)
        {
            if (s.Length != len) return false;
            foreach (char c in s) if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) return false;
            return true;
        }

        private static bool AllChar(string s, char c)
        {
            foreach (char x in s) if (x != c) return false;
            return s.Length > 0;
        }

        /// <summary>H(path, type, raw) = hex(SHA-256(UTF8("ob-dk-h1|" + path + "|" + N_type(raw)))); N = null =&gt; null.</summary>
        public static string? FieldHash(string path, string type, string? raw)
        {
            string? n;
            switch (type)
            {
                case "serial": n = NSerial(raw); break;
                case "uuid": n = NUuid(raw); break;
                case "mac": n = NMac(raw); break;
                case "hexid": n = NHexId(raw); break;
                default: throw new ArgumentException("noma'lum tur", nameof(type));
            }
            return n == null ? null : Codec.Sha256Hex(Codec.Utf8("ob-dk-h1|" + path + "|" + n));
        }

        // ------------------------------------------------------------------ sim shakli (INV_SPEC)
        private enum K { Text, Enum, Bool, Int, Hex, Str, ListInt, Hash, Obj, List }

        private sealed class F
        {
            public K Kind;
            public string? HType, HPath;
            public (string name, F spec)[]? Fields;
            public static F Of(K k) => new F { Kind = k };
            public static F H(string t, string p) => new F { Kind = K.Hash, HType = t, HPath = p };
            public static F O(params (string, F)[] f) => new F { Kind = K.Obj, Fields = f };
            public static F L(params (string, F)[] f) => new F { Kind = K.List, Fields = f };
        }

        private static readonly F T = F.Of(K.Text), E = F.Of(K.Enum), B = F.Of(K.Bool), I = F.Of(K.Int), X = F.Of(K.Hex), S = F.Of(K.Str), LI = F.Of(K.ListInt);

        private static readonly (string, F)[] Spec =
        {
            ("platform", F.O(("os", E), ("os_name", T), ("os_version", T), ("os_build", T), ("arch", E), ("kernel", T), ("distro_id", T), ("distro_version", T))),
            ("tpm", F.O(("present", B), ("spec", T), ("manufacturer", T), ("vendor_string", T), ("fw_version", T), ("kind", E))),
            ("firmware", F.O(("vendor", T), ("version", T), ("date", T), ("uefi", B), ("secure_boot", B), ("smbios_uuid", F.H("uuid", "firmware.smbios_uuid")))),
            ("system", F.O(("manufacturer", T), ("product", T), ("family", T), ("serial", F.H("serial", "system.serial")), ("chassis", E))),
            ("board", F.O(("vendor", T), ("product", T), ("version", T), ("serial", F.H("serial", "board.serial")))),
            ("cpu", F.L(("vendor", T), ("model", T), ("family", I), ("model_id", I), ("stepping", I), ("cores", I), ("threads", I), ("id", F.H("serial", "cpu.id")))),
            ("gpu", F.L(("vendor_id", X), ("device_id", X), ("subsys_id", X), ("name", T), ("vram_mb", I), ("serial", F.H("serial", "gpu.serial")))),
            ("ram", F.O(("total_mb", I), ("modules", F.L(("slot", T), ("manufacturer", T), ("part", T), ("size_mb", I), ("speed_mts", I), ("serial", F.H("serial", "ram.modules.serial")))))),
            ("storage", F.L(("system", B), ("type", E), ("bus", T), ("model", T), ("size_gb", I), ("serial", F.H("serial", "storage.serial")), ("wwn", F.H("serial", "storage.wwn")))),
            ("network", F.O(
                ("adapters", F.L(("kind", E), ("virtual", B), ("up", B), ("mac", F.H("mac", "network.adapters.mac")), ("perm_mac", F.H("mac", "network.adapters.perm_mac")))),
                ("lan", F.L(("ip", S), ("prefix", I))))),
            ("displays", F.L(("manufacturer", T), ("product_code", T), ("size_cm", LI), ("resolution", S), ("internal", B), ("serial", F.H("serial", "displays.serial")))),
            ("peripherals", F.L(("bus", E), ("class", X), ("vid", X), ("pid", X), ("serial", F.H("serial", "peripherals.serial")))),
            ("virt", F.O(("hypervisor_bit", B), ("hv_root_partition", B), ("hypervisor_vendor", T), ("vm_vendor_class", E), ("container", B), ("wsl", B), ("remote_session", B), ("emulation", E))),
            ("ids", F.O(("machine_guid", F.H("uuid", "ids.machine_guid")), ("machine_id", F.H("hexid", "ids.machine_id")))),
        };

        /// <summary>
        /// Xom inventar (gen_vectors RAW formati) -&gt; dk-inv-1 sim obyekti. Noma'lum maydon: istisno (allowlist).
        /// Bo'lim kaliti yo'q = bo'lim yuborilmaydi (absent).
        /// </summary>
        public static JsonObject ToWire(JsonObject raw)
        {
            var w = new JsonObject().Set("schema", "dk-inv-1").Set("collected_at", raw.Get("collected_at") ?? throw new FormatException("collected_at"));
            foreach (var k in raw.Items)
            {
                if (k.Key == "collected_at") continue;
                bool known = false;
                foreach (var s in Spec) if (s.Item1 == k.Key) { known = true; break; }
                if (!known) throw new FormatException("noma'lum inventar bo'limi " + k.Key);
            }
            foreach (var (sec, spec) in Spec)
            {
                var v = raw.Get(sec);
                if (v != null) w.Set(sec, Value(spec, v));
            }
            return w;
        }

        private static JsonValue Value(F spec, JsonValue v)
        {
            switch (spec.Kind)
            {
                case K.Hash: return Str(FieldHash(spec.HPath!, spec.HType!, v.IsNull ? null : v.AsString()));
                case K.Text:
                    if (v.IsNull) return JsonValue.Null;
                    return NText(v.AsString()) == null ? JsonValue.Null : JsonValue.Str(NDisp(v.AsString())!);
                case K.Hex: return v.IsNull ? JsonValue.Null : JsonValue.Str(v.AsString().ToLowerInvariant());
                case K.Obj: return JsonValue.Obj(Obj(spec.Fields!, v.AsObject()));
                case K.List:
                    var list = new List<JsonValue>();
                    foreach (var x in v.AsArray()) list.Add(JsonValue.Obj(Obj(spec.Fields!, x.AsObject())));
                    return JsonValue.Arr(list);
                default: return v;
            }
        }

        private static JsonObject Obj((string name, F spec)[] fields, JsonObject raw)
        {
            var o = new JsonObject();
            foreach (var (name, spec) in fields)
            {
                var v = raw.Get(name);
                if (v == null) continue;
                o.Set(spec.Kind == K.Hash ? name + "_h" : name, Value(spec, v));
            }
            foreach (var kv in raw.Items)
            {
                bool known = false;
                foreach (var f in fields) if (f.name == kv.Key) { known = true; break; }
                if (!known) throw new FormatException("noma'lum inventar maydoni " + kv.Key);
            }
            return o;
        }

        private static JsonValue Str(string? s) => s == null ? JsonValue.Null : JsonValue.Str(s);

        internal static string Inv(long n) => n.ToString(CultureInfo.InvariantCulture);
    }
}
