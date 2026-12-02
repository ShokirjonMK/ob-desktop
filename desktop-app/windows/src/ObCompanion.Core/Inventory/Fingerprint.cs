using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Inventory
{
    /// <summary>
    /// Komponent proyeksiyalari, digestlar, fp_all/fp_hard (spec/INVENTORY.md §5-6; gen_vectors.mjs COMPONENTS/fingerprint)
    /// va drift tasnifi (§7, server algoritmi; ilovada test va diagnostika uchun).
    /// </summary>
    public static class Fingerprint
    {
        public const string Label = "ob.dk.fp.v1";
        public static readonly string[] DefaultHard = { "board", "cpu", "manufacturer", "model", "os", "serial", "sysdisk", "tpm_mfr" };
        public static readonly string[] DefaultSoft = { "bios", "disk", "gpu", "net", "os_build", "ram", "screen", "tpm_fw", "usb" };

        private static readonly Dictionary<string, Func<JsonObject, JsonValue?>> Components = new Dictionary<string, Func<JsonObject, JsonValue?>>(StringComparer.Ordinal)
        {
            ["manufacturer"] = w => Sec(w, "system") is JsonObject s ? Sc(Tx(s, "manufacturer")) : null,
            ["model"] = w => Sec(w, "system") is JsonObject s ? Sc(Tx(s, "product")) : null,
            ["board"] = w => Sec(w, "board") is JsonObject s ? Sc(Tx(s, "vendor"), Tx(s, "product"), Nn(s, "serial_h")) : null,
            ["serial"] = w => Sc(Sec(w, "firmware") is JsonObject f ? Nn(f, "smbios_uuid_h") : JsonValue.Null, Sec(w, "system") is JsonObject s ? Nn(s, "serial_h") : JsonValue.Null),
            ["cpu"] = w => List(w, "cpu") is List<JsonValue> l ? SortC(Map(l, c => Arr(Tx(c, "vendor"), Tx(c, "model"), Nn(c, "family"), Nn(c, "model_id"), Nn(c, "stepping"), Nn(c, "cores"), Nn(c, "threads"), Nn(c, "id_h")))) : null,
            ["os"] = w => Sec(w, "platform") is JsonObject p ? Sc(Nn(p, "os"), Nn(p, "arch")) : null,
            ["tpm_mfr"] = w => Sec(w, "tpm") is JsonObject t ? Sc(Tx(t, "manufacturer"), Nn(t, "kind")) : null,
            ["sysdisk"] = w =>
            {
                if (!(List(w, "storage") is List<JsonValue> l)) return null;
                var sys = l.FindAll(x => IsTrue(x.AsObject(), "system"));
                if (sys.Count != 1) return null;
                var d = sys[0].AsObject();
                return Arr(Tx(d, "model"), Nn(d, "serial_h"), Nn(d, "type"));
            },
            ["ram"] = w =>
            {
                if (!(Sec(w, "ram") is JsonObject r)) return null;
                var mods = r.Get("modules");
                JsonValue m = mods == null ? JsonValue.Null : SortC(Map(mods.AsArray(), x => Arr(Tx(x, "slot"), Tx(x, "manufacturer"), Tx(x, "part"), Nn(x, "size_mb"), Nn(x, "serial_h"))));
                return Arr(Nn(r, "total_mb"), m);
            },
            ["gpu"] = w => List(w, "gpu") is List<JsonValue> l ? SortC(Map(l, g => Arr(Nn(g, "vendor_id"), Nn(g, "device_id"), Nn(g, "subsys_id"), Nn(g, "serial_h")))) : null,
            ["disk"] = w => List(w, "storage") is List<JsonValue> l
                ? SortC(Map(l.FindAll(x => !IsTrue(x.AsObject(), "system") && !IsStr(x.AsObject(), "type", "usb")), d => Arr(Tx(d, "model"), Nn(d, "serial_h"), Nn(d, "type"), Nn(d, "size_gb"))))
                : null,
            ["screen"] = w => List(w, "displays") is List<JsonValue> l ? SortC(Map(l, d => Arr(Tx(d, "manufacturer"), Tx(d, "product_code"), Nn(d, "serial_h"), Nn(d, "internal")))) : null,
            ["usb"] = w => List(w, "peripherals") is List<JsonValue> l ? SortC(Map(l, p => Arr(Nn(p, "bus"), Nn(p, "vid"), Nn(p, "pid"), Nn(p, "serial_h")))) : null,
            ["net"] = w =>
            {
                if (!(Sec(w, "network") is JsonObject n) || !(n.Get("adapters") is JsonValue a)) return null;
                return SortC(Map(a.AsArray().FindAll(x => !IsTrue(x.AsObject(), "virtual")), x =>
                {
                    var perm = Nn(x, "perm_mac_h");
                    return Arr(Nn(x, "kind"), perm.IsNull ? Nn(x, "mac_h") : perm);
                }));
            },
            ["bios"] = w => Sec(w, "firmware") is JsonObject f ? Sc(Tx(f, "vendor"), Tx(f, "version"), Tx(f, "date")) : null,
            ["os_build"] = w => Sec(w, "platform") is JsonObject p ? Sc(Tx(p, "os_version"), Tx(p, "os_build")) : null,
            ["tpm_fw"] = w => Sec(w, "tpm") is JsonObject t ? Sc(Tx(t, "fw_version")) : null,
            ["lan"] = w =>
            {
                if (!(Sec(w, "network") is JsonObject n) || !(n.Get("lan") is JsonValue a)) return null;
                return SortC(Map(a.AsArray(), x =>
                {
                    var ip = x.Get("ip");
                    string? p = ip == null || ip.IsNull ? LanPrefix("null") : LanPrefix(ip.Kind == JsonKind.String ? ip.AsString() : ip.ToString());
                    return Arr(p == null ? JsonValue.Null : JsonValue.Str(p));
                }));
            },
            ["virt"] = w => Sec(w, "virt") is JsonObject v ? Sc(Nn(v, "hypervisor_bit"), Tx(v, "hypervisor_vendor"), Nn(v, "vm_vendor_class"), Nn(v, "container"), Nn(v, "wsl"), Nn(v, "emulation")) : null,
            ["remote"] = w => Sec(w, "virt") is JsonObject v ? Sc(Nn(v, "remote_session")) : null,
            ["machine_id"] = w => Sec(w, "ids") is JsonObject i ? Sc(Nn(i, "machine_guid_h"), Nn(i, "machine_id_h")) : null,
            ["secure_boot"] = w => Sec(w, "firmware") is JsonObject f ? Sc(Nn(f, "uefi"), Nn(f, "secure_boot")) : null,
        };

        public static readonly string[] Names = SortedNames();

        private static string[] SortedNames()
        {
            var n = new List<string>(Components.Keys);
            n.Sort(StringComparer.Ordinal);
            return n.ToArray();
        }

        public sealed class Result
        {
            public Dictionary<string, JsonValue?> Projections { get; } = new Dictionary<string, JsonValue?>(StringComparer.Ordinal);
            public Dictionary<string, string?> Components { get; } = new Dictionary<string, string?>(StringComparer.Ordinal);
            public string FpAll { get; set; } = "";
            public string FpHard { get; set; } = "";

            /// <summary>Simda yuboriladigan <c>fp</c> obyekti: {"v":1,"components":{...},"all":fp_all}.</summary>
            public JsonObject ToFpObject()
            {
                var c = new JsonObject();
                foreach (var n in Names) c.Set(n, Components[n] == null ? JsonValue.Null : JsonValue.Str(Components[n]!));
                return new JsonObject().Set("v", 1).Set("components", JsonValue.Obj(c)).Set("all", FpAll);
            }
        }

        public static Result Compute(JsonObject wire, IList<string>? hard = null)
        {
            var r = new Result();
            foreach (var n in Names)
            {
                var p = Components[n](wire);
                r.Projections[n] = p;
                r.Components[n] = p == null ? null : Digest(n, p);
            }
            r.FpAll = Aggregate("_all", Names, r.Components);
            r.FpHard = Aggregate("_hard", hard ?? DefaultHard, r.Components);
            return r;
        }

        private static string Digest(string name, JsonValue proj)
            => Codec.Sha256Hex(CanonicalJson.Message(Label, new JsonObject().Set("c", name).Set("v", proj)));

        private static string Aggregate(string tag, IList<string> names, Dictionary<string, string?> comps)
        {
            var sorted = new List<string>(names);
            sorted.Sort(StringComparer.Ordinal);
            var v = new List<JsonValue>();
            foreach (var n in sorted)
            {
                comps.TryGetValue(n, out var d);
                v.Add(JsonValue.Arr(JsonValue.Str(n), d == null ? JsonValue.Null : JsonValue.Str(d)));
            }
            return Codec.Sha256Hex(CanonicalJson.Message(Label, new JsonObject().Set("c", tag).Set("v", JsonValue.Arr(v))));
        }

        // ------------------------------------------------------------------ yordamchilar (gen_vectors.mjs: nn, tx, sc, sortc)
        private static JsonObject? Sec(JsonObject w, string k) { var v = w.Get(k); return v == null || v.IsNull ? null : v.AsObject(); }
        private static List<JsonValue>? List(JsonObject w, string k) { var v = w.Get(k); return v == null || v.IsNull ? null : v.AsArray(); }
        private static JsonValue Nn(JsonObject o, string k) => o.Get(k) ?? JsonValue.Null;
        private static JsonValue Tx(JsonObject o, string k)
        {
            var v = o.Get(k);
            if (v == null || v.IsNull) return JsonValue.Null;
            var t = Wire.NText(v.Kind == JsonKind.String ? v.AsString() : v.ToString());
            return t == null ? JsonValue.Null : JsonValue.Str(t);
        }
        private static bool IsTrue(JsonObject o, string k) { var v = o.Get(k); return v != null && v.Kind == JsonKind.Bool && v.AsBool(); }
        private static bool IsStr(JsonObject o, string k, string s) { var v = o.Get(k); return v != null && v.Kind == JsonKind.String && v.AsString() == s; }
        private static JsonValue Arr(params JsonValue[] a) => JsonValue.Arr(a);
        private static JsonValue? Sc(params JsonValue[] a)
        {
            foreach (var x in a) if (!x.IsNull) return JsonValue.Arr(a);
            return null;
        }
        private static List<JsonValue> Map(List<JsonValue> l, Func<JsonObject, JsonValue> f)
        {
            var r = new List<JsonValue>(l.Count);
            foreach (var x in l) r.Add(f(x.AsObject()));
            return r;
        }
        private static JsonValue SortC(List<JsonValue> items)
        {
            var keyed = new List<KeyValuePair<byte[], JsonValue>>();
            foreach (var x in items) keyed.Add(new KeyValuePair<byte[], JsonValue>(CanonicalJson.EncodeUtf8(x), x));
            keyed.Sort((a, b) => CompareBytes(a.Key, b.Key)); // List.Sort barqaror emas, lekin teng kalitlar = teng qiymatlar
            var r = new List<JsonValue>(keyed.Count);
            foreach (var k in keyed) r.Add(k.Value);
            return JsonValue.Arr(r);
        }
        private static int CompareBytes(byte[] a, byte[] b)
        {
            int n = Math.Min(a.Length, b.Length);
            for (int i = 0; i < n; i++) if (a[i] != b[i]) return a[i].CompareTo(b[i]);
            return a.Length.CompareTo(b.Length);
        }

        private static readonly Regex V4 = new Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$", RegexOptions.CultureInvariant);

        /// <summary>IPv4 -&gt; a.b.c.0/24; IPv6 -&gt; birinchi 4 guruh + ::/64; noto'g'ri -&gt; null.</summary>
        public static string? LanPrefix(string ip)
        {
            var m = V4.Match(ip);
            if (m.Success)
                return int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) + "." + int.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture) + "." + int.Parse(m.Groups[3].Value, System.Globalization.CultureInfo.InvariantCulture) + ".0/24";
            foreach (char c in ip) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':')) return null;
            int dbl = 0;
            for (int i = 0; (i = ip.IndexOf("::", i, StringComparison.Ordinal)) >= 0; i += 2) dbl++;
            if (dbl > 1) return null;
            string[] groups;
            if (dbl == 1)
            {
                int at = ip.IndexOf("::", StringComparison.Ordinal);
                string l = ip.Substring(0, at), rr = ip.Substring(at + 2);
                var L = l.Length == 0 ? new string[0] : l.Split(':');
                var R = rr.Length == 0 ? new string[0] : rr.Split(':');
                int fill = 8 - L.Length - R.Length;
                if (fill < 0) return null;
                var g = new List<string>(L);
                for (int i = 0; i < fill; i++) g.Add("0");
                g.AddRange(R);
                groups = g.ToArray();
            }
            else groups = ip.Split(':');
            if (groups.Length != 8) return null;
            foreach (var g in groups) if (g.Length < 1 || g.Length > 4) return null;
            var parts = new string[4];
            for (int i = 0; i < 4; i++) parts[i] = Convert.ToInt32(groups[i], 16).ToString("x", System.Globalization.CultureInfo.InvariantCulture);
            return string.Join(":", parts) + "::/64";
        }

        /// <summary>Drift tasnifi (§7.1). Siyosat: hard/soft ro'yxatlari, hard_missing, hard_action, soft_burst, prior_soft_24h.</summary>
        public static (List<string> hard, List<string> soft, List<string> signal, string verdict, string? reason) ClassifyDrift(
            IDictionary<string, string?> oldC, IDictionary<string, string?> newC, IList<string>? hard = null, IList<string>? soft = null,
            string hardMissing = "hard", string hardAction = "quarantine", long softBurst = 3, long priorSoft24h = 0)
        {
            hard ??= DefaultHard;
            soft ??= DefaultSoft;
            var names = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var k in oldC.Keys) names.Add(k);
            foreach (var k in newC.Keys) names.Add(k);
            List<string> H = new List<string>(), S = new List<string>(), G = new List<string>();
            foreach (var n in names)
            {
                oldC.TryGetValue(n, out var o);
                newC.TryGetValue(n, out var w);
                if (o == w) continue;
                if (hard.Contains(n))
                {
                    if (o != null && w != null) H.Add(n);
                    else if (o != null) (hardMissing == "soft" ? S : H).Add(n);
                    else S.Add(n);
                }
                else if (soft.Contains(n)) S.Add(n);
                else G.Add(n);
            }
            if (H.Count > 0) return (H, S, G, hardAction == "quarantine" ? "quarantine" : "flag", "hard_drift");
            if (S.Count > 0)
            {
                if (softBurst > 0 && priorSoft24h + S.Count > softBurst) return (H, S, G, "quarantine", "soft_burst");
                return (H, S, G, "flag", "soft_drift");
            }
            if (G.Count > 0) return (H, S, G, "note", "signal");
            return (H, S, G, "none", null);
        }

        internal static bool IsV6(string s) => IPAddress.TryParse(s, out var a) && a.AddressFamily == AddressFamily.InterNetworkV6;
    }
}
