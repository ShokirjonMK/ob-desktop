using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Protocol
{
    /// <summary>Build'ga tikilgan ROOT kaliti (CRYPTO-v2 §3.1): kid + Ed25519 ochiq kaliti.</summary>
    public sealed class RootKey
    {
        public string Kid { get; }
        public byte[] Pub { get; }
        public RootKey(string kid, byte[] pub) { Kid = kid; Pub = pub; }
    }

    /// <summary>
    /// v2 kalit ierarxiyasi tekshiruvi (CRYPTO-v2 §3.4, birinchi xato bilan to'xtaydi; vektor v2-kcert.json cases/krl_cases):
    /// sxema -&gt; kanal (E-KC-2) -&gt; ROOT imzosi (E-KC-1) -&gt; rol (E-KC-5) -&gt; umr va muddat (E-KC-3) -&gt; KRL (E-KC-4). KRL: E-KC-2/1/6.
    /// v1 ilovada faqat avtomatik yangilanish (dk-release-2 / dk-rollout-2) uchun ishlatiladi.
    /// </summary>
    public static class KeyCerts
    {
        public static readonly Regex KidV2 = new Regex("^(ShokirjonMK|MKdev)-(root|srv|rel|upd)-[0-9]{4}([0-9]{4})?[a-z]?$", RegexOptions.CultureInvariant);
        public const long Day = 86_400_000L;

        /// <summary>Kanal: "prod" (ShokirjonMK) yoki "dev" (MKdev).</summary>
        public static string Label(string channel, string name) => (channel == "prod" ? "ShokirjonMK" : "MKdev") + "/ob-desktop/v2/" + name;

        public static string? EnvOfKid(string kid) => kid.StartsWith("ShokirjonMK-", StringComparison.Ordinal) ? "prod" : kid.StartsWith("MKdev-", StringComparison.Ordinal) ? "dev" : null;

        public static string? RoleOfKid(string kid) { var m = KidV2.Match(kid); return m.Success ? m.Groups[2].Value : null; }

        public static long MaxLife(string role) => role == "rel" ? 400 * Day : 30 * Day;

        /// <summary>kch = hex(SHA-256(OB-CJ1(kcert, sig bilan))).</summary>
        public static string Kch(JsonObject kc) => Codec.Sha256Hex(CanonicalJson.EncodeUtf8(JsonValue.Obj(kc)));

        public static string Check(JsonObject kc, string channel, IReadOnlyList<RootKey> roots, long now, IReadOnlyCollection<string> roles, ICollection<string> revoked)
        {
            try
            {
                string kid = kc.Str("kid"), iss = kc.Str("iss"), role = kc.Str("role");
                if (kc.StrOrNull("typ") != "dk-kcert-2" || kc.StrOrNull("alg") != "ed25519" || !KidV2.IsMatch(kid) || !KidV2.IsMatch(iss)) return "bad_schema";
                if (EnvOfKid(kid) != channel || kc.Str("env") != channel || EnvOfKid(iss) != channel) return "E-KC-2";
                RootKey? root = null;
                foreach (var r in roots) if (r.Kid == iss) root = r;
                var sig = Codec.FromB64Url(kc.Str("sig"));
                if (root == null || sig.Length != 64 || !Ed25519.Verify(root.Pub, CanonicalJson.Message(Label(channel, "kcert"), kc), sig)) return "E-KC-1";
                bool roleOk = false;
                foreach (var x in roles) if (x == role) roleOk = true;
                if (RoleOfKid(kid) != role || !roleOk) return "E-KC-5";
                long nb = kc.Long("nb"), na = kc.Long("na");
                if (na <= nb || na - nb > MaxLife(role)) return "E-KC-3";
                if (now < nb || now >= na) return "E-KC-3";
                if (revoked.Contains(kid)) return "E-KC-4";
                if (Codec.FromB64Url(kc.Str("pub")).Length != 32) return "bad_schema";
                return "ok";
            }
            catch (JsonException) { return "bad_schema"; }
            catch (FormatException) { return "bad_schema"; }
            catch (CanonicalJson.CanonicalException) { return "bad_schema"; }
        }

        public static string CheckKrl(JsonObject krl, string channel, IReadOnlyList<RootKey> roots, long heldSeq)
        {
            try
            {
                string iss = krl.Str("iss");
                if (krl.StrOrNull("typ") != "dk-krl-2" || !KidV2.IsMatch(iss)) return "bad_schema";
                if (EnvOfKid(iss) != channel) return "E-KC-2";
                RootKey? root = null;
                foreach (var r in roots) if (r.Kid == iss) root = r;
                var sig = Codec.FromB64Url(krl.Str("sig"));
                if (root == null || sig.Length != 64 || !Ed25519.Verify(root.Pub, CanonicalJson.Message(Label(channel, "krl"), krl), sig)) return "E-KC-1";
                if (krl.Long("seq") < heldSeq) return "E-KC-6";
                return "ok";
            }
            catch (JsonException) { return "bad_schema"; }
            catch (FormatException) { return "bad_schema"; }
            catch (CanonicalJson.CanonicalException) { return "bad_schema"; }
        }

        /// <summary>ONLINE/RELEASE kalit bilan imzolangan hujjat: kcert, keyin kid + kch + imzo (hujjat yorlig'i bilan).</summary>
        public static string CheckDoc(JsonObject doc, string labelName, JsonObject? kc, string channel, IReadOnlyList<RootKey> roots, long now, IReadOnlyCollection<string> roles, ICollection<string> revoked)
        {
            if (kc == null) return "kcert_missing";
            var r = Check(kc, channel, roots, now, roles, revoked);
            if (r != "ok") return r;
            try
            {
                if (doc.StrOrNull("kid") != kc.Str("kid") || doc.StrOrNull("kch") != Kch(kc)) return "kid_mismatch";
                var sig = Codec.FromB64Url(doc.Str("sig"));
                return sig.Length == 64 && Ed25519.Verify(Codec.FromB64Url(kc.Str("pub")), CanonicalJson.Message(Label(channel, labelName), doc), sig) ? "ok" : "bad_signature";
            }
            catch (JsonException) { return "bad_schema"; }
            catch (FormatException) { return "bad_schema"; }
            catch (CanonicalJson.CanonicalException) { return "bad_schema"; }
        }
    }

    /// <summary>Yangilanish qarori kirishlari (v2-release.json -&gt; update.input).</summary>
    public sealed class UpdateInput
    {
        public long Now { get; set; }
        public string Platform { get; set; } = "windows";
        public string Arch { get; set; } = "x64";
        public string DeviceId { get; set; } = "";
        public string Installed { get; set; } = "0.0.0";
        public JsonObject Manifest { get; set; } = new JsonObject();
        public JsonObject Rollout { get; set; } = new JsonObject();
        public JsonObject? RelKcert { get; set; }
        public JsonObject? RolloutKcert { get; set; }
        public string Channel { get; set; } = "prod";
        /// <summary>Build kanali (stable|pilot); null = tekshirilmaydi. Stable ilova pilot buildni o'rnatmaydi.</summary>
        public string? AppChannel { get; set; }
        public IReadOnlyList<RootKey> Roots { get; set; } = Array.Empty<RootKey>();
        public ICollection<string> Revoked { get; set; } = new List<string>();
        /// <summary>null = fayl hali yuklanmagan (yuklashdan oldingi qaror: "download").</summary>
        public string? FileSha256 { get; set; }
        public long FileSize { get; set; }
        public bool OsSigValid { get; set; }
        public string? OsSigner { get; set; }
        public ICollection<string> BuildPins { get; set; } = new List<string>();
        /// <summary>Decide natijasining sababi (jurnal uchun, maxfiy qiymatsiz): masalan rollout:doc:bad_chain, rollout:device, release:time.</summary>
        public string Detail { get; set; } = "";
    }

    /// <summary>
    /// Ilova qarori (CRYPTO-v2 §12.2 qadam 4, PROTOCOL §4.5; tartib normativ, vektor v2-release.json -&gt; update):
    /// manifest zanjiri + oyna + platforma (E-UP-1) -&gt; rollout (wait) -&gt; halted (wait) -&gt; pasaytirish (E-UP-5) -&gt; SHA-256 + hajm (E-UP-2)
    /// -&gt; OS imzosi (E-UP-3) -&gt; imzolovchi manifestda VA build pinlarida (E-UP-4) -&gt; install.
    /// </summary>
    public static class UpdatePolicy
    {
        private static readonly string[] RelRole = { "rel" }, RolloutRoles = { "upd", "srv" };

        public static (string action, string? code) Decide(UpdateInput c)
        {
            var m = c.Manifest;
            var r = c.Rollout;
            try
            {
                string rc = KeyCerts.CheckDoc(m, "release", c.RelKcert, c.Channel, c.Roots, c.Now, RelRole, c.Revoked);
                if (rc != "ok") { c.Detail = "release:doc:" + rc; return ("reject", "E-UP-1"); }
                if (m.StrOrNull("typ") != "dk-release-2") { c.Detail = "release:typ"; return ("reject", "E-UP-1"); }
                if (c.Now < m.Long("nb") || c.Now > m.Long("na")) { c.Detail = "release:time"; return ("reject", "E-UP-1"); }
                if (m.Str("platform") != c.Platform || m.Str("arch") != c.Arch) { c.Detail = "release:platform"; return ("reject", "E-UP-1"); }
                if (c.AppChannel != null && c.AppChannel != "pilot" && m.StrOrNull("channel") == "pilot") { c.Detail = "release:channel"; return ("reject", "E-UP-1"); }
                string kc = KeyCerts.CheckDoc(r, "rollout", c.RolloutKcert, c.Channel, c.Roots, c.Now, RolloutRoles, c.Revoked);
                if (kc != "ok") { c.Detail = "rollout:doc:" + kc; return ("wait", "rollout_invalid"); }
                if (r.StrOrNull("typ") != "dk-rollout-2") { c.Detail = "rollout:typ"; return ("wait", "rollout_invalid"); }
                if (r.Str("device_id") != c.DeviceId) { c.Detail = "rollout:device"; return ("wait", "rollout_invalid"); }
                if (c.Now < r.Long("iat") || c.Now >= r.Long("exp")) { c.Detail = "rollout:time"; return ("wait", "rollout_invalid"); }
                if (r.Str("version") != m.Str("version")) { c.Detail = "rollout:version"; return ("wait", "rollout_invalid"); }
                if (r.Get("halted")?.AsBool() == true) return ("wait", "halted");
                bool downgradeOk = m.Get("allow_downgrade")?.AsBool() == true;
                if (AppVersion.Parse(m.Str("version")) <= AppVersion.Parse(c.Installed) && !downgradeOk) return ("reject", "E-UP-5");
                if (c.FileSha256 == null) return ("download", null);
                if (c.FileSha256 != m.Str("sha256") || c.FileSize != m.Long("size")) return ("reject", "E-UP-2");
                if (!c.OsSigValid) return ("reject", "E-UP-3");
                bool inManifest = false;
                foreach (var s in m.ArrOrNull("signers") ?? new List<JsonValue>()) if (s.Kind == JsonKind.String && s.AsString() == c.OsSigner) inManifest = true;
                if (c.OsSigner == null || !inManifest || !c.BuildPins.Contains(c.OsSigner)) return ("reject", "E-UP-4");
                return ("install", null);
            }
            catch (JsonException) { return ("reject", "E-UP-1"); }
            catch (FormatException) { return ("reject", "E-UP-1"); }
        }

        /// <summary>Server faylining xavfsiz mahalliy nomi: [A-Za-z0-9._-], .msi bilan tugaydi, nuqta bilan boshlanmaydi.</summary>
        public static bool SafeFileName(string? name, string ext)
        {
            if (name == null || name.Length < ext.Length + 1 || name.Length > 120 || name[0] == '.' || !name.EndsWith(ext, StringComparison.OrdinalIgnoreCase)) return false;
            foreach (char ch in name) if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-')) return false;
            return name.IndexOf("..", StringComparison.Ordinal) < 0;
        }
    }
}
