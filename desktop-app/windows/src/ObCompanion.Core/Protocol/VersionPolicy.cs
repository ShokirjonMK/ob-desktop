using System;
using System.Collections.Generic;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Protocol
{
    /// <summary>
    /// Versiya siyosati (PROTOCOL.md §4.2, panel "Versions"; vektor misc.json version_policy; gen_vectors.mjs versionPolicy).
    /// Eng aniq qator yutadi (os+arch+channel+distro, keyin distro "*"); qator yo'q = unsupported (eng qattiq).
    /// force_update = latest minimal bo'ladi. Tartib: unsupported, bad_version, blocked, outdated, update_available, ok.
    /// Ilova serverdan kelgan imzolangan manifestni shu funksiya bilan baholaydi: qoida ilovada qattiq kodlanmagan.
    /// </summary>
    public static class VersionPolicy
    {
        public sealed class Verdict
        {
            public string Result { get; set; } = "unsupported";
            public string? Error { get; set; }
            public string? Policy { get; set; }
            public string? MinVersion { get; set; }
            /// <summary>Panelda shu qator uchun e'lon qilingan eng so'nggi versiya (tray ko'rsatadi; ovoz qoidasiga ta'sir qilmaydi).</summary>
            public string? Latest { get; set; }
            /// <summary>Ovoz funksiyasi o'chadimi (yangilash majburiy yoki qo'llab-quvvatlanmaydi).</summary>
            public bool Blocking => Result != "ok" && Result != "update_available";
        }

        public static Verdict Evaluate(IList<JsonObject> policies, string os, string arch, string channel, string? distro, string version)
        {
            JsonObject? Pick(string d)
            {
                foreach (var p in policies)
                    if (p.StrOrNull("os") == os && p.StrOrNull("arch") == arch && p.StrOrNull("channel") == channel && p.StrOrNull("distro") == d) return p;
                return null;
            }
            var pol = (os == "linux" && !string.IsNullOrEmpty(distro) ? Pick(distro!) : null) ?? Pick("*");
            if (pol == null) return new Verdict { Result = "unsupported", Error = "os_unsupported" };
            string min = pol.Str("min_version"), latest = pol.StrOrNull("latest") ?? min;
            string eff = pol.BoolOr("force_update", false) && AppVersion.Parse(latest) > AppVersion.Parse(min) ? latest : min;
            string key = pol.Str("os") + "/" + pol.Str("arch") + "/" + pol.Str("channel") + "/" + pol.Str("distro");
            var v = new Verdict { Policy = key, MinVersion = eff, Latest = latest };
            if (!AppVersion.TryParse(version, out var me) || version != me.ToString()) { v.Result = "bad_version"; v.Error = "bad_request"; return v; }
            if (pol.StrList("blocked_versions").Contains(version)) { v.Result = "blocked"; v.Error = "app_version_blocked"; return v; }
            if (me < AppVersion.Parse(eff)) { v.Result = "outdated"; v.Error = "app_outdated"; return v; }
            var rec = pol.StrOrNull("recommended_version");
            if (rec != null && me < AppVersion.Parse(rec)) { v.Result = "update_available"; return v; }
            v.Result = "ok";
            return v;
        }

        /// <summary>
        /// Imzolangan release_doc (bitta platforma kaliti uchun manifest) -&gt; siyosat qatori. Ixtiyoriy maydonlar
        /// (blocked_versions, recommended_version, force_update/force) bo'lsa hisobga olinadi.
        /// </summary>
        public static JsonObject FromRelease(JsonObject rel, string os, string arch, string channel)
        {
            var p = new JsonObject().Set("os", os).Set("arch", arch).Set("channel", channel).Set("distro", "*")
                .Set("min_version", rel.Str("min_version"))
                .Set("latest", rel.StrOrNull("latest") ?? rel.Str("min_version"))
                .Set("force_update", rel.BoolOr("force_update", rel.BoolOr("force", false)));
            var rec = rel.StrOrNull("recommended_version");
            if (rec != null) p.Set("recommended_version", rec);
            var blocked = rel.ArrOrNull("blocked_versions");
            p.Set("blocked_versions", blocked == null ? JsonValue.Arr() : JsonValue.Arr(blocked));
            return p;
        }
            /// <summary>WS update_required freymi majburiymi: min_version bo'lmasa yoki tahlil bo'lmasa (eski server) = majburiy; min_version &lt;= joriy versiya = majburiy EMAS.</summary>
        public static bool FrameDemandsUpdate(string? minVersion, string ownVersion)
        {
            if (string.IsNullOrEmpty(minVersion) || !AppVersion.TryParse(minVersion, out var min) || !AppVersion.TryParse(ownVersion, out var me)) return true;
            return min > me;
        }
}
}
