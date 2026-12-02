using System;
using System.Collections.Generic;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Protocol
{
    /// <summary>obvote://link URL tahlili natijasi (LOCAL-PORT §8.3): Action = claim | ignore.</summary>
    public sealed class LinkUrlResult
    {
        public string Action { get; }
        public string? Reason { get; }
        public string? LinkId { get; }
        public string? Challenge { get; }

        private LinkUrlResult(string action, string? reason, string? linkId, string? challenge) { Action = action; Reason = reason; LinkId = linkId; Challenge = challenge; }
        public static LinkUrlResult Ignore(string reason) => new LinkUrlResult("ignore", reason, null, null);
        public static LinkUrlResult Claim(string l, string c) => new LinkUrlResult("claim", null, l, c);
    }

    /// <summary>
    /// url_scheme ulash (PROTOCOL §4.4, LOCAL-PORT §8; vektor link.json): URL ishonchsiz, undan faqat link_id + challenge olinadi;
    /// ilova ularni DSK bilan imzolab o'z WSS kanali orqali serverga <c>link_claim</c> qiladi, brauzerga hech narsa qaytarmaydi.
    /// </summary>
    public static class LinkUrl
    {
        public const string LabelClaim = "ob.dk.link.claim.v1";
        public const int MaxLength = 256;

        /// <summary>b = b64u(SHA-256("ob-dk-b1" || 0x00 || base_url))[0..8 bayt] (11 belgi).</summary>
        public static string BaseTag(string baseUrl)
        {
            var head = Codec.Utf8("ob-dk-b1");
            var url = Codec.Utf8(baseUrl);
            var m = new byte[head.Length + 1 + url.Length];
            Buffer.BlockCopy(head, 0, m, 0, head.Length);
            Buffer.BlockCopy(url, 0, m, head.Length + 1, url.Length);
            var h = Codec.Sha256(m);
            var b = new byte[8];
            Buffer.BlockCopy(h, 0, b, 0, 8);
            return Codec.B64Url(b);
        }

        private static bool B64u(string s, int len)
        {
            if (s.Length != len) return false;
            foreach (char c in s) if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
            return true;
        }

        /// <summary>LOCAL-PORT §8.3 tartibida: too_long, bad_scheme, bad_host, bad_param, dup_param, missing_param, base_mismatch.</summary>
        public static LinkUrlResult Parse(string? url, string baseUrl) => Parse(url, new[] { baseUrl });

        /// <summary>b = ishonchli to'plamdagi ISTALGAN base (bootstrap, zaxiralar, joriy, kutayotgan next: hammasi bir server).</summary>
        public static LinkUrlResult Parse(string? url, IEnumerable<string> trustedBases)
        {
            if (url == null || url.Length > MaxLength) return LinkUrlResult.Ignore("too_long");
            const string scheme = "obvote://";
            if (url.Length < scheme.Length || !string.Equals(url.Substring(0, scheme.Length), scheme, StringComparison.OrdinalIgnoreCase)) return LinkUrlResult.Ignore("bad_scheme");
            string rest = url.Substring(scheme.Length);
            string query;
            if (rest.StartsWith("link?", StringComparison.Ordinal)) query = rest.Substring(5);
            else if (rest.StartsWith("link/?", StringComparison.Ordinal)) query = rest.Substring(6);
            else return LinkUrlResult.Ignore("bad_host");
            foreach (char ch in query) if (ch == '#' || ch == '%' || ch == '+' || ch == ' ') return LinkUrlResult.Ignore("bad_param");
            var seen = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var part in query.Split('&'))
            {
                int eq = part.IndexOf('=');
                if (eq <= 0) return LinkUrlResult.Ignore("bad_param");
                string k = part.Substring(0, eq), v = part.Substring(eq + 1);
                if (k != "l" && k != "c" && k != "b") continue; // noma'lum kalit: oldinga moslik
                if (seen.ContainsKey(k)) return LinkUrlResult.Ignore("dup_param");
                seen[k] = v;
            }
            if (!seen.TryGetValue("l", out var l) || !seen.TryGetValue("c", out var c)) return LinkUrlResult.Ignore("missing_param");
            if (!B64u(l, 22) || !B64u(c, 43) || (seen.TryGetValue("b", out var b0) && !B64u(b0, 11))) return LinkUrlResult.Ignore("bad_param");
            if (seen.TryGetValue("b", out var b))
            {
                bool match = false;
                foreach (var tb in trustedBases) if (b == BaseTag(tb)) { match = true; break; }
                if (!match) return LinkUrlResult.Ignore("base_mismatch");
            }
            return LinkUrlResult.Claim(l, c);
        }

        /// <summary>Imzolanadigan hujjat: {link_id, challenge, reg, ts} (freymning t va sig siz shakli).</summary>
        public static JsonObject ClaimDoc(string linkId, string challenge, string reg, long ts)
            => new JsonObject().Set("link_id", linkId).Set("challenge", challenge).Set("reg", reg).Set("ts", ts);
    }
}
