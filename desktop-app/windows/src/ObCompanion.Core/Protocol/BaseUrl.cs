using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using ObCompanion.Core.Json;

namespace ObCompanion.Core.Protocol
{
    /// <summary>Bitta bazaviy manzil va unga tegishli SPKI pinlari (PROTOCOL.md §2.4).</summary>
    public sealed class BaseTarget
    {
        public string Url { get; }
        public List<string> Pins { get; }

        public BaseTarget(string url, IEnumerable<string> pins)
        {
            Url = url;
            Pins = BaseUrl.ValidPins(pins);
        }

        public bool IsHttp => BaseUrl.IsHttp(Url);

        public JsonObject ToJson()
        {
            var arr = new List<JsonValue>();
            foreach (var p in Pins) arr.Add(JsonValue.Str(p));
            return new JsonObject().Set("url", Url).Set("pins", JsonValue.Arr(arr));
        }

        public static BaseTarget? FromJson(JsonObject? o)
        {
            if (o == null) return null;
            var url = o.StrOrNull("url");
            return url == null ? null : new BaseTarget(url, o.StrList("pins"));
        }
    }

    /// <summary>Base almashtirish qarori (vektor: test-vectors/base.json -&gt; config_decisions).</summary>
    public sealed class BasePlan
    {
        /// <summary>ignore | keep | update_pins | probe (probe = maqsad yangi manzil, avval time+version sinovi kerak).</summary>
        public string Action { get; }
        public string Reason { get; }
        public BaseTarget? Target { get; }

        public BasePlan(string action, string reason, BaseTarget? target) { Action = action; Reason = reason; Target = target; }
    }

    /// <summary>
    /// PROTOCOL.md §2.4: kanonik base tekshiruvi (ilova, server va generator bir xil tartibda), REST/WS manzillarini hosil qilish,
    /// pin qoidalari, imzolangan config bo'yicha qaror va bootstrap'ga qaytish. HTTP faqat dev/LAN build'da (allowHttp, prod emas).
    /// </summary>
    public static class BaseUrl
    {
        public const string ApiPrefix = "/api/desktop/v1/";
        private static readonly string[] Loopback = { "localhost", "127.0.0.1", "[::1]" };
        private static readonly Regex Shape = new Regex(@"^https?://(\[::1\]|[a-z0-9.-]+)(?::([0-9]+))?((?:/[A-Za-z0-9._~-]+){0,4})\z", RegexOptions.CultureInvariant);
        private static readonly Regex Ip4 = new Regex(@"^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\z", RegexOptions.CultureInvariant);
        private static readonly Regex HostName = new Regex(@"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\z", RegexOptions.CultureInvariant);
        private static readonly Regex SpecialSuffix = new Regex(@"\.(localhost|local|internal|home\.arpa)\z", RegexOptions.CultureInvariant);
        private static readonly Regex PinRe = new Regex(@"^sha256/[A-Za-z0-9_-]{43}\z", RegexOptions.CultureInvariant);

        public static bool IsHttp(string url) => url.StartsWith("http://", StringComparison.Ordinal);

        /// <summary>"ok" yoki sabab: not_https, not_canonical, bad_port, bad_prefix, host_forbidden, host_not_allowed.</summary>
        /// <param name="allowed">null = mijoz rejimi (allowlist yo'q).</param>
        public static string Check(string? url, IList<string>? allowed, bool prod, bool allowHttp = false)
        {
            if (url == null || url.Length > 300) return "not_canonical";
            bool http = !prod && allowHttp && IsHttp(url);
            if (!http && !url.StartsWith("https://", StringComparison.Ordinal)) return "not_https";
            var m = Shape.Match(url);
            if (!m.Success) return "not_canonical";
            string host = m.Groups[1].Value, port = m.Groups[2].Success ? m.Groups[2].Value : "", prefix = m.Groups[3].Value;
            if (port.Length > 0)
            {
                if (port[0] == '0' || port.Length > 5) return "bad_port";
                int p = int.Parse(port, NumberStyles.None, CultureInfo.InvariantCulture);
                if (p > 65535 || p == (http ? 80 : 443)) return "bad_port";
            }
            foreach (var seg in prefix.Split('/')) if (seg == "." || seg == "..") return "bad_prefix";
            bool ip4 = Ip4.IsMatch(host);
            if (!ip4 && host != "[::1]" && (host.Length > 253 || !HostName.IsMatch(host))) return "not_canonical";
            bool special = ip4 || host == "[::1]" || host.IndexOf('.') < 0 || SpecialSuffix.IsMatch(host);
            bool loop = Array.IndexOf(Loopback, host) >= 0;
            if (special && !http && (prod || !loop)) return "host_forbidden";
            if (allowed != null && !allowed.Contains(host) && !(!prod && allowed.Count == 0 && loop)) return "host_not_allowed";
            return "ok";
        }

        /// <summary>v1 ilova ishlatadigan yagona v2 ommaviy endpoint: KRL (CRYPTO-v2 §3.3, avtomatik yangilanish kalitlari uchun).</summary>
        public const string KrlPath = "/api/desktop/v2/krl";

        /// <summary>REST manzili: {base}/api/desktop/v1/... (prefiks saqlanadi) yoki aynan /api/desktop/v2/krl.</summary>
        public static Uri Api(string baseUrl, string pathAndQuery)
        {
            if (!pathAndQuery.StartsWith(ApiPrefix, StringComparison.Ordinal) && pathAndQuery != KrlPath) throw new ArgumentException("faqat " + ApiPrefix, nameof(pathAndQuery));
            return new Uri(baseUrl + pathAndQuery, UriKind.Absolute);
        }

        /// <summary>WebSocket manzili: wss://host[:port][/prefiks]/api/desktop/v1/ws (http base uchun ws://).</summary>
        public static string Ws(string baseUrl)
            => (IsHttp(baseUrl) ? "ws://" + baseUrl.Substring(7) : "wss://" + baseUrl.Substring(8)) + ApiPrefix + "ws";

        public static List<string> ValidPins(IEnumerable<string> list)
        {
            var r = new List<string>();
            foreach (var p in list) if (p != null && PinRe.IsMatch(p) && !r.Contains(p)) r.Add(p);
            return r;
        }

        private static string Authority(string url)
        {
            int s = url.IndexOf("://", StringComparison.Ordinal) + 3;
            int e = url.IndexOf('/', s);
            return e < 0 ? url.Substring(s) : url.Substring(s, e - s);
        }

        /// <summary>Pin qoidalari: "ok" | bad_url | few_pins | pin_no_overlap.</summary>
        public static string AcceptPins(BaseTarget? held, string? url, IList<string> pins, bool prod, bool allowHttp)
        {
            if (Check(url, null, prod, allowHttp) != "ok") return "bad_url";
            if (IsHttp(url!)) return "ok"; // TLS yo'q, pin yo'q
            var np = ValidPins(pins);
            if (np.Count < 2) return "few_pins";
            if (held != null && Authority(held.Url) == Authority(url!))
            {
                bool overlap = false;
                foreach (var p in held.Pins) if (np.Contains(p)) { overlap = true; break; }
                if (!overlap) return "pin_no_overlap";
            }
            return "ok";
        }

        /// <summary>
        /// Imzolangan config'dagi base blokiga qaror (E-BASE-1..4). Tarmoq sinovi (time + version) kerak bo'lsa Action = "probe";
        /// chaqiruvchi sinovdan keyin "switch" yoki "keep/probe_failed" ga aylantiradi.
        /// </summary>
        public static BasePlan Plan(BaseTarget held, bool sigOk, JsonObject? block, long nowMs, bool prod, bool allowHttp)
        {
            if (!sigOk) return new BasePlan("ignore", "bad_signature", null);
            if (block == null) return new BasePlan("keep", "no_base", null);
            BaseTarget target;
            try
            {
                var next = block.ObjOrNull("next");
                target = next != null && nowMs >= next.Long("not_before")
                    ? new BaseTarget(next.Str("url"), next.StrList("pins"))
                    : new BaseTarget(block.Str("url"), block.StrList("pins"));
            }
            catch (JsonException) { return new BasePlan("ignore", "bad_url", null); }
            var r = AcceptPins(held, target.Url, target.Pins, prod, allowHttp);
            if (r != "ok") return new BasePlan("ignore", r, null);
            if (target.Url == held.Url) return new BasePlan("update_pins", "same_url", target);
            return new BasePlan("probe", "needs_probe", target);
        }

        /// <summary>Vektor shakli: probe natijasi bilan yakuniy (action, reason).</summary>
        public static (string action, string reason) Decide(BaseTarget held, bool sigOk, JsonObject? block, long nowMs, bool prod, bool allowHttp, bool probe)
        {
            var p = Plan(held, sigOk, block, nowMs, prod, allowHttp);
            if (p.Action != "probe") return (p.Action, p.Reason);
            return probe ? ("switch", "proven") : ("keep", "probe_failed");
        }

        /// <summary>Ketma-ket shuncha transport xatosidan keyin halqadagi keyingi manzilga o'tiladi (PROTOCOL 2.4 band 6).</summary>
        public const int RotateAfter = 2;
        public const int MaxAltBases = 4;

        /// <summary>Transport xatosi (PROTOCOL 2.4 band 6, S9): tarmoq (status 0), Cloudflare 520..530, yoki Retry-After'siz 502/504
        /// (oldidagi proksi/perimetr backend'ga yetolmadi). 503 (server ataylab "keyinroq"), Retry-After'li 502/504, 404 va boshqalar EMAS.</summary>
        public static bool IsTransportFailure(int status, long retryAfterS = 0) =>
            status == 0 || (status >= 520 && status <= 530) || ((status == 502 || status == 504) && retryAfterS <= 0);

        /// <summary>Halqadagi keyingi manzil: held halqada bo'lsa keyingisi (oxiridan keyin birinchisi = bootstrap), bo'lmasa birinchisi; yagona manzil = null (o'zgarish yo'q).</summary>
        public static string? NextInRing(IList<string> ring, string heldUrl)
        {
            if (ring.Count == 0) return null;
            int i = ring.IndexOf(heldUrl);
            string next = ring[(i + 1) % ring.Count];
            return next == heldUrl ? null : next;
        }
    }
}
