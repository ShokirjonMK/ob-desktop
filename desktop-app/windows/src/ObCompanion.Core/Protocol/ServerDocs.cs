using System;
using System.Collections.Generic;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Protocol
{
    /// <summary>
    /// Build vaqtida exe ichiga tikiladigan yagona "qattiq" ma'lumot: bitta base_url (PROTOCOL.md §2.4), TLS pinlari, server va release
    /// Ed25519 kalitlari (kid). Qolgan HAMMA qoida serverdan imzolangan config bilan keladi. Bootstrap base hech qachon o'chirilmaydi.
    /// </summary>
    public sealed class Bootstrap
    {
        /// <summary>Kanonik base: https://host[:port][/prefiks] (http:// faqat LAN/dev build'da, dev_allow_http).</summary>
        public string BaseUrl { get; private set; } = "https://gw.example.invalid";
        public string Channel { get; private set; } = "stable";
        public List<string> TlsPins { get; } = new List<string>();
        public Dictionary<string, byte[]> ServerKeys { get; } = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        public Dictionary<string, byte[]> ReleaseKeys { get; } = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        public string DownloadHost { get; private set; } = "example.invalid";
        /// <summary>Faqat dev/test build: o'z-imzoli mock server (tizim CA talab qilinmaydi, pin baribir majburiy).</summary>
        public bool DevAllowSelfSigned { get; private set; }
        /// <summary>Faqat LAN/dev flavor (exe OB_ALLOW_HTTP bilan yig'ilgan VA bootstrap dev_allow_http = true): http:// base.</summary>
        public bool DevAllowHttp { get; private set; }
        /// <summary>Prod qoidalari (host_forbidden, https majburiy): dev bayroqlarining hech biri yo'q.</summary>
        public bool Prod => !DevAllowSelfSigned && !DevAllowHttp;
        public BaseTarget BaseTarget => new BaseTarget(BaseUrl, TlsPins);
        /// <summary>Tartiblangan zaxira manzillar (bootstrap "alt_bases", ko'pi bilan 4): asosiy base ishlamasa sinaladi.</summary>
        public List<BaseTarget> Alternates { get; } = new List<BaseTarget>();

        /// <summary>v2 kalit kanali (CRYPTO-v2 §3.1): prod build = "prod" (ShokirjonMK-*), dev/LAN/test = "dev" (MKdev-*).</summary>
        public string KeyChannel => Prod && !DevKeys ? "prod" : "dev";
        /// <summary>Demo/staging build (bootstrap "key_channel":"dev"): TLS va manzil qoidalari prod darajasida qat'iy, lekin kalit kanali dev (MKdev-*, dev imzo).
        /// Haqiqiy prod build bu bayroqni rad etadi (build-inner.sh W6).</summary>
        public bool DevKeys { get; private set; }
        /// <summary>Avtomatik yangilanish (PROTOCOL §4.5, K7): bootstrap "update.enabled" VA kamida 1 ROOT VA kamida 1 imzolovchi pini. O'chiq = brauzer yo'li.</summary>
        public bool UpdateEnabled { get; private set; }
        /// <summary>Pinlangan ROOT kalitlari (joriy + zaxira), faqat build kanalidagi kid.</summary>
        public List<RootKey> UpdateRoots { get; } = new List<RootKey>();
        /// <summary>Ruxsat etilgan Authenticode imzolovchilari (leaf sertifikat DER SHA-256, hex).</summary>
        public List<string> UpdateSigners { get; } = new List<string>();

        /// <param name="httpBuild">exe HTTP'ni qo'llaydigan (LAN) flavor'da yig'ilganmi. Prod exe da false: http base va dev_allow_http rad.</param>
        public static Bootstrap Parse(string json, bool httpBuild = false)
        {
            var o = JsonParser.ParseObject(json);
            bool wantHttp = o.BoolOr("dev_allow_http", false);
            if (wantHttp && !httpBuild) throw new FormatException("dev_allow_http faqat LAN/dev flavor exe'da");
            string url = (o.StrOrNull("base_url") ?? o.Str("gateway")).TrimEnd('/');
            var b = new Bootstrap
            {
                BaseUrl = url,
                Channel = o.StrOrNull("channel") ?? "stable",
                DownloadHost = o.Str("download_host"),
                DevAllowSelfSigned = o.BoolOr("dev_allow_self_signed", false),
                DevAllowHttp = wantHttp,
            };
            string? kc = o.StrOrNull("key_channel");
            if (kc != null && kc != "dev" && kc != "prod") throw new FormatException("key_channel: dev | prod");
            b.DevKeys = kc == "dev";
            string chk = Protocol.BaseUrl.Check(url, null, b.Prod, b.DevAllowHttp);
            if (chk != "ok") throw new FormatException("base_url: " + chk);
            var ws = o.StrOrNull("ws_url");
            if (ws != null && ws != Protocol.BaseUrl.Ws(url)) throw new FormatException("ws_url base_url dan hosil bo'lmaydi");
            b.TlsPins.AddRange(Protocol.BaseUrl.ValidPins(o.StrList("tls_pins")));
            foreach (var k in o.ArrOrNull("srv_keys") ?? new List<JsonValue>()) b.ServerKeys[k.AsObject().Str("kid")] = Key(k.AsObject().Str("public_raw"));
            foreach (var k in o.ArrOrNull("rel_keys") ?? new List<JsonValue>()) b.ReleaseKeys[k.AsObject().Str("kid")] = Key(k.AsObject().Str("public_raw"));
            if (o.ObjOrNull("update") is JsonObject up)
            {
                foreach (var k in up.ArrOrNull("roots") ?? new List<JsonValue>())
                {
                    var ko = k.AsObject();
                    string kid = ko.Str("kid");
                    if (KeyCerts.RoleOfKid(kid) != "root" || KeyCerts.EnvOfKid(kid) != b.KeyChannel) throw new FormatException("update.roots: kid kanali build'ga mos emas");
                    b.UpdateRoots.Add(new RootKey(kid, Key(ko.Str("pub"))));
                }
                foreach (var sv in up.StrList("signers"))
                {
                    if (!Tamper.TamperReport.IsHex64(sv)) throw new FormatException("update.signers: hex64");
                    b.UpdateSigners.Add(sv);
                }
                b.UpdateEnabled = up.BoolOr("enabled", false) && b.UpdateRoots.Count > 0 && b.UpdateSigners.Count > 0;
            }
            bool https = !Protocol.BaseUrl.IsHttp(url);
            if ((https && b.TlsPins.Count < 1) || b.ServerKeys.Count < 1 || b.ReleaseKeys.Count < 1) throw new FormatException("bootstrap to'liq emas");
            // zaxira manzillar (W-B): asosiy base yetib bo'lmasa ilova ularni navbat bilan sinaydi; har biri o'z pinlari bilan, config kerak emas
            var alts = o.ArrOrNull("alt_bases") ?? new List<JsonValue>();
            if (alts.Count > Protocol.BaseUrl.MaxAltBases) throw new FormatException("alt_bases: ko'pi bilan " + Protocol.BaseUrl.MaxAltBases);
            foreach (var av in alts)
            {
                var ao = av.AsObject();
                string au = ao.Str("base_url").TrimEnd('/');
                if (Protocol.BaseUrl.Check(au, null, b.Prod, b.DevAllowHttp) != "ok") throw new FormatException("alt_bases: base_url");
                var at = new BaseTarget(au, ao.StrList("tls_pins"));
                if (!at.IsHttp && at.Pins.Count < 1) throw new FormatException("alt_bases: pin kerak");
                if (au == url || b.Alternates.Exists(x => x.Url == au)) continue;
                b.Alternates.Add(at);
            }
            return b;
        }

        private static byte[] Key(string b64u)
        {
            var k = Codec.FromB64Url(b64u);
            if (k.Length != 32) throw new FormatException("Ed25519 kaliti 32 bayt");
            return k;
        }
    }

    /// <summary>Ilova bilishi kerak bo'lgan panel sozlamalari (server-docs#settings). Config yo'q/eskirgan: <see cref="Strictest"/>.</summary>
    public sealed class Settings
    {
        public int HeartbeatS { get; set; } = 15;
        public int PresenceTtlS { get; set; } = 35;
        public int OfflineGraceS { get; set; }
        public int ClockSkewS { get; set; } = 30;
        public AppVersion MinVersion { get; set; } = new AppVersion(0, 0, 0);
        public bool KillSwitch { get; set; } = true;
        public List<string> LocalOrigins { get; } = new List<string>();
        /// <summary>Ixtiyoriy settings.base (PROTOCOL §2.4): xom blok, qaror BaseUrl.Plan da.</summary>
        public JsonObject? Base { get; set; }
        /// <summary>settings.consent.mode (PROTOCOL §2.5): yo'q = app_full. Ilovada rozilik oynasi YO'Q (egasi qarori).</summary>
        public string ConsentMode { get; set; } = "app_full";
        public string? ConsentVersion { get; set; }
        /// <summary>settings.link_url_scheme (PROTOCOL §4.4): true bo'lsagina ilova obvote://link uchun link_claim yuboradi; yo'q = false.</summary>
        public bool LinkUrlScheme { get; set; }
        public List<string> TlsPins { get; } = new List<string>();
        public JsonObject? Inventory { get; set; }
        public int VoteOfferTtlS { get; set; } = 120;
        public int InventoryIntervalS { get; set; } = 86400;
        /// <summary>Ixtiyoriy settings.code_signers (TAMPER.md §8): rasmiy Authenticode leaf SHA-256; faqat diagnostikada ko'rsatiladi.</summary>
        public List<string> CodeSigners { get; } = new List<string>();
        /// <summary>Diagnostika konverti uchun serverning X25519 ochiq kaliti (32 bayt) va identifikatori; yo'q = diagnostika yuborilmaydi.</summary>
        public byte[]? DiagPubKey { get; set; }
        public string? DiagKid { get; set; }
        public bool FromServer { get; set; }

        /// <summary>
        /// Eng qattiq standart (config olinmagan): kill-switch yoqilgan (ovoz yo'q), mahalliy port yopiq, ixtiyoriy inventar yo'q.
        /// </summary>
        public static Settings Strictest() => new Settings();

        /// <param name="allowHttpOrigins">faqat LAN/dev build: http:// sayt Origin'lari (LAN server http da).</param>
        public static Settings FromJson(JsonObject s, bool allowHttpOrigins = false)
        {
            var r = new Settings
            {
                HeartbeatS = Clamp(s.Long("heartbeat_s"), 5, 120),
                PresenceTtlS = Clamp(s.Long("presence_ttl_s"), 10, 300),
                OfflineGraceS = Clamp(s.Long("offline_grace_s"), 0, 60),
                ClockSkewS = Clamp(s.Long("clock_skew_s"), 10, 300),
                MinVersion = AppVersion.Parse(s.Str("min_version")),
                KillSwitch = (s.Get("kill_switch") ?? throw new FormatException("kill_switch")).AsBool(),
                Inventory = s.ObjOrNull("inventory"),
                VoteOfferTtlS = Clamp(s.Long("vote_offer_ttl_s"), 30, 600),
                InventoryIntervalS = Clamp(s.LongOr("inventory_interval_s", 86400), 3600, 604800),
                FromServer = true,
            };
            foreach (var o in s.StrList("local_origins"))
            {
                int start = o.StartsWith("https://", StringComparison.Ordinal) ? 8 : allowHttpOrigins && o.StartsWith("http://", StringComparison.Ordinal) ? 7 : -1;
                if (start > 0 && o.Length > start && o.IndexOf('/', start) < 0 && o == o.ToLowerInvariant() && r.LocalOrigins.Count < 20) r.LocalOrigins.Add(o);
            }
            r.Base = s.ObjOrNull("base");
            r.LinkUrlScheme = s.BoolOr("link_url_scheme", false);
            var consent = s.ObjOrNull("consent");
            if (consent != null)
            {
                string mode = consent.Str("mode");
                if (mode != "site" && mode != "app_short" && mode != "app_full" && mode != "off") throw new FormatException("consent.mode");
                r.ConsentMode = mode;
                r.ConsentVersion = consent.Str("version");
            }
            r.TlsPins.AddRange(s.StrList("tls_pins"));
            foreach (var c in s.ArrOrNull("code_signers") ?? new List<JsonValue>())
            {
                var h = c.AsString();
                if (Tamper.TamperReport.IsHex64(h) && r.CodeSigners.Count < 10) r.CodeSigners.Add(h);
            }
            string? dpk = s.StrOrNull("diag_pubkey"), dkid = s.StrOrNull("diag_kid");
            if (dpk != null && dkid != null && dkid.Length > 0 && dkid.Length <= 64 && System.Text.RegularExpressions.Regex.IsMatch(dkid, "^[A-Za-z0-9._-]+$"))
            {
                try
                {
                    var raw = Util.Codec.FromB64Url(dpk);
                    if (raw.Length == 32) { r.DiagPubKey = raw; r.DiagKid = dkid; }
                }
                catch (FormatException) { }
            }
            return r;
        }

        private static int Clamp(long v, int min, int max)
        {
            if (v < min || v > max) throw new FormatException("sozlama oralig'idan tashqarida");
            return (int)v;
        }
    }

    /// <summary>Server imzolagan hujjatlarni tekshirish (CRYPTO.md §8.2).</summary>
    public sealed class ServerDocVerifier
    {
        public const string LabelConfig = "ob.dk.config.v1", LabelRevoke = "ob.dk.revoke.v1", LabelOffer = "ob.dk.offer.v1", LabelRelease = "ob.dk.release.v1";

        private readonly object _lock = new object();
        private readonly Dictionary<string, byte[]> _srv;
        private readonly Dictionary<string, byte[]> _rel;
        private readonly List<(string kid, byte[] key, long notBefore)> _next = new List<(string, byte[], long)>();

        public ServerDocVerifier(Bootstrap b)
        {
            _srv = new Dictionary<string, byte[]>(b.ServerKeys, StringComparer.Ordinal);
            _rel = new Dictionary<string, byte[]>(b.ReleaseKeys, StringComparer.Ordinal);
        }

        /// <summary>Imzolangan config'dagi next_keys (rotatsiya): faqat not_before o'tgach qabul qilinadi.</summary>
        public void SetNextKeys(List<JsonValue>? keys)
        {
            lock (_lock)
            {
                _next.Clear();
                if (keys == null) return;
                foreach (var k in keys)
                {
                    var o = k.AsObject();
                    var raw = Codec.FromB64Url(o.Str("public_raw"));
                    if (raw.Length == 32) _next.Add((o.Str("kid"), raw, o.Long("not_before")));
                }
            }
        }

        private byte[]? ServerKey(string kid, long nowMs)
        {
            lock (_lock)
            {
                if (_srv.TryGetValue(kid, out var k)) return k;
                foreach (var n in _next) if (n.kid == kid && nowMs >= n.notBefore) return n.key;
            }
            return null;
        }

        /// <summary>typ, kid va Ed25519 imzoni tekshiradi. Xato sababi yoki null.</summary>
        public string? Verify(JsonObject doc, string label, string typ, long nowMs, bool release = false)
        {
            try
            {
                if (doc.StrOrNull("typ") != typ) return "typ";
                string kid = doc.Str("kid");
                byte[]? key = release ? (_rel.TryGetValue(kid, out var r) ? r : null) : ServerKey(kid, nowMs);
                if (key == null) return "kid";
                var sig = Codec.FromB64Url(doc.Str("sig"));
                if (sig.Length != 64) return "sig";
                var msg = CanonicalJson.Message(label, doc);
                return Ed25519.Verify(key, msg, sig) ? null : "sig";
            }
            catch (JsonException) { return "schema"; }
            catch (FormatException) { return "schema"; }
            catch (CanonicalJson.CanonicalException) { return "canonical"; }
        }
    }

    /// <summary>
    /// Joriy config holati (CRYPTO §8.2): kichik seq rad; teng seq = bayt-bayt bir xil yoki settings bir xil va issued_at kattaroq; muddati o'tgan rad,
    /// scope = global yoki device:&lt;id&gt;.
    /// </summary>
    public sealed class ConfigStore
    {
        private readonly ServerDocVerifier _v;
        private readonly bool _httpOrigins;
        public long Seq { get; private set; }
        public long ExpiresAt { get; private set; }
        public string? Canonical { get; private set; }
        private long _issuedAt;
        private string _settingsCanonical = "";
        public Settings Current { get; private set; } = Settings.Strictest();

        public ConfigStore(ServerDocVerifier v, bool allowHttpOrigins = false) { _v = v; _httpOrigins = allowHttpOrigins; }

        /// <summary>Qabul qilsa null, aks holda rad sababi.</summary>
        public string? Accept(JsonObject doc, long nowMs, string? deviceId)
        {
            var err = _v.Verify(doc, ServerDocVerifier.LabelConfig, "dk-config-1", nowMs);
            if (err != null) return err;
            try
            {
                long seq = doc.Long("seq");
                long exp = doc.Long("expires_at");
                string scope = doc.Str("scope");
                if (scope != "global" && (deviceId == null || scope != "device:" + deviceId)) return "scope";
                if (exp <= nowMs) return "expired";
                string canon = CanonicalJson.Encode(JsonValue.Obj(doc));
                long issued = doc.Long("issued_at");
                string settingsCanon = CanonicalJson.Encode(JsonValue.Obj(doc.Obj("settings")));
                if (seq < Seq) return "stale_seq";
                if (seq == Seq && Canonical != null)
                {
                    if (canon == Canonical) return null;
                    if (settingsCanon != _settingsCanonical) return "seq_conflict";
                    if (issued <= _issuedAt) return "stale_seq";
                }
                var settings = Settings.FromJson(doc.Obj("settings"), _httpOrigins);
                _v.SetNextKeys(doc.Obj("settings").ArrOrNull("next_keys"));
                Seq = seq;
                ExpiresAt = exp;
                Canonical = canon;
                _issuedAt = issued;
                _settingsCanonical = settingsCanon;
                Current = settings;
                return null;
            }
            catch (JsonException) { return "schema"; }
            catch (FormatException) { return "schema"; }
        }

        /// <summary>Muddati o'tgan config ishlatilmaydi: eng qattiq standartga qaytadi.</summary>
        public Settings Effective(long nowMs) => Canonical != null && ExpiresAt > nowMs ? Current : Settings.Strictest();
    }
}
