using System;
using ObCompanion.Core.Json;
using ObCompanion.Core.Protocol;

namespace ObCompanion.Core.Ipc
{
    /// <summary>Xizmat holati (tray faqat shuni ko'radi): kodlar, matn emas (matn tray'da OS tilida).</summary>
    public sealed class PipeStatus
    {
        /// <summary>StateMachine.Code: starting, no_tpm, registering, unsupported, connecting, online, offline, revoked, quarantined, update_required, disabled.</summary>
        public string State { get; set; } = "starting";
        /// <summary>Boshlang'ich bosqich (tpm_check, tpm_timeout, server_unset, server_connect, server_down) yoki bo'sh.</summary>
        public string Phase { get; set; } = "";
        /// <summary>Oxirgi xato kodi (ErrorCatalog bo'yicha tray matni) yoki bo'sh. Maxfiy qiymat yo'q.</summary>
        public string Error { get; set; } = "";
        /// <summary>Server ovozni vaqtincha blokladi (tamper).</summary>
        public bool Blocked { get; set; }
        /// <summary>Ovoz taklifi hozir imzolanmoqda (tray rangi uchun).</summary>
        public bool Busy { get; set; }
        /// <summary>Yangilash kerak bo'lsa: saytning rasmiy yuklash sahifasi (tray uni brauzerda ochadi; tray bootstrap base bilan tekshiradi). Aks holda bo'sh.</summary>
        public string UpdateUrl { get; set; } = "";
        /// <summary>Barqaror sabab kodi (ReasonCodes, masalan DK-NET-2): tray matni shu kod bo'yicha. Noma'lum/bo'sh = tray holatdan oladi.</summary>
        public string Dk { get; set; } = "";
        /// <summary>Ishlayotgan ilova versiyasi (masalan 1.0.6).</summary>
        public string Version { get; set; } = "";
        /// <summary>Server e'lon qilgan eng so'nggi versiya yoki bo'sh (hali bilinmaydi).</summary>
        public string Latest { get; set; } = "";
        /// <summary>Ro'yxatdan o'tish rad etilgach qolgan majburiy kutish (soniya), 0 = yo'q.</summary>
        public int HoldS { get; set; }
        /// <summary>Diagnostika yuborish natijasi: "" | sending | sent | failed | queued.</summary>
        public string Diag { get; set; } = "";
        /// <summary>Ovoz bloki sababi tray matni uchun (ichki signal nomi emas): "" | remote | auto | debug | integrity | other.</summary>
        public string BlockHint { get; set; } = "";
        /// <summary>Blok tugashiga qolgan soniya (0 = noma'lum).</summary>
        public int BlockS { get; set; }
        /// <summary>Hozir sinalayotgan server manzili turi: "" | lan | public (host nomi emas).</summary>
        public string NetKind { get; set; } = "";
        /// <summary>Ulanib bo'lmaganda keyingi urinishgacha soniya (0 = yo'q).</summary>
        public int RetryS { get; set; }
        /// <summary>So'nggi rad etilgan obvote havolasi: "" | DK-LINK-1 (manzil mos emas) | DK-LINK-2 (yaroqsiz/eskirgan). Qiymat/URL yo'q.</summary>
        public string LinkErr { get; set; } = "";
        /// <summary>Har yangi rad etishda oshadi (tray bir xil kod takrorlansa ham bildirishnomani qayta ko'rsatadi).</summary>
        public int LinkErrSeq { get; set; }
        /// <summary>W5: obvote havolasi keldi, foydalanuvchi tray menyuda "Tasdiqlash" yoki "Rad etish" ni bosishini kutyapti (bosilmaguncha link_claim yuborilmaydi).</summary>
        public bool LinkAsk { get; set; }
        /// <summary>Har yangi ulash so'rovida oshadi (balloon bir marta).</summary>
        public int LinkAskSeq { get; set; }
        /// <summary>Hisob oxiri (faqat tasdiq so'ralayotganda, faqat xotirada; hech qayerga yozilmaydi). Bo'sh = ko'rsatkichsiz.</summary>
        public string LinkHint { get; set; } = "";
        /// <summary>Yangilanish holati (tray): "" | checking | none | available | installing | failed | wait.</summary>
        public string Upd { get; set; } = "";
        /// <summary>Yangilanish xato/kutish kodi (masalan E-UP-4), qisqa; xom matn emas.</summary>
        public string UpdCode { get; set; } = "";

        public JsonObject ToJson() => new JsonObject().Set("ok", true).Set("v", 1).Set("state", State).Set("phase", Phase)
            .Set("error", Error).Set("blocked", Blocked).Set("busy", Busy).Set("update_url", UpdateUrl).Set("dk", Dk)
            .Set("version", Version).Set("latest", Latest).Set("hold_s", HoldS).Set("diag", Diag).Set("block_hint", BlockHint).Set("block_s", BlockS).Set("net_kind", NetKind).Set("retry_s", RetryS).Set("link_err", LinkErr).Set("link_err_seq", LinkErrSeq).Set("link_ask", LinkAsk).Set("link_ask_seq", LinkAskSeq).Set("link_hint", LinkHint).Set("upd", Upd).Set("upd_code", UpdCode);

        public static PipeStatus? Parse(string line)
        {
            try
            {
                var o = JsonParser.ParseObject(line, 4, PipeProtocol.MaxResponse);
                if (!o.BoolOr("ok", false)) return null;
                return new PipeStatus
                {
                    State = Clean(o.StrOrNull("state")), Phase = Clean(o.StrOrNull("phase")), Error = Clean(o.StrOrNull("error")),
                    Blocked = o.BoolOr("blocked", false), Busy = o.BoolOr("busy", false),
                    UpdateUrl = (o.StrOrNull("update_url") ?? "") is string uu && uu.Length <= 300 ? uu : "",
                    Dk = ReasonCodes.Valid(o.StrOrNull("dk")) ? o.Str("dk") : "",
                    Version = CleanVersion(o.StrOrNull("version")), Latest = CleanVersion(o.StrOrNull("latest")),
                    HoldS = (int)Math.Max(0, Math.Min(86400, o.LongOr("hold_s", 0))),
                    BlockHint = o.StrOrNull("block_hint") is string bh && (bh == "remote" || bh == "auto" || bh == "debug" || bh == "integrity" || bh == "other") ? bh : "",
                    BlockS = (int)Math.Max(0, Math.Min(86400, o.LongOr("block_s", 0))),
                    NetKind = o.StrOrNull("net_kind") is string nk && (nk == "lan" || nk == "public") ? nk : "",
                    LinkErr = o.StrOrNull("link_err") is string le && (le == ReasonCodes.LinkBase || le == ReasonCodes.LinkBad) ? le : "",
                    LinkErrSeq = (int)Math.Max(0, Math.Min(1_000_000, o.LongOr("link_err_seq", 0))),
                    LinkAsk = o.BoolOr("link_ask", false),
                    LinkHint = o.StrOrNull("link_hint") is string lh && lh.Length >= 1 && lh.Length <= 6 && System.Text.RegularExpressions.Regex.IsMatch(lh, "^[0-9A-Za-z]+$") ? lh : "",
                    LinkAskSeq = (int)Math.Max(0, Math.Min(1_000_000, o.LongOr("link_ask_seq", 0))),
                    RetryS = (int)Math.Max(0, Math.Min(86400, o.LongOr("retry_s", 0))),
                    Upd = o.StrOrNull("upd") is string ud && (ud == "checking" || ud == "none" || ud == "available" || ud == "installing" || ud == "failed" || ud == "wait") ? ud : "",
                    UpdCode = ObCompanion.Core.Engine.UpdateStatusKind.CleanCode(o.StrOrNull("upd_code")),
                    Diag = o.StrOrNull("diag") is string dg && (dg == "sending" || dg == "sent" || dg == "failed" || dg == "queued") ? dg : "",
                };
            }
            catch (JsonException) { return null; }
        }

        /// <summary>Faqat raqam va nuqta (1.0.6), &lt;= 20 belgi; boshqa narsa bo'sh satr (tray matniga ishonchsiz qiymat tushmaydi).</summary>
        public static string CleanVersion(string? s)
        {
            if (s == null || s.Length == 0 || s.Length > 20) return "";
            foreach (char c in s) if (!((c >= '0' && c <= '9') || c == '.')) return "";
            return s;
        }

        /// <summary>Faqat [a-z0-9_:] va &lt;= 48 belgi (tray kalitlari uchun; boshqa narsa bo'sh satr).</summary>
        public static string Clean(string? s)
        {
            if (s == null || s.Length > 48) return "";
            foreach (char c in s) if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == ':')) return "";
            return s;
        }
    }

    /// <summary>Xizmat tomonidagi pipe amallari (holatni o'qish va "qayta ulash"): boshqa hech narsa.</summary>
    /// <summary>Ixtiyoriy: tray "Diagnostikani yuborish" (op diag). Xizmat shifrlangan, shaxsiy ma'lumotsiz hisobotni serverga yuboradi.</summary>
    public interface IDiagTarget
    {
        void RequestDiag();
    }

    /// <summary>Tray "Yangilanishni tekshirish / Yangilash" (op update_check): xizmat darhol update/check qiladi va (avtomatik yangilash yoqiq bo'lsa) yangi versiyani o'zi o'rnatadi.</summary>
    public interface IUpdateTarget
    {
        void RequestUpdateCheck();
    }

    /// <summary>W5: ulash so'rovi foydalanuvchi qarori (tray menyu): true = tasdiqlandi, false = rad etildi (hech narsa yuborilmaydi).</summary>
    public interface ILinkDecisionTarget
    {
        void DecideLink(bool approve);
    }

    public interface IPipeTarget
    {
        PipeStatus Status();
        void Reconnect();
        /// <summary>obvote://link URL (tray OS'dan oldi). Xizmat URL ga ishonmaydi: faqat link_id + challenge ni DSK bilan imzolab WSS link_claim qiladi.</summary>
        void SubmitLinkUrl(string url);
    }

    /// <summary>
    /// Xizmat &lt;-&gt; tray named pipe protokoli: bitta qator JSON so'rov, bitta qator JSON javob. Ruxsat etilgan amallar faqat
    /// <c>{"op":"status"}</c>, <c>{"op":"reconnect"}</c> va <c>{"op":"link","url":"obvote://link?..."}</c> (qat'iy: boshqa maydon/amal = bad_request).
    /// "reconnect" 10 s da ko'pi bilan bir; "link" javobi faqat holat (URL natijasi brauzerga ham, tray'ga ham qaytmaydi).
    /// Sof mantiq (testlanadi); pipe ACL va oqim Windows qatlamida.
    /// </summary>
    public sealed class PipeProtocol
    {
        public const string PipeName = "ObOvoz-v1";
        public const int MaxRequest = 400, MaxResponse = 1024;
        public const long ReconnectMinIntervalMs = 10_000, DiagMinIntervalMs = 60_000, UpdateMinIntervalMs = 30_000;
        private long _lastDiag = long.MinValue / 2;
        private long _lastUpdate = long.MinValue / 2;

        private readonly IPipeTarget _target;
        private readonly Func<long> _nowMs;
        private long _lastReconnect = long.MinValue / 2;
        private readonly object _lock = new object();

        public PipeProtocol(IPipeTarget target, Func<long>? nowMs = null)
        {
            _target = target;
            _nowMs = nowMs ?? (() => System.Diagnostics.Stopwatch.GetTimestamp() / (System.Diagnostics.Stopwatch.Frequency / 1000));
        }

        public static string Request(string op) => "{\"op\":\"" + op + "\"}";
        public static string LinkRequest(string url) => JsonWriter.Write(new JsonObject().Set("op", "link").Set("url", url));

        public string Handle(string? line)
        {
            if (line == null || line.Length == 0 || line.Length > MaxRequest) return Error("bad_request");
            string op;
            string? url = null;
            try
            {
                var o = JsonParser.ParseObject(line, 2, MaxRequest);
                if (o.Get("op")?.Kind != JsonKind.String) return Error("bad_request");
                op = o.Str("op");
                if (op == "link")
                {
                    if (o.Count != 2 || o.Get("url")?.Kind != JsonKind.String) return Error("bad_request");
                    url = o.Str("url");
                    if (url.Length > LinkUrl.MaxLength) return Error("bad_request");
                }
                else if (o.Count != 1) return Error("bad_request");
            }
            catch (JsonException) { return Error("bad_request"); }
            switch (op)
            {
                case "status":
                    return JsonWriter.Write(_target.Status().ToJson());
                case "reconnect":
                    lock (_lock)
                    {
                        long now = _nowMs();
                        if (now - _lastReconnect < ReconnectMinIntervalMs) return Error("rate_limited");
                        _lastReconnect = now;
                    }
                    _target.Reconnect();
                    return JsonWriter.Write(_target.Status().ToJson());
                case "link":
                    _target.SubmitLinkUrl(url!);
                    return JsonWriter.Write(_target.Status().ToJson());
                case "link_ok":
                case "link_no":
                    (_target as ILinkDecisionTarget)?.DecideLink(op == "link_ok");
                    return JsonWriter.Write(_target.Status().ToJson());
                case "update_check":
                    lock (_lock)
                    {
                        long now = _nowMs();
                        if (now - _lastUpdate < UpdateMinIntervalMs) return Error("rate_limited");
                        _lastUpdate = now;
                    }
                    (_target as IUpdateTarget)?.RequestUpdateCheck();
                    return JsonWriter.Write(_target.Status().ToJson());
                case "diag":
                    lock (_lock)
                    {
                        long now = _nowMs();
                        if (now - _lastDiag < DiagMinIntervalMs) return Error("rate_limited");
                        _lastDiag = now;
                    }
                    (_target as IDiagTarget)?.RequestDiag();
                    return JsonWriter.Write(_target.Status().ToJson());
                default:
                    return Error("bad_request");
            }
        }

        private static string Error(string code) => JsonWriter.Write(new JsonObject().Set("ok", false).Set("error", code));

        /// <summary>Xato javobi (bir qator JSON): chaqiruvchi rad etilganda (W1).</summary>
        public static string ErrorLine(string code) => Error(code);
    }
}
