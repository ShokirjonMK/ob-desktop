using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Ipc;
using ObCompanion.Core.Json;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Protocol;

namespace ObCompanion.Core.Engine
{
    /// <summary>
    /// "Diagnostikani yuborish" (tray): xotiradagi jurnal + holat serverning ochiq kaliti bilan shifrlanib (X25519 + AES-256-GCM) yuboriladi
    /// (POST /api/desktop/v1/diag, ob-docs/spec/desktop-diag-endpoint.md). Faqat server ocha oladi; ochiq matnda shaxsiy ma'lumot, token, imzo yo'q.
    /// </summary>
    public sealed partial class CompanionEngine : IDiagTarget
    {
        private int _diagBusy;
        private volatile string _diagState = "";

        public const int DiagMaxLines = 300;

        private JsonObject? _diagSnap;
        private int _diagQueued;

        /// <summary>Tray tugmasi: jurnal HOZIR olinadi (uzilish paytidagi qatorlar yo'qolmasin); server yetilmasa navbatda turadi va ulanish tiklangach o'zi yuboriladi.</summary>
        public void RequestDiag()
        {
            if (Interlocked.Exchange(ref _diagBusy, 1) == 1) return;
            _diagSnap = BuildDiagDoc();
            StartDiagSend();
        }

        /// <summary>Ulanish tiklandi: navbatdagi diagnostika bo'lsa yuboriladi.</summary>
        private void FlushQueuedDiag()
        {
            if (Volatile.Read(ref _diagQueued) == 0 || DeviceId == null) return;
            if (Interlocked.Exchange(ref _diagBusy, 1) == 1) return;
            StartDiagSend();
        }

        private void StartDiagSend()
        {
            _diagState = "sending";
            InfoChanged?.Invoke();
            CancellationToken ct;
            lock (_lock) ct = _cts?.Token ?? CancellationToken.None;
            var doc = _diagSnap ?? BuildDiagDoc();
            _ = Task.Run(async () =>
            {
                int res = 0;
                try { res = await SendDiagAsync(ct, doc).ConfigureAwait(false); }
                catch (OperationCanceledException) { }
                catch (Exception e) when (!(e is OutOfMemoryException)) { Log(LogLevel.Warn, "diag: " + e.GetType().Name); }
                finally
                {
                    Volatile.Write(ref _diagQueued, res < 0 ? 1 : 0);
                    if (res >= 0) _diagSnap = null;
                    _diagState = res > 0 ? "sent" : res < 0 ? "queued" : "failed";
                    Interlocked.Exchange(ref _diagBusy, 0);
                    InfoChanged?.Invoke();
                    // natija tray'da bir necha soniya ko'rinadi, keyin bo'shatiladi (navbat holati qoladi)
                    if (res >= 0) _ = Task.Delay(30_000).ContinueWith(_ => { if (_diagBusy == 0 && Volatile.Read(ref _diagQueued) == 0) _diagState = ""; }, TaskScheduler.Default);
                }
            });
        }

        /// <summary>Ochiq matn (gzip'dan oldin): versiya, holat, so'nggi jurnal qatorlari. device_id ham, IP ham, imzo ham yo'q.</summary>
        internal JsonObject BuildDiagDoc()
        {
            var lines = new List<JsonValue>();
            if (_o.Log is RingLog ring)
            {
                var snap = ring.Snapshot();
                for (int i = Math.Max(0, snap.Count - DiagMaxLines); i < snap.Count; i++) lines.Add(JsonValue.Str(snap[i]));
            }
            var st = Status();
            return new JsonObject().Set("v", 1).Set("ts", _api.ServerNowMs)
                .Set("app", JsonValue.Obj(new JsonObject().Set("version", _o.AppVersion).Set("build", _o.Build).Set("platform", _o.Platform).Set("arch", _o.Arch)))
                .Set("status", JsonValue.Obj(new JsonObject().Set("state", st.State).Set("phase", st.Phase).Set("error", st.Error).Set("dk", st.Dk).Set("blocked", st.Blocked)))
                .Set("log", JsonValue.Arr(lines));
        }

        /// <returns>1 = yuborildi, 0 = xato (qayta urinmaymiz), -1 = tarmoq/config yo'q: navbatda qoladi.</returns>
        private async Task<int> SendDiagAsync(CancellationToken ct, JsonObject doc)
        {
            if (DeviceId == null) { Log(LogLevel.Info, "diag: qurilma ro'yxatdan o'tmagan"); return 0; }
            for (int attempt = 0; attempt < 2; attempt++)
            {
                var s = _config.Effective(_api.ServerNowMs);
                if (s.DiagPubKey == null || s.DiagKid == null)
                {
                    bool noCfg = !_config.Current.FromServer; // config hali kelmagan = server yetilmagan: navbat; config bor, kalit yo'q = server sozlanmagan
                    Log(LogLevel.Info, noCfg ? "diag: config yo'q, navbatda" : "diag: server kaliti config'da yo'q");
                    return noCfg ? -1 : 0;
                }
                var plain = DiagEnvelope.Gzip(Util.Codec.Utf8(JsonWriter.Write(doc)));
                var env = DiagEnvelope.Seal(s.DiagPubKey, s.DiagKid, DeviceId, plain);
                var r = await _api.SignedAsync(HttpMethod.Post, "/api/desktop/v1/diag", env, DeviceId, Signer, ct).ConfigureAwait(false);
                if (r.Ok) { Log(LogLevel.Info, "diag: yuborildi"); return 1; }
                Log(LogLevel.Warn, "diag: " + (string.IsNullOrEmpty(r.ErrorCode) ? "status " + r.Status : r.ErrorCode));
                if (r.ErrorCode == "diag_kid_unknown" && attempt == 0)
                {
                    // kalit almashgan: configni yangilab bir marta qayta urinamiz
                    var c = await _api.SignedAsync(HttpMethod.Get, "/api/desktop/v1/config", null, DeviceId, Signer, ct).ConfigureAwait(false);
                    if (c.Ok) { ApplyConfig(c.Data!); continue; }
                }
                return r.Status == 0 ? -1 : 0;
            }
            return 0;
        }
    }
}
