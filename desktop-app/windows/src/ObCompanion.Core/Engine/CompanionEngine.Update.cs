using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Json;
using ObCompanion.Core.Net;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.State;

namespace ObCompanion.Core.Engine
{
    /// <summary>Avtomatik yangilanishning platforma qismi (Windows: WinVerifyTrust + msiexec, xizmat SYSTEM sifatida).</summary>
    public interface IUpdatePlatform
    {
        /// <summary>Yuklash papkasi (faqat SYSTEM + Administrators yoza oladi: o'rnatishdan oldin almashtirib bo'lmaydi).</summary>
        string StagingDir { get; }
        /// <summary>OS imzosi: code_sig (valid | untrusted_root | invalid | unsigned | error) va imzolovchi leaf sertifikat SHA-256 (hex) yoki null.</summary>
        (string codeSig, string? signer) Verify(string path);
        /// <summary>Jim o'rnatish (Windows: msiexec /i FILE /qn /norestart /l*v LOG). Qaytaradi: chiqish kodi (0 / 3010 = muvaffaqiyat).</summary>
        int Install(string path);
    }

    /// <summary>
    /// Avtomatik yangilanish mijozi (PROTOCOL §4.5, CRYPTO-v2 §12; K7). Faqat bootstrap "update.enabled" + platforma berilganda ishlaydi,
    /// aks holda brauzer yo'li (tray "Holat" -&gt; rasmiy yuklash sahifasi). Oqim: update/check (DSK imzoli) -&gt; KRL (ixtiyoriy) -&gt;
    /// qaror (manifest/rollout/pasaytirish) -&gt; update/file/{token} (faqat base_url, DSK imzoli) -&gt; SHA-256 + hajm -&gt; Authenticode -&gt;
    /// imzolovchi pini -&gt; msiexec /qn (MSI tranzaksiyasi: xato = eski versiya qoladi) -&gt; update/report. Ovoz paytida o'rnatilmaydi.
    /// </summary>
    public sealed partial class CompanionEngine
    {
        private static readonly Regex DownloadPath = new Regex("^/api/desktop/v1/update/file/[A-Za-z0-9_-]{32}$", RegexOptions.CultureInvariant);
        private readonly SemaphoreSlim _updWake = new SemaphoreSlim(0, 1);
        private Task? _updLoop;
        private bool _installedThisRun; // msiexec 0 qaytardi: natijani faqat keyingi ishga tushish (yangi versiya) hisobot qiladi

        /// <summary>"" | "install" (yuklanmoqda/o'rnatilmoqda) | "failed" (avtomatik yangilash o'tmadi: brauzer yo'li).</summary>
        public string UpdatePhase { get; private set; } = "";
        /// <summary>Oxirgi natija (diagnostika, E2E): none | wait/&lt;kod&gt; | rejected/&lt;kod&gt; | installing/&lt;versiya&gt; | failed/&lt;kod&gt; | reported/&lt;natija&gt;.</summary>
        public string? LastUpdateResult { get; private set; }
        public bool AutoUpdateEnabled => _o.Update != null && _o.Bootstrap.UpdateEnabled;

        private void StartUpdateLoop(CancellationToken ct)
        {
            if (!AutoUpdateEnabled) return;
            _updLoop = Task.Run(() => UpdateLoopAsync(ct));
        }

        private void WakeUpdate() { try { _updWake.Release(); } catch (SemaphoreFullException) { } }

        private async Task UpdateLoopAsync(CancellationToken ct)
        {
            long delay = _o.UpdateFirstDelayMs;
            while (!ct.IsCancellationRequested)
            {
                try { await _updWake.WaitAsync((int)Math.Min(delay, int.MaxValue), ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
                var s = _sm.Current;
                if (DeviceId == null || !(s == CompanionState.Online || s == CompanionState.UpdateRequired || s == CompanionState.Offline || s == CompanionState.Connecting))
                {
                    delay = Math.Min(60_000L, _o.UpdateRetryMs);
                    continue;
                }
                try { delay = await UpdateOnceAsync(ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
                catch (Exception e) when (!(e is OutOfMemoryException))
                {
                    Log(LogLevel.Warn, "yangilanish: " + e.GetType().Name + ": " + (e.Message.Length > 120 ? e.Message.Substring(0, 120) : e.Message));
                    SetUpdatePhase(_sm.Current == CompanionState.UpdateRequired ? "failed" : "");
                    delay = _o.UpdateRetryMs;
                }
            }
        }

        private void SetUpdatePhase(string p)
        {
            if (UpdatePhase == p) return;
            UpdatePhase = p;
            InfoChanged?.Invoke();
        }

        /// <summary>Bitta tsikl. Qaytaradi: keyingi tekshiruvgacha kechikish (ms).</summary>
        internal async Task<long> UpdateOnceAsync(CancellationToken ct)
        {
            string dev = DeviceId!;
            await ReportPendingAsync(dev, ct).ConfigureAwait(false);
            if (_openOffer != null) return 5 * 60_000L; // ovoz imzolanayotganda o'rnatilmaydi

            var req = new JsonObject().Set("platform", _o.Platform).Set("arch", _o.Arch).Set("channel", _o.Bootstrap.Channel).Set("current_version", _o.AppVersion);
            var r = await _api.SignedAsync(HttpMethod.Post, "/api/desktop/v1/update/check", req, dev, Signer, ct).ConfigureAwait(false);
            if (!r.Ok)
            {
                LastUpdateResult = "none/" + r.ErrorCode;
                if (r.ErrorCode == "update_unavailable" || r.Status == 404) { SetUpdatePhase(""); return _o.UpdateCheckIntervalMs; }
                return Math.Max(_o.UpdateRetryMs, r.RetryAfterS * 1000);
            }
            var d = r.Data!;
            var manifest = d.Obj("manifest");
            var rollout = d.Obj("rollout");
            await RefreshKrlAsync(ct).ConfigureAwait(false);
            var input = new UpdateInput
            {
                Now = _api.ServerNowMs, Platform = _o.Platform, Arch = _o.Arch, DeviceId = dev, Installed = _o.AppVersion,
                Manifest = manifest, Rollout = rollout, RelKcert = d.ObjOrNull("rel_kc"), RolloutKcert = d.ObjOrNull("upd_kc"),
                Channel = _o.Bootstrap.KeyChannel, Roots = _o.Bootstrap.UpdateRoots, Revoked = KrlRevoked(), BuildPins = _o.Bootstrap.UpdateSigners,
            };
            var (action, code) = UpdatePolicy.Decide(input);
            string version = manifest.StrOrNull("version") ?? "0.0.0";
            if (action == "wait") { LastUpdateResult = "wait/" + code; return _o.UpdateRetryMs; }
            var failed = _st.ObjOrNull("upd_failed");
            if (failed != null && failed.StrOrNull("version") == version && _api.ServerNowMs - failed.LongOr("at", 0) < 24 * 3_600_000L)
            {
                LastUpdateResult = "skip/failed_recently";
                return _o.UpdateCheckIntervalMs;   // shu versiya yaqinda orqaga qaytgan: qayta urinmaymiz
            }
            if (action == "reject") return await RejectAsync(dev, version, code!, null, ct).ConfigureAwait(false);

            var dl = d.ObjOrNull("download");
            string? url = dl?.StrOrNull("url");
            string? file = manifest.StrOrNull("file");
            if (url == null || !DownloadPath.IsMatch(url) || !UpdatePolicy.SafeFileName(file, ".msi"))
                return await RejectAsync(dev, version, "bad_download", null, ct).ConfigureAwait(false);

            SetUpdatePhase("install");
            string dir = _o.Update!.StagingDir;
            Directory.CreateDirectory(dir);
            foreach (var old in Directory.GetFiles(dir)) { try { File.Delete(old); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
            string path = Path.Combine(dir, file!);
            var (err, sha, size) = await _api.DownloadAsync(url, dev, Signer, path, manifest.Long("size"), ct).ConfigureAwait(false);
            if (err != null)
            {
                TryDelete(path);
                SetUpdatePhase("");
                LastUpdateResult = "download/" + err;
                Log(LogLevel.Warn, "yangilanish yuklanmadi: " + err);
                if (err == "too_large") return await RejectAsync(dev, version, "E-UP-2", null, ct).ConfigureAwait(false);
                return err == "update_token_gone" ? 60_000 : _o.UpdateRetryMs;
            }
            var (codeSig, signer) = _o.Update.Verify(path);
            input.FileSha256 = sha;
            input.FileSize = size;
            // dev/LAN build: o'z-imzoli sertifikat (ildiz ishonchsiz) qabul; imzolovchi pini (E-UP-4) baribir majburiy. Prod: faqat "valid".
            input.OsSigValid = codeSig == "valid" || (!_o.Bootstrap.Prod && codeSig == "untrusted_root");
            input.OsSigner = signer;
            (action, code) = UpdatePolicy.Decide(input);
            if (action != "install") return await RejectAsync(dev, version, code ?? "E-UP-1", path, ct).ConfigureAwait(false);

            // O'rnatish: avval kutilayotgan natija saqlanadi (MSI xizmatni to'xtatadi; yangi versiya ishga tushgach hisobot beradi)
            lock (_stLock) { _st.Set("upd_pending", new JsonObject().Set("version", version).Set("at", _api.ServerNowMs).W()); SaveState(); }
            LastUpdateResult = "installing/" + version;
            Log(LogLevel.Info, "yangilanish o'rnatilmoqda: " + version);
            int rc = await Task.Run(() => _o.Update.Install(path), ct).ConfigureAwait(false);
            if (rc == 0 || rc == 3010)
            {
                _installedThisRun = true;
                Log(LogLevel.Info, "msiexec: " + rc);
                return _o.UpdateCheckIntervalMs; // xizmat odatda shu paytgacha to'xtatilgan; keyingi start hisobot beradi
            }
            lock (_stLock) { _st = Without(_st, "upd_pending"); SaveState(); }
            TryDelete(path);
            Log(LogLevel.Warn, "msiexec xatosi: " + rc + " (eski versiya qoldi)");
            LastUpdateResult = "failed/msi_" + rc;
            SetUpdatePhase(_sm.Current == CompanionState.UpdateRequired ? "failed" : "");
            await ReportAsync(dev, version, "failed", "msi_" + rc, ct).ConfigureAwait(false);
            return _o.UpdateRetryMs;
        }

        private async Task<long> RejectAsync(string dev, string version, string code, string? path, CancellationToken ct)
        {
            if (path != null) TryDelete(path);
            LastUpdateResult = "rejected/" + code;
            Log(LogLevel.Warn, "yangilanish rad etildi: " + code);
            SetUpdatePhase(_sm.Current == CompanionState.UpdateRequired ? "failed" : "");
            await ReportAsync(dev, version, "rejected", code, ct).ConfigureAwait(false);
            return _o.UpdateCheckIntervalMs;
        }

        /// <summary>Oldingi o'rnatish natijasi: joriy versiya &gt;= kutilgan = installed, aks holda failed/msi_rollback (MSI orqaga qaytardi).</summary>
        private async Task ReportPendingAsync(string dev, CancellationToken ct)
        {
            var p = _st.ObjOrNull("upd_pending");
            if (p == null || _installedThisRun) return;
            string v = p.StrOrNull("version") ?? "0.0.0";
            bool ok = Util.AppVersion.TryParse(v, out var pv) && Util.AppVersion.Parse(_o.AppVersion) >= pv;
            var res = await ReportAsync(dev, v, ok ? "installed" : "failed", ok ? null : "msi_rollback", ct).ConfigureAwait(false);
            if (res.Ok || (res.Status >= 400 && res.Status < 500))
            {
                _st = Without(_st, "upd_pending");
                // MSI orqaga qaytardi: shu versiya qayta-qayta yuklanib o'rnatilmasin (24 soat kutiladi; boshqa versiya chiqsa darhol)
                _st = ok ? Without(_st, "upd_failed") : _st.Set("upd_failed", new JsonObject().Set("version", v).Set("at", _api.ServerNowMs).W());
                SaveState();
            }
            LastUpdateResult = "reported/" + (ok ? "installed" : "failed");
        }

        private Task<ApiResult> ReportAsync(string dev, string version, string result, string? code, CancellationToken ct)
        {
            var body = new JsonObject().Set("version", Util.AppVersion.TryParse(version, out var v) ? v.ToString() : "0.0.0").Set("result", result);
            if (code != null) body.Set("code", code.Length > 40 ? code.Substring(0, 40) : code);
            return _api.SignedAsync(HttpMethod.Post, "/api/desktop/v1/update/report", body, dev, Signer, ct);
        }

        /// <summary>KRL (CRYPTO-v2 §3.3): GET /api/desktop/v2/krl, ROOT imzosi, seq monoton; yo'q/xato = saqlangani qoladi.</summary>
        private async Task RefreshKrlAsync(CancellationToken ct)
        {
            var k = await _api.GetAsync(BaseUrl.KrlPath, ct).ConfigureAwait(false);
            if (!k.Ok) return;
            long held = _st.LongOr("krl_seq", 0);
            var chk = KeyCerts.CheckKrl(k.Data!, _o.Bootstrap.KeyChannel, _o.Bootstrap.UpdateRoots, held);
            if (chk != "ok") { Log(LogLevel.Warn, "krl rad: " + chk); return; }
            long seq = k.Data!.Long("seq");
            if (seq == held) return;
            var rev = new List<JsonValue>();
            foreach (var x in k.Data.ArrOrNull("revoked") ?? new List<JsonValue>()) if (x.Kind == JsonKind.String && rev.Count < 256) rev.Add(x);
            lock (_stLock) { _st.Set("krl_seq", seq).Set("krl_revoked", JsonValue.Arr(rev)); SaveState(); }
        }

        private List<string> KrlRevoked()
        {
            var r = new List<string>();
            foreach (var x in _st.ArrOrNull("krl_revoked") ?? new List<JsonValue>()) if (x.Kind == JsonKind.String) r.Add(x.AsString());
            return r;
        }

        private static void TryDelete(string p)
        {
            try { File.Delete(p); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
