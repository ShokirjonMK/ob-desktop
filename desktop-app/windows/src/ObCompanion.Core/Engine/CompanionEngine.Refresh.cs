using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.Platform;
using ObCompanion.Core.State;

namespace ObCompanion.Core.Engine
{
    public sealed partial class CompanionEngine
    {
        /// <summary>
        /// Onlayn turganda: imzolangan config muddati tugashidan oldin uni o'zimiz so'raymiz (server faqat seq o'zgarganda push qiladi; muddati o'tgan
        /// config eng qattiq standartga qaytaradi va obvote:// so'rovlari tashlanadi) hamda e'lon qilingan yangi base manzilini taymer bilan sinaymiz.
        /// Holat mashinasiga tegmaydi: xato bo'lsa keyingi tekshiruvda qayta uriniladi.
        /// </summary>
        private async Task RefreshLoopAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try { await Task.Delay((int)Math.Min(_o.ConfigRefreshCheckMs, int.MaxValue), ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
                try
                {
                    if (DeviceId == null || _sm.Current != CompanionState.Online) continue;
                    if (ClientRules.ConfigNeedsRefresh(_api.ServerNowMs, _config.ExpiresAt, _o.ConfigRefreshAheadMs))
                    {
                        var r = await _api.SignedAsync(HttpMethod.Get, "/api/desktop/v1/config", null, DeviceId!, Signer, ct).ConfigureAwait(false);
                        if (r.Ok) ApplyConfig(r.Data!);
                        else Log(LogLevel.Warn, "config yangilash: " + (string.IsNullOrEmpty(r.ErrorCode) ? "status " + r.Status : r.ErrorCode));
                    }
                    if (_pendingBase != null && await MaybeProbeBaseAsync(ct).ConfigureAwait(false)) { _ws?.Dispose(); Wake(); }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
                catch (Exception e) when (!(e is OutOfMemoryException)) { Log(LogLevel.Warn, "yangilash sikli: " + e.GetType().Name); }
            }
        }
    }
}
