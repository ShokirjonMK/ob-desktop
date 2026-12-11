#nullable enable
using System;

namespace ObCompanion.Core.Protocol
{
    /// <summary>PROTOCOL §2.7: kutish va qayta urinish qoidalari (sof funksiyalar; vektor client-rules.json, V27).</summary>
    public static class ClientRules
    {
        public const long RetryAfterCapMs = 3_600_000L, PausedMinMs = 15 * 60_000L, PausedMaxMs = 6 * 3_600_000L;
        public const double JitterMax = 0.2;

        /// <summary>+0..20% (u = [0,1)); manfiy (cheksiz) va 0 o'zgarmaydi.</summary>
        public static long Jitter(long ms, double u) => ms <= 0 ? ms : ms + (long)(u * JitterMax * ms);

        /// <summary>backoff va Retry-After (1 soatgacha) ning kattasi.</summary>
        private static long AtLeastRetryAfter(long backoffMs, long retryAfterS)
            => Math.Max(backoffMs, Math.Min(Math.Max(0, retryAfterS), RetryAfterCapMs / 1000) * 1000);

        public static long RetryAfterWait(long backoffMs, long retryAfterS, double u) => Jitter(AtLeastRetryAfter(backoffMs, retryAfterS), u);

        /// <summary>register begin|finish rad javobi: 4xx = kamida floor + jitter va qo'lda urinish ham kutadi (hold).</summary>
        public static (long WaitMs, bool Hold) RegistrationWait(int status, long retryAfterS, long backoffMs, double u, long floorMs)
        {
            long d = AtLeastRetryAfter(backoffMs, retryAfterS);
            return status >= 400 && status < 500 ? (Jitter(Math.Max(d, floorMs), u), true) : (d, false);
        }

        public static long RegistrationPausedWait(long retryAfterS) => Math.Min(PausedMaxMs, Math.Max(retryAfterS * 1000, PausedMinMs));

        public static bool ConfigNeedsRefresh(long nowMs, long expiresAtMs, long aheadMs) => expiresAtMs - nowMs < aheadMs;

        /// <summary>v1 REST intent: shu tananing qayta yuborilishigacha kutish (ms) yoki null = to'xtash.</summary>
        public static int? IntentRetryDelayMs(int status, int retriesDone, long nowMs, long offerExpiresMs, bool cancelled)
        {
            if (cancelled || nowMs >= offerExpiresMs || retriesDone >= 2 || (status != 0 && status < 500)) return null;
            return retriesDone == 0 ? 300 : 1000;
        }
    }
}
