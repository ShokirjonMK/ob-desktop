using System;

namespace ObCompanion.Core.Net
{
    /// <summary>
    /// Qayta ulanish kechikishi: eksponentsial o'sish + to'liq jitter ("full jitter"),
    /// server bergan <c>retry_after</c> har doim pastki chegara sifatida hurmat qilinadi.
    /// Barcha chegaralar serverdagi konfiguratsiyadan keladi.
    /// </summary>
    public sealed class Backoff
    {
        private readonly Func<double> _rand;
        private int _attempt;

        public long BaseMs { get; }
        public long CapMs { get; }

        public Backoff(long baseMs, long capMs, Func<double>? rand = null)
        {
            if (baseMs <= 0) throw new ArgumentOutOfRangeException(nameof(baseMs));
            if (capMs < baseMs) throw new ArgumentOutOfRangeException(nameof(capMs));
            BaseMs = baseMs;
            CapMs = capMs;
            _rand = rand ?? DefaultRandom;
        }

        public int Attempt => _attempt;

        /// <summary>Keyingi kutish (ms). <paramref name="retryAfterMs"/> berilsa, natija undan kichik bo'lmaydi.</summary>
        public long Next(long retryAfterMs = 0)
        {
            double ceiling = Math.Min(CapMs, BaseMs * Math.Pow(2, Math.Min(_attempt, 30)));
            _attempt++;
            double r = _rand();
            if (r < 0 || r >= 1) r = 0;
            long delay = (long)(r * ceiling);
            if (retryAfterMs > 0)
            {
                long ra = Math.Min(retryAfterMs, 3_600_000L);
                if (delay < ra) delay = ra;
            }
            return delay;
        }

        /// <summary>Muvaffaqiyatli ulanishdan keyin chaqiriladi.</summary>
        public void Reset() => _attempt = 0;

        private static readonly object RandLock = new object();
        private static readonly Random Shared = new Random(Guid.NewGuid().GetHashCode());

        private static double DefaultRandom()
        {
            lock (RandLock) return Shared.NextDouble();
        }
    }
}
