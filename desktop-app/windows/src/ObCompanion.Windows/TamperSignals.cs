using System.Diagnostics;
using System.Threading;

namespace ObCompanion.Windows
{
    /// <summary>
    /// Boshqa modullar (mahalliy port chaqiruvchi tekshiruvi) qo'ygan tamper signallari: keyingi heartbeat/intent hisobotiga flag sifatida kiradi.
    /// Qisqa muddat (10 daqiqa) ichida ko'rilgan bo'lsa faol; yo'qolgach flag ham ketadi.
    /// </summary>
    internal static class TamperSignals
    {
        private const long WindowMs = 10 * 60_000L;
        private static long _browserDebugAt = long.MinValue;

        private static long NowMs() => Stopwatch.GetTimestamp() * 1000L / Stopwatch.Frequency;

        internal static void MarkBrowserDebug() => Interlocked.Exchange(ref _browserDebugAt, NowMs());

        internal static bool BrowserDebugActive
        {
            get { long t = Interlocked.Read(ref _browserDebugAt); return t != long.MinValue && NowMs() - t < WindowMs; }
        }
    }
}
