using System;
using System.Collections.Generic;
using System.Globalization;

namespace ObCompanion.Core.Platform
{
    /// <summary>
    /// Release jurnali: faqat XOTIRADAGI halqa (oxirgi N qator), diskka hech narsa yozilmaydi (egasi talabi). Jurnalga sir yozilmaydi
    /// (CRYPTO §11). Ixtiyoriy ichki jurnal (dev build'dagi fayl) ga ham uzatadi.
    /// </summary>
    public sealed class RingLog : ILog
    {
        private readonly object _lock = new object();
        private readonly string[] _ring;
        private readonly ILog? _inner;
        private int _next, _count;

        public RingLog(int capacity = 256, ILog? inner = null)
        {
            _ring = new string[Math.Max(8, capacity)];
            _inner = inner;
        }

        public void Write(LogLevel level, string message)
        {
            string line = DateTime.UtcNow.ToString("HH:mm:ss", CultureInfo.InvariantCulture) + " " + level.ToString().ToUpperInvariant() + " "
                + (message.Length > 300 ? message.Substring(0, 300) : message).Replace('\r', ' ').Replace('\n', ' ');
            lock (_lock)
            {
                _ring[_next] = line;
                _next = (_next + 1) % _ring.Length;
                if (_count < _ring.Length) _count++;
            }
            _inner?.Write(level, message);
        }

        /// <summary>Oxirgi qatorlar (eski -&gt; yangi).</summary>
        public List<string> Snapshot()
        {
            lock (_lock)
            {
                var r = new List<string>(_count);
                int start = (_next - _count + _ring.Length) % _ring.Length;
                for (int i = 0; i < _count; i++) r.Add(_ring[(start + i) % _ring.Length]);
                return r;
            }
        }
    }
}
