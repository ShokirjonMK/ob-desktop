using System;
using System.Collections.Generic;
using System.Globalization;

namespace ObCompanion.Core.I18n
{
    /// <summary>
    /// Oddiy kalit=qiymat til fayllari (uz standart). Yo'q kalit standart tildan, u ham bo'lmasa kalitning o'zi qaytadi.
    /// </summary>
    public sealed class Strings
    {
        public static readonly string[] Languages = { "uz", "oz", "ru", "en", "kp" };
        public const string Default = "uz";

        private readonly Dictionary<string, string> _cur;
        private readonly Dictionary<string, string> _fallback;

        public string Language { get; }

        public Strings(string language, Dictionary<string, string> current, Dictionary<string, string> fallback)
        {
            Language = language;
            _cur = current;
            _fallback = fallback;
        }

        public string this[string key]
        {
            get
            {
                if (_cur.TryGetValue(key, out var v)) return v;
                if (_fallback.TryGetValue(key, out v)) return v;
                return key;
            }
        }

        public string Format(string key, params object[] args) => string.Format(CultureInfo.InvariantCulture, this[key], args);

        public static Dictionary<string, string> Parse(string text)
        {
            var d = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var raw in text.Split('\n'))
            {
                var line = raw.TrimEnd('\r');
                if (line.Length == 0 || line[0] == '#') continue;
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                d[line.Substring(0, eq).Trim()] = line.Substring(eq + 1).Replace("\\n", "\n");
            }
            return d;
        }

        /// <summary>Tizim UI tili bo'yicha taxmin; topilmasa uz.</summary>
        public static string Normalize(string? lang)
        {
            if (string.IsNullOrEmpty(lang)) return Default;
            string l = lang!.ToLowerInvariant();
            foreach (var x in Languages) if (l == x) return x;
            if (l.StartsWith("uz-cyrl", StringComparison.Ordinal)) return "oz";
            if (l.StartsWith("uz", StringComparison.Ordinal)) return "uz";
            if (l.StartsWith("ru", StringComparison.Ordinal)) return "ru";
            if (l.StartsWith("en", StringComparison.Ordinal)) return "en";
            if (l.StartsWith("kaa", StringComparison.Ordinal)) return "kp";
            return Default;
        }
    }
}
