using System;
using System.Globalization;

namespace ObCompanion.Core.Util
{
    /// <summary>Semver uchligi (MAJOR.MINOR.PATCH), faqat raqamli; taqqoslash uchun.</summary>
    public readonly struct AppVersion : IComparable<AppVersion>, IEquatable<AppVersion>
    {
        public int Major { get; }
        public int Minor { get; }
        public int Patch { get; }

        public AppVersion(int major, int minor, int patch) { Major = major; Minor = minor; Patch = patch; }

        public static bool TryParse(string? s, out AppVersion v)
        {
            v = default;
            if (string.IsNullOrEmpty(s)) return false;
            string core = s!;
            int cut = core.IndexOfAny(new[] { '-', '+' });
            if (cut >= 0) core = core.Substring(0, cut);
            var p = core.Split('.');
            if (p.Length != 3) return false;
            var n = new int[3];
            for (int i = 0; i < 3; i++)
            {
                if (p[i].Length == 0 || p[i].Length > 9) return false;
                foreach (char c in p[i]) if (c < '0' || c > '9') return false;
                if (p[i].Length > 1 && p[i][0] == '0') return false;
                n[i] = int.Parse(p[i], CultureInfo.InvariantCulture);
            }
            v = new AppVersion(n[0], n[1], n[2]);
            return true;
        }

        public static AppVersion Parse(string s) => TryParse(s, out var v) ? v : throw new FormatException("versiya noto'g'ri: " + s);

        public int CompareTo(AppVersion o)
        {
            if (Major != o.Major) return Major.CompareTo(o.Major);
            if (Minor != o.Minor) return Minor.CompareTo(o.Minor);
            return Patch.CompareTo(o.Patch);
        }

        public bool Equals(AppVersion o) => CompareTo(o) == 0;
        public override bool Equals(object? obj) => obj is AppVersion o && Equals(o);
        public override int GetHashCode() => (Major * 1000003) ^ (Minor * 1009) ^ Patch;
        public static bool operator <(AppVersion a, AppVersion b) => a.CompareTo(b) < 0;
        public static bool operator >(AppVersion a, AppVersion b) => a.CompareTo(b) > 0;
        public static bool operator <=(AppVersion a, AppVersion b) => a.CompareTo(b) <= 0;
        public static bool operator >=(AppVersion a, AppVersion b) => a.CompareTo(b) >= 0;
        public static bool operator ==(AppVersion a, AppVersion b) => a.Equals(b);
        public static bool operator !=(AppVersion a, AppVersion b) => !a.Equals(b);

        public override string ToString() => string.Format(CultureInfo.InvariantCulture, "{0}.{1}.{2}", Major, Minor, Patch);
    }
}
