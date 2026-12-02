using System;
using System.Collections.Generic;
using System.Globalization;

namespace ObCompanion.Core.Protocol
{
    /// <summary>Kichik deterministik qoidalar (spec/test-vectors/misc.json, reg_number.json).</summary>
    public static class Rules
    {
        public const string Crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

        /// <summary>Origin allowlist: aniq, katta-kichik harfga sezgir moslik (normallashtirish YO'Q: "https://X/" ham, katta harf ham rad).</summary>
        public static bool OriginAllowed(string? origin, IList<string> allow)
        {
            if (origin == null || origin.Length == 0 || origin == "null") return false;
            foreach (var a in allow) if (string.Equals(origin, a, StringComparison.Ordinal)) return true;
            return false;
        }

        /// <summary>Host sarlavhasi (DNS rebinding himoyasi): faqat 127.0.0.1:port, localhost:port, [::1]:port.</summary>
        public static bool HostAllowed(string? host, int port)
        {
            if (host == null) return false;
            string p = ":" + port.ToString(CultureInfo.InvariantCulture);
            return host == "127.0.0.1" + p || host == "localhost" + p || host == "[::1]" + p;
        }

        /// <summary>Soat farqi chegarasi: |ts - now| &lt;= skew_s * 1000.</summary>
        public static bool ClockOk(long tsMs, long nowMs, int skewS) => Math.Abs(tsMs - nowMs) <= skewS * 1000L;

        /// <summary>OB-XXXX-XXXX-C (Crockford base32 + vaznli nazorat belgisi; server DeviceRegistry::regNumberValid bilan bir xil).</summary>
        public static bool RegNumberValid(string? reg)
        {
            if (reg == null || reg.Length != 14 || !reg.StartsWith("OB-", StringComparison.Ordinal) || reg[7] != '-' || reg[12] != '-') return false;
            string body = reg.Substring(3, 4) + reg.Substring(8, 4);
            int sum = 0;
            for (int i = 0; i < 8; i++)
            {
                int v = Crockford.IndexOf(body[i]);
                if (v < 0) return false;
                sum += v * (i + 1);
            }
            return Crockford.IndexOf(reg[13]) >= 0 && Crockford[sum % 32] == reg[13];
        }
    }
}
