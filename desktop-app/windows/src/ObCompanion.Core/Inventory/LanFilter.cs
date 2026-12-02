using System.Net;
using System.Net.Sockets;

namespace ObCompanion.Core.Inventory
{
    /// <summary>Faqat ichki manzillar: RFC1918, 100.64/10 (CGNAT), 169.254/16, IPv6 ULA fc00::/7 va link-local fe80::/10.</summary>
    public static class LanFilter
    {
        public static bool IsLan(IPAddress ip)
        {
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                var b = ip.GetAddressBytes();
                if (b[0] == 10) return true;
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
                if (b[0] == 192 && b[1] == 168) return true;
                if (b[0] == 169 && b[1] == 254) return true;
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
                return false;
            }
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                var b = ip.GetAddressBytes();
                if ((b[0] & 0xFE) == 0xFC) return true;
                if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;
            }
            return false;
        }
    }
}
