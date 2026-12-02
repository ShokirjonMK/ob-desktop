using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Net
{
    /// <summary>
    /// Tizim proksisi (K9). Platforma qatlami (Windows: WinHTTP/IE sozlamasi, PAC) amalga oshiradi; null = to'g'ridan-to'g'ri.
    /// Proksi faqat transport: TLS pinlari va imzolar proksi orqali ham o'zgarmaydi (TLS inspeksiya = pin mos emas = DK-NET-2).
    /// </summary>
    public interface IProxyResolver
    {
        /// <summary>Manzil uchun proksi (http://host:port) yoki null (to'g'ridan-to'g'ri). Tez bo'lishi kerak (kesh).</summary>
        Uri? ProxyFor(Uri target);
        /// <summary>Keshni tashlash ("Qayta ulash", tarmoq xatosi).</summary>
        void Invalidate();
    }

    /// <summary>Proksisiz.</summary>
    public sealed class DirectProxy : IProxyResolver
    {
        public static readonly DirectProxy Instance = new DirectProxy();
        public Uri? ProxyFor(Uri target) => null;
        public void Invalidate() { }
    }

    /// <summary>Belgilangan proksi (testlar va HKLM siyosati).</summary>
    public sealed class FixedProxy : IProxyResolver
    {
        private readonly Uri _proxy;
        public FixedProxy(Uri proxy) { _proxy = proxy; }
        public Uri? ProxyFor(Uri target) => _proxy;
        public void Invalidate() { }
    }

    /// <summary>
    /// HttpClientHandler uchun IWebProxy (har so'rovda resolver). W-03: proksiga HECH QACHON credential yuborilmaydi (xizmatda
    /// DefaultCredentials = kompyuter hisobi COMPUTER$ NTLM/Kerberos: hujumchi proksisi uni relay qilishi mumkin). 407 = proxy_auth (DK-NET-3).
    /// </summary>
    public sealed class ResolverWebProxy : IWebProxy
    {
        private readonly IProxyResolver _r;
        public ResolverWebProxy(IProxyResolver r) { _r = r; }
        /// <summary>Doim null: o'rnatish e'tiborsiz qoldiriladi.</summary>
        public ICredentials? Credentials { get => null; set { } }
        public Uri GetProxy(Uri destination) => _r.ProxyFor(destination) ?? destination;
        public bool IsBypassed(Uri host) => _r.ProxyFor(host) == null;
    }

    /// <summary>WinHTTP/WinINet proksi qatorlarini tanlash (sof mantiq, testlanadi).</summary>
    public static class ProxyList
    {
        /// <summary>
        /// proxy: "host:port" | "http://host:port" | "http=h1:p1;https=h2:p2" (bo'shliq yoki ';' bilan). bypass: "*.uz;10.*;&lt;local&gt;".
        /// target sxemasi: wss/https -&gt; "https", ws/http -&gt; "http". Loopback har doim to'g'ridan-to'g'ri. socks= e'tiborsiz.
        /// </summary>
        public static Uri? Pick(string? proxy, string? bypass, Uri target)
        {
            if (string.IsNullOrWhiteSpace(proxy) || IsLoopback(target.Host) || Bypassed(bypass, target.Host)) return null;
            string want = target.Scheme == "wss" || target.Scheme == "https" ? "https" : "http";
            Uri? generic = null, specific = null;
            foreach (var raw in proxy!.Split(new[] { ';', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string e = raw.Trim();
                int eq = e.IndexOf('=');
                if (eq > 0)
                {
                    string scheme = e.Substring(0, eq).ToLowerInvariant();
                    if (scheme == want && specific == null) specific = Parse(e.Substring(eq + 1));
                }
                else if (generic == null) generic = Parse(e);
            }
            return specific ?? generic;
        }

        /// <summary>"host:port" yoki "http://host:port" -&gt; http://host:port (port yo'q = 80). Boshqa sxema (socks, https) = null.</summary>
        public static Uri? Parse(string s)
        {
            s = s.Trim();
            if (s.Length == 0 || s.Length > 300) return null;
            if (s.IndexOf("://", StringComparison.Ordinal) < 0) s = "http://" + s;
            if (!Uri.TryCreate(s, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttp || u.Host.Length == 0 || u.UserInfo.Length > 0) return null;
            return new Uri("http://" + (u.HostNameType == UriHostNameType.IPv6 ? "[" + u.DnsSafeHost + "]" : u.Host) + ":" + u.Port.ToString(CultureInfo.InvariantCulture) + "/");
        }

        public static bool IsLoopback(string host)
        {
            string h = host.Trim('[', ']').ToLowerInvariant();
            return h == "localhost" || h == "::1" || h.StartsWith("127.", StringComparison.Ordinal);
        }

        /// <summary>WinINet bypass qoidasi: '*' joker, &lt;local&gt; = nuqtasiz nom; katta-kichik harfga befarq.</summary>
        public static bool Bypassed(string? bypass, string host)
        {
            if (string.IsNullOrWhiteSpace(bypass)) return false;
            string h = host.Trim('[', ']').ToLowerInvariant();
            foreach (var raw in bypass!.Split(new[] { ';', ' ', '\t', ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string p = raw.Trim().ToLowerInvariant();
                if (p == "<local>") { if (h.IndexOf('.') < 0 && h.IndexOf(':') < 0) return true; continue; }
                if (p.StartsWith("http://", StringComparison.Ordinal)) p = p.Substring(7);
                else if (p.StartsWith("https://", StringComparison.Ordinal)) p = p.Substring(8);
                int colon = p.LastIndexOf(':');
                if (colon > 0 && p.IndexOf(']') < colon && p.IndexOf("::", StringComparison.Ordinal) < 0) p = p.Substring(0, colon); // port e'tiborsiz
                if (Wildcard(p, h)) return true;
            }
            return false;
        }

        private static bool Wildcard(string pattern, string s)
        {
            int p = 0, i = 0, star = -1, mark = 0;
            while (i < s.Length)
            {
                if (p < pattern.Length && pattern[p] == s[i]) { p++; i++; }
                else if (p < pattern.Length && pattern[p] == '*') { star = p++; mark = i; }
                else if (star >= 0) { p = star + 1; i = ++mark; }
                else return false;
            }
            while (p < pattern.Length && pattern[p] == '*') p++;
            return p == pattern.Length;
        }
    }

    /// <summary>Proksi tunnel xatosi (HTTP CONNECT): Code = proxy_auth (407) | proxy_refused (boshqa status).</summary>
    public sealed class ProxyException : IOException
    {
        public string Code { get; }
        public ProxyException(string code, string message) : base(message) { Code = code; }
        public ProxyException() : this("proxy_refused", "proxy") { }
        public ProxyException(string message) : this("proxy_refused", message) { }
        public ProxyException(string message, Exception inner) : base(message, inner) { Code = "proxy_refused"; }
    }

    /// <summary>TCP ulanish (taym-aut bilan) va HTTP CONNECT tunnel (WebSocket uchun; REST'da HttpClient o'zi qiladi).</summary>
    public static class TcpDial
    {
        public const int ConnectTimeoutMs = 15_000;

        /// <summary>host:port ga ulanadi; proxy berilsa unga ulanib CONNECT host:port qiladi. Xatolar: SocketException, TimeoutException, ProxyException.</summary>
        public static async Task<(TcpClient tcp, Stream stream)> ConnectAsync(string host, int port, Uri? proxy, CancellationToken ct)
        {
            var tcp = new TcpClient { NoDelay = true };
            try
            {
                string dialHost = proxy?.DnsSafeHost ?? host;
                int dialPort = proxy?.Port ?? port;
                using (ct.Register(() => tcp.Dispose()))
                {
                    var c = tcp.ConnectAsync(dialHost, dialPort);
                    if (await Task.WhenAny(c, Task.Delay(ConnectTimeoutMs, ct)).ConfigureAwait(false) != c)
                    {
                        _ = c.ContinueWith(t => _ = t.Exception, TaskScheduler.Default);
                        throw new TimeoutException("tcp connect");
                    }
                    await c.ConfigureAwait(false);
                }
                Stream s = tcp.GetStream();
                if (proxy != null) await ConnectTunnelAsync(s, host, port, ct).ConfigureAwait(false);
                return (tcp, s);
            }
            catch
            {
                tcp.Dispose();
                throw;
            }
        }

        /// <summary>RFC 9110 §9.3.6 CONNECT. 2xx = tunnel; 407 = proxy_auth; boshqa = proxy_refused. Javob boshi &lt;= 8 KiB.</summary>
        public static async Task ConnectTunnelAsync(Stream s, string host, int port, CancellationToken ct)
        {
            string authority = (host.IndexOf(':') >= 0 && !host.StartsWith("[", StringComparison.Ordinal) ? "[" + host + "]" : host) + ":" + port.ToString(CultureInfo.InvariantCulture);
            var req = Codec.Utf8("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\nProxy-Connection: keep-alive\r\nUser-Agent: ObOvoz\r\n\r\n");
            await s.WriteAsync(req, 0, req.Length, ct).ConfigureAwait(false);
            await s.FlushAsync(ct).ConfigureAwait(false);
            var read = WsHandshake.ReadHeadAsync(s, 8192, ct);
            if (await Task.WhenAny(read, Task.Delay(ConnectTimeoutMs, ct)).ConfigureAwait(false) != read)
            {
                _ = read.ContinueWith(t => _ = t.Exception, TaskScheduler.Default);
                throw new TimeoutException("proxy connect");
            }
            string head = await read.ConfigureAwait(false);
            string first = head.Split(new[] { "\r\n" }, StringSplitOptions.None)[0];
            var parts = first.Split(' ');
            int code = parts.Length >= 2 && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int c2) ? c2 : 0;
            if (code == 407) throw new ProxyException("proxy_auth", "proxy 407");
            if (code < 200 || code > 299) throw new ProxyException("proxy_refused", "proxy " + code.ToString(CultureInfo.InvariantCulture));
        }
    }

    /// <summary>
    /// Transport xatosini barqaror sabab kodiga ajratish (K9, DK-NET-*): dns | timeout | refused | unreachable | connect | pin_mismatch |
    /// tls_untrusted | tls | proxy_auth | proxy_refused | proxy_dns | proxy_connect | ws_blocked | network. Maxfiy qiymat yo'q.
    /// </summary>
    public static class NetError
    {
        public static string Classify(Exception e, TlsPins? pins, bool viaProxy)
        {
            string? pf = pins?.LastFailure;
            if (pf != null)
                return pf.StartsWith("tls_untrusted", StringComparison.Ordinal) || pf.StartsWith("tls_name", StringComparison.Ordinal) ? "tls_untrusted" : "pin_mismatch";
            string? code = null;
            for (var x = e; x != null && code == null; x = x.InnerException)
            {
                switch (x)
                {
                    case ProxyException pe: code = pe.Code; break;
                    // 5xx (502/503/504: server qayta ishga tushmoqda) proksi/firewall bloki emas
                    case WsUpgradeRejectedException ur when ur.Status >= 500 && ur.Status <= 599: code = "unavailable"; break;
                    case WsProtocolException _: code = "ws_blocked"; break;
                    case TimeoutException _: code = "timeout"; break;
                    case SocketException se: code = FromSocket(se.SocketErrorCode); break;
                    case WebException we: code = FromWeb(we); break;
                    case System.Security.Authentication.AuthenticationException _: code = "tls"; break;
                    case HttpLikeStatus hs: code = hs.Status == 407 ? "proxy_auth" : null; break;
                }
                if (code == null && x.Message.IndexOf("(407)", StringComparison.Ordinal) >= 0) code = "proxy_auth";
            }
            code ??= "network";
            if (viaProxy)
            {
                // proksiga ulanib bo'lmadi: sabab proksida (manzil/port), server emas
                if (code == "dns") code = "proxy_dns";
                else if (code == "refused" || code == "unreachable" || code == "connect") code = "proxy_connect";
            }
            return code;
        }

        private static string? FromWeb(WebException we)
        {
            switch (we.Status)
            {
                case WebExceptionStatus.NameResolutionFailure: return "dns";
                case WebExceptionStatus.ProxyNameResolutionFailure: return "proxy_dns";
                case WebExceptionStatus.Timeout: return "timeout";
                case WebExceptionStatus.TrustFailure: return "tls_untrusted";
                case WebExceptionStatus.SecureChannelFailure: return "tls";
                case WebExceptionStatus.ConnectFailure: return null; // ichki SocketException aniqroq; bo'lmasa "connect"
                case WebExceptionStatus.ProtocolError:
                    return we.Response is HttpWebResponse r && (int)r.StatusCode == 407 ? "proxy_auth" : null;
                default: return null;
            }
        }

        private static string FromSocket(SocketError s)
        {
            switch (s)
            {
                case SocketError.HostNotFound: case SocketError.NoData: case SocketError.TryAgain: return "dns";
                case SocketError.TimedOut: return "timeout";
                case SocketError.ConnectionRefused: return "refused";
                case SocketError.NetworkUnreachable: case SocketError.HostUnreachable: case SocketError.NetworkDown: return "unreachable";
                default: return "connect";
            }
        }

        /// <summary>Faqat Classify uchun: HTTP status (407) ni istisno sifatida ko'rsatish.</summary>
        public sealed class HttpLikeStatus : Exception
        {
            public int Status { get; }
            public HttpLikeStatus(int status) : base("http " + status.ToString(CultureInfo.InvariantCulture)) { Status = status; }
            public HttpLikeStatus() : this(0) { }
            public HttpLikeStatus(string message) : base(message) { }
            public HttpLikeStatus(string message, Exception inner) : base(message, inner) { }
        }

        /// <summary>Istisno turlari zanjiri (jurnal uchun, maxfiy qiymatsiz).</summary>
        public static string Chain(Exception e)
        {
            var sb = new StringBuilder();
            for (var x = e; x != null; x = x.InnerException)
            {
                if (sb.Length > 0) sb.Append(" > ");
                sb.Append(x.GetType().Name);
                if (x is WebException we) sb.Append('(').Append(we.Status).Append(')');
                if (x is SocketException se) sb.Append('(').Append(se.SocketErrorCode).Append(')');
            }
            return sb.ToString();
        }
    }
}
