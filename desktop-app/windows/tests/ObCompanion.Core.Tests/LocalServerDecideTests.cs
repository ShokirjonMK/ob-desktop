using ObCompanion.Core.Local;
using ObCompanion.Core.Net;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>W3: lokal port — Origin faqat imzolangan config ro'yxatidan ("null" rad), Host faqat 127.0.0.1/localhost/[::1]:port (DNS-rebinding), WS upgrade va preflight'da ham.</summary>
    public class LocalServerDecideTests
    {
        private const int Port = 51234;
        private static readonly string[] Allow = { "https://ok.example.com" };

        private static WsHandshake.HttpRequestHead Req(string method, string? host, string? origin, bool upgrade = true)
        {
            string h = method + " /ob-local/v1 HTTP/1.1\r\n";
            if (host != null) h += "Host: " + host + "\r\n";
            if (origin != null) h += "Origin: " + origin + "\r\n";
            if (upgrade) h += "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: ob-local.v1\r\n";
            return WsHandshake.ParseRequest(h);
        }

        [Fact]
        public void Good_host_and_listed_origin_upgrade_is_accepted()
        {
            foreach (var host in new[] { "127.0.0.1:51234", "localhost:51234", "[::1]:51234" })
                Assert.Equal((null, "ok"), LocalServer.Decide(Req("GET", host, "https://ok.example.com"), Port, Allow));
        }

        [Theory]
        [InlineData(null)]
        [InlineData("127.0.0.1")]
        [InlineData("127.0.0.1:1")]
        [InlineData("localhost")]
        [InlineData("evil.com:51234")]
        [InlineData("127.0.0.1.evil.com:51234")]
        [InlineData("localhost.evil.com:51234")]
        [InlineData("0.0.0.0:51234")]
        [InlineData("LOCALHOST:51234")]
        [InlineData("127.0.0.1:51234.evil.com")]
        public void Foreign_or_rebound_host_is_403_for_upgrade_and_preflight(string? host)
        {
            Assert.Equal("bad_host", LocalServer.Decide(Req("GET", host, "https://ok.example.com"), Port, Allow).Reason);
            Assert.Equal("bad_host", LocalServer.Decide(Req("OPTIONS", host, "https://ok.example.com", false), Port, Allow).Reason);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("null")]
        [InlineData("https://evil.example.com")]
        [InlineData("https://ok.example.com/")]
        [InlineData("HTTPS://OK.EXAMPLE.COM")]
        [InlineData("http://ok.example.com")]
        [InlineData("https://ok.example.com.evil.com")]
        [InlineData("https://7db3867f9aec22.app.lhr.life")]
        public void Origin_outside_signed_list_or_null_is_403(string? origin)
        {
            var r = LocalServer.Decide(Req("GET", "127.0.0.1:51234", origin), Port, Allow);
            Assert.Equal("bad_origin", r.Reason);
            Assert.Contains("403", r.Response);
            Assert.Equal("bad_origin", LocalServer.Decide(Req("OPTIONS", "127.0.0.1:51234", origin, false), Port, Allow).Reason);
        }

        [Fact]
        public void Empty_origin_list_rejects_everyone()
            => Assert.Equal("bad_origin", LocalServer.Decide(Req("GET", "127.0.0.1:51234", "https://ok.example.com"), Port, new string[0]).Reason);
    }
}
