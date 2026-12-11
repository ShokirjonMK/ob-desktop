using System.Linq;
using ObCompanion.Core.Json;
using ObCompanion.Core.Local;
using ObCompanion.Core.Net;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.Util;
using Xunit;

namespace ObCompanion.Core.Tests
{
    public class ServerDocTests
    {
        internal static Bootstrap Boot()
        {
            var srv = Spec.Vectors("keys.json").Obj("server_ed25519");
            var k = "[{\"kid\":\"" + srv.Str("kid") + "\",\"public_raw\":\"" + srv.Str("public_raw_b64u") + "\"}]";
            return Bootstrap.Parse("{\"gateway\":\"https://gw.example.invalid\",\"download_host\":\"dl.example.invalid\",\"tls_pins\":[\"sha256/" + new string('A', 43) + "\"],\"srv_keys\":" + k + ",\"rel_keys\":" + k + "}");
        }

        private static JsonObject Case(string name)
        {
            var c = Spec.Cases("signatures.json").First(x => x.Str("name") == name);
            var d = JsonParser.ParseObject(JsonWriter.Write(c.Obj("doc")));
            return d.Has("sig") ? d : d.Set("sig", c.Str("sig_b64u"));
        }

        [Fact]
        public void Config_seq_expiry_and_signature()
        {
            var v = new ServerDocVerifier(Boot());
            var store = new ConfigStore(v);
            var doc = Case("server_config");
            long issued = doc.Long("issued_at");
            Assert.Null(store.Accept(doc, issued + 1, "1af48ff0deb8cf2eacaae322afc06376"));
            Assert.True(store.Current.FromServer);
            Assert.Null(store.Accept(doc, issued + 1, null)); // bir xil seq + bir xil baytlar: jim qabul
            Assert.Equal("expired", new ConfigStore(v).Accept(doc, doc.Long("expires_at") + 1, null));
            var tampered = JsonParser.ParseObject(JsonWriter.Write(doc));
            tampered.Obj("settings").Set("kill_switch", !doc.Obj("settings").BoolOr("kill_switch", false));
            Assert.Equal("sig", new ConfigStore(v).Accept(tampered, issued + 1, null));
            Assert.True(Settings.Strictest().KillSwitch); // config yo'q = ovoz yo'q
        }

        [Fact]
        public void Offer_and_revoke_docs_verify()
        {
            var v = new ServerDocVerifier(Boot());
            Assert.Null(v.Verify(Case("server_vote_offer"), ServerDocVerifier.LabelOffer, "dk-vote-offer-1", 0));
            Assert.Null(v.Verify(Case("server_revoke"), ServerDocVerifier.LabelRevoke, "dk-revoke-1", 0));
            Assert.Equal("typ", v.Verify(Case("server_revoke"), ServerDocVerifier.LabelOffer, "dk-vote-offer-1", 0));
            Assert.Equal("sig", v.Verify(Case("server_revoke"), ServerDocVerifier.LabelConfig, "dk-revoke-1", 0)); // boshqa yorliq
        }

        [Fact]
        public void Http_request_message_matches_vector()
        {
            var c = Spec.Cases("signatures.json").First(x => x.Str("name") == "http_request");
            var d = c.Obj("doc");
            Assert.Equal(c.Str("message_hex"), Codec.Hex(CanonicalJson.Message("ob.dk.req.v1", d)));
            var built = ApiClient.RequestDoc(d.Str("d"), d.Str("m"), d.Str("p"), d.Long("ts"), d.Str("n"), System.Array.Empty<byte>());
            Assert.Equal(new[] { "b", "d", "m", "n", "p", "ts" }, built.Items.Select(i => i.Key).OrderBy(x => x, System.StringComparer.Ordinal));
        }

        [Fact]
        public void Tls_pin_from_certificate()
        {
            using var rsa = System.Security.Cryptography.RSA.Create(2048);
            var req = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=localhost", rsa, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            using var cert = req.CreateSelfSigned(System.DateTimeOffset.UtcNow.AddDays(-1), System.DateTimeOffset.UtcNow.AddDays(1));
            var spki = TlsPins.SpkiOfCertificate(cert.RawData);
            Assert.Equal(rsa.ExportSubjectPublicKeyInfo(), spki);
            var pins = new TlsPins(new[] { TlsPins.PinOf(spki) }, requireSystemTrust: true);
            Assert.False(pins.Validate(cert, null, System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors)); // tizim CA shart
            Assert.True(pins.Validate(cert, null, System.Net.Security.SslPolicyErrors.None));
            var other = new TlsPins(new[] { "sha256/" + new string('A', 43) });
            Assert.False(other.Validate(cert, null, System.Net.Security.SslPolicyErrors.None));
            Assert.Equal("pin_mismatch", other.LastFailure);
            other.SetConfigPins(new[] { TlsPins.PinOf(spki) });
            Assert.True(other.Validate(cert, null, System.Net.Security.SslPolicyErrors.None)); // config pin QO'SHADI
        }

        [Fact]
        public void Api_error_envelope()
        {
            var r = ApiClient.Parse(429, Codec.Utf8("{\"error\":{\"code\":\"rate_limited\",\"message\":\"x\",\"retry_after\":7}}"), null);
            Assert.Equal("rate_limited", r.ErrorCode);
            Assert.Equal(7, r.RetryAfterS);
            Assert.True(ApiClient.Parse(200, Codec.Utf8("{\"data\":{\"server_time\":1}}"), null).Ok);
        }
    }

    public class VersionPolicyTests
    {
        [Fact]
        public void Version_policy_vectors()
        {
            int n = 0;
            foreach (var c in Spec.Vectors("misc.json").ArrOrNull("version_policy")!.Select(x => x.AsObject()))
            {
                var pols = c.ArrOrNull("policies")!.Select(x => x.AsObject()).ToList();
                var app = c.Obj("app");
                var v = VersionPolicy.Evaluate(pols, app.Str("os"), app.Str("arch"), app.Str("channel"), app.StrOrNull("distro"), app.Str("version"));
                var e = c.Obj("expect");
                string name = app.Str("os") + "/" + app.Str("arch") + "/" + app.Str("channel") + " " + app.Str("version");
                Assert.True(e.Str("verdict") == v.Result, name + ": " + v.Result);
                Assert.True(e.StrOrNull("error") == v.Error, name);
                Assert.True(e.StrOrNull("policy") == v.Policy, name);
                Assert.True(e.StrOrNull("min_version") == v.MinVersion, name);
                n++;
            }
            Assert.True(n >= 10);
        }
    }

    public class ErrorCatalogTests
    {
        [Fact]
        public void Catalog_matches_errors_json_and_all_languages_have_texts()
        {
            var codes = Spec.Vectors("errors.json").ArrOrNull("codes")!.Select(x => x.AsObject()).ToList();
            foreach (var c in codes)
                Assert.True(ErrorCatalog.ActionOf(c.Str("code")) == c.Str("app_action"), c.Str("code"));
            Assert.Equal(codes.Count, ErrorCatalog.Actions.Count);

            var dir = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(Spec.Dir)!, "src", "ObCompanion.App", "Strings");
            var uz = ObCompanion.Core.I18n.Strings.Parse(System.IO.File.ReadAllText(System.IO.Path.Combine(dir, "uz.txt")));
            // tray matni sabab kodi bo'yicha (K14): har kod uchun 5 tilda matn
            var needed = ReasonCodes.All.Select(ReasonCodes.TextKey).Concat(uz.Keys).Distinct().ToList();
            foreach (var lang in ObCompanion.Core.I18n.Strings.Languages)
            {
                var d = ObCompanion.Core.I18n.Strings.Parse(System.IO.File.ReadAllText(System.IO.Path.Combine(dir, lang + ".txt")));
                foreach (var k in needed) Assert.True(d.ContainsKey(k), lang + ": " + k);
            }
        }
    }

    public class LocalPortTests
    {
        private static WsHandshake.HttpRequestHead Req(string method, string target, string host, string? origin, bool ws = true, string proto = "ob-local.v1")
        {
            var h = method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n" + (origin != null ? "Origin: " + origin + "\r\n" : "");
            if (ws) h += "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: " + proto + "\r\n";
            return WsHandshake.ParseRequest(h + "\r\n");
        }

        [Fact]
        public void Decide_rules()
        {
            var o = new[] { "https://openbudget.uz" };
            Assert.Null(LocalServer.Decide(Req("GET", "/ob-local/v1", "127.0.0.1:47831", "https://openbudget.uz"), 47831, o).Response);
            Assert.StartsWith("HTTP/1.1 403", LocalServer.Decide(Req("GET", "/ob-local/v1", "127.0.0.1:47831", "https://evil.uz"), 47831, o).Response);
            Assert.StartsWith("HTTP/1.1 403", LocalServer.Decide(Req("GET", "/ob-local/v1", "127.0.0.1:47831", null), 47831, o).Response);
            Assert.StartsWith("HTTP/1.1 403", LocalServer.Decide(Req("GET", "/ob-local/v1", "attacker.uz:47831", "https://openbudget.uz"), 47831, o).Response);
            Assert.StartsWith("HTTP/1.1 404", LocalServer.Decide(Req("GET", "/other", "127.0.0.1:47831", "https://openbudget.uz"), 47831, o).Response);
            Assert.StartsWith("HTTP/1.1 400", LocalServer.Decide(Req("GET", "/ob-local/v1", "127.0.0.1:47831", "https://openbudget.uz", true, "chat"), 47831, o).Response);
            var pre = LocalServer.Decide(Req("OPTIONS", "/ob-local/v1/ping", "localhost:47831", "https://openbudget.uz", false), 47831, o).Response!;
            Assert.Contains("Access-Control-Allow-Private-Network: true", pre);
            Assert.Contains("Access-Control-Allow-Origin: https://openbudget.uz", pre);
            Assert.DoesNotContain("Allow-Credentials", pre);
            var bad = LocalServer.Decide(Req("OPTIONS", "/ob-local/v1/ping", "localhost:47831", "https://evil.uz", false), 47831, o).Response!;
            Assert.DoesNotContain("Access-Control", bad);
            Assert.StartsWith("HTTP/1.1 404", LocalServer.Decide(Req("GET", "/ob-local/v1/ping", "[::1]:47831", "https://openbudget.uz", false), 47831, o).Response);
        }
    }
}
