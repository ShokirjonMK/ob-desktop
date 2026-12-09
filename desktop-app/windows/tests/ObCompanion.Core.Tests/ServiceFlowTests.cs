using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Engine;
using ObCompanion.Core.Ipc;
using ObCompanion.Core.Json;
using ObCompanion.Core.Local;
using ObCompanion.Core.Net;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.State;
using ObCompanion.Core.Util;
using ObCompanion.Testing;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>PROTOCOL §2.4: test-vectors/base.json (url_rules, derive, config_decisions, fallback).</summary>
    public class BaseUrlVectorTests
    {
        private static List<string>? Allowed(JsonObject c) => c.Get("allowed_hosts")!.IsNull ? null : c.StrList("allowed_hosts");

        [Fact]
        public void Url_rules()
        {
            int n = 0;
            foreach (var c in Spec.Cases("base.json", "url_rules"))
            {
                var url = c.Get("url")!.IsNull ? null : c.Str("url");
                Assert.True(c.Str("expect") == BaseUrl.Check(url, Allowed(c), c.BoolOr("prod", true), c.BoolOr("allow_http", false)), (url ?? "null") + " -> " + c.Str("expect"));
                n++;
            }
            Assert.True(n >= 30);
        }

        [Fact]
        public void Derive_api_and_ws()
        {
            foreach (var c in Spec.Cases("base.json", "derive"))
            {
                Assert.Equal(c.Str("api_time"), BaseUrl.Api(c.Str("base"), "/api/desktop/v1/time").AbsoluteUri);
                Assert.Equal(c.Str("ws"), BaseUrl.Ws(c.Str("base")));
            }
        }

        [Fact]
        public void Config_decisions()
        {
            int n = 0;
            foreach (var c in Spec.Cases("base.json", "config_decisions"))
            {
                var st = c.Obj("state");
                var cfg = c.Obj("config");
                var held = BaseTarget.FromJson(st.Obj("held"))!;
                var (action, reason) = BaseUrl.Decide(held, cfg.BoolOr("sig_ok", false), cfg.ObjOrNull("base"), st.Long("now"), st.BoolOr("prod", true), st.BoolOr("allow_http", false), st.BoolOr("probe", false));
                var e = c.Obj("expect");
                Assert.True(e.Str("action") == action && e.Str("reason") == reason, c.Str("name") + ": " + action + "/" + reason);
                n++;
            }
            Assert.True(n >= 10);
        }

        [Fact]
        public void Ring_transport_failure_vectors()
        {
            var cases = Spec.Cases("base.json", "transport_failure").ToList();
            Assert.NotEmpty(cases);
            foreach (var c in cases) Assert.Equal(c.BoolOr("expect", false), BaseUrl.IsTransportFailure((int)c.Long("status"), c.LongOr("retry_after_s", 0)));
            Assert.Equal(2, BaseUrl.RotateAfter);
        }

        [Fact]
        public void Ring_rotation_vectors()
        {
            foreach (var c in Spec.Cases("base.json", "ring_rotation"))
            {
                var ring = c.StrList("ring");
                string? next = BaseUrl.NextInRing(ring, c.Str("held"));
                var e = c.Obj("expect");
                bool rotate = c.Long("failures") >= BaseUrl.RotateAfter && next != null;
                Assert.True(e.Str("action") == (rotate ? "rotate" : "keep"), c.Str("name"));
                if (rotate) Assert.Equal(e.Str("next"), next);
            }
        }

        [Fact]
        public void Ring_sequence_vectors()
        {
            foreach (var c in Spec.Cases("base.json", "ring_sequences"))
            {
                var r = c.StrList("ring"); string h = c.Str("held"); var got = new List<string>();
                for (long k = 0; k < c.Long("rotations"); k++)
                {
                    if (!r.Contains(h)) r.Add(h);
                    var n = BaseUrl.NextInRing(r, h);
                    if (n == null) break;
                    h = n; got.Add(h);
                }
                Assert.Equal(string.Join("|", c.StrList("expect_held_after_each_rotation")), string.Join("|", got));
            }
        }

        [Fact]
        public void Alt_bases_vectors_through_bootstrap_parser()
        {
            var spec = Spec.Vectors("base.json");
            Assert.Equal(BaseUrl.MaxAltBases, (int)spec.Long("max_alt_bases"));
            foreach (var c in Spec.Cases("base.json", "alt_bases"))
            {
                bool prod = c.BoolOr("prod", true);
                string boot = c.Str("bootstrap_base");
                bool http = boot.StartsWith("http://");
                var alts = new List<string>();
                foreach (var a in c.ArrOrNull("alt_bases")!)
                {
                    var o = a.AsObject();
                    alts.Add("{\"base_url\":\"" + o.Str("base_url") + "\",\"tls_pins\":[" + string.Join(",", o.StrList("tls_pins").Select(p => "\"" + p + "\"")) + "]}");
                }
                // prod=false: LAN flavor (dev_allow_http), prod=true: oddiy prod bootstrap (https asosiy base)
                string main = prod ? "\"base_url\":\"https://main.openbudget.uz\",\"tls_pins\":[\"sha256/" + new string('A', 43) + "\"]" : "\"base_url\":\"" + boot + "\",\"dev_allow_http\":true";
                string json = "{" + main + "," + Keys + ",\"alt_bases\":[" + string.Join(",", alts) + "]}";
                var e = c.Obj("expect");
                bool valid;
                Bootstrap? b = null;
                try { b = Bootstrap.Parse(json, httpBuild: !prod); valid = true; } catch (FormatException) { valid = false; }
                Assert.True(valid == e.BoolOr("valid", false), c.Str("name"));
                if (valid) Assert.Equal(string.Join("|", e.StrList("alternates")), string.Join("|", b!.Alternates.Select(x => x.Url)));
            }
        }

        private const string Keys = "\"srv_keys\":[{\"kid\":\"k\",\"public_raw\":\"j7i0PPl1lkQON134-L6Bv9LUre6VSzFkRWgwpErUNnw\"}],\"rel_keys\":[{\"kid\":\"r\",\"public_raw\":\"avzHdu72GEpPboU6Y83CnnI9ah5P6_M9IkJMLkJQOeY\"}],\"download_host\":\"d.example.invalid\"";

        [Fact]
        public void Bootstrap_http_only_in_lan_flavor()
        {
            string lan = "{\"base_url\":\"http://172.28.83.82:8090\",\"ws_url\":\"ws://172.28.83.82:8090/api/desktop/v1/ws\",\"dev_allow_http\":true," + Keys + "}";
            var b = Bootstrap.Parse(lan, httpBuild: true);
            Assert.True(b.DevAllowHttp);
            Assert.False(b.Prod);
            Assert.Equal("ws://172.28.83.82:8090/api/desktop/v1/ws", BaseUrl.Ws(b.BaseUrl));
            // prod exe (OB_ALLOW_HTTP yo'q): xuddi shu bootstrap rad
            Assert.Throws<FormatException>(() => Bootstrap.Parse(lan, httpBuild: false));
            // dev_allow_http siz http base: rad (downgrade)
            Assert.Throws<FormatException>(() => Bootstrap.Parse("{\"base_url\":\"http://172.28.83.82:8090\"," + Keys + "}", httpBuild: true));
            // prod https: pin majburiy, IP taqiq
            Assert.Throws<FormatException>(() => Bootstrap.Parse("{\"base_url\":\"https://openbudget.uz\"," + Keys + "}"));
            Assert.Throws<FormatException>(() => Bootstrap.Parse("{\"base_url\":\"https://10.0.0.5\",\"tls_pins\":[\"sha256/" + new string('A', 43) + "\"]," + Keys + "}"));
            var p = Bootstrap.Parse("{\"gateway\":\"https://openbudget.uz/\",\"tls_pins\":[\"sha256/" + new string('A', 43) + "\"]," + Keys + "}");
            Assert.Equal("https://openbudget.uz", p.BaseUrl);
            Assert.True(p.Prod);
        }

        [Fact]
        public void Settings_parse_base_consent_and_http_origins()
        {
            var cfg = Spec.Cases("signatures.json").First(c => c.Str("name") == "server_config_base").Obj("doc").Obj("settings");
            var s = Settings.FromJson(cfg);
            Assert.Equal("site", s.ConsentMode);
            Assert.NotNull(s.Base);
            Assert.Equal(2, s.LocalOrigins.Count);
            var lan = JsonParser.ParseObject("{\"heartbeat_s\":15,\"presence_ttl_s\":35,\"offline_grace_s\":0,\"clock_skew_s\":30,\"min_version\":\"1.0.0\",\"kill_switch\":false,\"local_origins\":[\"http://172.28.83.82:8090\"],\"tls_pins\":[],\"inventory\":{\"gpu\":true},\"vote_offer_ttl_s\":120}");
            Assert.Empty(Settings.FromJson(lan).LocalOrigins);            // prod: faqat https Origin
            Assert.Single(Settings.FromJson(lan, allowHttpOrigins: true).LocalOrigins);
            Assert.Equal("app_full", Settings.FromJson(lan).ConsentMode); // consent yo'q = app_full (eski xulq), lekin ilovada oyna yo'q
        }
    }

    /// <summary>Xizmat &lt;-&gt; tray named pipe protokoli (faqat status / reconnect).</summary>
    public class PipeProtocolTests
    {
        private sealed class Target : IPipeTarget
        {
            public int Reconnects;
            public PipeStatus Status() => new PipeStatus { State = "online", Phase = "", Error = "", Blocked = false };
            public void Reconnect() => Reconnects++;
            public List<string> Links = new List<string>();
            public void SubmitLinkUrl(string url) => Links.Add(url);
        }

        [Fact]
        public void Status_and_reconnect_rate_limit()
        {
            long now = 0;
            var t = new Target();
            var p = new PipeProtocol(t, () => now);
            var st = PipeStatus.Parse(p.Handle("{\"op\":\"status\"}"))!;
            Assert.Equal("online", st.State);
            Assert.NotNull(PipeStatus.Parse(p.Handle(PipeProtocol.Request("reconnect"))));
            Assert.Equal(1, t.Reconnects);
            Assert.Contains("rate_limited", p.Handle(PipeProtocol.Request("reconnect")));
            now += PipeProtocol.ReconnectMinIntervalMs;
            p.Handle(PipeProtocol.Request("reconnect"));
            Assert.Equal(2, t.Reconnects);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("status")]
        [InlineData("{\"op\":\"stop\"}")]
        [InlineData("{\"op\":\"status\",\"x\":1}")]
        [InlineData("{\"op\":1}")]
        [InlineData("[\"status\"]")]
        public void Bad_requests_rejected(string? line)
        {
            var t = new Target();
            var r = new PipeProtocol(t).Handle(line);
            Assert.Contains("bad_request", r);
            Assert.Equal(0, t.Reconnects);
        }

        [Fact]
        public void Oversize_and_clean()
        {
            Assert.Contains("bad_request", new PipeProtocol(new Target()).Handle("{\"op\":\"" + new string('a', 200) + "\"}"));
            Assert.Equal("", PipeStatus.Clean("Internal:X"));
            Assert.Equal("activate_credential", PipeStatus.Clean("activate_credential"));
            Assert.Null(PipeStatus.Parse("{\"ok\":false,\"error\":\"x\"}"));
        }
    }

    /// <summary>Mahalliy holat muhri: DPAPI o'rniga test himoyachisi (AES-GCM, kompyuter kaliti bilan).</summary>
    public class SealedStoreTests
    {
        /// <summary>"Kompyuter" kaliti bilan AES-GCM: boshqa kalit (boshqa kompyuter) ocholmaydi.</summary>
        private sealed class FakeProtector : IDataProtector
        {
            private readonly byte[] _k;
            public FakeProtector(byte k) { _k = Enumerable.Repeat(k, 32).ToArray(); }
            public byte[] Protect(byte[] plain, byte[] entropy)
            {
                var nonce = Codec.Random(12);
                var ct = new byte[plain.Length];
                var tag = new byte[16];
                using (var g = new AesGcm(_k, 16)) g.Encrypt(nonce, plain, ct, tag, entropy);
                return nonce.Concat(tag).Concat(ct).ToArray();
            }
            public byte[]? Unprotect(byte[] blob, byte[] entropy)
            {
                if (blob.Length < 28) return null;
                var pt = new byte[blob.Length - 28];
                try { using (var g = new AesGcm(_k, 16)) g.Decrypt(blob.AsSpan(0, 12), blob.AsSpan(28), blob.AsSpan(12, 16), pt, entropy); }
                catch (CryptographicException) { return null; }
                return pt;
            }
        }

        private static string NewDir() { var d = Path.Combine(Path.GetTempPath(), "obseal-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(d); return d; }

        [Fact]
        public void Roundtrip()
        {
            var d = NewDir();
            var s = new SealedStore(d, new FakeProtector(1), "m1|" + d);
            s.Write("state", "{\"device_id\":\"x\"}");
            var s2 = new SealedStore(d, new FakeProtector(1), "m1|" + d);
            Assert.Equal("{\"device_id\":\"x\"}", s2.Read("state"));
            Assert.False(s2.Tampered);
            Assert.Null(s2.Read("missing"));
        }

        [Fact]
        public void Modified_byte_is_tampered_and_wiped()
        {
            var d = NewDir();
            new SealedStore(d, new FakeProtector(1), "b").Write("state", "{\"a\":1}");
            var f = Path.Combine(d, "state.bin");
            var b = File.ReadAllBytes(f);
            b[b.Length - 1] ^= 1;
            File.WriteAllBytes(f, b);
            var s = new SealedStore(d, new FakeProtector(1), "b");
            string? why = null;
            s.TamperDetected += w => why = w;
            Assert.Null(s.Read("state"));
            Assert.True(s.Tampered);
            Assert.Equal("unprotect", why);
            Assert.False(File.Exists(f));
            Assert.False(File.Exists(Path.Combine(d, "seal.key")));
        }

        [Fact]
        public void Copied_to_other_machine_or_binding_is_tampered()
        {
            var d = NewDir();
            new SealedStore(d, new FakeProtector(1), "machineA").Write("state", "{\"a\":1}");
            var copy = NewDir();
            foreach (var f in Directory.GetFiles(d)) File.Copy(f, Path.Combine(copy, Path.GetFileName(f)));
            var other = new SealedStore(copy, new FakeProtector(2), "machineB"); // boshqa kompyuter kaliti
            Assert.Null(other.Read("state"));
            Assert.True(other.Tampered);
            var d2 = NewDir();
            new SealedStore(d2, new FakeProtector(1), "machineA").Write("state", "{\"a\":1}");
            var rebound = new SealedStore(d2, new FakeProtector(1), "machineA2"); // o'sha kalit, boshqa bog'lovchi (MachineGuid/papka)
            Assert.Null(rebound.Read("state"));
            Assert.True(rebound.Tampered);
        }

        [Fact]
        public void Swapped_files_and_missing_key_are_tampered()
        {
            var d = NewDir();
            var s = new SealedStore(d, new FakeProtector(1), "b");
            s.Write("state", "{\"a\":1}");
            s.Write("other", "{\"b\":2}");
            File.Copy(Path.Combine(d, "other.bin"), Path.Combine(d, "state.bin"), true);
            Assert.Null(new SealedStore(d, new FakeProtector(1), "b").Read("state")); // nom HMAC/entropy ichida
            var d2 = NewDir();
            new SealedStore(d2, new FakeProtector(1), "b").Write("state", "{\"a\":1}");
            File.Delete(Path.Combine(d2, "seal.key"));
            var s3 = new SealedStore(d2, new FakeProtector(1), "b");
            Assert.Null(s3.Read("state"));
            Assert.True(s3.Tampered);
        }
    }

    /// <summary>LOCAL-PORT §5: link challenge imzosi (vektor signatures.json -&gt; link) va haqiqiy soket ustida mahalliy kanal.</summary>
    public class LinkTests
    {
        private static RSA Dsk() => SoftTpm.FromJwk(Spec.Vectors("keys.json").Obj("dsk").Obj("private_jwk_TEST_ONLY"));

        [Fact]
        public void Link_message_and_signature_match_vector()
        {
            var c = Spec.Cases("signatures.json").First(x => x.Str("name") == "link");
            var d = c.Obj("doc");
            var doc = Registration.LinkDoc(d.Str("device_id"), d.Str("ch"), d.Long("ts"));
            var msg = CanonicalJson.Message(Registration.LabelLink, doc);
            Assert.Equal(c.Str("message_hex"), Codec.Hex(msg));
            using var rsa = Dsk();
            Assert.Equal(c.Str("sig_b64u"), Codec.B64Url(rsa.SignData(msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)));
            Assert.True(Registration.IsNonce32(d.Str("ch")));
            Assert.False(Registration.IsNonce32(d.Str("ch") + "A"));
            Assert.False(Registration.IsNonce32(new string('=', 43)));
        }

        /// <summary>W-01: platforma aniqlovchisi o'rniga (testda TCP jadvali yo'q). Caller = null bo'lsa "aniqlanmadi".</summary>
        internal sealed class FakeCallers : ILocalCallerVerifier
        {
            public LocalCaller? Caller = Chrome();
            public int Calls;
            public bool EndpointsOk = true;
            public static LocalCaller Chrome() => new LocalCaller { Pid = 4242, ImagePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe", SessionId = 1, SignatureValid = true, SignerOrg = "Google LLC" };
            public LocalCaller? Identify(System.Net.IPEndPoint client, System.Net.IPEndPoint server)
            {
                Calls++;
                // mijoz ham server ham loopback, server porti = tinglovchi
                EndpointsOk &= System.Net.IPAddress.IsLoopback(client.Address) && System.Net.IPAddress.IsLoopback(server.Address) && client.Port != server.Port;
                return Caller;
            }
        }

        [Fact]
        public async Task Local_channel_rejects_unverified_callers_without_signing()
        {
            var host = new Host();
            // aniqlovchisiz (null): hamma narsa 403, imzo yo'q (fail-closed)
            using (var bare = new LocalServer(host, NullLog.Instance, null))
            {
                int p0 = bare.Start(new[] { "https://openbudget.uz" });
                Assert.StartsWith("HTTP/1.1 403", (await Connect(p0, "https://openbudget.uz")).head);
            }
            var callers = new FakeCallers();
            using var srv = new LocalServer(host, NullLog.Instance, callers);
            int port = srv.Start(new[] { "https://openbudget.uz" });
            foreach (var bad in new LocalCaller?[]
            {
                null,                                                                                           // PID topilmadi
                new LocalCaller { Pid = 777, ImagePath = @"C:\Temp\evil.exe", SessionId = 1, SignatureValid = true, SignerOrg = "Google LLC" },  // brauzer emas
                new LocalCaller { Pid = 777, ImagePath = @"C:\Temp\chrome.exe", SessionId = 1, SignatureValid = false, SignerOrg = null }, // nom bor, imzo yo'q
                new LocalCaller { Pid = 777, ImagePath = @"C:\Temp\chrome.exe", SessionId = 1, SignatureValid = true, SignerOrg = "Evil Ltd" }, // boshqa imzolovchi
            })
            {
                callers.Caller = bad;
                var (c, head, tcp) = await Connect(port, "https://openbudget.uz");
                using (tcp) Assert.StartsWith("HTTP/1.1 403", head);
                Assert.Null(c);
            }
            Assert.True(callers.EndpointsOk, "aniqlovchiga loopback mijoz/server manzillari berildi");
            Assert.Equal(0, host.Signed);
            // haqiqiy brauzer: o'tadi
            callers.Caller = FakeCallers.Chrome();
            var (ok, _, tcpOk) = await Connect(port, "https://openbudget.uz");
            using (tcpOk) using (ok!) Assert.NotNull(ok);
        }

        private sealed class Host : ILocalHost
        {
            public string? Error;
            public int Signed;
            private readonly RSA _rsa = Dsk();
            public string Version => "1.0.0";
            public JsonObject LocalStatus() => new JsonObject().Set("t", "status").Set("state", Error == null ? "online" : "offline").Set("dk", Error == null ? "DK-OK-0" : "DK-NET-1").Set("version", "1.0.0");
            public Task<(JsonObject? result, string? error)> SignLinkAsync(string challenge)
            {
                if (Error != null) return Task.FromResult<(JsonObject?, string?)>((null, Error));
                Signed++;
                long ts = 1795651206000;
                var sig = _rsa.SignData(CanonicalJson.Message(Registration.LabelLink, Registration.LinkDoc("1af48ff0deb8cf2eacaae322afc06376", challenge, ts)), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                return Task.FromResult<(JsonObject?, string?)>((new JsonObject().Set("t", "link_result").Set("device_id", "1af48ff0deb8cf2eacaae322afc06376").Set("ts", ts).Set("sig", Codec.B64Url(sig)), null));
            }
        }

        private static async Task<(WsConnection? c, string head, TcpClient tcp)> Connect(int port, string origin, string? host = null)
        {
            var tcp = new TcpClient();
            await tcp.ConnectAsync("127.0.0.1", port);
            var s = tcp.GetStream();
            var (req, key) = WsHandshake.BuildClientRequest(host ?? "127.0.0.1:" + port, "/ob-local/v1", new[]
            {
                new KeyValuePair<string, string>("Origin", origin),
                new KeyValuePair<string, string>("Sec-WebSocket-Protocol", "ob-local.v1"),
            });
            var b = Encoding.ASCII.GetBytes(req);
            await s.WriteAsync(b);
            var head = await WsHandshake.ReadHeadAsync(s, 4096, CancellationToken.None);
            if (!head.StartsWith("HTTP/1.1 101", StringComparison.Ordinal)) return (null, head, tcp);
            return (new WsConnection(s, false, 4096), head, tcp);
        }

        private static async Task<JsonObject> Rpc(WsConnection c, string msg)
        {
            await c.SendTextAsync(msg, CancellationToken.None);
            return JsonParser.ParseObject((await c.ReceiveTextAsync(CancellationToken.None))!);
        }

        [Fact]
        public async Task Local_channel_hello_link_and_refusals()
        {
            var host = new Host();
            using var srv = new LocalServer(host, NullLog.Instance, new FakeCallers());
            int port = srv.Start(new[] { "https://openbudget.uz" });
            Assert.True(port >= 1024, "tasodifiy port: " + port);

            var (c, head, tcp) = await Connect(port, "https://openbudget.uz");
            using (tcp)
            using (c!)
            {
                var h = await Rpc(c!, "{\"t\":\"hello\",\"proto\":1}");
                Assert.Equal("ob-desktop", h.Str("app"));
                Assert.False(h.Has("device_id"));
                var st = await Rpc(c!, "{\"t\":\"status\"}"); // LOCAL-PORT §5 (2026-11-27 (6)): holat + sabab kodi, identifikatorsiz
                Assert.Equal("status", st.Str("t"));
                Assert.Equal("DK-OK-0", st.Str("dk"));
                Assert.False(st.Has("device_id") || st.Has("reg_number"));
                const string ch = "Gus2WNtD-p8eQwPLXySwLgMmfrcuDa3ujh0LsYOY3IE";
                var r = await Rpc(c!, "{\"t\":\"link\",\"challenge\":\"" + ch + "\"}");
                Assert.Equal("link_result", r.Str("t"));
                var msg = CanonicalJson.Message(Registration.LabelLink, Registration.LinkDoc(r.Str("device_id"), ch, r.Long("ts")));
                Assert.True(Rs256.Verify(Codec.FromB64Url(Spec.Vectors("keys.json").Obj("dsk").Str("spki_der_b64u")), msg, Codec.FromB64Url(r.Str("sig"))));
                // noma'lum maydon / noto'g'ri challenge: bad_message + yopish
                var bad = await Rpc(c!, "{\"t\":\"link\",\"challenge\":\"short\"}");
                Assert.Equal("bad_message", bad.Str("code"));
            }

            Assert.StartsWith("HTTP/1.1 403", (await Connect(port, "https://evil.example")).head);
            Assert.StartsWith("HTTP/1.1 403", (await Connect(port, "https://openbudget.uz", "evil.example:" + port)).head);

            host.Error = "not_ready";
            var (c2, _, tcp2) = await Connect(port, "https://openbudget.uz");
            using (tcp2)
            using (c2!)
            {
                await Rpc(c2!, "{\"t\":\"hello\",\"proto\":1}");
                var e = await Rpc(c2!, "{\"t\":\"link\",\"challenge\":\"Gus2WNtD-p8eQwPLXySwLgMmfrcuDa3ujh0LsYOY3IE\"}");
                Assert.Equal("error", e.Str("t"));
                Assert.Equal("not_ready", e.Str("code"));
                Assert.Equal("DK-NET-1", e.Str("dk")); // nima uchun tayyor emas (sayt matni)
            }

            var (c3, _, tcp3) = await Connect(port, "https://openbudget.uz");
            using (tcp3)
            using (c3!)
            {
                var e = await Rpc(c3!, "{\"t\":\"hello\",\"proto\":1,\"sn\":\"x\"}"); // eski protokol maydoni = sxema buzilgan
                Assert.Equal("bad_message", e.Str("code"));
            }
            Assert.Equal(1, host.Signed);
        }

        [Fact]
        public async Task Oversize_message_closes()
        {
            using var srv = new LocalServer(new Host(), NullLog.Instance, new FakeCallers());
            int port = srv.Start(new[] { "https://openbudget.uz" });
            var (c, _, tcp) = await Connect(port, "https://openbudget.uz");
            using (tcp)
            using (c!)
            {
                await c!.SendTextAsync("{\"t\":\"hello\",\"proto\":1,\"pad\":\"" + new string('x', 3000) + "\"}", CancellationToken.None);
                string? r = null;
                try { r = await c.ReceiveTextAsync(CancellationToken.None); }
                catch (IOException) { }
                catch (WsProtocolException) { }
                Assert.True(r == null || !r.Contains("ob-desktop"));
            }
        }
    }

    /// <summary>url_scheme ulash (PROTOCOL §4.4, LOCAL-PORT §8.3): test-vectors/link.json.</summary>
    public class LinkUrlVectorTests
    {
        [Fact]
        public void Base_tag_and_url_parse()
        {
            var u = Spec.Vectors("link.json").Obj("url");
            Assert.Equal(u.Str("b"), LinkUrl.BaseTag(u.Str("base_url")));
            int n = 0;
            foreach (var c in Spec.Cases("link.json", "url_parse"))
            {
                var r = LinkUrl.Parse(c.Str("url"), c.Str("base_url"));
                var e = c.Obj("expect");
                Assert.True(e.Str("action") == r.Action, c.Str("name") + ": " + r.Action + "/" + r.Reason);
                if (r.Action == "claim") { Assert.Equal(e.Str("link_id"), r.LinkId); Assert.Equal(e.Str("challenge"), r.Challenge); }
                else Assert.True(e.Str("reason") == r.Reason, c.Str("name") + ": " + r.Reason);
                n++;
            }
            Assert.True(n >= 10);
        }

        [Fact]
        public void Claim_message_and_signature()
        {
            var c = Spec.Vectors("link.json").Obj("claim");
            var d = c.Obj("doc");
            var doc = LinkUrl.ClaimDoc(d.Str("link_id"), d.Str("challenge"), d.Str("reg"), d.Long("ts"));
            var msg = CanonicalJson.Message(LinkUrl.LabelClaim, doc);
            Assert.Equal(c.Str("message_hex"), Codec.Hex(msg));
            using var rsa = SoftTpm.FromJwk(Spec.Vectors("keys.json").Obj("dsk").Obj("private_jwk_TEST_ONLY"));
            Assert.Equal(c.Str("sig_b64u"), Codec.B64Url(rsa.SignData(msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)));
            doc.Set("t", "link_claim").Set("sig", c.Str("sig_b64u"));
            Assert.Equal(CanonicalJson.Encode(JsonValue.Obj(c.Obj("frame"))), CanonicalJson.Encode(JsonValue.Obj(doc)));
        }

        [Fact]
        public void Pipe_link_op_is_strict()
        {
            var t = new PipeProtocolTargetSpy();
            var p = new PipeProtocol(t);
            Assert.Contains("\"ok\":true", p.Handle(PipeProtocol.LinkRequest("obvote://link?l=a&c=b")));
            Assert.Single(t.Links);
            Assert.Contains("bad_request", p.Handle("{\"op\":\"link\"}"));
            Assert.Contains("bad_request", p.Handle("{\"op\":\"link\",\"url\":\"x\",\"y\":1}"));
            Assert.Contains("bad_request", p.Handle(PipeProtocol.LinkRequest("obvote://link?" + new string('a', 300))));
            Assert.Single(t.Links);
        }

        private sealed class PipeProtocolTargetSpy : IPipeTarget
        {
            public List<string> Links = new List<string>();
            public PipeStatus Status() => new PipeStatus();
            public void Reconnect() { }
            public void SubmitLinkUrl(string url) => Links.Add(url);
        }
    }

    /// <summary>Oynasiz intent: ilova faqat tasdiqlaydi (approve = true), injected_input yo'q; mahalliy link onlayn bo'lmasa not_ready.</summary>
    public class HeadlessEngineTests
    {
        private static CompanionEngine Engine(MemoryStore store) => new CompanionEngine(new EngineOptions
        {
            Bootstrap = Bootstrap.Parse("{\"base_url\":\"https://localhost:9\",\"tls_pins\":[\"sha256/" + new string('A', 43) + "\"],\"srv_keys\":[{\"kid\":\"k\",\"public_raw\":\"j7i0PPl1lkQON134-L6Bv9LUre6VSzFkRWgwpErUNnw\"}],\"rel_keys\":[{\"kid\":\"r\",\"public_raw\":\"avzHdu72GEpPboU6Y83CnnI9ah5P6_M9IkJMLkJQOeY\"}],\"download_host\":\"d.example.invalid\",\"dev_allow_self_signed\":true}"),
            Attestor = new SoftTpm(), Inventory = new FakeInventory(), Store = store, EnableLocalPort = false,
        });

        [Fact]
        public async Task Intent_is_always_approve_and_link_needs_online()
        {
            var store = new MemoryStore();
            store.Write("state", "{\"device_id\":\"1af48ff0deb8cf2eacaae322afc06376\"}");
            using var e = Engine(store);
            var offer = JsonParser.ParseObject("{\"offer_id\":\"o1\",\"initiative_id\":\"i\",\"season_id\":\"s\",\"n\":\"" + new string('n', 43) + "\"}");
            var intent = e.BuildIntent(offer, 1795651206000);
            Assert.True(intent.Get("approve")!.AsBool());
            Assert.Equal("1af48ff0deb8cf2eacaae322afc06376", intent.Str("device_id"));
            Assert.False(intent.Has("tamper")); // tamper SendIntentAsync da qo'shiladi (injected_input endi yo'q)
            var (res, err) = await e.SignLinkAsync("Gus2WNtD-p8eQwPLXySwLgMmfrcuDa3ujh0LsYOY3IE");
            Assert.Null(res);
            Assert.Equal("not_ready", err);
            Assert.Equal("starting", e.Status().State);
        }
    }
}
