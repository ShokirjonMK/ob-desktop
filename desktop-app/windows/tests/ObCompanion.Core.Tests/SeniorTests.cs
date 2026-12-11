using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Ipc;
using ObCompanion.Core.Json;
using ObCompanion.Core.Net;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.Util;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>CRYPTO-v2 §3.4: v2-kcert.json cases va krl_cases (avtomatik yangilanish manifest zanjiri uchun).</summary>
    public class KeyCertVectorTests
    {
        internal static List<RootKey> Roots(JsonObject v, string channel) =>
            v.Obj("roots").ArrOrNull(channel)!.Select(x => new RootKey(x.AsObject().Str("kid"), Codec.FromB64Url(x.AsObject().Str("pub")))).ToList();

        [Fact]
        public void Version_line_shows_current_latest_and_update_state()
        {
            var uz = ObCompanion.Core.I18n.Strings.Parse("version_label=Versiya\nversion_latest=oxirgi versiya\nversion_new=yangi versiya bor\nversion_required=yangilash majburiy\n");
            var fb = uz;
            var s = new ObCompanion.Core.I18n.Strings("uz", uz, fb);
            Assert.Equal("Versiya: 1.0.6 - oxirgi versiya", VersionText.Line(s, new PipeStatus { State = "online", Version = "1.0.6", Latest = "1.0.6" }, "9.9.9"));
            Assert.Equal("Versiya: 1.0.6 - yangi versiya bor: 1.0.7", VersionText.Line(s, new PipeStatus { State = "online", Version = "1.0.6", Latest = "1.0.7" }, ""));
            Assert.Equal("Versiya: 1.0.6 - yangilash majburiy (1.0.7)", VersionText.Line(s, new PipeStatus { State = "update_required", Version = "1.0.6", Latest = "1.0.7" }, ""));
            Assert.Equal("Versiya: 1.0.6", VersionText.Line(s, new PipeStatus { State = "online", Version = "1.0.6" }, ""));
            Assert.Equal("Versiya: 2.0.0", VersionText.Line(s, null, "2.0.0"));   // xizmat javob bermadi: tray o'z versiyasi
            // eski xizmat (version/latest yo'q) va ishonchsiz qiymat
            var old = PipeStatus.Parse("{\"ok\":true,\"state\":\"online\"}")!;
            Assert.Equal("", old.Version);
            Assert.Equal("", PipeStatus.Parse("{\"ok\":true,\"state\":\"online\",\"version\":\"<b>1</b>\",\"latest\":\"1.0.6; rm\"}")!.Version);
            var rt = PipeStatus.Parse(JsonWriter.Write(new PipeStatus { State = "online", Version = "1.0.6", Latest = "1.0.7" }.ToJson()))!;
            Assert.Equal("1.0.6", rt.Version);
            Assert.Equal("1.0.7", rt.Latest);
        }

        [Fact]
        public void Kcert_cases()
        {
            var v = Spec.Vectors("v2-kcert.json");
            int n = 0;
            foreach (var c in v.ArrOrNull("cases")!.Select(x => x.AsObject()))
            {
                var ctx = c.Obj("ctx");
                string ch = ctx.Str("channel");
                var got = KeyCerts.Check(c.Obj("kcert"), ch, Roots(v, ch), ctx.Long("now"), ctx.StrList("role"), ctx.StrList("revoked"));
                Assert.True(got == c.Str("expect"), c.Str("name") + ": " + got);
                n++;
            }
            foreach (var c in v.ArrOrNull("krl_cases")!.Select(x => x.AsObject()))
            {
                var ctx = c.Obj("ctx");
                string ch = ctx.Str("channel");
                Assert.True(KeyCerts.CheckKrl(c.Obj("krl"), ch, Roots(v, ch), ctx.Long("held_seq")) == c.Str("expect"), c.Str("name"));
                n++;
            }
            Assert.True(n >= 20);
            foreach (var kv in v.Obj("kcerts").Items) Assert.Equal(kv.Value.AsObject().Str("kch"), KeyCerts.Kch(kv.Value.AsObject().Obj("kcert")));
        }
    }

    /// <summary>PROTOCOL §4.5 / CRYPTO-v2 §12.2: ilova qarori, v2-release.json -&gt; update (tartib va kodlar aynan).</summary>
    public class UpdatePolicyVectorTests
    {
        private static JsonObject Ref(JsonObject kv, string r)
        {
            // "v2-kcert.json#kcerts.rel_prod"
            var name = r.Substring(r.LastIndexOf('.') + 1);
            return kv.Obj("kcerts").Obj(name).Obj("kcert");
        }

        [Fact]
        public void Update_decisions()
        {
            var v = Spec.Vectors("v2-release.json");
            var kv = Spec.Vectors("v2-kcert.json");
            var roots = KeyCertVectorTests.Roots(kv, "prod");
            int n = 0;
            foreach (var c in v.ArrOrNull("update")!.Select(x => x.AsObject()))
            {
                var i = c.Obj("input");
                var input = new UpdateInput
                {
                    Now = i.Long("now"), Platform = i.Str("platform"), Arch = i.Str("arch"), DeviceId = i.Str("device_id"), Installed = i.Str("installed"),
                    Manifest = i.Obj("manifest"), Rollout = i.Obj("rollout"), RelKcert = Ref(kv, i.Str("rel_kcert_ref")), RolloutKcert = Ref(kv, i.Str("rollout_kcert_ref")),
                    Channel = "prod", Roots = roots, Revoked = new List<string> { "ShokirjonMK-srv-20261117" },
                    FileSha256 = i.Str("file_sha256"), FileSize = i.Long("file_size"), OsSigValid = i.Get("os_sig_valid")!.AsBool(), OsSigner = i.Str("os_signer"),
                    BuildPins = i.StrList("build_pins"),
                };
                var (action, code) = UpdatePolicy.Decide(input);
                var e = c.Obj("expect");
                Assert.True(action == e.Str("action") && code == e.StrOrNull("code"), c.Str("name") + ": " + action + "/" + code);
                n++;
            }
            Assert.True(n >= 11);
            // sertifikat rotatsiyasi (AVTO-YANGILASH): build da ikkita pin turishi mumkin, manifest imzolovchisi ulardan biri
            var rot = v.ArrOrNull("update")![0].AsObject().Obj("input");
            var signer = rot.Str("os_signer");
            var two = new UpdateInput
            {
                Now = rot.Long("now"), Platform = rot.Str("platform"), Arch = rot.Str("arch"), DeviceId = rot.Str("device_id"), Installed = rot.Str("installed"),
                Manifest = rot.Obj("manifest"), Rollout = rot.Obj("rollout"), RelKcert = Ref(kv, rot.Str("rel_kcert_ref")), RolloutKcert = Ref(kv, rot.Str("rollout_kcert_ref")),
                Channel = "prod", AppChannel = "stable", Roots = roots, FileSha256 = rot.Str("file_sha256"), FileSize = rot.Long("file_size"), OsSigValid = true,
                OsSigner = signer, BuildPins = new List<string> { new string('a', 64), signer },
            };
            Assert.Equal(("install", (string?)null), UpdatePolicy.Decide(two));
            two.AppChannel = "pilot";
            Assert.Equal(("reject", (string?)"E-UP-1"), UpdatePolicy.Decide(two));
            two.AppChannel = "stable";
            two.BuildPins = new List<string> { new string('a', 64) };
            Assert.Equal(("reject", (string?)"E-UP-4"), UpdatePolicy.Decide(two));
            // fayl yuklanmagan: birinchi uch tekshiruvdan o'tsa "download"
            var first = v.ArrOrNull("update")![0].AsObject().Obj("input");
            var pre = new UpdateInput
            {
                Now = first.Long("now"), DeviceId = first.Str("device_id"), Installed = "2.0.0", Manifest = first.Obj("manifest"), Rollout = first.Obj("rollout"),
                RelKcert = Ref(kv, "x.rel_prod"), RolloutKcert = Ref(kv, "x.upd_prod"), Channel = "prod", Roots = roots,
            };
            Assert.Equal(("download", (string?)null), UpdatePolicy.Decide(pre));
            pre.RelKcert = null;
            Assert.Equal(("reject", (string?)"E-UP-1"), UpdatePolicy.Decide(pre)); // rel kcert yo'q = manifest tekshirilmaydi
        }

        [Fact]
        public void Safe_file_names()
        {
            Assert.True(UpdatePolicy.SafeFileName("ObOvoz-2.1.0-x64.msi", ".msi"));
            foreach (var bad in new[] { "..\\x.msi", "a/b.msi", ".msi", "x.exe", "x..msi", null, "x y.msi", new string('a', 130) + ".msi" })
                Assert.False(UpdatePolicy.SafeFileName(bad, ".msi"), bad);
        }

        [Fact]
        public void Bootstrap_update_block()
        {
            string b(string roots) => "{\"base_url\":\"https://localhost:9\",\"tls_pins\":[\"sha256/" + new string('A', 43) + "\"],\"srv_keys\":[{\"kid\":\"k\",\"public_raw\":\"j7i0PPl1lkQON134-L6Bv9LUre6VSzFkRWgwpErUNnw\"}],\"rel_keys\":[{\"kid\":\"r\",\"public_raw\":\"avzHdu72GEpPboU6Y83CnnI9ah5P6_M9IkJMLkJQOeY\"}],\"download_host\":\"d.example.invalid\",\"dev_allow_self_signed\":true,"
                + "\"update\":{\"enabled\":true,\"roots\":[" + roots + "],\"signers\":[\"" + new string('a', 64) + "\"]}}";
            var ok = Bootstrap.Parse(b("{\"kid\":\"MKdev-root-2026\",\"pub\":\"lOC2GIT9q2UAXAHo58hUlKyKmPNY292CemVC4GIpyWg\"}"));
            Assert.True(ok.UpdateEnabled);
            Assert.Equal("dev", ok.KeyChannel);
            // dev build'da prod ROOT (va aksincha) rad: kanal aralashmasin (CRYPTO-v2 §3.1)
            Assert.Throws<FormatException>(() => Bootstrap.Parse(b("{\"kid\":\"ShokirjonMK-root-2026\",\"pub\":\"7Vv3bb6Z7_w4NGpR7D4mIzihVBTnvnxHfNse17X3v3Y\"}")));
            Assert.False(Bootstrap.Parse(b("")).UpdateEnabled); // ROOT yo'q = o'chiq (brauzer yo'li)
        }

        /// <summary>Repodagi haqiqiy LAN bootstrap (build/bootstrap.lan.json) avtomatik yangilanishni yoqqan va ochiq material bilan tugal (2026-11-30).</summary>
        [Fact]
        public void Lan_bootstrap_file_enables_update()
        {
            string? dir = AppContext.BaseDirectory;
            string? path = null;
            while (dir != null && path == null)
            {
                string p = Path.Combine(dir, "build", "bootstrap.lan.json");
                if (File.Exists(p)) path = p;
                else dir = Path.GetDirectoryName(dir);
            }
            if (path == null) return; // test konteyneriga bootstrap nusxasi tushmagan: tekshirib bo'lmaydi
            var b = Bootstrap.Parse(File.ReadAllText(path), httpBuild: true);
            Assert.True(b.UpdateEnabled);
            Assert.Equal("dev", b.KeyChannel);
            Assert.Single(b.UpdateRoots);
            Assert.StartsWith("MKdev-root-", b.UpdateRoots[0].Kid);
            Assert.All(b.UpdateSigners, s => Assert.True(ObCompanion.Core.Tamper.TamperReport.IsHex64(s)));
        }

        /// <summary>1.0.29 demo: key_channel=dev faqat kalit kanalini o'zgartiradi; TLS/manzil qoidalari prod (http, LAN IP, pinsiz rad).</summary>
        [Fact]
        public void Key_channel_dev_keeps_prod_tls_rules()
        {
            string b(string extra) => "{\"base_url\":\"https://demo.example.com\",\"tls_pins\":[\"sha256/" + new string('A', 43) + "\"],\"srv_keys\":[{\"kid\":\"k\",\"public_raw\":\"j7i0PPl1lkQON134-L6Bv9LUre6VSzFkRWgwpErUNnw\"}],\"rel_keys\":[{\"kid\":\"r\",\"public_raw\":\"avzHdu72GEpPboU6Y83CnnI9ah5P6_M9IkJMLkJQOeY\"}],\"download_host\":\"demo.example.com\"" + extra + "}";
            string up = ",\"update\":{\"enabled\":true,\"roots\":[{\"kid\":\"MKdev-root-2026\",\"pub\":\"lOC2GIT9q2UAXAHo58hUlKyKmPNY292CemVC4GIpyWg\"}],\"signers\":[\"" + new string('a', 64) + "\"]}";
            Assert.Equal("prod", Bootstrap.Parse(b("")).KeyChannel);
            Assert.Throws<FormatException>(() => Bootstrap.Parse(b(up))); // prod build'da dev ROOT rad
            var d = Bootstrap.Parse(b(",\"key_channel\":\"dev\"" + up));
            Assert.True(d.Prod);
            Assert.True(d.DevKeys);
            Assert.Equal("dev", d.KeyChannel);
            Assert.True(d.UpdateEnabled);
            Assert.Equal("prod", Bootstrap.Parse(b(",\"key_channel\":\"prod\"")).KeyChannel);
            Assert.Throws<FormatException>(() => Bootstrap.Parse(b(",\"key_channel\":\"test\"")));
            // prod TLS qoidalari saqlanadi
            Assert.Throws<FormatException>(() => Bootstrap.Parse(b(",\"key_channel\":\"dev\",\"alt_bases\":[{\"base_url\":\"http://172.28.83.82:8090\"}]")));
            Assert.Throws<FormatException>(() => Bootstrap.Parse(b(",\"key_channel\":\"dev\",\"alt_bases\":[{\"base_url\":\"https://192.168.1.5\",\"tls_pins\":[\"sha256/" + new string('A', 43) + "\"]}]")));
            Assert.Throws<FormatException>(() => Bootstrap.Parse(b(",\"key_channel\":\"dev\",\"dev_allow_http\":true")));
        }

        /// <summary>Repodagi demo bootstrap (build/bootstrap.demo.json): prod TLS, ISRG X1+X2 pinlari, dev kalit kanali, yangilanish yoqilgan.</summary>
        [Fact]
        public void Demo_bootstrap_file_is_strict()
        {
            string? dir = AppContext.BaseDirectory;
            string? path = null;
            while (dir != null && path == null)
            {
                string p = Path.Combine(dir, "build", "bootstrap.demo.json");
                if (File.Exists(p)) path = p;
                else dir = Path.GetDirectoryName(dir);
            }
            if (path == null) return;
            var b = Bootstrap.Parse(File.ReadAllText(path));
            Assert.Equal("https://demo.openbudget.uz", b.BaseUrl);
            Assert.True(b.Prod);
            Assert.False(b.DevAllowSelfSigned);
            Assert.Equal("dev", b.KeyChannel);
            Assert.True(b.UpdateEnabled);
            Assert.Contains("sha256/C5-lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M", b.TlsPins); // ISRG Root X1
            Assert.Contains("sha256/diGVwiVYbubAI3RW4hB9xU8e_CH2GnkuvVFZE8zmgzI", b.TlsPins); // ISRG Root X2
            Assert.Empty(b.Alternates); // W3: zaxira tunnel yo'q
            Assert.DoesNotContain("trycloudflare", File.ReadAllText(path));
        }
    }

    /// <summary>K9: proksi tanlash, CONNECT tunnel, transport xatolarini ajratish.</summary>
    public class NetworkTests
    {
        [Fact]
        public void Proxy_list_pick_and_bypass()
        {
            var wss = new Uri("wss://openbudget.uz/api/desktop/v1/ws");
            var http = new Uri("http://172.28.83.82:8090/api");
            Assert.Equal("http://proxy.corp:8080/", ProxyList.Pick("proxy.corp:8080", null, wss)!.AbsoluteUri);
            Assert.Equal("http://s:3128/", ProxyList.Pick("http=h:80;https=s:3128", null, wss)!.AbsoluteUri);
            Assert.Equal("http://h/", ProxyList.Pick("http=h:80;https=s:3128", null, http)!.AbsoluteUri);
            Assert.Null(ProxyList.Pick("socks=s:1080", null, wss));
            Assert.Null(ProxyList.Pick("p:8080", "*.uz;<local>", wss));
            Assert.Null(ProxyList.Pick("p:8080", "172.28.*", http));
            Assert.Null(ProxyList.Pick("p:8080", null, new Uri("https://localhost:8443/")));
            Assert.True(ProxyList.Bypassed("<local>", "intranet"));
            Assert.False(ProxyList.Bypassed("<local>", "openbudget.uz"));
            Assert.Equal(80, ProxyList.Parse("http://p")!.Port);
            Assert.Null(ProxyList.Parse("https://p:443"));
        }

        /// <summary>Soxta HTTP proksi: CONNECT ni javob kodi bilan qaytaradi, 200 bo'lsa baytlarni maqsadga uzatadi.</summary>
        private static (TcpListener l, Task t) FakeProxy(int status, int targetPort, List<string> seen)
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            var t = Task.Run(async () =>
            {
                using var c = await l.AcceptTcpClientAsync();
                var s = c.GetStream();
                var head = await WsHandshake.ReadHeadAsync(s, 4096, CancellationToken.None);
                lock (seen) seen.Add(head.Split('\r')[0]);
                var resp = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + " X\r\n\r\n");
                await s.WriteAsync(resp);
                if (status != 200) return;
                using var up = new TcpClient();
                await up.ConnectAsync(IPAddress.Loopback, targetPort);
                var u = up.GetStream();
                await Task.WhenAny(s.CopyToAsync(u), u.CopyToAsync(s));
            });
            return (l, t);
        }

        [Fact]
        public async Task Connect_tunnel_ok_and_407()
        {
            var echo = new TcpListener(IPAddress.Loopback, 0);
            echo.Start();
            int echoPort = ((IPEndPoint)echo.LocalEndpoint).Port;
            _ = Task.Run(async () => { using var c = await echo.AcceptTcpClientAsync(); var s = c.GetStream(); var b = new byte[4]; int n = await s.ReadAsync(b); await s.WriteAsync(b.AsMemory(0, n)); });
            var seen = new List<string>();
            var (pl, _) = FakeProxy(200, echoPort, seen);
            var proxy = new Uri("http://127.0.0.1:" + ((IPEndPoint)pl.LocalEndpoint).Port + "/");
            var (tcp, stream) = await TcpDial.ConnectAsync("server.example", 443, proxy, CancellationToken.None);
            using (tcp)
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes("ping"));
                var buf = new byte[4];
                int got = await stream.ReadAsync(buf);
                Assert.Equal("ping", Encoding.ASCII.GetString(buf, 0, got));
            }
            Assert.Equal("CONNECT server.example:443 HTTP/1.1", seen[0]);
            pl.Stop();
            echo.Stop();

            var (p407, _) = FakeProxy(407, 1, seen);
            var ex = await Assert.ThrowsAsync<ProxyException>(() => TcpDial.ConnectAsync("server.example", 443, new Uri("http://127.0.0.1:" + ((IPEndPoint)p407.LocalEndpoint).Port + "/"), CancellationToken.None));
            Assert.Equal("proxy_auth", ex.Code);
            Assert.Equal("proxy_auth", NetError.Classify(ex, null, true));
            p407.Stop();
        }

        [Fact]
        public async Task Classify_refused_and_proxy_side()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop(); // yopiq port
            var e = await Assert.ThrowsAnyAsync<Exception>(() => TcpDial.ConnectAsync("127.0.0.1", port, null, CancellationToken.None));
            Assert.Equal("refused", NetError.Classify(e, null, false));
            Assert.Equal("proxy_connect", NetError.Classify(e, null, true)); // proksiga ulanib bo'lmadi
            Assert.Equal("timeout", NetError.Classify(new TimeoutException(), null, false));
            Assert.Equal("ws_blocked", NetError.Classify(new WsProtocolException("101 emas"), null, false));
            // upgrade'ga 502 (gateway rebuild) = server vaqtincha ishlamayapti; 403 (proksi) = blok
            var r502 = Assert.Throws<WsUpgradeRejectedException>(() => WsHandshake.ValidateServerResponse("HTTP/1.1 502 Bad Gateway\r\n\r\n", "k"));
            Assert.Equal(502, r502.Status);
            Assert.Equal("unavailable", NetError.Classify(r502, null, false));
            var r403 = Assert.Throws<WsUpgradeRejectedException>(() => WsHandshake.ValidateServerResponse("HTTP/1.1 403 Forbidden\r\n\r\n", "k"));
            Assert.Equal("ws_blocked", NetError.Classify(r403, null, false));
            Assert.Equal("dns", NetError.Classify(new SocketException((int)SocketError.HostNotFound), null, false));
            var pins = new TlsPins(new[] { "sha256/" + new string('A', 43) });
            pins.Validate(null, null, System.Net.Security.SslPolicyErrors.None);
            Assert.Equal("pin_mismatch", NetError.Classify(new IOException("x"), pins, false)); // no_cert -> pin mos emas (TLS inspeksiya)
        }
    }

    /// <summary>
    /// EK zanjiri (2026-11-27 real bag): Intel PTT NV 0x01C00100 (2048 B) + 0x01C00101 da ROM CA, Kernel CA, PTT CA ketma-ket; PTT CA
    /// (leaf'ning bevosita emitenti) indekslar chegarasini kesib o'tadi. ek_certs = leaf, PTT CA, Kernel CA, ROM CA (leaf'dan yuqoriga).
    /// </summary>
    public class EkChainTests
    {
        private static (System.Security.Cryptography.X509Certificates.X509Certificate2 cert, System.Security.Cryptography.RSA key) Ca(string cn, System.Security.Cryptography.X509Certificates.X509Certificate2? issuer, System.Security.Cryptography.RSA? issuerKey, int pad)
        {
            var key = System.Security.Cryptography.RSA.Create(2048);
            var req = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=" + cn + new string('x', pad), key, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension(true, false, 0, true));
            var nb = DateTimeOffset.UtcNow.AddDays(-1); var na = DateTimeOffset.UtcNow.AddYears(5);
            var c = issuer == null ? req.CreateSelfSigned(nb, na) : req.Create(issuer.SubjectName, System.Security.Cryptography.X509Certificates.X509SignatureGenerator.CreateForRSA(issuerKey!, System.Security.Cryptography.RSASignaturePadding.Pkcs1), nb, na, new byte[] { 1, 2, 3, (byte)pad });
            return (c, key);
        }

        [Fact]
        public void Chain_spans_nv_indices_and_is_ordered_from_leaf()
        {
            var rom = Ca("ODCA ROM CA", null, null, 40);
            var kernel = Ca("ODCA Kernel CA", rom.cert, rom.key, 60);
            var ptt = Ca("ODCA PTT   CA", kernel.cert, kernel.key, 80);
            var leaf = Ca("EK leaf", ptt.cert, ptt.key, 0);
            var nv = rom.cert.RawData.Concat(kernel.cert.RawData).Concat(ptt.cert.RawData).ToArray();
            int cut = rom.cert.RawData.Length + kernel.cert.RawData.Length + 100; // PTT CA o'rtasidan kesiladi (real: 2048 B chegara)
            var part1 = nv.Take(cut).ToArray();
            var part2 = nv.Skip(cut).Concat(Enumerable.Repeat((byte)0xFF, 7)).ToArray();
            var leafNv = leaf.cert.RawData.Concat(new byte[] { 0xFF, 0xFF }).ToArray(); // NV to'ldirish
            var got = ObCompanion.Core.Tpm.RawTpmAttestor.EkChain(leafNv, new List<byte[]?> { part1, part2 });
            Assert.Equal(4, got.Count);
            Assert.Equal(leaf.cert.RawData, got[0]);
            Assert.Equal(ptt.cert.RawData, got[1]);    // bevosita emitent birinchi (avval bu sertifikat yo'qolardi)
            Assert.Equal(kernel.cert.RawData, got[2]);
            Assert.Equal(rom.cert.RawData, got[3]);
            // 0x01C00101 o'qilmasa: leaf + to'liq kelganlari (NV tartibida), PTT CA yo'q
            var partial = ObCompanion.Core.Tpm.RawTpmAttestor.EkChain(leafNv, new List<byte[]?> { part1 });
            Assert.Equal(new[] { leaf.cert.RawData, rom.cert.RawData, kernel.cert.RawData }, partial.ToArray());
            // oraliq yo'q (boshqa ishlab chiqaruvchilar): faqat leaf
            Assert.Single(ObCompanion.Core.Tpm.RawTpmAttestor.EkChain(leafNv, new List<byte[]?>()));
        }
    }

    /// <summary>K14: sabab kodlari xaritasi (barqaror, docs/14-SABAB-KODLARI.md bilan bir xil).</summary>
    public class ReasonCodeTests
    {
        [Theory]
        [InlineData("online", "", "", false, false, "", "DK-OK-0")]
        [InlineData("online", "", "", false, true, "", "DK-OK-1")]
        [InlineData("online", "", "", true, false, "", "DK-VOTE-1")]
        [InlineData("online", "", "", false, false, "install", "DK-UPD-1")]
        [InlineData("update_required", "", "app_outdated", false, false, "", "DK-VER-1")]
        [InlineData("update_required", "", "app_outdated", false, false, "failed", "DK-UPD-2")]
        [InlineData("starting", "server_down", "dns", false, false, "", "DK-NET-4")]
        [InlineData("starting", "server_down", "refused", false, false, "", "DK-NET-1")]
        [InlineData("starting", "server_down", "timeout", false, false, "", "DK-NET-1")]
        [InlineData("offline", "", "pin_mismatch", false, false, "", "DK-NET-2")]
        [InlineData("offline", "", "ws_tls_untrusted", false, false, "", "DK-NET-2")]
        [InlineData("offline", "", "proxy_auth", false, false, "", "DK-NET-3")]
        [InlineData("offline", "", "ws_proxy_refused", false, false, "", "DK-NET-3")]
        [InlineData("offline", "", "ws_blocked", false, false, "", "DK-NET-5")]
        [InlineData("offline", "", "ws_refused", false, false, "", "DK-NET-5")]
        [InlineData("offline", "", "ws_unavailable", false, false, "", "DK-SRV-2")]
        [InlineData("online", "", "device_account_limit", false, false, "", "DK-LIM-1")]
        [InlineData("offline", "", "tls", false, false, "", "DK-NET-6")]
        [InlineData("offline", "", "session_stopped", false, false, "", "DK-SRV-1")]
        [InlineData("disabled", "", "desktop_disabled", false, false, "", "DK-SRV-1")]
        [InlineData("offline", "", "http_502", false, false, "", "DK-SRV-2")]
        [InlineData("starting", "", "registration_paused", false, false, "", "DK-REG-PAUSED")]
        [InlineData("no_tpm", "", "tpm_required:absent", false, false, "", "DK-TPM-0")]
        [InlineData("starting", "tpm_activate", "activate_credential:X", false, false, "", "DK-TPM-1")]
        [InlineData("starting", "tpm_timeout", "tpm_timeout", false, false, "", "DK-TPM-2")]
        [InlineData("unsupported", "", "vm_detected", false, false, "", "DK-VM-1")]
        [InlineData("unsupported", "", "tpm_untrusted", false, false, "", "DK-CHAIN-1")]
        [InlineData("unsupported", "", "consent_required", false, false, "", "DK-CFG-2")]
        [InlineData("starting", "server_unset", "server_unset", false, false, "", "DK-CFG-1")]
        [InlineData("revoked", "", "", false, false, "", "DK-DEV-1")]
        [InlineData("quarantined", "", "", false, false, "", "DK-DEV-2")]
        [InlineData("registering", "", "", false, false, "", "DK-RUN-2")]
        [InlineData("connecting", "", "", false, false, "", "DK-RUN-3")]
        [InlineData("starting", "tpm_check", "", false, false, "", "DK-RUN-1")]
        [InlineData("offline", "", "", false, false, "", "DK-NET-1")]
        public void Map(string state, string phase, string error, bool blocked, bool upd, string update, string expect)
            => Assert.Equal(expect, ReasonCodes.From(state, phase, error, blocked, upd, update));

        [Fact]
        public void Codes_are_unique_and_valid()
        {
            Assert.Equal(ReasonCodes.All.Length, ReasonCodes.All.Distinct().Count());
            // local-port.json#/$defs/dk bilan bir xil naqsh (hujjat bilan moslik: desktop-app/docs/14-SABAB-KODLARI.md, build tashqarisida tekshiriladi)
            var re = new System.Text.RegularExpressions.Regex("^DK-[A-Z]{2,6}-([0-9]|[A-Z]{2,8})$");
            foreach (var c in ReasonCodes.All) Assert.Matches(re, c);
            var st = PipeStatus.Parse(JsonWriter.Write(new PipeStatus { State = "online", Dk = "DK-NET-2" }.ToJson()))!;
            Assert.Equal("DK-NET-2", st.Dk);
            Assert.Equal("", PipeStatus.Parse("{\"ok\":true,\"state\":\"online\",\"dk\":\"<script>\"}")!.Dk);
        }

        /// <summary>W2: server upgrade rad javobida kod faqat X-DK-Error sarlavhasida, kutish Retry-After'da (tana bo'sh).</summary>
        [Fact]
        public void Ws_upgrade_reject_reads_headers()
        {
            var ex = Assert.Throws<WsUpgradeRejectedException>(() => WsHandshake.ValidateServerResponse(
                "HTTP/1.1 400 Bad Request\r\nX-DK-Error: proto_unsupported\r\nRetry-After: 120\r\nContent-Length: 0", "k"));
            Assert.Equal(400, ex.Status);
            Assert.Equal("proto_unsupported", ex.ErrorCode);
            Assert.Equal(120, ex.RetryAfterS);
            var bad = Assert.Throws<WsUpgradeRejectedException>(() => WsHandshake.ValidateServerResponse("HTTP/1.1 429 X\r\nX-DK-Error: <b>\r\nRetry-After: 999999", "k"));
            Assert.Null(bad.ErrorCode);
            Assert.Equal(86400, bad.RetryAfterS);
        }

        /// <summary>W3/W11: kutish pipe orqali o'tadi (chegaralangan) va tray "HH:MM dan keyin" deb yozadi.</summary>
        [Fact]
        public void Pipe_hold_roundtrip_is_clamped()
        {
            var st = PipeStatus.Parse(JsonWriter.Write(new PipeStatus { State = "starting", Error = "rate_limited", HoldS = 300 }.ToJson()));
            Assert.Equal(300, st!.HoldS);
            Assert.Equal(86400, PipeStatus.Parse("{\"ok\":true,\"state\":\"starting\",\"hold_s\":99999999}")!.HoldS);
            Assert.Equal(0, PipeStatus.Parse("{\"ok\":true,\"state\":\"starting\",\"hold_s\":-5}")!.HoldS);
        }
    }
}
