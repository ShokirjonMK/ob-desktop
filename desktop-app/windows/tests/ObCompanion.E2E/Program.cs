using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Engine;
using ObCompanion.Core.Json;
using ObCompanion.Core.Local;
using ObCompanion.Core.Net;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.State;
using ObCompanion.Core.Tamper;
using ObCompanion.Core.Util;
using ObCompanion.Testing;

namespace ObCompanion.E2E
{
    /// <summary>
    /// E2E: ro'yxat (rozilik oynasisiz; MakeCredential/ActivateCredential, Certify, Quote) -&gt; config -&gt; inventar -&gt; WS (hello{local_port},
    /// hb zanjiri) -&gt; sayt ulash (link/begin -&gt; mahalliy port -&gt; DSK imzo -&gt; link/finish) -&gt; vote_offer -&gt; oynasiz intent -&gt; revoke
    /// -&gt; LAN (http/ws) flavor. Mock server tekshiruvlari /__report dan. Argumentlar: base URL, pin fayli, spec keys.json.
    /// </summary>
    internal static class Program
    {
        private static int _failures;
        private const string Challenge0 = "Gus2WNtD-p8eQwPLXySwLgMmfrcuDa3ujh0LsYOY3IE";

        private static void Expect(bool ok, string what)
        {
            Console.WriteLine((ok ? "  OK   " : "  FAIL ") + what);
            if (!ok) _failures++;
        }

        private static async Task<bool> WaitFor(Func<bool> cond, int seconds)
        {
            for (int i = 0; i < seconds * 10; i++)
            {
                if (cond()) return true;
                await Task.Delay(100);
            }
            return cond();
        }

        private static StringContent Json(JsonObject o) => new StringContent(CanonicalJson.Encode(JsonValue.Obj(o)), Encoding.UTF8, "application/json");

        private static async Task<int> Main(string[] args)
        {
            var gateway = new Uri(args[0]);
            var pin = File.ReadAllText(args[1]).Trim();
            var keys = JsonParser.ParseObject(File.ReadAllText(args[2]), 64, 1 << 24);
            var srv = keys.Obj("server_ed25519");
            var srvKeys = JsonValue.Arr(JsonValue.Obj(new JsonObject().Set("kid", srv.Str("kid")).Set("public_raw", srv.Str("public_raw_b64u"))));
            // K7: avtomatik yangilanish bloki (dev ROOT = v2-kcert.json test kaliti, imzolovchi pini = mock soxta imzolovchisi)
            var v2 = JsonParser.ParseObject(File.ReadAllText(Path.Combine(Path.GetDirectoryName(args[2])!, "v2-kcert.json")), 64, 1 << 24);
            var devRoot = v2.Obj("roots").ArrOrNull("dev")![0].AsObject();
            var updBlock = new JsonObject().Set("enabled", true)
                .Set("roots", JsonValue.Arr(JsonValue.Obj(new JsonObject().Set("kid", devRoot.Str("kid")).Set("pub", devRoot.Str("pub")))))
                .Set("signers", JsonValue.Arr(JsonValue.Str(FakeUpdatePlatform.Signer)));
            var bootstrapJson = new JsonObject()
                .Set("base_url", gateway.AbsoluteUri.TrimEnd('/'))
                .Set("channel", "stable").Set("download_host", "download.example.invalid")
                .Set("tls_pins", JsonValue.Arr(JsonValue.Str(pin)))
                .Set("srv_keys", srvKeys).Set("rel_keys", srvKeys)
                .Set("dev_allow_self_signed", true)
                .Set("update", JsonValue.Obj(updBlock));
            var updPlatform = new FakeUpdatePlatform();
            var log = new ConsoleLog();
            var tpm = new SoftTpm();
            var store = new MemoryStore();
            var probe = new E2eTamperProbe();
            var callers = new E2eCallers();
            var opts = new EngineOptions
            {
                LocalCallers = callers,
                Bootstrap = Bootstrap.Parse(JsonWriter.Write(bootstrapJson)),
                AppVersion = "1.0.0", Build = "e2e", Platform = "windows", Arch = "x64", OsBuild = "26100.2314",
                Attestor = tpm, Inventory = new FakeInventory(), Store = store, Log = log, BackoffBaseMs = 200, BackoffCapMs = 2000, RegistrationRefusalMinMs = 0,
                Tamper = probe,
                Update = updPlatform, UpdateFirstDelayMs = 1000, UpdateMinGapMs = 0, UpdateCheckIntervalMs = 3000, UpdateRetryMs = 3000,
            };

            Console.WriteLine("[1] TPM yo'q -> NoTpm (rad, crash yo'q, serverga ro'yxat yo'q)");
            tpm.Present = false;
            using (var e0 = new CompanionEngine(opts))
            {
                e0.Start();
                Expect(await WaitFor(() => e0.State == CompanionState.NoTpm, 10), "holat NoTpm");
                var (r0, err0) = await e0.SignLinkAsync(Challenge0);
                Expect(r0 == null && err0 == "no_tpm", "mahalliy link: no_tpm");
                e0.Stop();
            }
            tpm.Present = true;
            store = new MemoryStore();
            opts.Store = store;

            Console.WriteLine("[2] Ro'yxat (rozilik oynasisiz) -> WS onlayn, hello.local_port");
            using var e = new CompanionEngine(opts);
            e.Start();
            Expect(await WaitFor(() => e.State == CompanionState.Online, 40), "holat Online (ready)");
            Expect(Rules.RegNumberValid(e.RegNumber), "reg_number formati va nazorat belgisi: " + e.RegNumber);
            Expect(e.LocalPort >= 1024, "mahalliy port tasodifiy (127.0.0.1:0): " + e.LocalPort);
            Expect(e.Status().State == "online", "pipe holati: online");

            Console.WriteLine("[3] Heartbeat zanjiri (2 ta hb)");
            int signs = tpm.SignCount;
            await Task.Delay(11_500);
            Expect(e.State == CompanionState.Online && tpm.SignCount >= signs + 2, "hb imzolangan va hb_ack olindi (" + (tpm.SignCount - signs) + " imzo)");

            using (var http = new HttpClient(new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, er) => true }))
            {
                Console.WriteLine("[4] Sayt ulash: link/begin -> mahalliy port (Origin/Host) -> DSK imzo -> link/finish");
                var lb = JsonParser.ParseObject(await http.GetStringAsync(new Uri(gateway, "/__control/link_begin"))).Obj("data");
                var ports = lb.ArrOrNull("ports")!.Select(x => (int)x.AsLong()).ToList();
                Expect(ports.Contains(e.LocalPort), "server hello.local_port ni sayt sessiyasiga berdi: " + string.Join(",", ports));
                Expect(await LocalStatus(e.LocalPort, "https://evil.example", "127.0.0.1:" + e.LocalPort) == "403", "begona Origin: 403");
                Expect(await LocalStatus(e.LocalPort, "https://openbudget.test", "evil.example:" + e.LocalPort) == "403", "DNS rebinding Host: 403");
                // W-01: brauzer bo'lmagan (yoki imzosiz) mahalliy jarayon to'g'ri Origin bilan ham rad etiladi va hech narsa imzolanmaydi
                callers.Browser = false;
                Expect(await LocalStatus(e.LocalPort, "https://openbudget.test", "127.0.0.1:" + e.LocalPort) == "403", "brauzer bo'lmagan chaqiruvchi (to'g'ri Origin): 403");
                Expect(await LocalLink(e.LocalPort, lb.Str("challenge")) == null, "brauzer bo'lmagan chaqiruvchi: WebSocket yo'q, link imzolanmadi");
                callers.Browser = true;
                var lr = await LocalLink(e.LocalPort, lb.Str("challenge"));
                Expect(lr != null && lr.Str("t") == "link_result" && lr.Str("device_id") == e.DeviceId, "link_result (oynasiz, tasdiqsiz)");
                if (lr != null)
                {
                    var body = new JsonObject().Set("challenge", lb.Str("challenge")).Set("device_id", lr.Str("device_id")).Set("ts", lr.Long("ts")).Set("sig", lr.Str("sig"));
                    var fin = await http.PostAsync(new Uri(gateway, "/api/desktop/v1/site/link/finish"), Json(body));
                    Expect(fin.IsSuccessStatusCode && (await fin.Content.ReadAsStringAsync()).Contains("linked"), "link/finish: linked (server DSK imzosini tekshirdi)");
                    var again = await http.PostAsync(new Uri(gateway, "/api/desktop/v1/site/link/finish"), Json(body));
                    Expect((int)again.StatusCode == 410, "challenge bir martalik: 410 link_gone");
                }

                Console.WriteLine("[4b] url_scheme ulash: obvote://link -> (tray -> pipe) -> xizmat WSS link_claim -> link_claim_ack");
                var ub = JsonParser.ParseObject(await http.GetStringAsync(new Uri(gateway, "/__control/link_begin_url"))).Obj("data");
                e.SubmitLinkUrl("obvote://pair?c=ABCD1234");                       // eski/begona URL: e'tiborsiz (bad_host)
                e.SubmitLinkUrl(ub.Str("url").Substring(0, ub.Str("url").Length - 11) + "AAAAAAAAAAA"); // b (boshqa server) mos emas: e'tiborsiz
                e.SubmitLinkUrl(ub.Str("url"));
                await Task.Delay(4000);                                            // W5: tasdiqsiz link_claim YUBORILMAYDI
                Expect(e.Status().LinkAsk && e.LastLinkClaim != "linked", "obvote: tasdiq kutilmoqda, da'vo yuborilmadi");
                Expect(e.Status().LinkHint == "4321", "link_preview: hisob ko'rsatkichi tasdiq menyusiga keldi");
                e.DecideLink(true);
                Expect(await WaitFor(() => e.LastLinkClaim == "linked", 10), "link_claim_ack: " + e.LastLinkClaim);
                var ls = JsonParser.ParseObject(await http.GetStringAsync(new Uri(gateway, "/__control/link_status?link_id=" + ub.Str("link_id")))).Obj("data");
                Expect(ls.Str("state") == "linked", "site/link/status: linked");
                e.SubmitLinkUrl(ub.Str("url"));                                    // takror: link_preview javobi link_gone => da'vo yuborilmaydi, tray'ga DK-LINK-2 (ulanish yopilmaydi)
                Expect(await WaitFor(() => e.Status().LinkErr == "DK-LINK-2" && !e.Status().LinkAsk && e.State == CompanionState.Online, 10), "takror havola: preview link_gone, da'vo yo'q, kanal ochiq: " + e.Status().LinkErr);

                Console.WriteLine("[5] desktop/start -> vote_offer -> OYNASIZ intent (DSK + AK quote + tamper)");
                await http.GetAsync(new Uri(gateway, "/__control/start"));
                Expect(await WaitFor(() => e.LastIntentStatus == "accepted/site_confirm", 10), "intent avtomatik imzolandi va qabul qilindi: " + e.LastIntentStatus);

                Console.WriteLine("[5b] hb_ack.vote_block -> pipe holatida blok (va yechilishi)");
                await http.GetAsync(new Uri(gateway, "/__control/vote_block?on=1"));
                Expect(await WaitFor(() => e.VoteBlock != null && e.Status().Blocked, 12), "VoteBlock faol, pipe blocked=true");
                var vb = e.VoteBlock;
                Expect(vb != null && vb.Signals.Contains("remote_control") && vb.UntilMs > e.ServerNowMs, "blok signallari va muddati");
                await http.GetAsync(new Uri(gateway, "/__control/vote_block?on=0"));
                Expect(await WaitFor(() => e.VoteBlock == null, 12), "blok yechildi (hb_ack da vote_block yo'q)");

                Console.WriteLine("[5c] Heartbeat ritmi (TAMPER §6.1 jitter) server tomonida");
                Expect(await WaitFor(() => ReportHas(http, gateway, "hb_jitter"), 30), "server hb_jitter tekshiruvi bajarildi");

                Console.WriteLine("[5d] Avtomatik yangilanish (PROTOCOL 4.5): check -> rad (E-UP-2) -> yuklash + tekshiruv -> o'rnatish -> hisobot");
                Expect(e.AutoUpdateEnabled, "yangilanish yoqiq (bootstrap update.enabled + ROOT + imzolovchi pini)");
                Expect(await WaitFor(() => ReportHas(http, gateway, "update_check_body"), 10) && e.LastUpdateResult == "none/update_unavailable", "update/check (DSK imzoli), 404 update_unavailable: " + e.LastUpdateResult);
                await http.GetAsync(new Uri(gateway, "/__control/update?mode=badhash"));
                Expect(await WaitFor(() => e.LastUpdateResult == "rejected/E-UP-2", 15), "xesh mos emas: o'rnatilmadi (E-UP-2): " + e.LastUpdateResult);
                Expect(await WaitFor(() => ReportHas(http, gateway, "update_report_rejected"), 5), "update/report {result: rejected, code: E-UP-2}");
                Expect(updPlatform.Installs == 0, "rad etilgan faylda msiexec chaqirilmadi");
                await http.GetAsync(new Uri(gateway, "/__control/update?mode=ok"));
                Expect(await WaitFor(() => updPlatform.Installs >= 1, 15), "manifest (ROOT->kcert rel) + rollout (srv) + SHA-256 + Authenticode + imzolovchi pini -> o'rnatish");
                await http.GetAsync(new Uri(gateway, "/__control/update?mode=none"));
                Expect(updPlatform.LastFileOk && e.LastUpdateResult == "installing/1.0.1", "yuklangan fayl faqat base_url'dan, bir martalik token: " + e.LastUpdateResult);
                Expect((store.Read("state") ?? "").Contains("upd_pending"), "kutilayotgan natija saqlandi (yangi versiya hisobot beradi)");
                Expect(e.State == CompanionState.Online, "yangilanish vaqtida kanal ochiq");

                Console.WriteLine("[6] Server revoke (imzolangan, challenge'ga bog'langan) -> Revoked, qayta ulanmaydi");
                var r = await http.GetAsync(new Uri(gateway, "/__control/revoke"));
                Expect(r.IsSuccessStatusCode, "revoke yuborildi");
                Expect(await WaitFor(() => e.State == CompanionState.Revoked, 10), "holat Revoked");
                await Task.Delay(1500);
                Expect(e.State == CompanionState.Revoked, "Revoked holatida qoladi (avtomatik qayta ulanmaydi)");

                Console.WriteLine("[7] LAN flavor: http:// base (dev_allow_http + OB_ALLOW_HTTP), ws://, TLS yo'q");
                var lanBoot = new JsonObject().Set("base_url", "http://localhost:" + (gateway.Port + 1)).Set("download_host", "download.example.invalid")
                    .Set("dev_allow_http", true).Set("srv_keys", srvKeys).Set("rel_keys", srvKeys);
                bool prodRejects = false;
                try { Bootstrap.Parse(JsonWriter.Write(lanBoot), httpBuild: false); }
                catch (FormatException) { prodRejects = true; }
                Expect(prodRejects, "prod exe http bootstrap'ni rad etadi");
                var lanOpts = new EngineOptions
                {
                    Bootstrap = Bootstrap.Parse(JsonWriter.Write(lanBoot), httpBuild: true),
                    AppVersion = "1.0.0", Build = "e2e-lan", Platform = "windows", Arch = "x64", OsBuild = "26100.2314",
                    Attestor = new SoftTpm(), Inventory = new FakeInventory { BoardSerial = "LAN-0001" }, Store = new MemoryStore(), Log = log,
                    BackoffBaseMs = 200, BackoffCapMs = 2000, RegistrationRefusalMinMs = 0, Tamper = probe,
                };
                using (var lan = new CompanionEngine(lanOpts))
                {
                    lan.Start();
                    Expect(await WaitFor(() => lan.State == CompanionState.Online, 40), "LAN: ro'yxat + ws:// onlayn");
                    Expect(await WaitFor(() => ReportHas(http, gateway, "ws_transport_ws"), 5), "server ws:// (TLS'siz) ulanishni ko'rdi");
                    lan.Stop();
                }

                Console.WriteLine("[7b] Proksi (K9): HTTPS REST va WSS HTTP CONNECT orqali; 4050 = server to'xtatdi (DK-SRV-1), darhol qayta ulanmaydi");
                var proxyUri = new Uri("http://127.0.0.1:" + (gateway.Port + 2) + "/");
                using (var px = new CompanionEngine(Mk(opts.Bootstrap, new FixedProxy(proxyUri), "PX-0001", log, probe)))
                {
                    px.Start();
                    Expect(await WaitFor(() => px.State == CompanionState.Online, 40), "proksi orqali ro'yxat + WSS onlayn");
                    Expect(ReportHas(http, gateway, "proxy_connect"), "mock proksi CONNECT tunnelini ko'rdi");
                    await http.GetAsync(new Uri(gateway, "/__control/close?code=4050"));
                    Expect(await WaitFor(() => px.State != CompanionState.Online && px.ReasonCode == "DK-SRV-1", 5), "4050 -> DK-SRV-1: " + px.ReasonCode);
                    await Task.Delay(3000);
                    Expect(px.State != CompanionState.Online, "4050 dan keyin darhol qayta ulanmadi (backoff >= 30 s)");
                    px.Stop();
                }

                Console.WriteLine("[7c] TLS inspeksiya (pin mos emas) -> DK-NET-2");
                var badPin = Bootstrap.Parse(JsonWriter.Write(new JsonObject().Set("base_url", gateway.AbsoluteUri.TrimEnd('/')).Set("download_host", "download.example.invalid")
                    .Set("tls_pins", JsonValue.Arr(JsonValue.Str("sha256/" + new string('A', 43)))).Set("srv_keys", srvKeys).Set("rel_keys", srvKeys).Set("dev_allow_self_signed", true)));
                using (var ti = new CompanionEngine(Mk(badPin, null, "TI-0001", log, probe)))
                {
                    ti.Start();
                    Expect(await WaitFor(() => ti.ReasonCode == "DK-NET-2", 15), "pin mos emas: " + ti.ReasonCode + " (" + ti.LastError + ")");
                    ti.Stop();
                }

                Console.WriteLine("[7d] registration_paused (503 + Retry-After) -> DK-REG-PAUSED, uzoq kutish");
                await http.GetAsync(new Uri(gateway, "/__control/reg_paused?on=1"));
                using (var rp = new CompanionEngine(Mk(opts.Bootstrap, null, "RP-0001", log, probe)))
                {
                    rp.Start();
                    Expect(await WaitFor(() => rp.ReasonCode == "DK-REG-PAUSED", 15), "ro'yxat to'xtatilgan: " + rp.ReasonCode);
                    rp.Stop();
                }
                await http.GetAsync(new Uri(gateway, "/__control/reg_paused?on=0"));

                Console.WriteLine("[7e] proto_unsupported (O-6): WS yopish sababi va HTTP 400 -> UpdateRequired (DK-VER-1), cheksiz qayta urinish yo'q");
                using (var pu = new CompanionEngine(Mk(opts.Bootstrap, null, "PU-0001", log, probe)))
                {
                    pu.Start();
                    Expect(await WaitFor(() => pu.State == CompanionState.Online, 40), "PU: onlayn");
                    await http.GetAsync(new Uri(gateway, "/__control/close?code=1008&reason=proto_unsupported"));
                    Expect(await WaitFor(() => pu.State == CompanionState.UpdateRequired, 5), "WS 1008 proto_unsupported -> UpdateRequired: " + pu.State);
                    Expect(pu.ReasonCode == ReasonCodes.Outdated, "sabab kodi Outdated: " + pu.ReasonCode);
                    await Task.Delay(3000);
                    Expect(pu.State == CompanionState.UpdateRequired, "qayta ulanmadi (terminal)");
                    await http.GetAsync(new Uri(gateway, "/__control/proto_reject?on=1"));
                    pu.Reconnect(); // foydalanuvchi "Qayta ulash": bitta qayta tekshiruv
                    Expect(await WaitFor(() => pu.State == CompanionState.UpdateRequired && pu.LastError == "proto_unsupported", 15), "HTTP 400 proto_unsupported -> UpdateRequired: " + pu.State + " " + pu.LastError);
                    await Task.Delay(4000);
                    var pr = JsonParser.ParseObject(await http.GetStringAsync(new Uri(gateway, "/__control/proto_reject")));
                    Expect(pr.Long("rejects") == 1 && pu.State == CompanionState.UpdateRequired, "upgrade rad etilgach qayta urinilmadi (" + pr.Long("rejects") + " urinish)");
                    await http.GetAsync(new Uri(gateway, "/__control/proto_reject?on=0"));
                    pu.Reconnect();
                    Expect(await WaitFor(() => pu.State == CompanionState.Online, 40), "server qo'llagach Reconnect -> onlayn");
                    pu.Stop();
                }

                Console.WriteLine("[8] Mock server tekshiruvlari");
                var rep = JsonParser.ParseObject(await http.GetStringAsync(new Uri(gateway, "/__report")), 64, 1 << 22);
                var seen = new Dictionary<string, (int ok, int fail)>();
                foreach (var c in rep.ArrOrNull("report")!)
                {
                    var o = c.AsObject();
                    var key = o.Str("name").Split(' ')[0];
                    seen.TryGetValue(key, out var v);
                    seen[key] = o.BoolOr("ok", false) ? (v.ok + 1, v.fail) : (v.ok, v.fail + 1);
                }
                foreach (var kv in seen) Expect(kv.Value.fail == 0, "server: " + kv.Key + " (" + kv.Value.ok + " ok)");
                foreach (var need in new[] { "activate_credential_secret", "certify", "reg_quote", "consent_absent_site_mode", "ws_hello", "ws_hello_local_port", "ws_hb_chain", "http_sig", "link_sig", "link_claim", "link_preview_shape", "start_requires_link", "intent_sig", "intent_quote", "intent_fields", "intent_headless", "body_canonical", "ws_frame_canonical", "version_query", "inventory_seq", "inventory_optional_sections", "hb_tamper", "intent_tamper", "hb_jitter", "ws_transport_wss", "ws_transport_ws",
                    "update_check_body", "update_file_served", "update_report_body", "update_report_rejected", "proxy_connect", "registration_paused_sent" })
                    Expect(seen.ContainsKey(need), "server tekshiruvi bajarildi: " + need);

                Console.WriteLine("[9] Tamper hisoboti: haqiqiy exe xeshi, imzo qamrovida, injected_input YO'Q");
                var exe = Environment.ProcessPath!;
                string realSha = Codec.Sha256Hex(File.ReadAllBytes(exe));
                var hbT = rep.Obj("tamper").ObjOrNull("hb");
                var inT = rep.Obj("tamper").ObjOrNull("intent");
                Expect(hbT != null && hbT.Str("bin_sha256") == realSha, "hb.tamper.bin_sha256 = ishlayotgan exe SHA-256 (" + Path.GetFileName(exe) + " " + realSha.Substring(0, 12) + ")");
                Expect(hbT != null && hbT.StrList("mods").Contains("e2e-fake.dll") && hbT.Str("code_sig") == "untrusted_root" && hbT.Has("signer"), "hb.tamper maydonlari (code_sig, signer, mods)");
                Expect(inT != null && !inT.StrList("flags").Contains("injected_input") && inT.Str("bin_sha256") == realSha, "intent.tamper: injected_input yo'q (tasdiq tugmasi yo'q)");
                Expect(probe.Calls >= 3 && probe.Refreshes >= 1, "probe har hb da chaqirildi (" + probe.Calls + "), inventardan keyin to'liq yangilandi (" + probe.Refreshes + ")");
                Expect(e.LastTamper != null && e.LastTamper.BinSha256 == realSha, "dvigatel LastTamper");

                Console.WriteLine("[10] Yangi versiya ishga tushdi (1.0.1, o'sha holat): update/report installed");
                e.Stop();
                var o2 = Mk(opts.Bootstrap, null, "", log, probe);
                o2.Attestor = tpm; o2.Inventory = new FakeInventory(); o2.Store = store; o2.AppVersion = "1.0.1";
                o2.Update = updPlatform; o2.UpdateFirstDelayMs = 500; o2.UpdateMinGapMs = 0; o2.UpdateCheckIntervalMs = 3000; o2.UpdateRetryMs = 1000;
                using (var e2 = new CompanionEngine(o2))
                {
                    e2.Start();
                    Expect(await WaitFor(() => ReportHas(http, gateway, "update_report_installed"), 40), "yangi versiya natijani hisobot qildi (update/report installed): " + e2.LastUpdateResult);
                    Expect(ReportHas(http, gateway, "update_report_installed") && !(store.Read("state") ?? "").Contains("upd_pending"), "server: update_report installed; kutilayotgan yozuv o'chirildi");
                    e2.Stop();
                }
            }
            e.Stop();
            Console.WriteLine(_failures == 0 ? "E2E: HAMMASI O'TDI" : "E2E: " + _failures + " XATO");
            return _failures == 0 ? 0 : 1;
        }

        private static async Task<(WsConnection? c, string head)> LocalConnect(int port, string origin, string host)
        {
            var tcp = new TcpClient();
            await tcp.ConnectAsync("127.0.0.1", port);
            var s = tcp.GetStream();
            var (req, key) = WsHandshake.BuildClientRequest(host, "/ob-local/v1", new[]
            {
                new KeyValuePair<string, string>("Origin", origin),
                new KeyValuePair<string, string>("Sec-WebSocket-Protocol", "ob-local.v1"),
            });
            var b = Encoding.ASCII.GetBytes(req);
            await s.WriteAsync(b);
            var head = await WsHandshake.ReadHeadAsync(s, 4096, CancellationToken.None);
            if (!head.StartsWith("HTTP/1.1 101", StringComparison.Ordinal)) { tcp.Dispose(); return (null, head); }
            WsHandshake.ValidateServerResponse(head, key);
            return (new WsConnection(s, false, 4096), head);
        }

        private static async Task<string> LocalStatus(int port, string origin, string host)
        {
            var (c, head) = await LocalConnect(port, origin, host);
            if (c == null) return head.Split(' ')[1];
            c.Dispose();
            return "101";
        }

        /// <summary>Sayt JS ning ishi: hello -&gt; link {challenge} -&gt; link_result.</summary>
        private static async Task<JsonObject?> LocalLink(int port, string challenge)
        {
            var (c, _) = await LocalConnect(port, "https://openbudget.test", "localhost:" + port);
            if (c == null) return null;
            using (c)
            {
                await c.SendTextAsync("{\"t\":\"hello\",\"proto\":1}", CancellationToken.None);
                var h = JsonParser.ParseObject((await c.ReceiveTextAsync(CancellationToken.None))!);
                Expect(h.Str("app") == "ob-desktop" && !h.Has("device_id") && !h.Has("state"), "mahalliy hello: maxfiy/holat maydoni yo'q");
                await c.SendTextAsync("{\"t\":\"status\"}", CancellationToken.None);
                var st = JsonParser.ParseObject((await c.ReceiveTextAsync(CancellationToken.None))!);
                Expect(st.Str("t") == "status" && st.Str("state") == "online" && st.Str("dk") == "DK-OK-0" && !st.Has("device_id"), "mahalliy status: online, DK-OK-0, identifikatorsiz");
                await c.SendTextAsync("{\"t\":\"link\",\"challenge\":\"" + challenge + "\"}", CancellationToken.None);
                return JsonParser.ParseObject((await c.ReceiveTextAsync(CancellationToken.None))!);
            }
        }

        /// <summary>W-01 sinovi: platforma aniqlovchisi o'rniga (E2E Linux konteynerda: TCP jadvali/Authenticode yo'q).</summary>
        private sealed class E2eCallers : ILocalCallerVerifier
        {
            public volatile bool Browser = true;
            public LocalCaller? Identify(System.Net.IPEndPoint client, System.Net.IPEndPoint server) => Browser
                ? new LocalCaller { Pid = 4242, ImagePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe", SessionId = 1, SignatureValid = true, SignerOrg = "Google LLC" }
                : new LocalCaller { Pid = 4343, ImagePath = @"C:\Users\u\AppData\Local\Temp\python.exe", SessionId = 1, SignatureValid = false };
        }

        /// <summary>Qo'shimcha dvigatel (proksi, TLS inspeksiya, ro'yxat to'xtatilgan): yangi qurilma, yangi holat.</summary>
        private static EngineOptions Mk(Bootstrap b, IProxyResolver? proxy, string serial, ILog log, ITamperProbe probe) => new EngineOptions
        {
            Bootstrap = b, AppVersion = "1.0.0", Build = "e2e", Platform = "windows", Arch = "x64", OsBuild = "26100.2314",
            Attestor = new SoftTpm(), Inventory = new FakeInventory { BoardSerial = serial.Length > 0 ? serial : "E2E-X" }, Store = new MemoryStore(), Log = log,
            BackoffBaseMs = 200, BackoffCapMs = 2000, RegistrationRefusalMinMs = 0, Tamper = probe, Proxy = proxy,
        };

        /// <summary>Soxta yangilanish platformasi (Core E2E: WinVerifyTrust/msiexec yo'q): fayl belgisi bo'yicha "imzo", o'rnatish = hisoblagich.</summary>
        private sealed class FakeUpdatePlatform : IUpdatePlatform
        {
            public const string Signer = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
            public string StagingDir { get; } = Path.Combine(Path.GetTempPath(), "obovoz-e2e-update-" + Environment.ProcessId);
            public int Installs;
            public bool LastFileOk;
            public (string codeSig, string? signer) Verify(string path)
            {
                var b = File.ReadAllBytes(path);
                bool ok = Encoding.ASCII.GetString(b, 0, Math.Min(10, b.Length)) == "OBTEST-MSI";
                return ok ? ("untrusted_root", Signer) : ("invalid", null);
            }
            public int Install(string path)
            {
                LastFileOk = File.Exists(path) && Path.GetDirectoryName(path) == StagingDir && Path.GetFileName(path) == "ObOvoz-1.0.1-x64.msi";
                Interlocked.Increment(ref Installs);
                return 0;
            }
        }

        private sealed class ConsoleLog : ILog
        {
            public void Write(LogLevel level, string message) => Console.WriteLine("    [app " + level + "] " + message);
        }

        /// <summary>Mock /__report da shu nomli tekshiruv bormi (sinxron: WaitFor uchun).</summary>
        private static bool ReportHas(HttpClient http, Uri gateway, string name)
        {
            var rep = JsonParser.ParseObject(http.GetStringAsync(new Uri(gateway, "/__report")).GetAwaiter().GetResult(), 64, 1 << 22);
            return rep.ArrOrNull("report")!.Any(x => x.AsObject().Str("name") == name);
        }

        /// <summary>
        /// Soxta tamper probe (Core darajasidagi E2E: Windows P/Invoke bu yerda yo'q). bin_sha256 = ishlayotgan exe ning haqiqiy xeshi
        /// (Environment.ProcessPath), qolgani belgilangan: untrusted_root + signer + bitta begona modul.
        /// </summary>
        private sealed class E2eTamperProbe : ITamperProbe
        {
            private static readonly string[] FakeMods = { "e2e-fake.dll" };
            private readonly object _lock = new object();
            private string? _bin;
            public int Calls { get; private set; }
            public int Refreshes { get; private set; }

            public TamperReport Collect(bool refreshAll)
            {
                lock (_lock)
                {
                    Calls++;
                    if (refreshAll) Refreshes++;
                    if (_bin == null || refreshAll) _bin = TamperReport.Sha256OfFile(Environment.ProcessPath!);
                    return TamperReport.Create(_bin, "untrusted_root", new string('3', 64), Array.Empty<string>(), FakeMods);
                }
            }
        }
    }
}
