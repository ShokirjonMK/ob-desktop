using System.Linq;
using ObCompanion.Core.Engine;
using ObCompanion.Core.Ipc;
using ObCompanion.Core.Json;
using ObCompanion.Core.Protocol;
using ObCompanion.Testing;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>W-A/W-B/W-D: bootstrap zaxira manzillari va manzillar halqasi bo'ylab aylanish (abadiy oflayn holat yo'q).</summary>
    public class BaseRotationTests
    {
        private static readonly string Pin = "sha256/" + new string('A', 43);
        private static readonly string Pin2 = "sha256/" + new string('B', 43);

        private static string BootJson(string alt) =>
            "{\"base_url\":\"https://localhost:9\",\"tls_pins\":[\"" + Pin + "\"],\"srv_keys\":[{\"kid\":\"k\",\"public_raw\":\"j7i0PPl1lkQON134-L6Bv9LUre6VSzFkRWgwpErUNnw\"}],"
            + "\"rel_keys\":[{\"kid\":\"r\",\"public_raw\":\"avzHdu72GEpPboU6Y83CnnI9ah5P6_M9IkJMLkJQOeY\"}],\"download_host\":\"d.example.invalid\",\"dev_allow_self_signed\":true" + alt + "}";

        private static CompanionEngine Engine(MemoryStore store, string alt) => new CompanionEngine(new EngineOptions
        {
            Bootstrap = Bootstrap.Parse(BootJson(alt)),
            Attestor = new SoftTpm(), Inventory = new FakeInventory(), Store = store, EnableLocalPort = false,
        });

        private static void Fail(CompanionEngine e, int n) { for (int i = 0; i < n; i++) e.NoteBaseFailure(); }

        [Fact]
        public void Bootstrap_parses_ordered_alt_bases_and_rejects_pinless_https()
        {
            var b = Bootstrap.Parse(BootJson(",\"alt_bases\":[{\"base_url\":\"https://pub.example.com\",\"tls_pins\":[\"" + Pin + "\",\"" + Pin2 + "\"]},{\"base_url\":\"https://pub.example.com\",\"tls_pins\":[\"" + Pin + "\"]}]"));
            Assert.Single(b.Alternates); // takror tashlandi
            Assert.Equal("https://pub.example.com", b.Alternates[0].Url);
            Assert.Throws<System.FormatException>(() => Bootstrap.Parse(BootJson(",\"alt_bases\":[{\"base_url\":\"https://pub.example.com\"}]")));
        }

        [Fact]
        public void Two_failures_move_to_next_ring_entry_and_wrap_around()
        {
            using var e = Engine(new MemoryStore(), ",\"alt_bases\":[{\"base_url\":\"https://pub.example.com\",\"tls_pins\":[\"" + Pin + "\"]}]");
            Assert.Equal("https://localhost:9", e.BaseUrlInUse);
            Fail(e, 1);
            Assert.Equal("https://localhost:9", e.BaseUrlInUse); // bitta xato yetmaydi
            Fail(e, 1);
            Assert.Equal("https://pub.example.com", e.BaseUrlInUse);
            Fail(e, 2);
            Assert.Equal("https://localhost:9", e.BaseUrlInUse); // halqa: bootstrap'ga qaytadi, qulf yo'q
        }

        [Fact]
        public void Lan_unreachable_and_tunnel_temporarily_down_recovers_when_tunnel_returns()
        {
            // config bilan ko'chgan tunnel (bootstrap/zaxiralarda yo'q) holatda saqlangan
            var store = new MemoryStore();
            store.Write("state", "{\"base\":{\"url\":\"https://tun.example.com\",\"pins\":[\"" + Pin + "\"]}}");
            using var e = Engine(store, "");
            Assert.Equal("https://tun.example.com", e.BaseUrlInUse);
            Fail(e, 2); // tunnel uzildi -> bootstrap (LAN)
            Assert.Equal("https://localhost:9", e.BaseUrlInUse);
            Fail(e, 2); // LAN ham yetmaydi -> oxirgi ishlagan tunnel'ga qaytib sinaydi (eski qulf buni to'sardi)
            Assert.Equal("https://tun.example.com", e.BaseUrlInUse);
            Assert.Equal(2, e.Ring().Count); // bootstrap + oxirgi ishlagan tunnel
            Assert.Contains(e.Ring(), t => t.Url == "https://tun.example.com");
        }

        [Fact]
        public void Net_kind_and_pipe_fields_roundtrip()
        {
            Assert.Equal("lan", CompanionEngine.KindOf("http://172.28.83.82:8090"));
            Assert.Equal("lan", CompanionEngine.KindOf("https://192.168.1.5:9"));
            Assert.Equal("public", CompanionEngine.KindOf("https://x.trycloudflare.com"));
            var st = PipeStatus.Parse(JsonWriter.Write(new PipeStatus { State = "offline", NetKind = "public", RetryS = 42, Diag = "queued" }.ToJson()))!;
            Assert.Equal("public", st.NetKind);
            Assert.Equal(42, st.RetryS);
            Assert.Equal("queued", st.Diag);
            Assert.Equal("", PipeStatus.Parse("{\"ok\":true,\"net_kind\":\"evil\"}")!.NetKind);
        }

        [Fact]
        public void Link_b_tag_accepts_any_trusted_base_and_rejection_is_surfaced()
        {
            string l = "oFTzRTEyHy0Q9eieNZnqnA", c = "RIisAamEmuGs0N43Mq-eregFMVoI_lyr1u4fB2t5IaQ";
            string Url(string b) => "obvote://link?l=" + l + "&c=" + c + "&b=" + LinkUrl.BaseTag(b);
            var trusted = new[] { "https://localhost:9", "https://pub.example.com" };
            Assert.Equal("claim", LinkUrl.Parse(Url("https://pub.example.com"), trusted).Action);
            Assert.Equal("claim", LinkUrl.Parse(Url("https://localhost:9"), trusted).Action);
            Assert.Equal("base_mismatch", LinkUrl.Parse(Url("https://evil.example.com"), trusted).Reason);
            // dvigatel: halqa + joriy manzildagi har qanday base qabul, begona rad va tray'ga xabar (kod, qiymatsiz)
            using var e = Engine(new MemoryStore(), ",\"alt_bases\":[{\"base_url\":\"https://pub.example.com\",\"tls_pins\":[\"" + Pin + "\"]}]");
            Assert.Contains("https://pub.example.com", e.TrustedBases());
            e.SubmitLinkUrl(Url("https://evil.example.com"));
            var st = e.Status();
            Assert.Equal("DK-LINK-1", st.LinkErr);
            Assert.Equal(1, st.LinkErrSeq);
            e.SubmitLinkUrl("obvote://link?l=short&c=x");
            Assert.Equal("DK-LINK-2", e.Status().LinkErr);
            var rt = PipeStatus.Parse(JsonWriter.Write(e.Status().ToJson()))!;
            Assert.Equal("DK-LINK-2", rt.LinkErr);
            Assert.Equal(2, rt.LinkErrSeq);
            Assert.Equal("", PipeStatus.Parse("{\"ok\":true,\"link_err\":\"http://x\"}")!.LinkErr);
        }

        [Fact]
        public void Link_ask_fields_and_decision_ops_over_pipe()
        {
            var rt = PipeStatus.Parse(JsonWriter.Write(new PipeStatus { State = "online", LinkAsk = true, LinkAskSeq = 3 }.ToJson()))!;
            Assert.True(rt.LinkAsk);
            Assert.Equal(3, rt.LinkAskSeq);
            { var bad = PipeStatus.Parse("{\"ok\":true,\"link_ask\":\"yes\"}"); Assert.True(bad == null || !bad.LinkAsk); }
            // faqat qat'iy shakldagi amallar; e'tiborsiz (so'rov yo'q) holatda ham holat qaytadi, begona maydon rad
            using var e = Engine(new MemoryStore(), "");
            var p = new PipeProtocol(e);
            Assert.Contains("\"ok\":true", p.Handle(PipeProtocol.Request("link_ok")));
            Assert.Contains("\"ok\":true", p.Handle(PipeProtocol.Request("link_no")));
            Assert.Contains("bad_request", p.Handle("{\"op\":\"link_ok\",\"x\":1}"));
            Assert.False(e.Status().LinkAsk);
        }
    }
}
