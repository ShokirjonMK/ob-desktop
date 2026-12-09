using ObCompanion.Core.Ipc;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>2026-12-09 audit: W1 pipe mijozi tekshiruvi, demo fayl jurnali siyosati.</summary>
    public class AuditW1Tests
    {
        private const string Self = @"C:\Program Files\ObOvoz\ObOvoz.exe";

        [Theory]
        [InlineData(@"C:\Program Files\ObOvoz\ObOvoz.exe")]
        [InlineData(@"c:\program files\obovoz\OBOVOZ.EXE")]
        public void Pipe_client_is_own_exe(string client) => Assert.Equal((true, "ok"), PipeCallerPolicy.Decide(client, Self));

        [Theory]
        [InlineData(@"C:\Users\victim\AppData\Local\Temp\evil.exe")]
        [InlineData(@"C:\Program Files\ObOvoz\ObOvoz.exe.evil")]
        [InlineData(@"C:\Program Files\ObOvoz2\ObOvoz.exe")]
        [InlineData(@"C:\Windows\System32\cmd.exe")]
        public void Pipe_client_other_image_is_rejected(string client) => Assert.Equal((false, "client_not_self"), PipeCallerPolicy.Decide(client, Self));

        [Theory]
        [InlineData(null, Self)]
        [InlineData("", Self)]
        [InlineData(Self, null)]
        [InlineData(Self, "")]
        public void Pipe_unknown_paths_fail_closed(string? client, string? self) => Assert.False(PipeCallerPolicy.Decide(client, self).Ok);

        [Fact]
        public void Pipe_invalid_path_is_rejected() => Assert.False(PipeCallerPolicy.Decide("C:\bad\0path.exe", Self).Ok);

        [Fact]
        public void Pipe_error_line_is_json_error()
        {
            string l = PipeProtocol.ErrorLine("forbidden");
            Assert.Contains("\"ok\":false", l.Replace(" ", ""));
            Assert.Contains("forbidden", l);
        }

        [Theory]
        [InlineData(false, true, true, true)]   // demo: strict TLS + dev keys
        [InlineData(true, false, false, true)]  // OB_DEBUG (local)
        [InlineData(false, true, false, false)] // haqiqiy prod
        [InlineData(false, false, false, false)] // lan (http/self-signed, dev_allow)
        [InlineData(false, false, true, false)]
        public void File_log_only_for_debug_or_demo(bool debug, bool prod, bool devKeys, bool want) => Assert.Equal(want, LogPolicy.FileLogWanted(debug, prod, devKeys));
    }
}

namespace ObCompanion.Core.Tests
{
    /// <summary>W4: debug brauzer aniqlash kengaytmalari.</summary>
    public class AuditW4Tests
    {
        [Theory]
        [InlineData("chrome.exe --remote-debugging-address=0.0.0.0", true)]
        [InlineData("chrome.exe --remote-allow-origins=*", true)]
        [InlineData("chrome.exe --enable-automation", true)]
        [InlineData("firefox.exe -remote-debugging-port 9222", true)]
        [InlineData("firefox.exe --marionette", true)]
        [InlineData(@"chrome.exe --user-data-dir=C:\x --lang=en", false)]
        public void More_debug_args(string cmd, bool expected) => Assert.Equal(expected, Local.CallerPolicy.HasDebugArgs(cmd));

        [Theory]
        [InlineData(@"chrome.exe --user-data-dir=""D:\my profile\ud"" --lang=en", "chrome.exe", @"D:\my profile\ud")]
        [InlineData(@"chrome.exe --user-data-dir=D:\ud --lang=en", "chrome.exe", @"D:\ud")]
        [InlineData("chrome.exe", "chrome.exe", @"C:\L\Google\Chrome\User Data")]
        [InlineData(null, "msedge.exe", @"C:\L\Microsoft\Edge\User Data")]
        [InlineData("brave.exe", "brave.exe", @"C:\L\BraveSoftware\Brave-Browser\User Data")]
        [InlineData("firefox.exe", "firefox.exe", null)]
        public void User_data_dir(string? cmd, string img, string? expected) => Assert.Equal(expected, Local.CallerPolicy.UserDataDir(cmd, img, @"C:\L"));

        [Fact]
        public void User_data_dir_without_localappdata_is_null() => Assert.Null(Local.CallerPolicy.UserDataDir("chrome.exe", "chrome.exe", null));
    }
}

namespace ObCompanion.Core.Tests
{
    /// <summary>Server 'update_required' freymi himoyasi (2026-12-09: server update_available'da ham yuborgan).</summary>
    public class UpdateFrameGuardTests
    {
        [Theory]
        [InlineData("1.0.25", "1.0.30", false)]
        [InlineData("1.0.30", "1.0.30", false)]
        [InlineData("1.0.31", "1.0.30", true)]
        [InlineData(null, "1.0.30", true)]
        [InlineData("", "1.0.30", true)]
        [InlineData("garbage", "1.0.30", true)]
        public void Frame_demands_update_only_when_min_is_above_own(string? min, string own, bool expected)
            => Assert.Equal(expected, Protocol.VersionPolicy.FrameDemandsUpdate(min, own));
    }
}

namespace ObCompanion.Core.Tests
{
    /// <summary>1.0.32: tray yangilanish tugmasi, pipe op update_check, yangilanish holati.</summary>
    public class UpdateUiTests
    {
        private sealed class Tgt : Ipc.IPipeTarget, Ipc.IUpdateTarget
        {
            public int Checks;
            public Ipc.PipeStatus Status() => new Ipc.PipeStatus { Upd = "checking" };
            public void Reconnect() { }
            public void SubmitLinkUrl(string url) { }
            public void RequestUpdateCheck() => Checks++;
        }

        [Theory]
        [InlineData(null, "", "1.0.31", true, false, "", "")]
        [InlineData(null, "1.0.32", "1.0.31", true, false, "available", "")]
        [InlineData(null, "1.0.31", "1.0.31", true, false, "", "")]
        [InlineData("none/update_unavailable", "1.0.31", "1.0.31", true, false, "none", "")]
        [InlineData("none/rate_limited", "1.0.31", "1.0.31", true, false, "wait", "rate_limited")]
        [InlineData("wait/rollout_invalid", "1.0.32", "1.0.31", true, false, "wait", "rollout_invalid")]
        [InlineData("rejected/E-UP-4", "1.0.32", "1.0.31", true, false, "failed", "E-UP-4")]
        [InlineData("installing/1.0.32", "1.0.32", "1.0.31", true, false, "installing", "")]
        [InlineData("download/update_token_gone", "1.0.32", "1.0.31", true, false, "failed", "")]
        [InlineData("rejected/E-UP-4", "1.0.32", "1.0.31", true, true, "checking", "")]
        [InlineData("rejected/E-UP-4", "1.0.32", "1.0.31", false, false, "", "")]
        public void Update_status_kind(string? last, string latest, string cur, bool auto, bool checking, string kind, string code)
            => Assert.Equal((kind, code), Engine.UpdateStatusKind.Of(last, latest, cur, auto, checking));

        [Fact]
        public void Pipe_update_check_calls_target_and_is_rate_limited()
        {
            long now = 0;
            var t = new Tgt();
            var p = new Ipc.PipeProtocol(t, () => now);
            Assert.Contains("\"upd\":\"checking\"", p.Handle("{\"op\":\"update_check\"}").Replace(" ", ""));
            Assert.Equal(1, t.Checks);
            Assert.Contains("rate_limited", p.Handle("{\"op\":\"update_check\"}"));
            Assert.Equal(1, t.Checks);
            now += Ipc.PipeProtocol.UpdateMinIntervalMs + 1;
            p.Handle("{\"op\":\"update_check\"}");
            Assert.Equal(2, t.Checks);
            Assert.Contains("bad_request", p.Handle("{\"op\":\"update_check\",\"x\":1}"));
        }

        [Fact]
        public void Pipe_status_roundtrips_update_fields_and_rejects_unknown()
        {
            var st = new Ipc.PipeStatus { State = "online", Upd = "failed", UpdCode = "E-UP-4" };
            var back = Ipc.PipeStatus.Parse(Json.JsonWriter.Write(st.ToJson()))!;
            Assert.Equal("failed", back.Upd);
            Assert.Equal("E-UP-4", back.UpdCode);
            var bad = Ipc.PipeStatus.Parse("{\"ok\":true,\"upd\":\"<script>\",\"upd_code\":\"a b\"}")!;
            Assert.Equal("", bad.Upd);
            Assert.Equal("", bad.UpdCode);
        }

        [Fact]
        public void Update_menu_texts()
        {
            var s = I18n.Strings.Parse("menu_update_check=Check\nupd_checking=Checking\nupd_installing=Installing\nupd_failed=Failed\nupd_install=Update to\nupd_none=Latest\nupd_wait=Later\n");
            var str = new I18n.Strings("en", s, s);
            Assert.Equal(("Check", false), Ipc.UpdateMenu.Line(str, null));
            Assert.Equal(("Update to 1.0.32", true), Ipc.UpdateMenu.Line(str, new Ipc.PipeStatus { Upd = "available", Latest = "1.0.32" }));
            Assert.Equal(("Failed (E-UP-3)", true), Ipc.UpdateMenu.Line(str, new Ipc.PipeStatus { Upd = "failed", UpdCode = "E-UP-3" }));
            Assert.Equal(("Installing", false), Ipc.UpdateMenu.Line(str, new Ipc.PipeStatus { Upd = "installing" }));
            Assert.Equal(("Checking", false), Ipc.UpdateMenu.Line(str, new Ipc.PipeStatus { Upd = "checking" }));
            Assert.Equal(("Latest", true), Ipc.UpdateMenu.Line(str, new Ipc.PipeStatus { Upd = "none" }));
            Assert.Equal(("Check", true), Ipc.UpdateMenu.Line(str, new Ipc.PipeStatus()));
        }

        [Fact]
        public void Update_frame_guard_and_clean_code()
        {
            Assert.Equal("E-UP-4", Engine.UpdateStatusKind.CleanCode("E-UP-4"));
            Assert.Equal("", Engine.UpdateStatusKind.CleanCode("with space"));
            Assert.Equal("", Engine.UpdateStatusKind.CleanCode(new string('a', 17)));
        }
    }
}
