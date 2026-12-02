using System.Collections.Generic;
using ObCompanion.Core.Local;
using ObCompanion.Core.Net;
using ObCompanion.Core.Tamper;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>2026-11-28 audit: W-01 (chaqiruvchi siyosati), W-03 (proksi credential yo'q), W-07 (RDP sessiyalari).</summary>
    public class HardeningTests
    {
        private static LocalCaller C(string path, bool valid = true, string? org = null, int session = 1, int pid = 1234)
            => new LocalCaller { Pid = pid, ImagePath = path, SignatureValid = valid, SignerOrg = org, SessionId = session };

        [Theory]
        [InlineData(@"C:\Program Files\Google\Chrome\Application\chrome.exe", "Google LLC")]
        [InlineData(@"C:\Users\a\AppData\Local\Google\Chrome\Application\CHROME.EXE", "Google LLC")]
        [InlineData(@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "Microsoft Corporation")]
        [InlineData(@"C:\Program Files\Mozilla Firefox\firefox.exe", "Mozilla Corporation")]
        [InlineData(@"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe", "Brave Software, Inc.")]
        [InlineData(@"C:\Users\a\AppData\Local\Programs\Opera\opera.exe", "Opera Norway AS")]
        [InlineData(@"C:\Users\a\AppData\Local\Vivaldi\Application\vivaldi.exe", "Vivaldi Technologies AS")]
        [InlineData(@"C:\Users\a\AppData\Local\Yandex\YandexBrowser\Application\browser.exe", "YANDEX LLC")]
        public void Known_signed_browsers_pass(string path, string org)
            => Assert.Equal((true, "ok"), CallerPolicy.Decide(C(path, true, org)));

        /// <summary>W9: imzolangan brauzer ham --remote-debugging-port/pipe bilan ishga tushgan bo'lsa rad etiladi.</summary>
        [Theory]
        [InlineData("chrome.exe --remote-debugging-port=9222", true)]
        [InlineData("/x/chrome.exe --REMOTE-DEBUGGING-PIPE", true)]
        [InlineData("chrome.exe --type=utility --lang=en", false)]
        [InlineData("", false)]
        [InlineData(null, false)]
        public void Debug_args_detected(string? cmd, bool expected)
        {
            Assert.Equal(expected, CallerPolicy.HasDebugArgs(cmd));
            var c = C(@"C:\Program Files\Google\Chrome\Application\chrome.exe", true, "Google LLC");
            c.DebugPort = expected;
            Assert.Equal(expected ? "caller_debug" : "ok", CallerPolicy.Decide(c).Reason);
        }

        [Fact]
        public void Everything_else_is_rejected()
        {
            Assert.Equal("caller_unknown", CallerPolicy.Decide(null).Reason);
            Assert.Equal("caller_system", CallerPolicy.Decide(C(@"C:\x\chrome.exe", true, "Google LLC", 1, 4)).Reason);
            Assert.Equal("caller_image", CallerPolicy.Decide(new LocalCaller { Pid = 99, SessionId = 1, SignatureValid = true, SignerOrg = "Google LLC" }).Reason);
            Assert.Equal("caller_not_browser", CallerPolicy.Decide(C(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", true, "Microsoft Corporation")).Reason);
            Assert.Equal("caller_not_browser", CallerPolicy.Decide(C(@"C:\Python312\python.exe", true, "Python Software Foundation")).Reason);
            Assert.Equal("caller_not_browser", CallerPolicy.Decide(C(@"C:\Temp\chrome.exe.bak", true, "Google LLC")).Reason);
            Assert.Equal("caller_unsigned", CallerPolicy.Decide(C(@"C:\Temp\chrome.exe", false, "Google LLC")).Reason);
            // nomi brauzer, imzo haqiqiy, lekin imzolovchi boshqa (masalan o'z-imzoli yoki boshqa kompaniya)
            Assert.Equal("caller_signer", CallerPolicy.Decide(C(@"C:\Temp\chrome.exe", true, "Evil Ltd")).Reason);
            Assert.Equal("caller_signer", CallerPolicy.Decide(C(@"C:\Temp\chrome.exe", true, "google llc")).Reason); // aniq moslik
            Assert.Equal("caller_signer", CallerPolicy.Decide(C(@"C:\Temp\msedge.exe", true, "Google LLC")).Reason); // imzolovchi brauzerga bog'liq
            Assert.Equal("caller_signer", CallerPolicy.Decide(C(@"C:\Temp\firefox.exe", true, null)).Reason);
            // xizmat sessiyasi (0) yoki noma'lum sessiya
            Assert.Equal("caller_session", CallerPolicy.Decide(C(@"C:\x\chrome.exe", true, "Google LLC", 0)).Reason);
            Assert.Equal("caller_session", CallerPolicy.Decide(C(@"C:\x\chrome.exe", true, "Google LLC", -1)).Reason);
        }

        [Fact]
        public void Subject_org_and_file_name_parsing()
        {
            Assert.Equal("Google LLC", CallerPolicy.OrgFromSubject("CN=Google LLC\r\nO=Google LLC\r\nL=Mountain View\r\nS=California\r\nC=US"));
            Assert.Equal("Brave Software, Inc.", CallerPolicy.OrgFromSubject("CN=Brave Software, Inc.\r\nO=Brave Software, Inc.\r\nC=US"));
            Assert.Equal("Brave Software, Inc.", CallerPolicy.OrgFromSubject("O=\"Brave Software, Inc.\""));
            Assert.Null(CallerPolicy.OrgFromSubject("CN=Google LLC\r\nOU=Google LLC"));
            Assert.Null(CallerPolicy.OrgFromSubject(null));
            Assert.Null(CallerPolicy.OrgFromSubject("O="));
            Assert.Equal("chrome.exe", CallerPolicy.FileName(@"\\?\C:\A\B\Chrome.EXE"));
            Assert.Equal("msedge.exe", CallerPolicy.FileName("C:/a/msedge.exe"));
            Assert.Equal("x.exe", CallerPolicy.FileName("x.exe"));
        }

        [Fact]
        public void Rdp_and_ica_sessions_are_remote_fail_closed()
        {
            Assert.True(RemoteSessions.AnyRemote(null)); // WTSEnumerateSessions xato = remote
            Assert.False(RemoteSessions.AnyRemote(new List<WtsSession>()));
            // sessiya 0 (Disconnected), konsol (Active, protokol 0), tinglovchi (Listen): masofaviy emas
            Assert.False(RemoteSessions.AnyRemote(new List<WtsSession> { new WtsSession(4, 0, false), new WtsSession(0, 0, false), new WtsSession(6, 2, null) }));
            Assert.True(RemoteSessions.AnyRemote(new List<WtsSession> { new WtsSession(4, 0, false), new WtsSession(0, 2, true) }));  // RDP faol
            Assert.True(RemoteSessions.AnyRemote(new List<WtsSession> { new WtsSession(1, 1, null) }));                               // ICA ulangan
            Assert.True(RemoteSessions.AnyRemote(new List<WtsSession> { new WtsSession(0, 0, true) }));                               // WTSIsRemoteSession
            Assert.True(RemoteSessions.AnyRemote(new List<WtsSession> { new WtsSession(0, -1, null) }));                              // protokol o'qilmadi
            Assert.True(RemoteSessions.AnyRemote(new List<WtsSession> { new WtsSession(3, 2, null) }));                               // shadow
            Assert.False(RemoteSessions.AnyRemote(new List<WtsSession> { new WtsSession(4, 2, true) }));                              // uzilgan RDP sessiyasi
        }

        [Fact]
        public void Upgrade_rejection_body_error_code()
        {
            Assert.Equal("proto_unsupported", WsHandshake.ErrorCodeFromBody("{\"error\":{\"code\":\"proto_unsupported\",\"message\":\"x\"}}"));
            Assert.Equal("proto_unsupported", WsHandshake.ErrorCodeFromBody("4a\r\n{\"error\":{\"code\":\"proto_unsupported\"}}\r\n0\r\n\r\n")); // chunked
            Assert.Null(WsHandshake.ErrorCodeFromBody(""));
            Assert.Null(WsHandshake.ErrorCodeFromBody("<html>Bad Request</html>"));
            Assert.Null(WsHandshake.ErrorCodeFromBody("{\"data\":{}}"));
        }

        [Fact]
        public async System.Threading.Tasks.Task Close_reason_is_captured()
        {
            var reason = System.Text.Encoding.UTF8.GetBytes("proto_unsupported");
            var frame = new List<byte> { 0x88, (byte)(2 + reason.Length), 0x03, 0xF0 }; // 1008
            frame.AddRange(reason);
            using var ms = new System.IO.MemoryStream();
            ms.Write(frame.ToArray(), 0, frame.Count);
            ms.Position = 0;
            using var c = new WsConnection(ms, false, 4096);
            Assert.Null(await c.ReceiveTextAsync(System.Threading.CancellationToken.None));
            Assert.Equal(1008, c.CloseCodeReceived);
            Assert.Equal("proto_unsupported", c.CloseReasonReceived);
        }

        [Fact]
        public void Proxy_never_carries_default_credentials()
        {
            var p = new ResolverWebProxy(DirectProxy.Instance);
            Assert.Null(p.Credentials);
        }
    }
}
