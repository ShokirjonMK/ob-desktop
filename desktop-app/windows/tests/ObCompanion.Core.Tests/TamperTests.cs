using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Json;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.Tamper;
using ObCompanion.Core.Util;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>CONFORMANCE V12: spec/test-vectors/tamper.json + TAMPER.md sof funksiyalari.</summary>
    public class TamperVectorTests
    {
        private static JsonObject Copy(JsonObject o) => JsonParser.ParseObject(JsonWriter.Write(o));

        private static TamperReport FromJson(JsonObject t, bool shuffle)
        {
            var flags = t.StrList("flags");
            var mods = t.Has("mods") ? t.StrList("mods") : new List<string>();
            if (shuffle) { flags.Reverse(); mods.Reverse(); flags.AddRange(flags.ToList()); } // tartibsiz + takror: builder tuzatadi
            return TamperReport.Create(t.Str("bin_sha256"), t.Str("code_sig"), t.StrOrNull("signer"), flags, mods);
        }

        [Fact]
        public void Client_flag_catalog_matches_spec()
        {
            var v = Spec.Vectors("tamper.json");
            Assert.Equal(v.StrList("client_flags"), TamperReport.ClientFlags.ToList());
        }

        [Fact]
        public void Signed_hb_and_intent_with_tamper_byte_equal()
        {
            var keys = Spec.Vectors("keys.json");
            var dsk = keys.Obj("dsk");
            using var rsa = ObCompanion.Testing.SoftTpm.FromJwk(dsk.Obj("private_jwk_TEST_ONLY"));
            int n = 0;
            foreach (var c in Spec.Cases("tamper.json", "signed"))
            {
                string name = c.Str("name");
                var doc = Copy(c.Obj("doc"));
                var built = FromJson(doc.Obj("tamper"), shuffle: true);
                Assert.Null(TamperReport.Validate(built.ToJson()));
                Assert.True(CanonicalJson.Encode(JsonValue.Obj(doc.Obj("tamper"))) == CanonicalJson.Encode(JsonValue.Obj(built.ToJson())), name + " tamper");
                doc.Set("tamper", JsonValue.Obj(built.ToJson()));
                Assert.Equal(c.Str("canonical"), CanonicalJson.Encode(JsonValue.Obj(doc)));
                var msg = CanonicalJson.Message(c.Str("label"), doc);
                Assert.True(c.Str("message_hex") == Codec.Hex(msg), name + " xabar");
                Assert.Equal(c.Str("message_sha256"), Codec.Sha256Hex(msg));
                var sig = rsa.SignData(msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                Assert.True(c.Str("sig_b64u") == Codec.B64Url(sig), name + " imzo (RS256 deterministik)");
                Assert.True(Rs256.Verify(Codec.FromB64Url(dsk.Str("spki_der_b64u")), msg, sig), name + " verify");
                // frame = doc + sig
                var frame = c.Obj("frame");
                Assert.Equal(c.Str("sig_b64u"), frame.Str("sig"));
                n++;
            }
            Assert.True(n >= 4);
        }

        [Fact]
        public void Negative_shape_and_signature()
        {
            var v = Spec.Vectors("tamper.json");
            var signed = v.ArrOrNull("signed")!.Select(x => x.AsObject()).ToDictionary(x => x.Str("name"));
            var dskSpki = Codec.FromB64Url(Spec.Vectors("keys.json").Obj("dsk").Str("spki_der_b64u"));
            int n = 0;
            foreach (var c in v.ArrOrNull("negative")!.Select(x => x.AsObject()))
            {
                var src = signed[c.Str("frame_ref")];
                var frame = Copy(src.Obj("frame"));
                var t = frame.Obj("tamper");
                foreach (var kv in c.Obj("mutate").Items) t.Set(kv.Key, kv.Value);
                string expect = c.Str("expect");
                if (expect == "bad_schema") Assert.True(TamperReport.Validate(t) == "bad_schema", c.Str("name"));
                else
                {
                    Assert.Equal("bad_signature", expect);
                    Assert.Null(TamperReport.Validate(t));
                    var msg = CanonicalJson.Message(src.Str("label"), frame);
                    Assert.False(Rs256.Verify(dskSpki, msg, Codec.FromB64Url(frame.Str("sig"))), c.Str("name"));
                }
                n++;
            }
            Assert.True(n >= 4);
        }

        [Fact]
        public void Report_builder_sorts_dedups_omits_and_caps()
        {
            var r = TamperReport.Create(new string('a', 64), "valid", null,
                new[] { "remote_session", "debugger", "debugger", "zz_unknown", "automation_tool" },
                Array.Empty<string>());
            Assert.Equal(new[] { "automation_tool", "debugger", "remote_session" }, r.Flags);
            var j = r.ToJson();
            Assert.False(j.Has("mods"));
            Assert.False(j.Has("signer"));
            Assert.Equal("{\"bin_sha256\":\"" + new string('a', 64) + "\",\"code_sig\":\"valid\",\"flags\":[\"automation_tool\",\"debugger\",\"remote_session\"],\"v\":1}", CanonicalJson.Encode(JsonValue.Obj(j)));

            var many = Enumerable.Range(0, 30).Select(i => "m" + i.ToString("D2", System.Globalization.CultureInfo.InvariantCulture) + ".dll").Reverse().ToList();
            var r2 = TamperReport.Create("bad", "weird", "XYZ", null, many.Concat(new[] { "Inject64.DLL", "inject64.dll", "My Hook.dll" }));
            Assert.Equal(new string('0', 64), r2.BinSha256);
            Assert.Equal("error", r2.CodeSig);
            Assert.Null(r2.Signer);
            Assert.Equal(16, r2.Mods.Count);
            Assert.Equal(r2.Mods.OrderBy(x => x, StringComparer.Ordinal), r2.Mods);
            Assert.Equal(r2.Mods.Distinct(), r2.Mods);
            Assert.Contains("inject64.dll", r2.Mods);
            Assert.Null(TamperReport.Validate(r2.ToJson()));
            Assert.Equal("my_hook.dll", ModuleClassifier.SafeName("My Hook.dll"));
            Assert.Equal("m_x.dll", ModuleClassifier.SafeName("_x.dll"));

            var r3 = r.WithFlag("injected_input");
            Assert.Equal(new[] { "automation_tool", "debugger", "injected_input", "remote_session" }, r3.Flags);
            Assert.Equal(3, r.Flags.Count); // asl o'zgarmaydi
        }

        [Theory]
        [InlineData(0, "valid")]
        [InlineData(unchecked((int)0x800B0100), "unsigned")]
        [InlineData(unchecked((int)0x800B0003), "unsigned")]
        [InlineData(unchecked((int)0x800B0109), "untrusted_root")]
        [InlineData(unchecked((int)0x800B010A), "untrusted_root")]
        [InlineData(unchecked((int)0x80096010), "invalid")]
        [InlineData(unchecked((int)0x800B010C), "invalid")]
        [InlineData(unchecked((int)0x800B0111), "invalid")]
        [InlineData(unchecked((int)0x80096004), "invalid")]
        [InlineData(unchecked((int)0x800B0101), "error")]
        [InlineData(unchecked((int)0x80004005), "error")]
        public void Authenticode_hresult_mapping(int hr, string expect)
        {
            Assert.Equal(expect, CodeSignature.FromHResult(hr));
            Assert.Equal(expect == "valid" || expect == "untrusted_root" || expect == "invalid", CodeSignature.SignerApplies(expect));
        }

        [Theory]
        [InlineData("E9 10 20 30 40 90 90 90", HookPattern.JmpRel32)]
        [InlineData("EB F9 90 90", HookPattern.JmpRel8)]
        [InlineData("FF 25 00 00 00 00 11 22 33 44 55 66 77 88", HookPattern.JmpIndirect)]
        [InlineData("48 FF 25 10 00 00 00 CC", HookPattern.JmpIndirect)]
        [InlineData("68 78 56 34 12 C3 90", HookPattern.PushRet)]
        [InlineData("48 B8 88 77 66 55 44 33 22 11 FF E0", HookPattern.MovRaxJmp)]
        [InlineData("CC 48 89 5C 24 08", HookPattern.Int3)]
        [InlineData("8B FF 55 8B EC 83 EC 10", HookPattern.None)]        // x86 hotpatch prologue: hook EMAS
        [InlineData("8B FF E9 00 00 00 00", HookPattern.JmpRel32)]        // hotpatch NOP dan keyin jmp: hook
        [InlineData("4C 8B D1 B8 19 00 00 00 F6 04 25", HookPattern.None)] // ntdll syscall stub
        [InlineData("48 89 5C 24 08 57 48 83 EC 20", HookPattern.None)]
        [InlineData("65 48 8B 04 25 60 00 00 00", HookPattern.None)]     // kernelbase!IsDebuggerPresent
        [InlineData("48 B8 88 77 66 55 44 33 22 11 50 C3", HookPattern.None)]
        [InlineData("68 78 56 34 12 90", HookPattern.None)]
        [InlineData("", HookPattern.None)]
        public void Hook_patterns(string hex, HookPattern expect)
        {
            var code = hex.Length == 0 ? Array.Empty<byte>() : hex.Split(' ').Select(h => Convert.ToByte(h, 16)).ToArray();
            Assert.Equal(expect, HookDetector.Classify(code, out _));
        }

        [Fact]
        public void Hook_targets_and_verdict()
        {
            var rel = new byte[] { 0xE9, 0x10, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90 };
            Assert.Equal((long?)(0x1000 + 5 + 0x10), HookDetector.Target(rel, 0, 0x1000, true));
            var ind = new byte[] { 0x48, 0xFF, 0x25, 0x20, 0x00, 0x00, 0x00, 0xCC };
            Assert.Equal((long?)(0x2000 + 7 + 0x20), HookDetector.Target(ind, 0, 0x2000, true));
            var ind86 = new byte[] { 0xFF, 0x25, 0x78, 0x56, 0x34, 0x12, 0xCC };
            Assert.Equal((long?)0x12345678, HookDetector.Target(ind86, 0, 0x2000, false));
            Assert.False(HookDetector.IsHook(HookPattern.None, false));
            Assert.False(HookDetector.IsHook(HookPattern.JmpIndirect, true));  // kernel32 stub / forwarder tizim moduliga
            Assert.True(HookDetector.IsHook(HookPattern.JmpIndirect, false));
            Assert.True(HookDetector.IsHook(HookPattern.JmpRel32, false));
            Assert.True(HookDetector.IsHook(HookPattern.Int3, true));
            Assert.True(HookDetector.IsHook(HookPattern.PushRet, true));
        }

        [Theory]
        [InlineData(@"C:\Windows\System32\kernel32.dll", null)]
        [InlineData(@"c:\windows\SYSTEM32\DriverStore\FileRepository\nv.inf\nvd3dumx.dll", null)]
        [InlineData(@"C:\Windows\SysWOW64\user32.dll", null)]
        [InlineData(@"C:\Windows\WinSxS\amd64_microsoft.windows.common-controls\comctl32.dll", null)]
        [InlineData(@"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll", null)]
        [InlineData(@"C:\Windows\assembly\NativeImages_v4.0.30319_64\System\System.ni.dll", null)]
        [InlineData(@"\\?\C:\Windows\System32\ntdll.dll", null)]
        [InlineData(@"C:\Users\u\AppData\Local\Programs\ObOvoz\ObOvoz.exe", null)]
        [InlineData(@"C:\Program Files\AVAST Software\Avast\aswhook.dll", "aswhook.dll")]
        [InlineData(@"C:\Users\u\AppData\Local\Temp\Inject64.DLL", "inject64.dll")]
        [InlineData(@"C:\Windows\Temp\evil.dll", "evil.dll")]
        [InlineData(@"C:\Windows\System32\..\Temp\evil.dll", "evil.dll")]
        [InlineData(@"C:\Windows\System32x\fake.dll", "fake.dll")]
        [InlineData(@"C:\Users\u\AppData\Local\Programs\ObOvozX\hook.dll", "hook.dll")]
        public void Module_classifier(string path, string? expect)
            => Assert.Equal(expect, ModuleClassifier.Untrusted(path, @"C:\Windows", @"C:\Users\u\AppData\Local\Programs\ObOvoz"));

        [Theory]
        [InlineData("TeamViewer", "remote_control")]
        [InlineData("TeamViewer_Service.exe", "remote_control")]
        [InlineData("anydesk", "remote_control")]
        [InlineData("RustDesk", "remote_control")]
        [InlineData("AA_v3", "remote_control")]
        [InlineData("rutserv", "remote_control")]
        [InlineData("winvnc4", "remote_control")]
        [InlineData("tvnserver", "remote_control")]
        [InlineData("ScreenConnect.ClientService", "remote_control")]
        [InlineData("msra", "remote_control")]
        [InlineData("AutoHotkey64", "automation_tool")]
        [InlineData("AutoHotkeyU64.exe", "automation_tool")]
        [InlineData("AutoIt3_x64", "automation_tool")]
        [InlineData("TinyTask", "automation_tool")]
        [InlineData("Macro Recorder", "automation_tool")]
        [InlineData("explorer", null)]
        [InlineData("msrating", null)]
        [InlineData("myanydesk", null)]
        [InlineData("", null)]
        public void Process_matcher(string name, string? expect) => Assert.Equal(expect, ProcessMatcher.Classify(name));

        [Fact]
        public void Process_flags_unique()
            => Assert.Equal(new[] { "remote_control", "automation_tool" }, ProcessMatcher.FlagsFor(new[] { "explorer", "AnyDesk", "TeamViewer", "AutoHotkey" }));

        [Fact]
        public void Input_source_decision()
        {
            int now = 1_000_000;
            Assert.True(InputDecision.IsInjected(null, now));                                                                  // BM_CLICK / UIA Invoke / PerformClick
            Assert.False(InputDecision.IsInjected(new InputCapture { ApiAvailable = true, DeviceType = 2, OriginId = 1, Tick = now - 10 }, now)); // haqiqiy sichqoncha
            Assert.False(InputDecision.IsInjected(new InputCapture { ApiAvailable = true, DeviceType = 1, OriginId = 1, Tick = now }, now));      // klaviatura
            Assert.True(InputDecision.IsInjected(new InputCapture { ApiAvailable = true, DeviceType = 2, OriginId = 2, Tick = now }, now));       // SendInput
            Assert.True(InputDecision.IsInjected(new InputCapture { ApiAvailable = true, DeviceType = 0, OriginId = 0, Tick = now }, now));       // PostMessage soxta
            Assert.False(InputDecision.IsInjected(new InputCapture { ApiAvailable = true, DeviceType = 0, OriginId = 4, Tick = now }, now));      // IMO_SYSTEM
            Assert.False(InputDecision.IsInjected(new InputCapture { ApiAvailable = false, Tick = now }, now));                                  // Windows 7: aniqlab bo'lmaydi
            Assert.True(InputDecision.IsInjected(new InputCapture { ApiAvailable = true, DeviceType = 2, OriginId = 1, Tick = now - 5000 }, now)); // eskirgan
            Assert.False(InputDecision.IsInjected(new InputCapture { ApiAvailable = true, DeviceType = 2, OriginId = 1, Tick = int.MaxValue - 5 }, unchecked(int.MaxValue + 10))); // TickCount aylanishi
        }

        [Fact]
        public void Heartbeat_jitter_range_and_spread()
        {
            var rnd = new Random(12345);
            foreach (int hb in new[] { 5, 15, 120 })
            {
                var xs = Enumerable.Range(0, 5000).Select(_ => HeartbeatJitter.NextMs(hb, rnd.NextDouble())).ToList();
                Assert.All(xs, x => Assert.InRange(x, (long)(hb * 1000 * 0.8), hb * 1000L));
                double mean = xs.Average(), sd = Math.Sqrt(xs.Select(x => (x - mean) * (x - mean)).Average());
                Assert.InRange(mean, hb * 1000 * 0.88, hb * 1000 * 0.92);
                Assert.InRange(sd, hb * 1000 * 0.2 / Math.Sqrt(12) * 0.9, hb * 1000 * 0.2 / Math.Sqrt(12) * 1.1); // ~0.2*hb/sqrt(12)
            }
            Assert.Equal(12000L, HeartbeatJitter.NextMs(15, 0));
            Assert.Equal(15000L, HeartbeatJitter.NextMs(15, 1));
            Assert.Equal(12000L, HeartbeatJitter.NextMs(15, double.NaN));
        }

        [Fact]
        public void Vote_block_hints()
        {
            var b = VoteBlockInfo.Parse(JsonParser.ParseObject("{\"signals\":[\"remote_control\",\"debugger\",\"remote_session\",\"hb_rhythm\"],\"until\":1795654800000}"))!;
            Assert.Equal(1795654800000L, b.UntilMs);
            Assert.Equal(new[] { "tamper_hint_remote", "tamper_hint_debugger", "tamper_hint_generic" }, b.HintKeys());
            Assert.Equal("tamper_hint_injected_input", VoteBlockInfo.HintKey("injected_input"));
            Assert.Equal("tamper_hint_automation", VoteBlockInfo.HintKey("automation_tool"));
            Assert.Null(VoteBlockInfo.Parse(null));
        }

        [Fact]
        public void Error_code_tamper_blocked()
        {
            Assert.Equal("show_tamper", ErrorCatalog.ActionOf("tamper_blocked"));
            Assert.Equal("err_show_tamper", ErrorCatalog.TextKey("tamper_blocked"));
        }

        [Fact]
        public void Settings_code_signers_optional()
        {
            var s = Settings.FromJson(JsonParser.ParseObject("{\"heartbeat_s\":15,\"presence_ttl_s\":35,\"offline_grace_s\":0,\"clock_skew_s\":30,\"min_version\":\"1.0.0\",\"kill_switch\":false,\"vote_offer_ttl_s\":120,\"code_signers\":[\"" + new string('b', 64) + "\",\"BAD\"]}"));
            Assert.Equal(new[] { new string('b', 64) }, s.CodeSigners);
        }

        [Fact]
        public void File_hash_matches_and_missing_is_null()
        {
            var p = System.IO.Path.GetTempFileName();
            try
            {
                var data = Enumerable.Range(0, 200_000).Select(i => (byte)(i * 7)).ToArray();
                System.IO.File.WriteAllBytes(p, data);
                Assert.Equal(Codec.Sha256Hex(data), TamperReport.Sha256OfFile(p));
            }
            finally { System.IO.File.Delete(p); }
            Assert.Null(TamperReport.Sha256OfFile(p));
        }
    }
}
