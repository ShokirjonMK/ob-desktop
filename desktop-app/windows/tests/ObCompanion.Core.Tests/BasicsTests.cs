using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.I18n;
using ObCompanion.Core.Inventory;
using ObCompanion.Core.Json;
using ObCompanion.Core.Net;
using ObCompanion.Core.Platform;
using ObCompanion.Core.State;
using ObCompanion.Core.Tpm;
using ObCompanion.Core.Util;
using Xunit;

namespace ObCompanion.Core.Tests
{
    public class JsonTests
    {
        [Fact]
        public void Parses_and_writes_compact()
        {
            var v = JsonParser.Parse(" {\"a\": [1, -2, true, null, \"x\\u00e9\"], \"b\": {\"c\": \"d\"}} ");
            Assert.Equal("{\"a\":[1,-2,true,null,\"xé\"],\"b\":{\"c\":\"d\"}}", JsonWriter.Write(v));
        }

        [Theory]
        [InlineData("{\"a\":1,\"a\":2}")]
        [InlineData("{\"a\":1,}")]
        [InlineData("[1,]")]
        [InlineData("01")]
        [InlineData("1.")]
        [InlineData("\"\\ud800\"")]
        [InlineData("{} x")]
        [InlineData("\"a\nb\"")]
        public void Rejects_invalid(string s) => Assert.Throws<JsonException>(() => JsonParser.Parse(s));

        [Fact]
        public void Rejects_too_deep()
        {
            var s = new string('[', 40) + new string(']', 40);
            Assert.Throws<JsonException>(() => JsonParser.Parse(s));
        }
    }

    public class CodecTests
    {
        [Fact]
        public void B64Url_roundtrip_and_strict()
        {
            var b = new byte[] { 0xfb, 0xff, 0x00, 0x10 };
            Assert.Equal("-_8AEA", Codec.B64Url(b));
            Assert.Equal(b, Codec.FromB64Url("-_8AEA"));
            Assert.Throws<FormatException>(() => Codec.FromB64Url("-_8AEA=="));
            Assert.Throws<FormatException>(() => Codec.FromB64Url("a+b/"));
        }

        [Fact]
        public void Hex_roundtrip() => Assert.Equal("00ff10", Codec.Hex(Codec.FromHex("00FF10")));

        [Fact]
        public void Versions_compare()
        {
            Assert.True(AppVersion.Parse("1.10.0") > AppVersion.Parse("1.9.9"));
            Assert.False(AppVersion.TryParse("1.01.0", out _));
            Assert.False(AppVersion.TryParse("1.2", out _));
            Assert.True(AppVersion.TryParse("2.0.1-beta", out var v) && v == new AppVersion(2, 0, 1));
        }
    }

    public class Ed25519Tests
    {
        // RFC 8032 §7.1 TEST 1, TEST 2, TEST 3
        [Theory]
        [InlineData("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")]
        [InlineData("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]
        [InlineData("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")]
        public void Rfc8032_vectors_verify(string pk, string msg, string sig)
        {
            Assert.True(Ed25519.Verify(Codec.FromHex(pk), Codec.FromHex(msg), Codec.FromHex(sig)));
            var bad = Codec.FromHex(sig);
            bad[5] ^= 1;
            Assert.False(Ed25519.Verify(Codec.FromHex(pk), Codec.FromHex(msg), bad));
            Assert.False(Ed25519.Verify(Codec.FromHex(pk), Codec.FromHex(msg + "00"), Codec.FromHex(sig)));
        }

        [Fact]
        public void Rejects_non_canonical_s()
        {
            var sig = Codec.FromHex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
            // S + L (kanonik bo'lmagan) rad etilishi shart
            var s = new System.Numerics.BigInteger(sig.Skip(32).Concat(new byte[] { 0 }).ToArray());
            var l = System.Numerics.BigInteger.Pow(2, 252) + System.Numerics.BigInteger.Parse("27742317777372353535851937790883648493");
            var s2 = (s + l).ToByteArray();
            var forged = sig.Take(32).Concat(s2.Take(32)).ToArray();
            Assert.False(Ed25519.Verify(Codec.FromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), Array.Empty<byte>(), forged));
        }
    }

    public class BackoffTests
    {
        [Fact]
        public void Grows_capped_and_respects_retry_after()
        {
            var b = new Backoff(1000, 30000, () => 0.999999);
            long[] got = Enumerable.Range(0, 8).Select(_ => b.Next()).ToArray();
            Assert.Equal(999, got[0]);
            Assert.Equal(1999, got[1]);
            Assert.True(got[7] <= 30000 && got[7] >= 29999);
            Assert.Equal(45000, b.Next(45000));
            b.Reset();
            Assert.Equal(0, b.Attempt);
        }

        [Fact]
        public void Full_jitter_can_be_zero()
        {
            var b = new Backoff(500, 8000, () => 0.0);
            Assert.Equal(0, b.Next());
            Assert.Equal(1200, b.Next(1200));
        }
    }

    public class StateMachineTests
    {
        [Fact]
        public void Allowed_and_forbidden_transitions()
        {
            var sm = new StateMachine();
            CompanionState? last = null;
            sm.Changed += (a, b) => last = b;
            Assert.False(sm.TryMove(CompanionState.Online));          // Online faqat Connecting dan
            Assert.True(sm.TryMove(CompanionState.Connecting));
            Assert.True(sm.TryMove(CompanionState.Online));
            Assert.Equal(CompanionState.Online, last);
            Assert.True(sm.TryMove(CompanionState.Offline));
            Assert.True(sm.TryMove(CompanionState.UpdateRequired));
            Assert.False(sm.TryMove(CompanionState.Connecting));     // terminal: faqat Starting
            Assert.True(sm.TryMove(CompanionState.Starting));
            Assert.True(sm.TryMove(CompanionState.Revoked));
            Assert.False(sm.TryMove(CompanionState.Online));
            Assert.True(StateMachine.VoteAvailable(CompanionState.Online));
            Assert.False(StateMachine.VoteAvailable(CompanionState.Offline));
        }
    }

    public class WebSocketTests
    {
        [Fact]
        public void Accept_key_rfc6455_example()
            => Assert.Equal("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", WsHandshake.AcceptKey("dGhlIHNhbXBsZSBub25jZQ=="));

        [Fact]
        public async Task Masked_client_frame_roundtrip()
        {
            // RFC 6455 §5.7: niqoblangan "Hello"
            var frame = new byte[] { 0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58 };
            var f = await WsFrameCodec.ReadAsync(new MemoryStream(frame), true, 1024, CancellationToken.None);
            Assert.Equal("Hello", Codec.FromUtf8(f.Payload));
            Assert.Equal(frame, WsFrameCodec.Encode(WsOpcode.Text, Codec.Utf8("Hello"), true, new byte[] { 0x37, 0xfa, 0x21, 0x3d }));
        }

        [Fact]
        public async Task Server_rejects_unmasked_client_frame()
        {
            var frame = new byte[] { 0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f };
            await Assert.ThrowsAsync<WsProtocolException>(() => WsFrameCodec.ReadAsync(new MemoryStream(frame), true, 1024, CancellationToken.None));
        }

        [Fact]
        public async Task Rejects_oversize_and_rsv_and_bad_control()
        {
            var big = WsFrameCodec.Encode(WsOpcode.Text, new byte[300], true, new byte[4]);
            var e = await Assert.ThrowsAsync<WsProtocolException>(() => WsFrameCodec.ReadAsync(new MemoryStream(big), true, 200, CancellationToken.None));
            Assert.Equal(1009, e.CloseCode);
            await Assert.ThrowsAsync<WsProtocolException>(() => WsFrameCodec.ReadAsync(new MemoryStream(new byte[] { 0xC1, 0x80, 0, 0, 0, 0 }), true, 200, CancellationToken.None));
            await Assert.ThrowsAsync<WsProtocolException>(() => WsFrameCodec.ReadAsync(new MemoryStream(new byte[] { 0x09, 0x80, 0, 0, 0, 0 }), true, 200, CancellationToken.None)); // FIN=0 ping
            Assert.Throws<WsProtocolException>(() => WsFrameCodec.Encode(WsOpcode.Ping, new byte[126]));
        }

        [Fact]
        public async Task Fragmented_text_with_interleaved_ping()
        {
            var ms = new MemoryStream();
            var m = new byte[] { 1, 2, 3, 4 };
            void W(byte[] b) => ms.Write(b, 0, b.Length);
            W(WsFrameCodec.Encode(WsOpcode.Text, Codec.Utf8("He"), false, m));
            W(WsFrameCodec.Encode(WsOpcode.Ping, Codec.Utf8("p"), true, m));
            W(WsFrameCodec.Encode(WsOpcode.Continuation, Codec.Utf8("llo"), true, m));
            var duplex = new DuplexStream(ms.ToArray());
            using var c = new WsConnection(duplex, isServer: true, maxMessage: 1024);
            Assert.Equal("Hello", await c.ReceiveTextAsync(CancellationToken.None));
            // pong yuborilgan bo'lishi kerak (niqobsiz, server freymi)
            var pong = await WsFrameCodec.ReadAsync(new MemoryStream(duplex.Written.ToArray()), false, 125, CancellationToken.None);
            Assert.Equal(WsOpcode.Pong, pong.Opcode);
            Assert.Equal("p", Codec.FromUtf8(pong.Payload));
        }

        [Fact]
        public async Task Invalid_utf8_closes_with_1007()
        {
            var bytes = WsFrameCodec.Encode(WsOpcode.Text, new byte[] { 0xC3, 0x28 }, true, new byte[] { 9, 9, 9, 9 });
            using var c = new WsConnection(new DuplexStream(bytes), true, 1024);
            var e = await Assert.ThrowsAsync<WsProtocolException>(() => c.ReceiveTextAsync(CancellationToken.None));
            Assert.Equal(1007, e.CloseCode);
        }

        [Fact]
        public void Upgrade_validation()
        {
            var ok = WsHandshake.ParseRequest("GET /dk/local/v1 HTTP/1.1\r\nHost: 127.0.0.1:47831\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://openbudget.uz\r\n\r\n");
            Assert.Null(WsHandshake.ValidateUpgrade(ok));
            Assert.Equal("https://openbudget.uz", ok.Header("Origin"));
            var bad = WsHandshake.ParseRequest("GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 8\r\nSec-WebSocket-Key: abc\r\n\r\n");
            Assert.Equal("ws-version", WsHandshake.ValidateUpgrade(bad));
            Assert.Throws<WsProtocolException>(() => WsHandshake.ParseRequest("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"));
        }
    }

    /// <summary>O'qish uchun tayyor bayt, yozilganini yig'uvchi oqim (test uchun).</summary>
    internal sealed class DuplexStream : Stream
    {
        private readonly MemoryStream _in;
        public MemoryStream Written { get; } = new MemoryStream();
        public DuplexStream(byte[] input) { _in = new MemoryStream(input); }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => _in.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => Written.Write(buffer, offset, count);
    }

    public class PlatformParsingTests
    {
        [Fact]
        public void Smbios_parses_types_and_strings()
        {
            // Type 1 (System), uzunlik 0x1B, satrlar: "ACME", "Box", "", serial "SN123"
            var t1 = new byte[0x1B];
            t1[0] = 1; t1[1] = 0x1B; t1[4] = 1; t1[5] = 2; t1[7] = 3;
            var uuid = new byte[] { 0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
            Buffer.BlockCopy(uuid, 0, t1, 8, 16);
            var strings = Codec.Utf8("ACME\0Box\0SN123\0\0");
            var end = new byte[] { 127, 4, 0, 0, 0, 0 };
            var table = t1.Concat(strings).Concat(end).ToArray();
            var raw = new byte[8].Concat(table).ToArray();
            BitConverter.GetBytes((uint)table.Length).CopyTo(raw, 4);
            var list = Smbios.ParseRaw(raw);
            Assert.Equal(2, list.Count);
            Assert.Equal("ACME", list[0].Str(4));
            Assert.Equal("Box", list[0].Str(5));
            Assert.Equal("SN123", list[0].Str(7));
            Assert.Equal("00112233-4455-6677-8899-AABBCCDDEEFF", Smbios.Uuid(list[0]));
        }

        [Fact]
        public void Smbios_cleans_junk_and_detects_vm()
        {
            Assert.Null(Smbios.CleanSerial("To be filled by O.E.M."));
            Assert.Null(Smbios.CleanSerial("0000000000"));
            Assert.Equal("PF2ABCDE", Smbios.CleanSerial(" PF2ABCDE "));
            Assert.Equal("vm", Smbios.VendorClass("QEMU", "Standard PC", "SeaBIOS"));
            Assert.Equal("vm", Smbios.VendorClass("Microsoft Corporation", "Virtual Machine", "Microsoft Corporation"));
            Assert.Equal("oem", Smbios.VendorClass("LENOVO", "20XW", "LENOVO"));
        }

        [Fact]
        public void Tpm_get_capability_marshal_and_parse()
        {
            var cmd = TpmCommands.GetCapability(6, 0x105, 8);
            Assert.Equal("8001" + "00000016" + "0000017a" + "00000006" + "00000105" + "00000008", Codec.Hex(cmd));
            // javob: tag, size, rc=0, more=0, cap=6, count=1, [0x105 = "IFX\0"]
            var resp = Codec.FromHex("8001" + "0000001b" + "00000000" + "00" + "00000006" + "00000001" + "00000105" + "49465800");
            var props = TpmCommands.ParseTpmProperties(resp, resp.Length);
            Assert.Equal("IFX", TpmCommands.ManufacturerText(props[0x105]));
            Assert.Equal("discrete", TpmCommands.KindOf("IFX", false));
            Assert.Equal("virtual", TpmCommands.KindOf("MSFT", true));
        }

        [Fact]
        public void Bcrypt_rsa_blob_to_spki()
        {
            using var rsa = System.Security.Cryptography.RSA.Create(2048);
            var p = rsa.ExportParameters(false);
            var blob = new byte[24 + p.Exponent!.Length + p.Modulus!.Length];
            BitConverter.GetBytes(0x31415352u).CopyTo(blob, 0);
            BitConverter.GetBytes(2048u).CopyTo(blob, 4);
            BitConverter.GetBytes((uint)p.Exponent.Length).CopyTo(blob, 8);
            BitConverter.GetBytes((uint)p.Modulus.Length).CopyTo(blob, 12);
            p.Exponent.CopyTo(blob, 24);
            p.Modulus.CopyTo(blob, 24 + p.Exponent.Length);
            Assert.Equal(rsa.ExportSubjectPublicKeyInfo(), TpmStructs.BcryptRsaPublicToSpki(blob));
        }

        [Fact]
        public void Edid_parse()
        {
            var e = new byte[128];
            new byte[] { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00 }.CopyTo(e, 0);
            // "DEL" = D(4) E(5) L(12) -> 00100 00101 01100 = 0x10AC
            e[8] = 0x10; e[9] = 0xAC; e[10] = 0x34; e[11] = 0x12;
            BitConverter.GetBytes(12345u).CopyTo(e, 12);
            e[21] = 53; e[22] = 30;
            var d = Edid.Parse(e)!;
            Assert.Equal("DEL", d.Manufacturer);
            Assert.Equal("1234", d.ProductCode);
            Assert.Equal("12345", d.Serial);
            Assert.Equal(53, d.WidthCm);
        }

        [Fact]
        public void Lan_filter()
        {
            Assert.True(LanFilter.IsLan(System.Net.IPAddress.Parse("192.168.1.5")));
            Assert.True(LanFilter.IsLan(System.Net.IPAddress.Parse("fd00::1")));
            Assert.False(LanFilter.IsLan(System.Net.IPAddress.Parse("8.8.8.8")));
            Assert.False(LanFilter.IsLan(System.Net.IPAddress.Parse("2001:db8::1")));
        }

        [Fact]
        public void Strings_parse_and_fallback()
        {
            var uz = Strings.Parse("# c\na=Salom\nb=Bir\\nIkki\n");
            var ru = Strings.Parse("a=Привет\n");
            var s = new Strings("ru", ru, uz);
            Assert.Equal("Привет", s["a"]);
            Assert.Equal("Bir\nIkki", s["b"]);
            Assert.Equal("zz", s["zz"]);
            Assert.Equal("oz", Strings.Normalize("uz-Cyrl-UZ"));
            Assert.Equal("uz", Strings.Normalize("de-DE"));
        }
    }
}
