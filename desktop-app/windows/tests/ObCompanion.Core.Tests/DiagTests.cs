using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.Util;
using Xunit;

namespace ObCompanion.Core.Tests
{
    public class DiagTests
    {
        private static byte[] Rep(byte b, int n) => Enumerable.Repeat(b, n).ToArray();

        [Fact]
        public void X25519_rfc7748_vectors()
        {
            // RFC 7748 6.1: Alice/Bob
            var a = Codec.FromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
            var b = Codec.FromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
            Assert.Equal("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", Codec.Hex(X25519.PublicKey(a)));
            Assert.Equal("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", Codec.Hex(X25519.PublicKey(b)));
            Assert.Equal("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
                Codec.Hex(X25519.ScalarMult(a, X25519.PublicKey(b))));
        }

        [Fact]
        public void AesGcm_matches_platform_implementation()
        {
            var rnd = new Random(7);
            foreach (int len in new[] { 0, 1, 15, 16, 17, 100, 1000 })
            {
                var key = new byte[32]; var nonce = new byte[12]; var aad = new byte[rnd.Next(0, 40)]; var pt = new byte[len];
                rnd.NextBytes(key); rnd.NextBytes(nonce); rnd.NextBytes(aad); rnd.NextBytes(pt);
                var mine = AesGcmManaged.Encrypt(key, nonce, aad, pt);
                var ct = new byte[len]; var tag = new byte[16];
                using (var g = new AesGcm(key, 16)) g.Encrypt(nonce, pt, ct, tag, aad);
                Assert.Equal(Codec.Hex(ct.Concat(tag).ToArray()), Codec.Hex(mine));
            }
        }

        /// <summary>Server tomoni bergan umumiy KAT (2026-11-30, raw X25519 skalyarlar): server_pub, ephemeral, nonce, kid, device_id, matn -> kalit va ct.</summary>
        [Fact]
        public void Diag_envelope_known_answer()
        {
            var serverPriv = Rep(0x11, 32);
            var serverPub = X25519.PublicKey(serverPriv);
            Assert.Equal("7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13", Codec.Hex(serverPub));
            var (epk, key, ct) = DiagEnvelope.SealWith(serverPub, "dk-diag-2026", "00112233445566778899aabbccddeeff", Encoding.UTF8.GetBytes("ob-diag-kat"),
                Rep(0x22, 32), Rep(3, 12));
            Assert.Equal("D6poTtKIZ7l_Smot7l34zpdOdrcBjj8iocTPJnhXDyA", Codec.B64Url(epk));
            Assert.Equal("e7457ee695935254829db47f545af0e48c9732c44bfe74dd7c571b7d6d09b48a", Codec.Hex(key));
            Assert.Equal("p7Q9ThjXf-R_fOZP3a5FcVkc5KrRxKr8_uC1", Codec.B64Url(ct));
        }

        [Theory]
        [InlineData("remote_control", "remote")]
        [InlineData("automation_tool", "auto")]
        [InlineData("debugger", "debug")]
        [InlineData("integrity_fail", "integrity")]
        [InlineData("ip_burst", "other")]
        public void Block_hint_maps_signals_to_advice(string signal, string hint)
            => Assert.Equal(hint, ObCompanion.Core.Engine.CompanionEngine.BlockHintOf(new ObCompanion.Core.Tamper.VoteBlockInfo(new[] { signal }, 0)));

        [Fact]
        public void Block_hint_and_wait_roundtrip_through_pipe()
        {
            var st = ObCompanion.Core.Ipc.PipeStatus.Parse(ObCompanion.Core.Json.JsonWriter.Write(
                new ObCompanion.Core.Ipc.PipeStatus { State = "online", Blocked = true, BlockHint = "remote", BlockS = 600 }.ToJson()))!;
            Assert.Equal("remote", st.BlockHint);
            Assert.Equal(600, st.BlockS);
            Assert.Equal("", ObCompanion.Core.Ipc.PipeStatus.Parse("{\"ok\":true,\"state\":\"online\",\"block_hint\":\"<x>\"}")!.BlockHint);
        }
    }
}
