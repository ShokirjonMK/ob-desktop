using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Protocol
{
    /// <summary>
    /// Shifrlangan diagnostika konverti (ob-docs/spec/desktop-diag-endpoint.md): {v,kid,epk,nonce,ct}. ss = X25519(ePriv, diag_pubkey);
    /// key = HKDF-SHA256(ikm=ss, salt=epk, info="ob.desktop.diag.v1", L=32); AAD = byte(v) || kid(utf8) || device_id(utf8);
    /// ochiq matn = gzip(JSON). Faqat server yopiq kaliti ocha oladi.
    /// </summary>
    public static class DiagEnvelope
    {
        public const int Version = 1;
        public const string Info = "ob.desktop.diag.v1";

        public static byte[] Gzip(byte[] data)
        {
            using (var ms = new MemoryStream())
            {
                using (var gz = new GZipStream(ms, CompressionMode.Compress, true)) gz.Write(data, 0, data.Length);
                return ms.ToArray();
            }
        }

        public static byte[] Hkdf32(byte[] ikm, byte[] salt, string info)
        {
            byte[] prk;
            using (var h = new HMACSHA256(salt)) prk = h.ComputeHash(ikm);
            var inf = Encoding.UTF8.GetBytes(info);
            var msg = new byte[inf.Length + 1];
            Array.Copy(inf, msg, inf.Length);
            msg[inf.Length] = 1;
            using (var h = new HMACSHA256(prk)) return h.ComputeHash(msg);
        }

        public static byte[] Aad(string kid, string deviceId)
        {
            var k = Encoding.UTF8.GetBytes(kid);
            var d = Encoding.UTF8.GetBytes(deviceId);
            var aad = new byte[1 + k.Length + d.Length];
            aad[0] = Version;
            Array.Copy(k, 0, aad, 1, k.Length);
            Array.Copy(d, 0, aad, 1 + k.Length, d.Length);
            return aad;
        }

        /// <summary>Deterministik (KAT): berilgan ephemeral kalit va nonce. Qaytaradi: epk, kalit, ct||tag.</summary>
        public static (byte[] epk, byte[] key, byte[] ct) SealWith(byte[] serverPub, string kid, string deviceId, byte[] plaintext, byte[] ephPriv, byte[] nonce)
        {
            var epk = X25519.PublicKey(ephPriv);
            var ss = X25519.ScalarMult(ephPriv, serverPub);
            var key = Hkdf32(ss, epk, Info);
            var ct = AesGcmManaged.Encrypt(key, nonce, Aad(kid, deviceId), plaintext);
            return (epk, key, ct);
        }

        /// <summary>Haqiqiy konvert: tasodifiy ephemeral kalit va nonce. plaintext = gzip qilingan JSON.</summary>
        public static JsonObject Seal(byte[] serverPub, string kid, string deviceId, byte[] plaintext)
        {
            var priv = Codec.Random(32);
            var nonce = Codec.Random(12);
            var (epk, key, ct) = SealWith(serverPub, kid, deviceId, plaintext, priv, nonce);
            Array.Clear(priv, 0, priv.Length);
            Array.Clear(key, 0, key.Length);
            return new JsonObject().Set("v", Version).Set("kid", kid).Set("epk", Codec.B64Url(epk)).Set("nonce", Codec.B64Url(nonce)).Set("ct", Codec.B64Url(ct));
        }
    }
}
