using System;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Protocol
{
    /// <summary>Ro'yxatdan o'tish kriptografiyasi yordamchilari (spec/CRYPTO.md §6).</summary>
    public static class Registration
    {
        public const string LabelReg = "ob.dk.reg.v1";
        public const string LabelCertify = "ob.dk.certify.v1";
        public const string LabelVote = "ob.dk.vote.v1";

        /// <summary>PCP_TPM12_IDACTIVATION uchun blob: TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET (ikkalasi o'lcham prefiksi bilan).</summary>
        public static byte[] ActivationBlob(string credentialBlobHexOrB64u, string encryptedSecretHexOrB64u)
        {
            byte[] c = Decode(credentialBlobHexOrB64u), s = Decode(encryptedSecretHexOrB64u);
            CheckTpm2B(c, "credential_blob");
            CheckTpm2B(s, "encrypted_secret");
            var r = new byte[c.Length + s.Length];
            Buffer.BlockCopy(c, 0, r, 0, c.Length);
            Buffer.BlockCopy(s, 0, r, c.Length, s.Length);
            return r;
        }

        private static byte[] Decode(string v)
        {
            bool hex = v.Length % 2 == 0;
            foreach (char ch in v) if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) { hex = false; break; }
            return hex ? Codec.FromHex(v) : Codec.FromB64Url(v);
        }

        private static void CheckTpm2B(byte[] b, string what)
        {
            if (b.Length < 2 || ((b[0] << 8) | b[1]) != b.Length - 2) throw new FormatException(what + ": TPM2B o'lchami noto'g'ri");
        }

        /// <summary>Ro'yxat quote qualifyingData: SHA-256(M("ob.dk.reg.v1", {reg_session, nonce, inv, dsk_name, ak_name})).</summary>
        public static byte[] RegQualifyingData(string regSession, string nonce, string invSha256Hex, byte[] dskName, byte[] akName)
        {
            var d = new JsonObject()
                .Set("reg_session", regSession).Set("nonce", nonce).Set("inv", invSha256Hex)
                .Set("dsk_name", Codec.Hex(dskName)).Set("ak_name", Codec.Hex(akName));
            return Codec.Sha256(CanonicalJson.Message(LabelReg, d));
        }

        /// <summary>DSK certify qualifyingData: SHA-256(M("ob.dk.certify.v1", {reg_session, nonce})).</summary>
        public static byte[] CertifyQualifyingData(string regSession, string nonce)
            => Codec.Sha256(CanonicalJson.Message(LabelCertify, new JsonObject().Set("reg_session", regSession).Set("nonce", nonce)));

        /// <summary>Ovoz quote qualifyingData: SHA-256(M("ob.dk.vote.v1", intent \ sig)).</summary>
        public static byte[] VoteQualifyingData(JsonObject intent) => Codec.Sha256(CanonicalJson.Message(LabelVote, intent));

        /// <summary>inv = hex(SHA-256(OB-CJ1(inventory))).</summary>
        public static string InventoryHash(JsonObject inventory) => Codec.Sha256Hex(CanonicalJson.EncodeUtf8(JsonValue.Obj(inventory)));

        /// <summary>LOCAL-PORT.md §5: sayt bergan challenge'ni bog'lash hujjati; sig = RS256(DSK) over M("ob.dk.link.v1", doc).</summary>
        public const string LabelLink = "ob.dk.link.v1";
        public static JsonObject LinkDoc(string deviceId, string challenge, long ts)
            => new JsonObject().Set("device_id", deviceId).Set("ch", challenge).Set("ts", ts);

        /// <summary>nonce32: 32 bayt base64url (43 belgi, paddingsiz).</summary>
        public static bool IsNonce32(string? s)
        {
            if (s == null || s.Length != 43) return false;
            foreach (char c in s) if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
            try { return Codec.FromB64Url(s).Length == 32; }
            catch (FormatException) { return false; }
        }
    }
}
