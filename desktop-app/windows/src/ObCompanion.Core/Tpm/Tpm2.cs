using System;
using System.Collections.Generic;
using System.Globalization;

namespace ObCompanion.Core.Tpm
{
    /// <summary>
    /// Xom TPM 2.0 buyruqlari (TPM 2.0 Library Part 3) PCP'siz: marshal (buyruq baytlari) va javob tahlili. Platformadan mustaqil,
    /// transport (Windows TBS, test soxtasi) <see cref="ITpmTransport"/> orqali. Faqat ilovaga kerakli kichik to'plam.
    /// </summary>
    public static class Tpm2
    {
        public const ushort StNoSessions = 0x8001, StSessions = 0x8002, StHashCheck = 0x8024;
        public const uint RsPw = 0x40000009, RhOwner = 0x40000001, RhNull = 0x40000007, RhEndorsement = 0x4000000B;
        public const uint SrkHandle = 0x81000001, EkHandle = 0x81010001;
        public const uint EkCertNvIndex = 0x01C00002;

        public const uint CcCreatePrimary = 0x131, CcNvRead = 0x14E, CcActivateCredential = 0x147, CcCertify = 0x148, CcPolicySecret = 0x151,
            CcCreate = 0x153, CcLoad = 0x157, CcQuote = 0x158, CcSign = 0x15D, CcFlushContext = 0x165, CcNvReadPublic = 0x169,
            CcReadPublic = 0x173, CcStartAuthSession = 0x176, CcPcrRead = 0x17E;

        public const ushort AlgAes = 0x0006, AlgCfb = 0x0043, AlgRsassa = 0x0014;
        public const byte SePolicy = 0x01;

        // TPMA_OBJECT
        public const uint AttrFixedTpm = 0x2, AttrFixedParent = 0x10, AttrSensitiveDataOrigin = 0x20, AttrUserWithAuth = 0x40, AttrNoDa = 0x400,
            AttrRestricted = 0x10000, AttrDecrypt = 0x20000, AttrSign = 0x40000;

        /// <summary>AK: restricted sign (CRYPTO §5.1 talablari 0x00050032) + userWithAuth + noDA = 0x00050472.</summary>
        public const uint AkAttributes = AttrFixedTpm | AttrFixedParent | AttrSensitiveDataOrigin | AttrUserWithAuth | AttrNoDa | AttrRestricted | AttrSign;
        /// <summary>DSK: non-restricted sign (talab 0x00040032) + userWithAuth + noDA = 0x00040472.</summary>
        public const uint DskAttributes = AttrFixedTpm | AttrFixedParent | AttrSensitiveDataOrigin | AttrUserWithAuth | AttrNoDa | AttrSign;
        /// <summary>Saqlash (SRK) kaliti: restricted decrypt + userWithAuth + noDA = 0x00030472.</summary>
        public const uint SrkAttributes = AttrFixedTpm | AttrFixedParent | AttrSensitiveDataOrigin | AttrUserWithAuth | AttrNoDa | AttrRestricted | AttrDecrypt;

        /// <summary>RSA-2048 imzo kaliti shabloni (TPMT_PUBLIC): nameAlg SHA-256, RSASSA + SHA-256, auth bo'sh, policy yo'q.</summary>
        public static byte[] SigningTemplate(bool restricted)
            => new TpmWriter().U16(TpmStructs.AlgRsa).U16(TpmStructs.AlgSha256).U32(restricted ? AkAttributes : DskAttributes).B2(Array.Empty<byte>())
                .U16(TpmStructs.AlgNull).U16(AlgRsassa).U16(TpmStructs.AlgSha256).U16(2048).U32(0).B2(Array.Empty<byte>()).ToArray();

        /// <summary>TCG standart RSA-2048 SRK shabloni (AES-128-CFB, unique = 256 nol bayt). 0x81000001 yo'q bo'lsa CreatePrimary(OWNER).</summary>
        public static byte[] SrkTemplate()
            => new TpmWriter().U16(TpmStructs.AlgRsa).U16(TpmStructs.AlgSha256).U32(SrkAttributes).B2(Array.Empty<byte>())
                .U16(AlgAes).U16(128).U16(AlgCfb).U16(TpmStructs.AlgNull).U16(2048).U32(0).B2(new byte[256]).ToArray();

        // ------------------------------------------------------------------ buyruqlar

        public static byte[] PwSession() => new TpmWriter().U32(RsPw).B2(Array.Empty<byte>()).U8(0).B2(Array.Empty<byte>()).ToArray();

        /// <summary>Policy sessiya avtorizatsiyasi: hmac bo'sh (PolicyAuthValue/Password yo'q), continueSession = 0 (muvaffaqiyatda yopiladi).</summary>
        public static byte[] PolicyAuth(uint session) => new TpmWriter().U32(session).B2(Array.Empty<byte>()).U8(0).B2(Array.Empty<byte>()).ToArray();

        public static byte[] Command(uint cc, uint[] handles, IList<byte[]>? sessions, byte[] parameters)
        {
            var body = new TpmWriter();
            foreach (var h in handles) body.U32(h);
            bool s = sessions != null && sessions.Count > 0;
            if (s)
            {
                var a = new TpmWriter();
                foreach (var x in sessions!) a.Bytes(x);
                var ab = a.ToArray();
                body.U32((uint)ab.Length).Bytes(ab);
            }
            body.Bytes(parameters);
            var b = body.ToArray();
            return new TpmWriter().U16(s ? StSessions : StNoSessions).U32((uint)(10 + b.Length)).U32(cc).Bytes(b).ToArray();
        }

        private static byte[] SensitiveCreateEmpty() => new TpmWriter().B2(new TpmWriter().B2(Array.Empty<byte>()).B2(Array.Empty<byte>()).ToArray()).ToArray();

        private static byte[] CreateParams(byte[] template)
            => new TpmWriter().Bytes(SensitiveCreateEmpty()).B2(template).B2(Array.Empty<byte>()).U32(0).ToArray();

        public static byte[] CreatePrimary(uint hierarchy, byte[] template) => Command(CcCreatePrimary, new[] { hierarchy }, new[] { PwSession() }, CreateParams(template));
        public static byte[] Create(uint parent, byte[] template) => Command(CcCreate, new[] { parent }, new[] { PwSession() }, CreateParams(template));
        public static byte[] Load(uint parent, byte[] priv, byte[] pub) => Command(CcLoad, new[] { parent }, new[] { PwSession() }, new TpmWriter().B2(priv).B2(pub).ToArray());
        public static byte[] ReadPublic(uint handle) => Command(CcReadPublic, new[] { handle }, null, Array.Empty<byte>());
        public static byte[] FlushContext(uint handle) => Command(CcFlushContext, Array.Empty<uint>(), null, new TpmWriter().U32(handle).ToArray());

        /// <summary>StartAuthSession: tpmKey = bind = TPM_RH_NULL, salt yo'q, policy sessiya, symmetric NULL, authHash SHA-256.</summary>
        public static byte[] StartPolicySession(byte[] nonceCaller)
            => Command(CcStartAuthSession, new[] { RhNull, RhNull }, null,
                new TpmWriter().B2(nonceCaller).B2(Array.Empty<byte>()).U8(SePolicy).U16(TpmStructs.AlgNull).U16(TpmStructs.AlgSha256).ToArray());

        /// <summary>PolicySecret(authHandle = TPM_RH_ENDORSEMENT, bo'sh parol): EK policy (L-1) ni qondiradi.</summary>
        public static byte[] PolicySecretEndorsement(uint session)
            => Command(CcPolicySecret, new[] { RhEndorsement, session }, new[] { PwSession() },
                new TpmWriter().B2(Array.Empty<byte>()).B2(Array.Empty<byte>()).B2(Array.Empty<byte>()).U32(0).ToArray());

        /// <summary>ActivateCredential(activateHandle = AK [parol], keyHandle = EK [policy sessiya]); credentialBlob/secret TPM2B ichki qismi.</summary>
        public static byte[] ActivateCredential(uint ak, uint ek, uint policySession, byte[] credentialBlob, byte[] encryptedSecret)
            => Command(CcActivateCredential, new[] { ak, ek }, new[] { PwSession(), PolicyAuth(policySession) },
                new TpmWriter().B2(credentialBlob).B2(encryptedSecret).ToArray());

        /// <summary>TPM2_Sign(digest, inScheme NULL = kalit sxemasi, validation = NULL ticket; faqat non-restricted kalit).</summary>
        public static byte[] Sign(uint key, byte[] digest)
            => Command(CcSign, new[] { key }, new[] { PwSession() },
                new TpmWriter().B2(digest).U16(TpmStructs.AlgNull).U16(StHashCheck).U32(RhNull).B2(Array.Empty<byte>()).ToArray());

        public static byte[] NvReadPublic(uint index) => Command(CcNvReadPublic, new[] { index }, null, Array.Empty<byte>());

        /// <summary>NV_Read(authHandle = indeksning o'zi, bo'sh parol).</summary>
        public static byte[] NvRead(uint index, ushort size, ushort offset)
            => Command(CcNvRead, new[] { index, index }, new[] { PwSession() }, new TpmWriter().U16(size).U16(offset).ToArray());

        // ------------------------------------------------------------------ javoblar

        /// <summary>Javob sarlavhasi: rc != 0 bo'lsa <see cref="TpmException"/>; <paramref name="handles"/> ta chiqish handle'i, keyin parametrlar.</summary>
        public static TpmReader Response(byte[] resp, int handles, out uint[] outHandles)
        {
            if (resp == null || resp.Length < 10) throw new FormatException("TPM javobi qisqa");
            var r = new TpmReader(resp);
            ushort tag = r.U16();
            uint size = r.U32();
            uint rc = r.U32();
            if (rc != 0) throw new TpmException(rc);
            if (size != resp.Length) throw new FormatException("TPM javob o'lchami mos emas");
            outHandles = new uint[handles];
            for (int i = 0; i < handles; i++) outHandles[i] = r.U32();
            if (tag == StSessions) r.U32(); // parameterSize
            return r;
        }

        public static TpmReader Response(byte[] resp) => Response(resp, 0, out _);

        public static uint ResponseCode(byte[] resp)
            => resp != null && resp.Length >= 10 ? (uint)((resp[6] << 24) | (resp[7] << 16) | (resp[8] << 8) | resp[9]) : uint.MaxValue;

        /// <summary>CreatePrimary javobi: (handle, TPMT_PUBLIC, name).</summary>
        public static (uint handle, byte[] pub, byte[] name) ParseCreatePrimary(byte[] resp)
        {
            var r = Response(resp, 1, out var h);
            var pub = r.B2();
            r.B2(); r.B2(); SkipTicket(r);
            return (h[0], pub, r.B2());
        }

        /// <summary>Create javobi: (TPM2B_PRIVATE ichki qismi, TPMT_PUBLIC).</summary>
        public static (byte[] priv, byte[] pub) ParseCreate(byte[] resp)
        {
            var r = Response(resp);
            var priv = r.B2();
            var pub = r.B2();
            r.B2(); r.B2(); SkipTicket(r);
            return (priv, pub);
        }

        /// <summary>Load javobi: (handle, name).</summary>
        public static (uint handle, byte[] name) ParseLoad(byte[] resp)
        {
            var r = Response(resp, 1, out var h);
            return (h[0], r.B2());
        }

        /// <summary>ReadPublic javobi: (TPMT_PUBLIC, name).</summary>
        public static (byte[] pub, byte[] name) ParseReadPublic(byte[] resp)
        {
            var r = Response(resp);
            var pub = r.B2();
            return (pub, r.B2());
        }

        public static uint ParseStartAuthSession(byte[] resp)
        {
            var r = Response(resp, 1, out var h);
            r.B2(); // nonceTPM
            return h[0];
        }

        /// <summary>ActivateCredential javobi: certInfo (sir).</summary>
        public static byte[] ParseActivateCredential(byte[] resp) => Response(resp).B2();

        /// <summary>Sign javobi: (sigAlg, hash, xom imzo).</summary>
        public static (ushort alg, ushort hash, byte[] sig) ParseSign(byte[] resp)
        {
            var r = Response(resp);
            ushort alg = r.U16();
            ushort hash = r.U16();
            return (alg, hash, r.B2());
        }

        /// <summary>NV_ReadPublic javobi: dataSize.</summary>
        public static ushort ParseNvDataSize(byte[] resp)
        {
            var r = Response(resp);
            var nv = new TpmReader(r.B2());
            nv.U32(); nv.U16(); nv.U32(); nv.B2();
            return nv.U16();
        }

        public static byte[] ParseNvRead(byte[] resp) => Response(resp).B2();

        private static void SkipTicket(TpmReader r) { r.U16(); r.U32(); r.B2(); }

        // ------------------------------------------------------------------ TPMT_PUBLIC

        /// <summary>TPMT_PUBLIC dan asosiy maydonlar (RSA).</summary>
        public sealed class PublicInfo
        {
            public ushort Type, NameAlg, Symmetric, SymBits, SymMode, Scheme, SchemeHash, KeyBits;
            public uint Attributes, Exponent;
            public byte[] AuthPolicy = Array.Empty<byte>();
            public byte[] Modulus = Array.Empty<byte>();
        }

        public static PublicInfo ParsePublic(byte[] tpmt)
        {
            var r = new TpmReader(tpmt);
            var p = new PublicInfo { Type = r.U16(), NameAlg = r.U16(), Attributes = r.U32(), AuthPolicy = r.B2() };
            if (p.Type != TpmStructs.AlgRsa) throw new FormatException("RSA kalit kutilgan");
            p.Symmetric = r.U16();
            if (p.Symmetric != TpmStructs.AlgNull) { p.SymBits = r.U16(); p.SymMode = r.U16(); }
            p.Scheme = r.U16();
            if (p.Scheme != TpmStructs.AlgNull) p.SchemeHash = r.U16();
            p.KeyBits = r.U16();
            p.Exponent = r.U32();
            p.Modulus = r.B2();
            if (!r.End) throw new FormatException("TPMT_PUBLIC oxirida ortiqcha bayt");
            return p;
        }

        // ------------------------------------------------------------------ diagnostika

        /// <summary>Javob kodining qisqa nomi (jurnal/diagnostika uchun; foydalanuvchiga ko'rsatilmaydi).</summary>
        public static string RcName(uint rc)
        {
            if (rc == 0) return "TPM_RC_SUCCESS";
            if ((rc & 0xFFFF0000) == 0x80280000) return "TBS_0x" + rc.ToString("X8", CultureInfo.InvariantCulture);
            uint b = (rc & 0x80) != 0 ? rc & 0xBF : rc & 0x97F; // format-1: parametr/handle/sessiya raqamini olib tashlash
            switch (b)
            {
                case 0x09F: return "TPM_RC_INTEGRITY";
                case 0x084: return "TPM_RC_VALUE";
                case 0x08B: return "TPM_RC_HANDLE";
                case 0x08E: return "TPM_RC_AUTH_FAIL";
                case 0x092: return "TPM_RC_SCHEME";
                case 0x09D: return "TPM_RC_POLICY_FAIL";
                case 0x095: return "TPM_RC_SIZE";
                case 0x082: return "TPM_RC_ATTRIBUTES";
                case 0x085: return "TPM_RC_HIERARCHY";
                case 0x09C: return "TPM_RC_KEY";
                case 0x0A4: return "TPM_RC_POLICY_CC";
                case 0x922: return "TPM_RC_RETRY";
                case 0x902: return "TPM_RC_OBJECT_MEMORY";
                case 0x903: return "TPM_RC_SESSION_MEMORY";
                case 0x124: return "TPM_RC_AUTH_TYPE";
                case 0x12F: return "TPM_RC_AUTH_UNAVAILABLE";
                case 0x143: return "TPM_RC_COMMAND_CODE";
                case 0x921: return "TPM_RC_LOCKOUT";
                case 0x101: return "TPM_RC_FAILURE";
                default: return "TPM_RC_0x" + rc.ToString("X", CultureInfo.InvariantCulture);
            }
        }
    }

    /// <summary>TPM buyrug'ini yuborish (Windows: TBS konteksti; testlarda soxta). Transport xatosida istisno tashlaydi.</summary>
    public interface ITpmTransport
    {
        /// <summary>To'liq buyruq baytlari -> to'liq javob baytlari (aniq uzunlikda).</summary>
        byte[] Submit(byte[] command);
    }
}
