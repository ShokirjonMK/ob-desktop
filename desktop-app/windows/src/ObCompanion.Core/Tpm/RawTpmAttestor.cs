using System;
using System.Collections.Generic;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Tpm
{
    /// <summary>
    /// TPM ichidagi kalit (AK yoki DSK) diskda saqlanadigan shakli: TPMT_PUBLIC + TPM2B_PRIVATE (ota kalit SRK bilan TPM ichida
    /// shifrlangan va butunligi himoyalangan: boshqa TPM'da yoki boshqa ota kalit ostida yuklanmaydi) + ota kalit nomi.
    /// Maxfiy material TPM'dan chiqmaydi; fayl qo'shimcha ravishda DPAPI bilan o'raladi (Windows: TpmKeyStore).
    /// </summary>
    public sealed class RawTpmKey
    {
        private const uint Magic = 0x4F424B31; // "OBK1"
        public byte[] Public { get; }
        public byte[] Private { get; }
        public byte[] ParentName { get; }
        public byte[] Name { get; }
        public byte[] Spki { get; }

        public RawTpmKey(byte[] pub, byte[] priv, byte[] parentName)
        {
            Public = pub; Private = priv; ParentName = parentName;
            Name = TpmStructs.NameOfBody(pub);
            Spki = TpmStructs.SpkiOfBody(pub);
        }

        public TpmKey ToTpmKey() => new TpmKey { Public = Public, Name = Name, Spki = Spki };

        public byte[] Serialize() => new TpmWriter().U32(Magic).B2(ParentName).B2(Public).B2(Private).ToArray();

        public static RawTpmKey Deserialize(byte[] b)
        {
            var r = new TpmReader(b);
            if (r.U32() != Magic) throw new FormatException("OBK1 kalit fayli emas");
            var parent = r.B2();
            var pub = r.B2();
            var priv = r.B2();
            if (!r.End) throw new FormatException("kalit fayli oxirida ortiqcha bayt");
            return new RawTpmKey(pub, priv, parent);
        }
    }

    /// <summary>EK: TPMT_PUBLIC (L-1), nomi, sertifikatlari.</summary>
    public sealed class EkInfo
    {
        public byte[] Public { get; set; } = Array.Empty<byte>();
        public byte[] Name { get; set; } = Array.Empty<byte>();
        /// <summary>Doimiy 0x81010001 (Windows yaratgan) yoki L-1 shablonidan CreatePrimary.</summary>
        public bool Persistent { get; set; }
        /// <summary>DER, barg birinchi. Bo'sh bo'lishi mumkin (Intel PTT: server o'zi oladi, CRYPTO §4.3).</summary>
        public List<byte[]> Certificates { get; } = new List<byte[]>();
        /// <summary>nv | os_store | none.</summary>
        public string CertSource { get; set; } = "none";
        public byte[] Spki => TpmStructs.SpkiOfBody(Public);
    }

    /// <summary>Ro'yxatdan o'tish materiali: register/begin ga ek_pub, ek_certs, ak_pub, ak_name; AK/DSK saqlanadi.</summary>
    public sealed class RawRegistration
    {
        public EkInfo Ek { get; set; } = new EkInfo();
        public RawTpmKey Ak { get; set; } = null!;
        public RawTpmKey Dsk { get; set; } = null!;
    }

    /// <summary>
    /// Xom TPM2 attestatsiya (PCP'siz, spec/CRYPTO.md §4-6). Windows'da ActivateCredential faqat LocalSystem xizmatida ishlaydi
    /// (oddiy foydalanuvchida TBS 0x80280400). Barcha usullar xatoda <see cref="TpmException"/> yoki transport istisnosini tashlaydi.
    /// </summary>
    public interface IRawTpmAttestor : IDisposable
    {
        /// <summary>EK (0x81010001 yoki L-1 CreatePrimary) + sertifikatlar.</summary>
        EkInfo ReadEk();
        /// <summary>ReadEk + yangi AK + yangi DSK (kalitlarni chaqiruvchi saqlaydi: <see cref="RawTpmKey.Serialize"/>).</summary>
        RawRegistration Register();
        /// <summary>Restricted RSASSA-SHA256 AK (SHA-256 nameAlg).</summary>
        RawTpmKey CreateAk();
        /// <summary>Non-restricted RS256 DSK.</summary>
        RawTpmKey CreateDsk();
        /// <summary>Server credential_blob (TPM2B_ID_OBJECT) va encrypted_secret (TPM2B_ENCRYPTED_SECRET), sim formatida -> sir.</summary>
        byte[] ActivateCredential(RawTpmKey ak, byte[] credentialBlob, byte[] encryptedSecret);
        /// <summary>TPM2_Certify(DSK, AK, qualifyingData).</summary>
        SignedAttest Certify(RawTpmKey dsk, RawTpmKey ak, byte[] qualifyingData);
        /// <summary>TPM2_Quote(AK, SHA-256 bank, pcrs) + PCR qiymatlari (digest mosligi tekshirilgan).</summary>
        SignedAttest Quote(RawTpmKey ak, byte[] qualifyingData, int[] pcrs);
        /// <summary>DSK bilan RS256 (RSASSA-PKCS1-v1_5 / SHA-256) xabar ustidan.</summary>
        byte[] SignRs256(RawTpmKey dsk, byte[] message);
    }

    /// <summary>Kalit hozirgi ota kalit (SRK) ostida yuklanmaydi (TPM tozalangan / SRK almashgan): qayta ro'yxat kerak.</summary>
    public sealed class TpmKeyLostException : Exception
    {
        public TpmKeyLostException() : base("tpm_key_lost") { }
        public TpmKeyLostException(string message) : base(message) { }
        public TpmKeyLostException(string message, Exception inner) : base(message, inner) { }
    }

    public sealed class RawTpmAttestor : IRawTpmAttestor
    {
        private readonly ITpmTransport _t;
        private readonly IDisposable? _owned;
        private readonly Func<(IList<byte[]> certs, string source)>? _certFallback;
        private uint _parent;
        private byte[]? _parentName;
        private bool _parentTransient;

        /// <param name="certFallback">NV'da EK sertifikati bo'lmasa (masalan Windows PCP sertifikat do'koni).</param>
        public RawTpmAttestor(ITpmTransport transport, Func<(IList<byte[]> certs, string source)>? certFallback = null)
        {
            _t = transport;
            _owned = transport as IDisposable;
            _certFallback = certFallback;
        }

        private byte[] Run(byte[] cmd) => _t.Submit(cmd);

        // ---------------------------------------------------------------- EK

        public EkInfo ReadEk()
        {
            var ek = new EkInfo();
            var (pub, name, persistent, handle) = EkHandle();
            if (!persistent) Flush(handle);
            ek.Public = pub; ek.Name = name; ek.Persistent = persistent;
            try
            {
                var leaf = ReadNv(Tpm2.EkCertNvIndex);
                if (leaf != null && leaf.Length > 0)
                {
                    // Intel PTT: oraliq CA'lar 0x01C00100 + davomi 0x01C00101 da BITTA DER oqimi (sertifikat indekslar chegarasini kesib o'tadi:
                    // real TPM'da leaf'ning bevosita emitenti "PTT CA" aynan shu yerda). Oraliq indeks o'qilmasa leaf baribir yuboriladi.
                    var parts = new List<byte[]?>();
                    foreach (uint idx in new uint[] { 0x01C00100, 0x01C00101 })
                    {
                        try { parts.Add(ReadNv(idx)); }
                        catch (TpmException) { break; }
                        catch (FormatException) { break; }
                    }
                    ek.Certificates.AddRange(EkChain(leaf, parts));
                    ek.CertSource = "nv";
                }
            }
            catch (TpmException) { ek.Certificates.Clear(); }
            if (ek.Certificates.Count == 0 && _certFallback != null)
            {
                var (certs, src) = _certFallback();
                ek.Certificates.AddRange(certs);
                ek.CertSource = ek.Certificates.Count > 0 ? src : "none";
            }
            return ek;
        }

        /// <summary>EK handle'i: doimiy 0x81010001 (L-1 ga mos bo'lsa), aks holda CreatePrimary(ENDORSEMENT, L-1) (transient).</summary>
        private (byte[] pub, byte[] name, bool persistent, uint handle) EkHandle()
        {
            var resp = Run(Tpm2.ReadPublic(Tpm2.EkHandle));
            if (Tpm2.ResponseCode(resp) == 0)
            {
                var (pub, name) = Tpm2.ParseReadPublic(resp);
                if (IsEkL1(pub)) return (pub, name, true, Tpm2.EkHandle);
            }
            var (h, p, n) = Tpm2.ParseCreatePrimary(Run(Tpm2.CreatePrimary(Tpm2.RhEndorsement, TpmStructs.EkTemplateL1(new byte[256]))));
            return (p, n, false, h);
        }

        private static bool IsEkL1(byte[] pub)
        {
            try
            {
                var p = Tpm2.ParsePublic(pub);
                return p.NameAlg == TpmStructs.AlgSha256 && p.Attributes == 0x000300B2 && Codec.FixedTimeEquals(p.AuthPolicy, TpmStructs.EkPolicyL1)
                    && p.Symmetric == Tpm2.AlgAes && p.SymBits == 128 && p.SymMode == Tpm2.AlgCfb && p.Scheme == TpmStructs.AlgNull
                    && p.KeyBits == 2048 && (p.Exponent == 0 || p.Exponent == 65537) && p.Modulus.Length == 256;
            }
            catch (FormatException) { return false; }
        }

        private byte[]? ReadNv(uint index)
        {
            var rp = Run(Tpm2.NvReadPublic(index));
            if (Tpm2.ResponseCode(rp) != 0) return null;
            int size = Tpm2.ParseNvDataSize(rp);
            if (size <= 0 || size > 8192) return null;
            var all = new byte[size];
            for (int off = 0; off < size; off += 512)
            {
                int chunk = Math.Min(512, size - off);
                var part = Tpm2.ParseNvRead(Run(Tpm2.NvRead(index, (ushort)chunk, (ushort)off)));
                if (part.Length != chunk) throw new FormatException("NV o'qish qisqa");
                Buffer.BlockCopy(part, 0, all, off, chunk);
            }
            return all;
        }

        /// <summary>
        /// register/begin ek_certs (register.json: "EK leaf first, then intermediates"): leaf + NV oraliq qismlari BIRLASHTIRILIB ajratiladi,
        /// oraliqlar leaf'dan yuqoriga (emitent = keyingisining subject) tartiblanadi, mos kelmaganlari oxirida NV tartibida. Jami &lt;= 5.
        /// </summary>
        public static List<byte[]> EkChain(byte[] leafNv, IList<byte[]?> nvParts)
        {
            var r = new List<byte[]> { TrimDer(leafNv) };
            int total = 0;
            foreach (var p in nvParts) if (p != null) total += p.Length;
            var all = new byte[total];
            int o = 0;
            foreach (var p in nvParts) if (p != null) { Buffer.BlockCopy(p, 0, all, o, p.Length); o += p.Length; }
            var rest = SplitDer(all);
            var cur = r[0];
            while (rest.Count > 0 && r.Count < 5)
            {
                var issuer = Names(cur).issuer;
                int next = -1;
                for (int i = 0; i < rest.Count && issuer != null; i++)
                    if (Names(rest[i]).subject is byte[] sub && Codec.FixedTimeEquals(sub, issuer)) { next = i; break; }
                if (next < 0) break;
                cur = rest[next];
                rest.RemoveAt(next);
                r.Add(cur);
            }
            foreach (var c in rest) if (r.Count < 5) r.Add(c);
            return r;
        }

        /// <summary>X.509 DER: TBSCertificate ichidan issuer va subject Name TLV'lari (xato bo'lsa null).</summary>
        internal static (byte[]? issuer, byte[]? subject) Names(byte[] der)
        {
            try
            {
                int p = 0;
                var cert = Tlv(der, ref p, 0x30, out _);
                int q = 0;
                var tbs = Tlv(cert, ref q, 0x30, out _);
                int t = 0;
                if (tbs.Length > 0 && tbs[0] == 0xA0) Tlv(tbs, ref t, 0xA0, out _);
                Tlv(tbs, ref t, 0x02, out _);
                Tlv(tbs, ref t, 0x30, out _);
                Tlv(tbs, ref t, 0x30, out var issuer);
                Tlv(tbs, ref t, 0x30, out _);
                Tlv(tbs, ref t, 0x30, out var subject);
                return (issuer, subject);
            }
            catch (FormatException) { return (null, null); }
        }

        private static byte[] Tlv(byte[] b, ref int o, byte tag, out byte[] whole)
        {
            int start = o;
            if (o + 2 > b.Length || b[o] != tag) throw new FormatException("DER teg");
            o++;
            int len = b[o++];
            if (len >= 0x80)
            {
                int n = len & 0x7F;
                if (n == 0 || n > 3 || o + n > b.Length) throw new FormatException("DER uzunlik");
                len = 0;
                for (int i = 0; i < n; i++) len = (len << 8) | b[o++];
            }
            if (o + len > b.Length) throw new FormatException("DER qisqa");
            var v = new byte[len];
            Buffer.BlockCopy(b, o, v, 0, len);
            o += len;
            whole = new byte[o - start];
            Buffer.BlockCopy(b, start, whole, 0, whole.Length);
            return v;
        }

        /// <summary>NV ichidagi DER (oxirida 0x00/0xFF to'ldirish bo'lishi mumkin) -> aniq uzunlik.</summary>
        private static byte[] TrimDer(byte[] d)
        {
            var l = SplitDer(d);
            return l.Count > 0 ? l[0] : d;
        }

        private static List<byte[]> SplitDer(byte[] d)
        {
            var r = new List<byte[]>();
            int i = 0;
            while (i + 4 < d.Length && d[i] == 0x30 && d[i + 1] == 0x82 && r.Count < 4)
            {
                int l = ((d[i + 2] << 8) | d[i + 3]) + 4;
                if (i + l > d.Length) break;
                var c = new byte[l];
                Buffer.BlockCopy(d, i, c, 0, l);
                r.Add(c);
                i += l;
            }
            return r;
        }

        // ---------------------------------------------------------------- ota kalit va kalitlar

        /// <summary>Ota kalit: Windows SRK 0x81000001 (restricted decrypt RSA bo'lsa), aks holda standart SRK shablonidan CreatePrimary(OWNER).</summary>
        private uint Parent()
        {
            if (_parentName != null) return _parent;
            var resp = Run(Tpm2.ReadPublic(Tpm2.SrkHandle));
            if (Tpm2.ResponseCode(resp) == 0)
            {
                var (pub, name) = Tpm2.ParseReadPublic(resp);
                var p = Tpm2.ParsePublic(pub);
                const uint need = Tpm2.AttrRestricted | Tpm2.AttrDecrypt | Tpm2.AttrFixedTpm;
                if ((p.Attributes & need) == need && (p.Attributes & Tpm2.AttrSign) == 0)
                {
                    _parent = Tpm2.SrkHandle; _parentName = name; _parentTransient = false;
                    return _parent;
                }
            }
            var (h, _, n) = Tpm2.ParseCreatePrimary(Run(Tpm2.CreatePrimary(Tpm2.RhOwner, Tpm2.SrkTemplate())));
            _parent = h; _parentName = n; _parentTransient = true;
            return _parent;
        }

        private RawTpmKey CreateKey(bool restricted)
        {
            uint parent = Parent();
            var (priv, pub) = Tpm2.ParseCreate(Run(Tpm2.Create(parent, Tpm2.SigningTemplate(restricted))));
            var key = new RawTpmKey(pub, priv, _parentName!);
            var info = Tpm2.ParsePublic(pub);
            if (info.NameAlg != TpmStructs.AlgSha256 || info.Scheme != Tpm2.AlgRsassa || info.SchemeHash != TpmStructs.AlgSha256 || info.Modulus.Length != 256)
                throw new TpmException("yaratilgan kalit shablonga mos emas");
            return key;
        }

        public RawTpmKey CreateAk() => CreateKey(true);
        public RawTpmKey CreateDsk() => CreateKey(false);

        public RawRegistration Register() => new RawRegistration { Ek = ReadEk(), Ak = CreateAk(), Dsk = CreateDsk() };

        /// <summary>Kalitni yuklaydi (transient handle); nom TPM qaytargani bilan solishtiriladi.</summary>
        private uint Load(RawTpmKey key)
        {
            uint parent = Parent();
            if (!Codec.FixedTimeEquals(key.ParentName, _parentName!)) throw new TpmKeyLostException("ota kalit (SRK) o'zgargan");
            var resp = Run(Tpm2.Load(parent, key.Private, key.Public));
            uint rc = Tpm2.ResponseCode(resp);
            if (rc != 0)
            {
                // integrity/key xatolari: blob boshqa TPM yoki SRK uchun
                string n = Tpm2.RcName(rc);
                if (n == "TPM_RC_INTEGRITY" || n == "TPM_RC_KEY" || n == "TPM_RC_SIZE" || n == "TPM_RC_VALUE") throw new TpmKeyLostException("kalit yuklanmadi: " + n);
                throw new TpmException(rc);
            }
            var (h, name) = Tpm2.ParseLoad(resp);
            if (!Codec.FixedTimeEquals(name, key.Name)) { Flush(h); throw new TpmException("yuklangan kalit nomi mos emas"); }
            return h;
        }

        private void Flush(uint handle)
        {
            try { Run(Tpm2.FlushContext(handle)); }
            catch (Exception e) when (!(e is OutOfMemoryException)) { /* best effort */ }
        }

        // ---------------------------------------------------------------- operatsiyalar

        public byte[] ActivateCredential(RawTpmKey ak, byte[] credentialBlob, byte[] encryptedSecret)
        {
            var cred = Unwrap2B(credentialBlob, nameof(credentialBlob));
            var sec = Unwrap2B(encryptedSecret, nameof(encryptedSecret));
            var (_, _, persistent, ekH) = EkHandle();
            uint akH = 0, sess = 0;
            try
            {
                akH = Load(ak);
                sess = Tpm2.ParseStartAuthSession(Run(Tpm2.StartPolicySession(Codec.Random(16))));
                Tpm2.Response(Run(Tpm2.PolicySecretEndorsement(sess)));
                var resp = Run(Tpm2.ActivateCredential(akH, ekH, sess, cred, sec));
                if (Tpm2.ResponseCode(resp) == 0) sess = 0; // continueSession = 0: muvaffaqiyatda TPM sessiyani yopdi
                return Tpm2.ParseActivateCredential(resp);
            }
            finally
            {
                if (sess != 0) Flush(sess);
                if (akH != 0) Flush(akH);
                if (!persistent) Flush(ekH);
            }
        }

        /// <summary>TPM2B sim formati (u16 uzunlik || ma'lumot) -> ma'lumot.</summary>
        private static byte[] Unwrap2B(byte[] b, string what)
        {
            if (b == null || b.Length < 2 || ((b[0] << 8) | b[1]) != b.Length - 2) throw new ArgumentException(what + ": TPM2B sim formati kutilgan", what);
            var r = new byte[b.Length - 2];
            Buffer.BlockCopy(b, 2, r, 0, r.Length);
            return r;
        }

        public SignedAttest Certify(RawTpmKey dsk, RawTpmKey ak, byte[] qualifyingData)
        {
            uint d = 0, a = 0;
            try
            {
                d = Load(dsk);
                a = Load(ak);
                var resp = Run(TpmCmd.Certify(d, a, qualifyingData, TpmCmd.AlgNullScheme));
                var (attest, sig, hash) = TpmCmd.ParseSignedEx(resp, resp.Length);
                var parsed = TpmsAttest.Parse(attest);
                if (!Codec.FixedTimeEquals(parsed.CertifiedName, dsk.Name)) throw new TpmException("certify: nom mos emas");
                if (!Rs256.VerifyTpm(ak.Spki, attest, sig, hash)) throw new TpmException("certify: imzo tekshiruvdan o'tmadi");
                return new SignedAttest { Attest = attest, Signature = sig, SigHash = hash };
            }
            finally
            {
                if (a != 0) Flush(a);
                if (d != 0) Flush(d);
            }
        }

        public SignedAttest Quote(RawTpmKey ak, byte[] qualifyingData, int[] pcrs)
        {
            var sorted = (int[])pcrs.Clone();
            Array.Sort(sorted);
            uint a = Load(ak);
            try
            {
                for (int attempt = 0; ; attempt++)
                {
                    var resp = Run(TpmCmd.Quote(a, qualifyingData, sorted, TpmCmd.AlgNullScheme));
                    var (attest, sig, hash) = TpmCmd.ParseSignedEx(resp, resp.Length);
                    var result = new SignedAttest { Attest = attest, Signature = sig, SigHash = hash };
                    var values = new Dictionary<int, byte[]>();
                    var left = new List<int>(sorted);
                    while (left.Count > 0)
                    {
                        var r = Run(TpmCmd.PcrRead(left));
                        var got = TpmCmd.ParsePcrRead(r, r.Length);
                        if (got.Count == 0) throw new TpmException("pcr_read bo'sh");
                        foreach (var kv in got) { values[kv.Key] = kv.Value; left.Remove(kv.Key); }
                    }
                    foreach (var i in sorted) result.PcrValues.Add(values[i]);
                    var parsed = TpmsAttest.Parse(attest);
                    if (Codec.FixedTimeEquals(parsed.PcrDigest, TpmCmd.PcrDigest(result.PcrValues, hash)))
                    {
                        if (!Rs256.VerifyTpm(ak.Spki, attest, sig, hash)) throw new TpmException("quote: imzo tekshiruvdan o'tmadi");
                        return result;
                    }
                    if (attempt >= 2) throw new TpmException("pcr_changed_between_quote_and_read");
                }
            }
            finally { Flush(a); }
        }

        public byte[] SignRs256(RawTpmKey dsk, byte[] message)
        {
            uint d = Load(dsk);
            try
            {
                var (alg, hash, sig) = Tpm2.ParseSign(Run(Tpm2.Sign(d, Codec.Sha256(message))));
                if (alg != Tpm2.AlgRsassa || hash != TpmStructs.AlgSha256) throw new TpmException("RSASSA/SHA-256 imzo kutilgan");
                return sig;
            }
            finally { Flush(d); }
        }

        public void Dispose()
        {
            if (_parentTransient && _parentName != null) Flush(_parent);
            _parentName = null;
            _owned?.Dispose();
        }
    }
}
