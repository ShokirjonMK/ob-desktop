using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Tpm;
using ObCompanion.Core.Util;

namespace ObCompanion.Windows
{
    /// <summary>
    /// TPM 2.0 (spec/CRYPTO.md §4-6): NCrypt "Microsoft Platform Crypto Provider" (PCP) kalitlari + PCP bergan TBS konteksti
    /// orqali xom TPM2_Quote / TPM2_Certify / TPM2_PCR_Read. Administrator huquqi talab qilinmasligi kutiladi [T].
    /// Manbalar: Microsoft PCP (PCPTool) xususiyat nomlari; go-attestation attest/pcp_windows.go, key_windows.go (Apache-2.0):
    /// PCP_EKPUB, PCP_RSA_EKNVCERT/PCP_ECC_EKNVCERT/PCP_EKNVCERT, PCP_KEY_USAGE_POLICY=0x8 (AIK), PCP_TPM12_IDBINDING,
    /// PCP_TPM12_IDACTIVATION (blob = credential || secret), PCP_PLATFORMHANDLE (TBS konteksti va kalit TPM handle'i).
    /// HAQIQIY TPM'da SINALMAGAN: README "Windows sinov ro'yxati".
    /// </summary>
    public sealed class PcpAttestor : IAttestor, ITcgLogSource
    {
        public TpmInfo Probe()
        {
            var info = new TpmInfo();
            try
            {
                var di = new Native.TpmDeviceInfo { structVersion = 1 };
                uint rc = Native.Tbsi_GetDeviceInfo((uint)Marshal.SizeOf(typeof(Native.TpmDeviceInfo)), ref di);
                if (rc != Native.TbsSuccess)
                {
                    info.Error = "tpm_not_found";
                    info.ErrorDetail = "tbs=0x" + rc.ToString("X8", CultureInfo.InvariantCulture);
                    return info;
                }
                info.Present = true;
                info.SpecVersion = di.tpmVersion == 2 ? "2.0" : di.tpmVersion == 1 ? "1.2" : null;
                if (info.SpecVersion != "2.0") { info.Error = "tpm_version_unsupported"; return info; }
                ReadProperties(info);
                using (var prov = Provider.Open())
                {
                    var ek = prov.GetBytes(Native.PcpEkPub);
                    if (ek == null || ek.Length == 0) info.Error = "ek_unavailable";
                }
            }
            catch (DllNotFoundException) { info.Error = "tbs_unavailable"; }
            catch (EntryPointNotFoundException) { info.Error = "tbs_unavailable"; }
            catch (PcpException e) { info.Error = "pcp_unavailable"; info.ErrorDetail = e.Message; }
            catch (Exception e) when (!(e is OutOfMemoryException))
            {
                info.Error = "tpm_error";
                info.ErrorDetail = e.GetType().Name;
            }
            return info;
        }

        /// <summary>TPM2_GetCapability(TPM_PROPERTIES) o'z TBS kontekstimizda (faqat o'qish).</summary>
        private static void ReadProperties(TpmInfo info)
        {
            var p = new Native.TbsContextParams2 { version = 2, flags = 0x4 };
            if (Native.Tbsi_Context_Create(ref p, out IntPtr ctx) != Native.TbsSuccess) return;
            try
            {
                var props = new Dictionary<uint, uint>();
                foreach (uint start in new[] { 0x100u, 0x105u })
                {
                    var cmd = TpmCommands.GetCapability(TpmCommands.CapTpmProperties, start, 8);
                    var resp = new byte[4096];
                    uint len = (uint)resp.Length;
                    if (Native.Tbsip_Submit_Command(ctx, 0, 200, cmd, (uint)cmd.Length, resp, ref len) != Native.TbsSuccess) continue;
                    foreach (var kv in TpmCommands.ParseTpmProperties(resp, (int)len)) props[kv.Key] = kv.Value;
                }
                if (props.TryGetValue(TpmCommands.PtManufacturer, out uint m)) info.Manufacturer = TpmCommands.ManufacturerText(m);
                if (props.TryGetValue(0x102, out uint rev)) info.SpecRevision = (int)rev; // TPM_PT_REVISION
                var vs = new System.Text.StringBuilder();
                for (uint i = 0; i < 4; i++) if (props.TryGetValue(TpmCommands.PtVendorString1 + i, out uint v)) vs.Append(TpmCommands.ManufacturerText(v));
                if (vs.Length > 0) info.VendorString = vs.ToString();
                if (props.TryGetValue(TpmCommands.PtFirmwareVersion1, out uint f1) && props.TryGetValue(TpmCommands.PtFirmwareVersion2, out uint f2))
                    info.FirmwareVersion = TpmCommands.FirmwareText(f1, f2);
                info.Kind = TpmCommands.KindOf(info.Manufacturer, WindowsInventory.HypervisorPresentQuick());
            }
            catch (FormatException) { }
            catch (InvalidOperationException) { }
            finally { Native.Tbsip_Context_Close(ctx); }
        }

        public byte[] GetEkPublic()
        {
            using (var prov = Provider.Open())
            {
                var blob = prov.GetBytes(Native.PcpEkPub) ?? throw new PcpException("ek_unavailable", 0);
                var spki = TpmStructs.BcryptRsaPublicToSpki(blob);
                return TpmStructs.EkTemplateL1(TpmStructs.LeftPad(TpmStructs.RsaModulus(spki), 256));
            }
        }

        public IList<byte[]> GetEkCertificates(out string source)
        {
            var r = new List<byte[]>();
            using (var prov = Provider.Open())
            {
                foreach (var prop in new[] { Native.PcpRsaEkNvCert, Native.PcpEkNvCert })
                {
                    r.AddRange(prov.GetCertStore(prop));
                    if (r.Count > 0)
                    {
                        source = "nv";
                        // leaf + NV oraliqlari, leaf'dan yuqoriga tartibda (xom TBS yo'li bilan bir xil qoida)
                        var blob = new List<byte>();
                        foreach (var c in ReadNvChain()) blob.AddRange(c);
                        return ObCompanion.Core.Tpm.RawTpmAttestor.EkChain(r[0], new List<byte[]?> { blob.ToArray() });
                    }
                }
                r.AddRange(prov.GetCertStore(Native.PcpEkCert)); // OS saqlagan (registr / ishlab chiqaruvchi xizmatidan olingan)
            }
            source = r.Count > 0 ? "os_store" : "none";
            return r;
        }

        /// <summary>
        /// Intel PTT: EK leaf'ning oraliq CA sertifikatlari (PTT CA, Kernel CA, ROM CA) TPM NV 0x01C00100 (+ davomi 0x01C00101) da
        /// DER ketma-ketligi sifatida turadi (haqiqiy TPM'da topilgan). Indeks o'zi avtorizatsiya (bo'sh parol), faqat o'qish.
        /// Boshqa ishlab chiqaruvchilarda indeks yo'q: bo'sh ro'yxat.
        /// </summary>
        internal static List<byte[]> ReadNvChain()
        {
            var certs = new List<byte[]>();
            var p = new Native.TbsContextParams2 { version = 2, flags = 0x4 };
            if (Native.Tbsi_Context_Create(ref p, out IntPtr ctx) != Native.TbsSuccess) return certs;
            try
            {
                var all = new List<byte>();
                foreach (uint idx in new uint[] { 0x01C00100, 0x01C00101 })
                {
                    var rp = Submit(ctx, new TpmWriter().U16(0x8001).U32(14).U32(0x169).U32(idx).ToArray(), out int rpLen);
                    var r = new TpmReader(rp);
                    r.U16(); r.U32(); if (r.U32() != 0) break;
                    r.U16(); r.U32(); r.U16(); r.U32(); r.B2(); int dataSize = r.U16();
                    if (dataSize <= 0 || dataSize > 4096) break;
                    for (int off = 0; off < dataSize; off += 256)
                    {
                        int chunk = Math.Min(256, dataSize - off);
                        var auth = new TpmWriter().U32(TpmCmd.RsPw).U16(0).U8(0).U16(0).ToArray();
                        var cmd = new TpmWriter().U32(idx).U32(idx).U32((uint)auth.Length).Bytes(auth).U16((ushort)chunk).U16((ushort)off).ToArray();
                        var full = new TpmWriter().U16(0x8002).U32((uint)(10 + cmd.Length)).U32(0x14E).Bytes(cmd).ToArray();
                        var resp = Submit(ctx, full, out int len);
                        var rr = new TpmReader(resp);
                        rr.U16(); rr.U32(); if (rr.U32() != 0) { off = dataSize; break; }
                        rr.U32();
                        all.AddRange(rr.B2());
                    }
                }
                var d = all.ToArray();
                int i = 0;
                while (i + 4 < d.Length && d[i] == 0x30 && d[i + 1] == 0x82 && certs.Count < 4)
                {
                    int l = ((d[i + 2] << 8) | d[i + 3]) + 4;
                    if (i + l > d.Length) break;
                    var c = new byte[l];
                    Buffer.BlockCopy(d, i, c, 0, l);
                    certs.Add(c);
                    i += l;
                }
            }
            catch (Exception e) when (!(e is OutOfMemoryException)) { certs.Clear(); }
            finally { Native.Tbsip_Context_Close(ctx); }
            return certs;
        }

        public TpmKey EnsureAk(string keyName, bool recreate) => EnsureKey(keyName, recreate, identity: true);

        public TpmKey EnsureDsk(string keyName, bool recreate) => EnsureKey(keyName, recreate, identity: false);

        private static TpmKey EnsureKey(string keyName, bool recreate, bool identity)
        {
            using (var prov = Provider.Open())
            {
                IntPtr key = IntPtr.Zero;
                try
                {
                    int rc = recreate ? Native.NteBadKeyset : Native.NCryptOpenKey(prov.Handle, out key, keyName, 0, Native.NcryptSilentFlag);
                    if (rc != 0)
                    {
                        if (key != IntPtr.Zero) { Native.NCryptFreeObject(key); key = IntPtr.Zero; }
                        Check(Native.NCryptCreatePersistedKey(prov.Handle, out key, Native.BcryptRsaAlgorithm, keyName, 0, Native.NcryptOverwriteKeyFlag), "create_key");
                        Check(Native.NCryptSetProperty(key, Native.NcryptLengthProperty, BitConverter.GetBytes(2048u), 4, 0), "key_length");
                        // AK: PCP identity (restricted sign); DSK: faqat imzo (decrypt yo'q: CRYPTO §5.1 taqiq)
                        Check(Native.NCryptSetProperty(key, Native.PcpKeyUsagePolicy, BitConverter.GetBytes(identity ? Native.PcpIdentityKey : Native.PcpSignatureKey), 4, 0), "key_policy");
                        if (!identity) Check(Native.NCryptSetProperty(key, Native.NcryptKeyUsageProperty, BitConverter.GetBytes(Native.NcryptAllowSigningFlag), 4, 0), "key_usage");
                        Check(Native.NCryptFinalizeKey(key, 0), "key_finalize");
                    }
                    byte[] pub;
                    if (identity)
                    {
                        var binding = Provider.GetBytes(key, Native.PcpIdBinding) ?? throw new PcpException("ak_binding_missing", 0);
                        pub = TpmStructs.PublicAreaBody(TpmStructs.ParseIdBinding(binding).pub);
                    }
                    else
                    {
                        Check(Native.NCryptExportKey(key, IntPtr.Zero, "OpaqueKeyBlob", IntPtr.Zero, null, 0, out int sz, 0), "export_size");
                        var blob = new byte[sz];
                        Check(Native.NCryptExportKey(key, IntPtr.Zero, "OpaqueKeyBlob", IntPtr.Zero, blob, blob.Length, out sz, 0), "export");
                        pub = TpmStructs.PcpBlobPublic(blob);
                    }
                    return new TpmKey { Public = pub, Name = TpmStructs.NameOfBody(pub), Spki = TpmStructs.SpkiOfBody(pub) };
                }
                finally { if (key != IntPtr.Zero) Native.NCryptFreeObject(key); }
            }
        }

        public byte[] ActivateCredential(string akName, byte[] blob)
        {
            if (blob == null || blob.Length == 0) throw new ArgumentException("bo'sh activation blob", nameof(blob));
            using (var prov = Provider.Open())
            using (var key = prov.OpenKey(akName))
            {
                Check(Native.NCryptSetProperty(key.Handle, Native.PcpIdActivation, blob, blob.Length, 0), "activate_set");
                return Provider.GetBytes(key.Handle, Native.PcpIdActivation) ?? throw new PcpException("activate_get", 0);
            }
        }

        public SignedAttest Certify(string dskName, string akName, byte[] qualifyingData)
        {
            using (var prov = Provider.Open())
            using (var dsk = prov.OpenKey(dskName))
            using (var ak = prov.OpenKey(akName))
            {
                IntPtr tbs = prov.TbsContext();
                uint hDsk = Provider.TpmHandle(dsk.Handle), hAk = Provider.TpmHandle(ak.Handle);
                // inScheme = NULL: AIK shablonidagi sxema (PCP: RSASSA/SHA-1) ishlatiladi; SHA-256 so'ralsa TPM_RC_SCHEME (0x92)
                var resp = Submit(tbs, TpmCmd.Certify(hDsk, hAk, qualifyingData, TpmCmd.AlgNullScheme), out int len);
                var (attest, sig, hash) = TpmCmd.ParseSignedEx(resp, len);
                return new SignedAttest { Attest = attest, Signature = sig, SigHash = hash };
            }
        }

        public SignedAttest Quote(string akName, byte[] qualifyingData, int[] pcrs)
        {
            var sorted = (int[])pcrs.Clone();
            Array.Sort(sorted);
            using (var prov = Provider.Open())
            using (var ak = prov.OpenKey(akName))
            {
                IntPtr tbs = prov.TbsContext();
                var resp = Submit(tbs, TpmCmd.Quote(Provider.TpmHandle(ak.Handle), qualifyingData, sorted, TpmCmd.AlgNullScheme), out int len);
                var (attest, sig, hash) = TpmCmd.ParseSignedEx(resp, len);
                var result = new SignedAttest { Attest = attest, Signature = sig, SigHash = hash };
                // PCR qiymatlari (bir chaqiruvda <= 8): quote digesti bilan mosligini tekshiramiz
                var values = new Dictionary<int, byte[]>();
                var left = new List<int>(sorted);
                while (left.Count > 0)
                {
                    var r = Submit(tbs, TpmCmd.PcrRead(left), out int l2);
                    var got = TpmCmd.ParsePcrRead(r, l2);
                    if (got.Count == 0) throw new PcpException("pcr_read_empty", 0);
                    foreach (var kv in got) { values[kv.Key] = kv.Value; left.Remove(kv.Key); }
                }
                foreach (var i in sorted) result.PcrValues.Add(values[i]);
                var parsed = TpmsAttest.Parse(attest);
                if (!Codec.FixedTimeEquals(parsed.PcrDigest, TpmCmd.PcrDigest(result.PcrValues, hash)))
                    throw new PcpException("pcr_changed_between_quote_and_read", 0); // chaqiruvchi qayta urinadi
                return result;
            }
        }

        public byte[] SignRs256(string dskName, byte[] message)
        {
            var hash = Codec.Sha256(message);
            using (var prov = Provider.Open())
            using (var key = prov.OpenKey(dskName))
            {
                var pad = new Native.BcryptPkcs1PaddingInfo { pszAlgId = "SHA256" };
                Check(Native.NCryptSignHash(key.Handle, ref pad, hash, hash.Length, null, 0, out int size, Native.BcryptPadPkcs1), "sign_size");
                var sig = new byte[size];
                Check(Native.NCryptSignHash(key.Handle, ref pad, hash, hash.Length, sig, sig.Length, out size, Native.BcryptPadPkcs1), "sign");
                if (size != sig.Length) Array.Resize(ref sig, size);
                return sig;
            }
        }

        /// <summary>W4: TBS orqali xom TCG jurnali (WBCL); o'qilmasa null.</summary>
        public byte[]? GetTcgLog()
        {
            try
            {
                var p = new Native.TbsContextParams2 { version = 2, flags = 0x4 };
                if (Native.Tbsi_Context_Create(ref p, out IntPtr ctx) != Native.TbsSuccess) return null;
                try
                {
                    uint len = 0;
                    Native.Tbsi_Get_TCG_Log(ctx, null, ref len); // BUFFER_TOO_SMALL: kerakli uzunlik
                    if (len == 0 || len > 4 * 1024 * 1024) return null;
                    var buf = new byte[len];
                    if (Native.Tbsi_Get_TCG_Log(ctx, buf, ref len) != Native.TbsSuccess || len == 0 || len > buf.Length) return null;
                    if (len != buf.Length) Array.Resize(ref buf, (int)len);
                    return buf;
                }
                finally { Native.Tbsip_Context_Close(ctx); }
            }
            catch (Exception e) when (e is DllNotFoundException || e is EntryPointNotFoundException || e is System.ComponentModel.Win32Exception) { return null; }
        }

        /// <summary>Measured boot (TCG) jurnali uzunligi (faqat diagnostika).</summary>
        public static int TcgLogLength()
        {
            try
            {
                var p = new Native.TbsContextParams2 { version = 2, flags = 0x4 };
                if (Native.Tbsi_Context_Create(ref p, out IntPtr ctx) != Native.TbsSuccess) return -1;
                try
                {
                    uint len = 0;
                    Native.Tbsi_Get_TCG_Log(ctx, null, ref len);
                    return (int)len;
                }
                finally { Native.Tbsip_Context_Close(ctx); }
            }
            catch (DllNotFoundException) { return -1; }
        }

        public void DeleteKey(string keyName)
        {
            try
            {
                using (var prov = Provider.Open())
                {
                    if (Native.NCryptOpenKey(prov.Handle, out IntPtr key, keyName, 0, Native.NcryptSilentFlag) == 0)
                        if (Native.NCryptDeleteKey(key, 0) != 0) Native.NCryptFreeObject(key);
                }
            }
            catch (PcpException) { }
        }

        private static byte[] Submit(IntPtr tbs, byte[] cmd, out int len)
        {
            var resp = new byte[8192];
            uint l = (uint)resp.Length;
            uint rc = Native.Tbsip_Submit_Command(tbs, 0, 200, cmd, (uint)cmd.Length, resp, ref l);
            if (rc != Native.TbsSuccess) throw new PcpException("tbs_submit 0x" + rc.ToString("X8", CultureInfo.InvariantCulture), (int)rc);
            len = (int)l;
            return resp;
        }

        private static void Check(int rc, string what)
        {
            if (rc != 0) throw new PcpException(what, rc);
        }

        private sealed class KeyHandle : IDisposable
        {
            public IntPtr Handle { get; private set; }
            public KeyHandle(IntPtr h) { Handle = h; }
            public void Dispose() { if (Handle != IntPtr.Zero) { Native.NCryptFreeObject(Handle); Handle = IntPtr.Zero; } }
        }

        private sealed class Provider : IDisposable
        {
            public IntPtr Handle { get; private set; }
            private Provider(IntPtr h) { Handle = h; }

            public static Provider Open()
            {
                int rc = Native.NCryptOpenStorageProvider(out IntPtr h, Native.MsPlatformCryptoProvider, 0);
                if (rc != 0) throw new PcpException("open_provider", rc);
                return new Provider(h);
            }

            public KeyHandle OpenKey(string name)
            {
                int rc = Native.NCryptOpenKey(Handle, out IntPtr k, name, 0, Native.NcryptSilentFlag);
                if (rc != 0) throw new PcpException("open_key", rc);
                return new KeyHandle(k);
            }

            /// <summary>PCP_PLATFORMHANDLE (provayderda): PCP ichki TBS konteksti (go-attestation TPMCommandInterface).</summary>
            public IntPtr TbsContext()
            {
                var b = GetBytes(Handle, Native.PcpPlatformHandle) ?? throw new PcpException("platform_handle", 0);
                return IntPtr.Size == 8 && b.Length >= 8 ? new IntPtr(BitConverter.ToInt64(b, 0)) : new IntPtr(BitConverter.ToInt32(b, 0));
            }

            /// <summary>PCP_PLATFORMHANDLE (kalitda): yuklangan kalitning TPM handle'i (TPM_HANDLE, u32).</summary>
            public static uint TpmHandle(IntPtr key)
            {
                var b = GetBytes(key, Native.PcpPlatformHandle) ?? throw new PcpException("key_handle", 0);
                return BitConverter.ToUInt32(b, 0);
            }

            public byte[]? GetBytes(string prop) => GetBytes(Handle, prop);

            public static byte[]? GetBytes(IntPtr obj, string prop)
            {
                int rc = Native.NCryptGetProperty(obj, prop, null, 0, out int size, 0);
                if (rc == Native.NteNotFound || rc == Native.NteBadKeyset) return null;
                if (rc != 0) throw new PcpException("get_" + prop, rc);
                if (size <= 0) return Array.Empty<byte>();
                var b = new byte[size];
                rc = Native.NCryptGetProperty(obj, prop, b, b.Length, out size, 0);
                if (rc != 0) throw new PcpException("get_" + prop, rc);
                if (size != b.Length) Array.Resize(ref b, size);
                return b;
            }

            /// <summary>PCP sertifikat do'koni xususiyati (HCERTSTORE) dagi sertifikatlar DER.</summary>
            public List<byte[]> GetCertStore(string prop)
            {
                var r = new List<byte[]>();
                int rc = Native.NCryptGetPropertyPtr(Handle, prop, out IntPtr store, IntPtr.Size, out _, 0);
                if (rc != 0 || store == IntPtr.Zero) return r;
                try
                {
                    IntPtr ctx = IntPtr.Zero;
                    while ((ctx = Native.CertEnumCertificatesInStore(store, ctx)) != IntPtr.Zero)
                    {
                        var cc = (Native.CertContext)Marshal.PtrToStructure(ctx, typeof(Native.CertContext))!;
                        var der = new byte[cc.cbCertEncoded];
                        Marshal.Copy(cc.pbCertEncoded, der, 0, der.Length);
                        r.Add(der);
                    }
                }
                finally { Native.CertCloseStore(store, 0); }
                return r;
            }

            public void Dispose() { if (Handle != IntPtr.Zero) { Native.NCryptFreeObject(Handle); Handle = IntPtr.Zero; } }
        }
    }

    /// <summary>PCP/TBS xatosi: qisqa kod (diagnostika) + HRESULT.</summary>
    public sealed class PcpException : Exception
    {
        public string Code { get; } = "pcp";
        public int HResultCode { get; }
        public PcpException(string code, int hr) : base(code + " 0x" + hr.ToString("X8", CultureInfo.InvariantCulture)) { Code = code; HResultCode = hr; }
        public PcpException() : base("pcp") { }
        public PcpException(string message) : base(message) { Code = message; }
        public PcpException(string message, Exception inner) : base(message, inner) { Code = message; }
    }
}
