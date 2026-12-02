using System;
using System.Collections.Generic;
using System.Numerics;
using System.Security.Cryptography;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Tpm;
using ObCompanion.Core.Util;

namespace ObCompanion.Testing
{
    /// <summary>
    /// SOXTA TPM (faqat testlar va E2E): dasturiy RSA kalitlar bilan TPM 2.0 tuzilmalarini (TPMT_PUBLIC, TPMS_ATTEST,
    /// ActivateCredential) spetsifikatsiyaga aynan mos ishlab chiqaradi. Haqiqiy TPM o'rnini BOSMAYDI.
    /// </summary>
    public sealed class SoftTpm : IAttestor, ITcgLogSource
    {
        private readonly RSA _ek;
        private readonly Dictionary<string, RSA> _keys = new Dictionary<string, RSA>(StringComparer.Ordinal);
        private readonly Dictionary<string, byte[]> _pubs = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        private ulong _clock = 1_000_000;
        public bool Present { get; set; } = true;
        /// <summary>W4 sinov jurnali (WBCL o'rnida); null = yo'q.</summary>
        public byte[]? TcgLog { get; set; } = System.Text.Encoding.ASCII.GetBytes("WBCL-TEST-LOG-0123456789");
        public byte[]? GetTcgLog() => TcgLog;
        public string Manufacturer { get; set; } = "IFX";
        public int SignCount { get; private set; }

        public SoftTpm(RSA? ek = null) { _ek = ek ?? RSA.Create(2048); }

        public static RSA FromJwk(Core.Json.JsonObject j)
        {
            var r = RSA.Create();
            r.ImportParameters(new RSAParameters
            {
                Modulus = Codec.FromB64Url(j.Str("n")), Exponent = Codec.FromB64Url(j.Str("e")), D = Codec.FromB64Url(j.Str("d")),
                P = Codec.FromB64Url(j.Str("p")), Q = Codec.FromB64Url(j.Str("q")), DP = Codec.FromB64Url(j.Str("dp")),
                DQ = Codec.FromB64Url(j.Str("dq")), InverseQ = Codec.FromB64Url(j.Str("qi")),
            });
            return r;
        }

        public TpmInfo Probe() => Present
            ? new TpmInfo { Present = true, SpecVersion = "2.0", Manufacturer = Manufacturer, FirmwareVersion = "16.13", VendorString = "SLB9672", Kind = "discrete", SpecRevision = 164 }
            : new TpmInfo { Present = false, Error = "tpm_not_found" };

        public byte[] GetEkPublic() => TpmStructs.EkTemplateL1(Mod(_ek));

        public IList<byte[]> GetEkCertificates(out string source) { source = "none"; return new List<byte[]>(); }

        private static byte[] Mod(RSA r)
        {
            var m = r.ExportParameters(false).Modulus!;
            return TpmStructs.LeftPad(m, 256);
        }

        /// <summary>RSA TPMT_PUBLIC: AK = restricted sign 0x00050072, DSK = sign 0x00040072, RSASSA-SHA256.</summary>
        public static byte[] RsaSigningPublic(byte[] modulus, bool restricted)
            => new TpmWriter().U16(TpmStructs.AlgRsa).U16(TpmStructs.AlgSha256).U32(restricted ? 0x00050072u : 0x00040072u).B2(Array.Empty<byte>())
                .U16(TpmStructs.AlgNull).U16(0x0014).U16(TpmStructs.AlgSha256).U16(2048).U32(0).B2(modulus).ToArray();

        private TpmKey Ensure(string name, bool recreate, bool restricted)
        {
            if (recreate || !_keys.ContainsKey(name))
            {
                _keys[name] = RSA.Create(2048);
                _pubs[name] = RsaSigningPublic(Mod(_keys[name]), restricted);
            }
            var pub = _pubs[name];
            return new TpmKey { Public = pub, Name = TpmStructs.NameOfBody(pub), Spki = TpmStructs.SpkiOfBody(pub) };
        }

        public TpmKey EnsureAk(string keyName, bool recreate) => Ensure(keyName, recreate, true);
        public TpmKey EnsureDsk(string keyName, bool recreate) => Ensure(keyName, recreate, false);

        public byte[] ActivateCredential(string akName, byte[] blob)
        {
            var r = new TpmReader(blob);
            var idObject = r.B2();
            var encSecret = r.B2();
            var akNameBytes = TpmStructs.NameOfBody(_pubs[akName]);
            return Activate(_ek, akNameBytes, idObject, encSecret);
        }

        /// <summary>TPM2_ActivateCredential (TPM 2.0 Part 1 §24) dasturiy ekvivalenti.</summary>
        public static byte[] Activate(RSA ek, byte[] akName, byte[] idObject, byte[] encSeed)
        {
            var seed = OaepDecrypt(ek, encSeed, Codec.Utf8("IDENTITY\0"));
            var ir = new TpmReader(idObject);
            var outer = ir.B2();
            var encIdentity = ir.Bytes(idObject.Length - 2 - outer.Length);
            var hmacKey = KdfA(seed, "INTEGRITY", Array.Empty<byte>(), Array.Empty<byte>(), 256);
            var expect = Codec.HmacSha256(hmacKey, Concat(encIdentity, akName));
            if (!Codec.FixedTimeEquals(expect, outer)) throw new CryptographicException("integrity");
            var plain = AesCfbDecrypt(KdfA(seed, "STORAGE", akName, Array.Empty<byte>(), 128), encIdentity);
            int n = (plain[0] << 8) | plain[1];
            var secret = new byte[n];
            Buffer.BlockCopy(plain, 2, secret, 0, n);
            return secret;
        }

        public static byte[] KdfA(byte[] key, string label, byte[] u, byte[] v, int bits)
        {
            var outp = new List<byte>();
            for (uint i = 1; outp.Count * 8 < bits; i++)
            {
                var w = new TpmWriter().U32(i).Bytes(Codec.Utf8(label)).U8(0).Bytes(u).Bytes(v).U32((uint)bits).ToArray();
                outp.AddRange(Codec.HmacSha256(key, w));
            }
            return outp.GetRange(0, bits / 8).ToArray();
        }

        private static byte[] AesCfbDecrypt(byte[] key, byte[] c)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            aes.Key = key;
            using var enc = aes.CreateEncryptor();
            var prev = new byte[16];
            var outp = new byte[c.Length];
            var ks = new byte[16];
            for (int off = 0; off < c.Length; off += 16)
            {
                enc.TransformBlock(prev, 0, 16, ks, 0);
                int n = Math.Min(16, c.Length - off);
                for (int i = 0; i < n; i++) outp[off + i] = (byte)(c[off + i] ^ ks[i]);
                prev = new byte[16];
                Buffer.BlockCopy(c, off, prev, 0, n);
            }
            return outp;
        }

        /// <summary>RSAES-OAEP (SHA-256, MGF1-SHA-256, label) dekodlash: .NET label'li OAEP bermaydi, shuning uchun qo'lda.</summary>
        private static byte[] OaepDecrypt(RSA key, byte[] c, byte[] label)
        {
            var p = key.ExportParameters(true);
            var n = U(p.Modulus!);
            var m = BigInteger.ModPow(U(c), U(p.D!), n);
            var em = TpmStructs.LeftPad(TrimBig(m.ToByteArray()), 256);
            const int hLen = 32;
            if (em[0] != 0) throw new CryptographicException("oaep");
            var maskedSeed = Sub(em, 1, hLen);
            var maskedDb = Sub(em, 1 + hLen, 256 - hLen - 1);
            var seed = Xor(maskedSeed, Mgf1(maskedDb, hLen));
            var db = Xor(maskedDb, Mgf1(seed, maskedDb.Length));
            var lHash = Codec.Sha256(label);
            for (int i = 0; i < hLen; i++) if (db[i] != lHash[i]) throw new CryptographicException("oaep label");
            int k = hLen;
            while (k < db.Length && db[k] == 0) k++;
            if (k >= db.Length || db[k] != 1) throw new CryptographicException("oaep");
            return Sub(db, k + 1, db.Length - k - 1);
        }

        private static byte[] TrimBig(byte[] le)
        {
            Array.Reverse(le);
            return TpmStructs.BigEndianTrim(le);
        }

        private static BigInteger U(byte[] be)
        {
            var le = new byte[be.Length + 1];
            for (int i = 0; i < be.Length; i++) le[i] = be[be.Length - 1 - i];
            return new BigInteger(le);
        }

        private static byte[] Mgf1(byte[] seed, int len)
        {
            var o = new List<byte>();
            for (uint c = 0; o.Count < len; c++) o.AddRange(Codec.Sha256(Concat(seed, new TpmWriter().U32(c).ToArray())));
            return o.GetRange(0, len).ToArray();
        }

        private static byte[] Xor(byte[] a, byte[] b) { var r = new byte[a.Length]; for (int i = 0; i < a.Length; i++) r[i] = (byte)(a[i] ^ b[i]); return r; }
        private static byte[] Sub(byte[] a, int o, int n) { var r = new byte[n]; Buffer.BlockCopy(a, o, r, 0, n); return r; }
        private static byte[] Concat(byte[] a, byte[] b) { var r = new byte[a.Length + b.Length]; Buffer.BlockCopy(a, 0, r, 0, a.Length); Buffer.BlockCopy(b, 0, r, a.Length, b.Length); return r; }

        public static byte[] PcrValue(int i) => Codec.Sha256(Codec.Utf8("soft-pcr-" + i.ToString(System.Globalization.CultureInfo.InvariantCulture)));

        private byte[] AttestHeader(ushort type, string akName, byte[] extra)
        {
            _clock += 1000;
            return new TpmWriter().U32(TpmsAttest.Magic).U16(type).B2(TpmStructs.NameOfBody(_pubs[akName])).B2(extra)
                .U32((uint)(_clock >> 32)).U32((uint)_clock).U32(5).U32(0).U8(1).U32(0x00010002).U32(0x00030004).ToArray();
        }

        public SignedAttest Certify(string dskName, string akName, byte[] qualifyingData)
        {
            var dskNameBytes = TpmStructs.NameOfBody(_pubs[dskName]);
            var attest = Concat(AttestHeader(TpmsAttest.StAttestCertify, akName, qualifyingData), new TpmWriter().B2(dskNameBytes).B2(dskNameBytes).ToArray());
            return new SignedAttest { Attest = attest, Signature = _keys[akName].SignData(attest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) };
        }

        public SignedAttest Quote(string akName, byte[] qualifyingData, int[] pcrs)
        {
            var sorted = (int[])pcrs.Clone();
            Array.Sort(sorted);
            var vals = new List<byte[]>();
            foreach (var i in sorted) vals.Add(PcrValue(i));
            var attest = Concat(AttestHeader(TpmsAttest.StAttestQuote, akName, qualifyingData),
                new TpmWriter().Bytes(TpmCmd.PcrSelection(sorted)).B2(TpmCmd.PcrDigest(vals)).ToArray());
            var r = new SignedAttest { Attest = attest, Signature = _keys[akName].SignData(attest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) };
            r.PcrValues.AddRange(vals);
            return r;
        }

        public byte[] SignRs256(string dskName, byte[] message)
        {
            SignCount++;
            return _keys[dskName].SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }

        public void DeleteKey(string keyName) { _keys.Remove(keyName); _pubs.Remove(keyName); }
    }

    /// <summary>Soxta inventar (Windows 11 Intel + IFX ga o'xshash).</summary>
    public sealed class FakeInventory : IInventoryProvider
    {
        public string BoardSerial { get; set; } = "230912345600123";

        public RawInventory Collect()
        {
            var i = new RawInventory
            {
                OsName = "Windows 11 Pro", OsVersion = "10.0.26100", OsBuild = "26100.2314", Kernel = "10.0.26100.2314", Arch = "x64", Emulation = "none",
                FirmwareVendor = "American Megatrends International, LLC.", FirmwareVersion = "1805", FirmwareDate = "03/14/2025", Uefi = true, SecureBoot = true,
                SmbiosUuid = "4C4C4544-0042-3510-8053-B4C04F4E3132", SystemManufacturer = "ASUS", SystemProduct = "System Product Name", SystemSerial = "System Serial Number",
                BoardVendor = "ASUSTeK COMPUTER INC.", BoardModel = "PRIME B760M-A WIFI", BoardVersion = "Rev 1.xx", BoardSerial = BoardSerial, ChassisType = "desktop",
                CpuVendor = "GenuineIntel", CpuModel = "13th Gen Intel(R) Core(TM) i5-13400F", CpuFamily = 6, CpuModelId = 191, CpuStepping = 2, CpuCores = 10, CpuThreads = 16, CpuId = "BFEBFBFF000B06F2",
                HypervisorBit = false, VendorClass = "oem", RemoteSession = false, Wsl = false, Container = false,
                RamTotalMb = 32768, MachineGuid = "9b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0",
            };
            i.Disks.Add(new DiskInfo { Index = 0, System = true, Type = "nvme", Bus = "NVMe", Model = "Samsung SSD 980 PRO 1TB", SizeGb = 932, Serial = "S5GXNX0T123456A" });
            i.Gpus.Add(new GpuInfo { VendorId = "10de", DeviceId = "2782", SubsysId = "88e21043", Name = "NVIDIA GeForce RTX 4070 Ti", VramMb = 12282 });
            i.Adapters.Add(new NetAdapter { Kind = "ethernet", Mac = "04:7c:16:aa:bb:01", PermMac = "04:7c:16:aa:bb:01", Up = true });
            i.Lan.Add(new LanAddress { Ip = "192.168.1.23", Prefix = 24 });
            return i;
        }
    }

    /// <summary>Xotiradagi saqlash.</summary>
    public sealed class MemoryStore : ISecureStore
    {
        private readonly Dictionary<string, string> _d = new Dictionary<string, string>(StringComparer.Ordinal);
        public string? Read(string name) => _d.TryGetValue(name, out var v) ? v : null;
        public void Write(string name, string value) => _d[name] = value;
        public void Delete(string name) => _d.Remove(name);
    }
}
