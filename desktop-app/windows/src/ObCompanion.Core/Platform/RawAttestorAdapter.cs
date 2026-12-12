using System;
using System.Collections.Generic;
using ObCompanion.Core.Tpm;

namespace ObCompanion.Core.Platform
{
    /// <summary>AK/DSK bloblarini saqlash (Windows: TpmKeyStore, %ProgramData%\ObOvoz\keys, DPAPI SYSTEM).</summary>
    public interface IRawKeyStore
    {
        RawTpmKey? Load(string name);
        void Save(string name, RawTpmKey key);
        void Delete(string name);
    }

    /// <summary>
    /// Xom TBS TPM qatlami (<see cref="IRawTpmAttestor"/>: AK SHA-256, ActivateCredential EK+PolicySecret, DSK, Certify, Quote) ni
    /// dvigatelning <see cref="IAttestor"/> interfeysiga moslaydi. Kalitlar nom bo'yicha blob sifatida saqlanadi; ota kalit (SRK)
    /// o'zgarsa <see cref="TpmKeyLostException"/> (dvigatel qayta ro'yxatdan o'tadi). PCP (SHA-1 AIK) ishlatilmaydi.
    /// </summary>
    public sealed class RawAttestorAdapter : IAttestor, ITcgLogSource, IDisposable
    {
        private readonly Func<IRawTpmAttestor> _open;
        private readonly Func<TpmInfo> _probe;
        private readonly IRawKeyStore _keys;
        private readonly object _lock = new object();
        private readonly Dictionary<string, RawTpmKey> _cache = new Dictionary<string, RawTpmKey>(StringComparer.Ordinal);
        private IRawTpmAttestor? _tpm;
        private EkInfo? _ek;

        private readonly Func<byte[]?>? _tcgLog;

        /// <param name="tcgLog">W4: TCG measured-boot jurnali manbai (Windows: PcpAttestor.GetTcgLog, TBS Tbsi_Get_TCG_Log). 2026-12-12 tuzatish:
        /// avval adapter <see cref="ITcgLogSource"/> emas edi, shuning uchun dvigatel register/finish'da jurnalni HECH QACHON yubormasdi
        /// (demo: 1.0.30 Intel/AMD qayta ro'yxatlari tcg_missing). null = jurnal yo'q (maydon yuborilmaydi, server siyosati hal qiladi).</param>
        public RawAttestorAdapter(Func<IRawTpmAttestor> open, Func<TpmInfo> probe, IRawKeyStore keys, Func<byte[]?>? tcgLog = null)
        {
            _open = open;
            _probe = probe;
            _keys = keys;
            _tcgLog = tcgLog;
        }

        /// <summary>W4: xom TCG jurnali (WBCL); manba yo'q yoki o'qilmasa null.</summary>
        public byte[]? GetTcgLog()
        {
            if (_tcgLog == null) return null;
            try { return _tcgLog(); }
            catch (Exception e) when (!(e is OutOfMemoryException)) { return null; }
        }

        private T Use<T>(Func<IRawTpmAttestor, T> f)
        {
            lock (_lock)
            {
                _tpm ??= _open();
                try { return f(_tpm); }
                catch (Exception e) when (!(e is TpmKeyLostException) && !(e is OutOfMemoryException))
                {
                    // TBS konteksti yopilgan bo'lishi mumkin: keyingi chaqiruvda qayta ochiladi
                    try { _tpm.Dispose(); } catch (ObjectDisposedException) { }
                    _tpm = null;
                    throw;
                }
            }
        }

        public TpmInfo Probe()
        {
            try { return _probe(); }
            catch (Exception e) when (!(e is OutOfMemoryException)) { return new TpmInfo { Present = false, Error = "probe_failed", ErrorDetail = e.GetType().Name }; }
        }

        private EkInfo Ek() { lock (_lock) return _ek ??= Use(t => t.ReadEk()); }

        public byte[] GetEkPublic() => Ek().Public;

        public IList<byte[]> GetEkCertificates(out string source)
        {
            var ek = Ek();
            source = ek.Certificates.Count == 0 ? "none" : ek.CertSource;
            return ek.Certificates;
        }

        private RawTpmKey Key(string name)
        {
            lock (_lock)
            {
                if (_cache.TryGetValue(name, out var k)) return k;
                k = _keys.Load(name) ?? throw new TpmKeyLostException("kalit yo'q: " + name);
                _cache[name] = k;
                return k;
            }
        }

        private TpmKey Ensure(string name, bool recreate, Func<IRawTpmAttestor, RawTpmKey> create)
        {
            lock (_lock)
            {
                if (!recreate)
                {
                    try { return Key(name).ToTpmKey(); }
                    catch (TpmKeyLostException) { }
                }
                var k = Use(create);
                _keys.Save(name, k);
                _cache[name] = k;
                return k.ToTpmKey();
            }
        }

        public TpmKey EnsureAk(string keyName, bool recreate) => Ensure(keyName, recreate, t => t.CreateAk());
        public TpmKey EnsureDsk(string keyName, bool recreate) => Ensure(keyName, recreate, t => t.CreateDsk());

        /// <summary>blob = TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET (Registration.ActivationBlob).</summary>
        public byte[] ActivateCredential(string akName, byte[] blob)
        {
            if (blob.Length < 4) throw new FormatException("activation blob");
            int l1 = 2 + ((blob[0] << 8) | blob[1]);
            if (l1 > blob.Length - 2) throw new FormatException("activation blob");
            var cred = new byte[l1];
            var sec = new byte[blob.Length - l1];
            Buffer.BlockCopy(blob, 0, cred, 0, l1);
            Buffer.BlockCopy(blob, l1, sec, 0, sec.Length);
            var ak = Key(akName);
            return Use(t => t.ActivateCredential(ak, cred, sec));
        }

        public SignedAttest Certify(string dskName, string akName, byte[] qualifyingData)
        {
            var dsk = Key(dskName);
            var ak = Key(akName);
            return Use(t => t.Certify(dsk, ak, qualifyingData));
        }

        public SignedAttest Quote(string akName, byte[] qualifyingData, int[] pcrs)
        {
            var ak = Key(akName);
            return Use(t => t.Quote(ak, qualifyingData, pcrs));
        }

        public byte[] SignRs256(string dskName, byte[] message)
        {
            var dsk = Key(dskName);
            return Use(t => t.SignRs256(dsk, message));
        }

        public void DeleteKey(string keyName)
        {
            lock (_lock)
            {
                _cache.Remove(keyName);
                _keys.Delete(keyName);
            }
        }

        public void Dispose()
        {
            lock (_lock) { _tpm?.Dispose(); _tpm = null; }
        }
    }
}
