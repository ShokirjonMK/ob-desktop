using System;
using System.IO;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.State
{
    /// <summary>OS himoyachisi: Windows'da DPAPI LocalMachine (boshqa kompyuterda ochilmaydi). Ochilmasa null (istisno emas).</summary>
    public interface IDataProtector
    {
        byte[] Protect(byte[] plain, byte[] entropy);
        byte[]? Unprotect(byte[] blob, byte[] entropy);
    }

    /// <summary>
    /// Mahalliy holat (xizmat, %ProgramData%\ObOvoz\state): har fayl = "OBS2" || Protect(HMAC || payload). HMAC kaliti = alohida
    /// muhrlangan tasodifiy 32 bayt (seal.key) + kompyuter bog'lovchisi (MachineGuid + papka) dan hosil; HMAC fayl nomini ham qamraydi
    /// (fayllarni almashtirish aniqlanadi). Ochilmagan, o'zgartirilgan, boshqa kompyuterdan ko'chirilgan yoki kalitsiz holat
    /// <see cref="Tampered"/> deb belgilanadi, BUTUNLAY tashlanadi va dvigatel serverdan qayta oladi (qayta ro'yxat: o'sha EK = o'sha device_id).
    /// Cheklov: eski (o'zi yozgan) nusxani qaytarish (rollback) aniqlanmaydi; TPM NV hisoblagichi bilan yopiladi (kelajak).
    /// </summary>
    public sealed class SealedStore : ISecureStore
    {
        private static readonly byte[] Magic = { (byte)'O', (byte)'B', (byte)'S', (byte)'2' };
        private const string KeyFile = "seal.key";
        private readonly string _dir;
        private readonly IDataProtector _p;
        private readonly string _binding;
        private readonly ILog _log;
        private readonly object _lock = new object();
        private byte[]? _hmacKey;

        /// <summary>Holat o'zgartirilgan/ko'chirilgan deb topildi (oxirgi o'qishda). Dvigatel qayta ro'yxatdan o'tadi.</summary>
        public bool Tampered { get; private set; }
        public event Action<string>? TamperDetected;

        public SealedStore(string dir, IDataProtector protector, string binding, ILog? log = null)
        {
            _dir = dir;
            _p = protector;
            _binding = binding;
            _log = log ?? NullLog.Instance;
            Directory.CreateDirectory(_dir);
        }

        private string PathOf(string name)
        {
            if (name.Length == 0 || name.Length > 32) throw new ArgumentException("nom", nameof(name));
            foreach (char c in name)
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) throw new ArgumentException("nom noto'g'ri", nameof(name));
            return Path.Combine(_dir, name + ".bin");
        }

        private byte[] Entropy(string what) => Codec.Utf8("ObOvoz/" + what + "/v2|" + _binding);

        /// <summary>HMAC kaliti: mavjud bo'lsa o'qiladi; yo'q bo'lsa (birinchi ishga tushish) yaratiladi. Ochilmasa null.</summary>
        private byte[]? Key(bool create)
        {
            if (_hmacKey != null) return _hmacKey;
            string kp = Path.Combine(_dir, KeyFile);
            byte[] master;
            if (File.Exists(kp))
            {
                byte[]? m;
                try { m = _p.Unprotect(File.ReadAllBytes(kp), Entropy("seal-key")); }
                catch (IOException) { m = null; }
                if (m == null || m.Length != 32) return null;
                master = m;
            }
            else
            {
                if (!create) return null;
                master = Codec.Random(32);
                WriteAtomic(kp, _p.Protect(master, Entropy("seal-key")));
            }
            _hmacKey = Codec.HmacSha256(master, Codec.Utf8("ObOvoz/state-hmac/v2|" + _binding));
            Array.Clear(master, 0, master.Length);
            return _hmacKey;
        }

        private byte[] Mac(byte[] key, string name, byte[] payload)
        {
            var head = Codec.Utf8("ObOvoz/state/v2|" + name + "|" + _binding);
            var data = new byte[head.Length + 1 + payload.Length];
            Buffer.BlockCopy(head, 0, data, 0, head.Length);
            Buffer.BlockCopy(payload, 0, data, head.Length + 1, payload.Length);
            return Codec.HmacSha256(key, data);
        }

        public string? Read(string name)
        {
            lock (_lock)
            {
                var p = PathOf(name);
                if (!File.Exists(p)) return null;
                byte[] file;
                try { file = File.ReadAllBytes(p); }
                catch (IOException) { return null; }
                var key = Key(create: false);
                if (key == null) return Reject(name, "key");
                if (file.Length < Magic.Length + 1 || file[0] != Magic[0] || file[1] != Magic[1] || file[2] != Magic[2] || file[3] != Magic[3]) return Reject(name, "magic");
                var blob = new byte[file.Length - Magic.Length];
                Buffer.BlockCopy(file, Magic.Length, blob, 0, blob.Length);
                var plain = _p.Unprotect(blob, Entropy("state|" + name));
                if (plain == null || plain.Length < 32) return Reject(name, "unprotect");
                var mac = new byte[32];
                var payload = new byte[plain.Length - 32];
                Buffer.BlockCopy(plain, 0, mac, 0, 32);
                Buffer.BlockCopy(plain, 32, payload, 0, payload.Length);
                Array.Clear(plain, 0, plain.Length);
                if (!Codec.FixedTimeEquals(mac, Mac(key, name, payload))) return Reject(name, "hmac");
                try { return Codec.FromUtf8(payload); }
                catch (ArgumentException) { return Reject(name, "utf8"); }
                finally { Array.Clear(payload, 0, payload.Length); }
            }
        }

        /// <summary>Buzilgan holat: hamma holat fayllari va kalit o'chiriladi (qayta yaratiladi), hodisa beriladi.</summary>
        private string? Reject(string name, string why)
        {
            Tampered = true;
            _log.Write(LogLevel.Warn, "local_state_tampered: " + name + " (" + why + "), holat tashlandi");
            _hmacKey = null;
            try
            {
                foreach (var f in Directory.GetFiles(_dir)) { try { File.Delete(f); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
            }
            catch (IOException) { }
            TamperDetected?.Invoke(why);
            return null;
        }

        public void Write(string name, string value)
        {
            lock (_lock)
            {
                var p = PathOf(name);
                var key = Key(create: true) ?? throw new IOException("muhr kaliti ochilmadi");
                var payload = Codec.Utf8(value);
                var mac = Mac(key, name, payload);
                var plain = new byte[32 + payload.Length];
                Buffer.BlockCopy(mac, 0, plain, 0, 32);
                Buffer.BlockCopy(payload, 0, plain, 32, payload.Length);
                var blob = _p.Protect(plain, Entropy("state|" + name));
                Array.Clear(plain, 0, plain.Length);
                Array.Clear(payload, 0, payload.Length);
                var file = new byte[Magic.Length + blob.Length];
                Buffer.BlockCopy(Magic, 0, file, 0, Magic.Length);
                Buffer.BlockCopy(blob, 0, file, Magic.Length, blob.Length);
                WriteAtomic(p, file);
            }
        }

        public void Delete(string name)
        {
            lock (_lock)
            {
                var p = PathOf(name);
                if (File.Exists(p)) File.Delete(p);
            }
        }

        private static void WriteAtomic(string path, byte[] data)
        {
            var tmp = path + ".tmp";
            File.WriteAllBytes(tmp, data);
            if (File.Exists(path)) File.Replace(tmp, path, null);
            else File.Move(tmp, path);
        }
    }
}
