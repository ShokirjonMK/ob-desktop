using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using ObCompanion.Core.Tpm;

namespace ObCompanion.Windows
{
    /// <summary>
    /// AK/DSK bloblarini diskda saqlash. TPM2B_PRIVATE allaqachon SRK bilan TPM ichida shifrlangan (boshqa TPM'da yaroqsiz);
    /// qo'shimcha ravishda DPAPI CurrentUser bilan o'raladi (xizmat LocalSystem: faqat SYSTEM ocha oladi). Papka ACL'i xizmat zimmasida
    /// (tavsiya: %ProgramData%\ObOvoz\keys, faqat SYSTEM + Administrators). EvictControl (doimiy handle) ishlatilmaydi: NV joyi cheklangan
    /// va owner/platform huquqi kerak.
    /// </summary>
    public static class TpmKeyStore
    {
        private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("ObOvoz.tpmkey.v1");

        public static void Save(string path, RawTpmKey key)
        {
            var data = ProtectedData.Protect(key.Serialize(), Entropy, DataProtectionScope.CurrentUser);
            var dir = Path.GetDirectoryName(Path.GetFullPath(path));
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var tmp = path + ".tmp";
            File.WriteAllBytes(tmp, data);
            if (File.Exists(path)) File.Replace(tmp, path, null);
            else File.Move(tmp, path);
        }

        /// <summary>Fayl yo'q bo'lsa null; buzilgan/boshqa foydalanuvchi bo'lsa <see cref="TpmKeyLostException"/> (qayta ro'yxat).</summary>
        public static RawTpmKey? Load(string path)
        {
            if (!File.Exists(path)) return null;
            try
            {
                return RawTpmKey.Deserialize(ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy, DataProtectionScope.CurrentUser));
            }
            catch (CryptographicException e) { throw new TpmKeyLostException("kalit fayli ochilmadi", e); }
            catch (FormatException e) { throw new TpmKeyLostException("kalit fayli buzilgan", e); }
        }

        public static void Delete(string path)
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }
}
