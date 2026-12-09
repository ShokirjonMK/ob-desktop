using System;
using System.IO;

namespace ObCompanion.Core.Ipc
{
    /// <summary>
    /// W1: pipe (\.\pipe\ObOvoz-v1) mijozi faqat xizmatning o'z exe si bo'lishi mumkin (tray, --status, --url hammasi shu exe).
    /// Obraz yo'li to'liq tenglashtiriladi (katta-kichik harfsiz). Exe papkasi (Program Files) faqat Administrators yoza oladi,
    /// shuning uchun oddiy foydalanuvchi huquqidagi begona dastur link/link_ok yubora olmaydi. Aniqlanmagan yo'l = rad (fail-closed).
    /// Qoldiq xavf: shu exe jarayoniga kod kiritish (injection) — bir xil foydalanuvchi huquqida bu tekshiruvdan o'tadi.
    /// </summary>
    public static class PipeCallerPolicy
    {
        public static (bool Ok, string Reason) Decide(string? clientImagePath, string? selfImagePath)
        {
            if (string.IsNullOrEmpty(clientImagePath)) return (false, "client_image");
            if (string.IsNullOrEmpty(selfImagePath)) return (false, "self_unknown");
            try
            {
                string a = Path.GetFullPath(clientImagePath!), b = Path.GetFullPath(selfImagePath!);
                return string.Equals(a, b, StringComparison.OrdinalIgnoreCase) ? (true, "ok") : (false, "client_not_self");
            }
            catch (ArgumentException) { return (false, "client_path"); }
            catch (NotSupportedException) { return (false, "client_path"); }
            catch (PathTooLongException) { return (false, "client_path"); }
        }
    }
}
