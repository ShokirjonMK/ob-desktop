using ObCompanion.Core.Util;

namespace ObCompanion.Core.Engine
{
    /// <summary>
    /// Tray uchun yangilanish holati (pipe "upd" + "upd_code"): LastUpdateResult dan sof mantiq (testlanadi).
    /// Tur: "" | checking | none | available | installing | failed | wait. Kod: qisqa [A-Za-z0-9_-] (masalan E-UP-4), xom xato matni emas.
    /// </summary>
    public static class UpdateStatusKind
    {
        public static (string Kind, string Code) Of(string? last, string latest, string current, bool autoEnabled, bool checking)
        {
            if (!autoEnabled) return ("", "");
            if (checking) return ("checking", "");
            string kind = "", code = "";
            if (!string.IsNullOrEmpty(last))
            {
                int i = last!.IndexOf('/');
                string head = i < 0 ? last : last.Substring(0, i), tail = i < 0 ? "" : last.Substring(i + 1);
                switch (head)
                {
                    case "installing": kind = "installing"; break;
                    case "rejected": kind = "failed"; code = tail; break;
                    case "failed": kind = "failed"; code = tail; break;
                    case "download": kind = "failed"; code = tail; break;
                    case "skip": kind = "failed"; code = tail; break;
                    case "wait": kind = "wait"; code = tail; break;
                    case "none": kind = tail == "update_unavailable" || tail == "" ? "none" : "wait"; code = kind == "none" ? "" : tail; break;
                    default: kind = ""; break;
                }
            }
            if (kind == "" && AppVersion.TryParse(latest, out var l) && AppVersion.TryParse(current, out var c) && l > c) kind = "available";
            return (kind, CleanCode(code));
        }

        public static string CleanCode(string? s)
        {
            if (string.IsNullOrEmpty(s) || s!.Length > 16) return "";
            foreach (char ch in s) if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-')) return "";
            return s;
        }
    }
}
