using ObCompanion.Core.I18n;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Ipc
{
    /// <summary>
    /// Tray menyusidagi versiya qatori (sof funksiya, Core testlanadi):
    /// "Versiya: 1.0.6 - oxirgi versiya" | "Versiya: 1.0.6 - yangi versiya bor: 1.0.7" | "Versiya: 1.0.6 - yangilash majburiy (1.0.7)" |
    /// faqat "Versiya: 1.0.6" (server hali oxirgi versiyani aytmagan). Xizmat javob bermasa tray o'z versiyasini (bir xil exe) ko'rsatadi.
    /// </summary>
    public static class VersionText
    {
        public static string Line(Strings s, PipeStatus? st, string ownVersion)
        {
            string cur = st != null && st.Version.Length > 0 ? st.Version : ownVersion;
            string head = s["version_label"] + ": " + (cur.Length > 0 ? cur : "?");
            if (st == null) return head;
            bool haveLatest = AppVersion.TryParse(st.Latest, out var latest);
            bool haveCur = AppVersion.TryParse(cur, out var me);
            if (st.State == "update_required") return head + " - " + s["version_required"] + (haveLatest ? " (" + st.Latest + ")" : "");
            if (haveLatest && haveCur)
                return latest.CompareTo(me) > 0 ? head + " - " + s["version_new"] + ": " + st.Latest : head + " - " + s["version_latest"];
            return head;
        }
    }
}
