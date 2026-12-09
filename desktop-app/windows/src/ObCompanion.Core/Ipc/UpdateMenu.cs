using ObCompanion.Core.I18n;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Ipc
{
    /// <summary>Tray menyusidagi "Yangilanishni tekshirish / Yangilash" qatori (sof mantiq, testlanadi). Matn kalitlari Strings/*.txt (5 til).</summary>
    public static class UpdateMenu
    {
        public static (string Text, bool Enabled) Line(Strings s, PipeStatus? st)
        {
            if (st == null) return (s["menu_update_check"], false);
            string code = st.UpdCode.Length > 0 ? " (" + st.UpdCode + ")" : "";
            switch (st.Upd)
            {
                case "checking": return (s["upd_checking"], false);
                case "installing": return (s["upd_installing"], false);
                case "failed": return (s["upd_failed"] + code, true);
                case "wait": return (s["upd_wait"] + code, true);
                case "available": return (s["upd_install"] + " " + st.Latest, true);
                case "none": return (s["upd_none"], true);
                default: return (s["menu_update_check"], true);
            }
        }
    }
}
