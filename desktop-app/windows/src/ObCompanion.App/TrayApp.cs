using System.Collections.Generic;
using System.IO;
using System;
using System.Diagnostics;
using System.Drawing;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using ObCompanion.App.Ui;
using ObCompanion.Core.I18n;
using ObCompanion.Core.Ipc;
using ObCompanion.Core.Protocol;
using ObCompanion.Windows;

namespace ObCompanion.App
{
    /// <summary>
    /// Tray (foydalanuvchi sessiyasi, HKLM Run bilan oddiy autostart): FAQAT belgi (rangi = holat) va menyu: "Holat: ..." (bitta qisqa
    /// qator), "Qayta ulash", "Chiqish (faqat tray)". OYNA, bildirishnoma, balloon YO'Q (holat xabarlari saytda). Matn OS tilida (5 til).
    /// Xizmat bilan faqat named pipe (holat o'qish, qayta ulash). Yangilash kerak bo'lsa "Holat" bosilganda saytning rasmiy yuklash
    /// sahifasi brauzerda ochiladi (o'rnatgich faqat tizimga kirgan foydalanuvchiga; ilova MSI yuklamaydi va login/parol so'ramaydi).
    /// </summary>
    internal sealed class TrayApp : ApplicationContext
    {
        private readonly NotifyIcon _tray = new NotifyIcon();
        private readonly ContextMenuStrip _menu = new ContextMenuStrip();
        private readonly ToolStripMenuItem _miState = new ToolStripMenuItem();
        private readonly ToolStripMenuItem _miVersion = new ToolStripMenuItem();
        private readonly ToolStripMenuItem _miReconnect = new ToolStripMenuItem();
        private readonly ToolStripMenuItem _miDiag = new ToolStripMenuItem();
        private readonly ToolStripMenuItem _miUpdate = new ToolStripMenuItem();
        private readonly ToolStripMenuItem _miExit = new ToolStripMenuItem();
        private int _linkSeq = -1;
        private int _askSeq = 0;
        private readonly ToolStripMenuItem _miLinkOk = new ToolStripMenuItem { Visible = false };
        private readonly ToolStripMenuItem _miLinkNo = new ToolStripMenuItem { Visible = false };
        private readonly System.Windows.Forms.Timer _timer = new System.Windows.Forms.Timer { Interval = 3000 };
        private readonly Icon _baseIcon;
        private Strings _s;
        private readonly ToolStripMenuItem _miLang = new ToolStripMenuItem();
        private readonly ToolStripMenuItem _miAbout = new ToolStripMenuItem();
        private readonly List<ToolStripMenuItem> _langItems = new List<ToolStripMenuItem>();
        private PipeStatus? _last;
        private int _pinTries;
        private readonly string _startVersion = OwnVersionString();
        private readonly Bootstrap? _boot;
        private EventWaitHandle? _quit;
        private Icon? _icon;
        private string _iconKey = "";
        private string? _updateUrl;
        private int _polling;

        public TrayApp()
        {
            _baseIcon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location) ?? SystemIcons.Application;
            _s = LoadStrings(SavedLanguage() ?? System.Globalization.CultureInfo.CurrentUICulture.Name);
            try { _boot = EngineFactory.LoadBootstrap(); }
            catch (FormatException) { _boot = null; }
            BuildLanguageMenu();
            ApplyTexts();
            _miState.Click += (o, e) => OpenUpdatePage();
            _miVersion.Click += (o, e) => OpenUpdatePage();
            _miReconnect.Click += (o, e) => Poll("reconnect");
            _miDiag.Click += (o, e) => Poll("diag");
            _miUpdate.Click += (o, e) => Poll("update_check");
            _miLinkOk.Click += (o, e) => Poll("link_ok");
            _miLinkNo.Click += (o, e) => Poll("link_no");
            _miExit.Click += (o, e) => ExitThread();
            _menu.Items.AddRange(new ToolStripItem[] { _miState, _miVersion, _miLinkOk, _miLinkNo, new ToolStripSeparator(), _miLang, _miAbout, new ToolStripSeparator(), _miUpdate, _miReconnect, _miDiag, _miExit });
            _tray.ContextMenuStrip = _menu;
            Render(null);
            _tray.Visible = true;
            _timer.Tick += (o, e) => { Poll("status"); PinIcon(); ExitIfStale(); };
            _timer.Start();
            Poll("status");
            WatchQuit();
        }

        /// <summary>MSI yangilash/o'chirish signali (xizmat yaratadi; tray xizmatdan oldin ishga tushsa keyingi so'rovlarda qayta urinadi).</summary>
        private void WatchQuit()
        {
            if (_quit != null) return;
            _quit = TrayQuitSignal.OpenForTray();
            if (_quit != null) ThreadPool.RegisterWaitForSingleObject(_quit, (o, t) => { try { _menu.BeginInvoke(new Action(ExitThread)); } catch (InvalidOperationException) { } }, null, -1, true);
        }

        private static Strings LoadStrings(string culture)
        {
            string lang = Strings.Normalize(culture);
            var fallback = Strings.Parse(EngineFactory.ReadResource("ObOvoz.Strings." + Strings.Default + ".txt"));
            var cur = lang == Strings.Default ? fallback : Strings.Parse(EngineFactory.ReadResource("ObOvoz.Strings." + lang + ".txt"));
            return new Strings(lang, cur, fallback);
        }

        /// <summary>Pipe so'rovi fon oqimida (UI to'xtamaydi); natija UI oqimida chiziladi.</summary>
        private void Poll(string op)
        {
            if (Interlocked.Exchange(ref _polling, 1) == 1 && op == "status") return;
            Task.Run(() => PipeClient.Call(op)).ContinueWith(t =>
            {
                Interlocked.Exchange(ref _polling, 0);
                var st = t.Status == TaskStatus.RanToCompletion ? t.Result : null;
                try { _menu.BeginInvoke(new Action(() => Render(st))); }
                catch (InvalidOperationException) { }
            }, TaskScheduler.Default);
        }

        /// <summary>
        /// Bitta qisqa qator: sabab kodi matni + kod (K14, docs/14-SABAB-KODLARI.md), masalan "Proksi ruxsat bermadi (DK-NET-3)".
        /// Onlayn holatda kodsiz. Kodni xizmat beradi (pipe dk); eski xizmatda tray holatdan hisoblaydi.
        /// </summary>
        internal static string Line(Strings s, PipeStatus? st)
        {
            string code = Code(st);
            string text = s[ReasonCodes.TextKey(code)];
            // W11: ro'yxat limiti "server band" emas: aniq kutish vaqti
            // tamper bloki: ichki nom emas, oddiy sabab + amaliy yechim + qolgan vaqt
            if (st != null && st.Blocked && code == ReasonCodes.VoteBlocked && st.BlockHint.Length > 0)
            {
                text = s["vote_block_" + st.BlockHint];
                if (st.BlockS > 0) text += " (" + string.Format(System.Globalization.CultureInfo.InvariantCulture, s["wait_min"], (st.BlockS + 59) / 60) + ")";
            }
            if (st != null && st.HoldS > 0 && code == ReasonCodes.ServerBusy)
                text = string.Format(System.Globalization.CultureInfo.InvariantCulture, s["hold_wait"], DateTime.Now.AddSeconds(st.HoldS).ToString("HH:mm", System.Globalization.CultureInfo.InvariantCulture));
            // W-D: ulanib bo'lmaganda qaysi manzil turi sinalayotgani va keyingi urinish vaqti (host nomi/maxfiy qiymat yo'q)
            if (st != null && code == ReasonCodes.NetDown && st.NetKind.Length > 0)
            {
                text += " [" + s["net_" + st.NetKind];
                if (st.RetryS > 0) text += ", " + string.Format(System.Globalization.CultureInfo.InvariantCulture, s["net_retry"], st.RetryS);
                text += "]";
            }
            return code == ReasonCodes.Ok ? text : text + " (" + code + ")";
        }

        private static readonly string OwnVersion = (Assembly.GetExecutingAssembly().GetName().Version is Version v ? v.Major + "." + v.Minor + "." + v.Build : "");

        internal static string Code(PipeStatus? st) => st == null ? ReasonCodes.ServiceDown
            : st.Dk.Length > 0 ? st.Dk : ReasonCodes.From(st.State, st.Phase, st.Error, st.Blocked, false, "");

        // ---------------------------------------------------------------- til va "ilova haqida"
        private static readonly string[] LangNames = { "O‘zbekcha", "Ўзбекча", "Русский", "English", "Qaraqalpaqsha" };
        private const string LangKey = @"Software\ObOvoz";

        /// <summary>Foydalanuvchi tanlagan til (HKCU, faqat shu foydalanuvchi uchun) yoki null = OS tili.</summary>
        private static string? SavedLanguage()
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(LangKey))
                {
                    var v = k?.GetValue("Language") as string;
                    return v != null && Array.IndexOf(Strings.Languages, v) >= 0 ? v : null;
                }
            }
            catch (Exception e) when (e is System.Security.SecurityException || e is UnauthorizedAccessException || e is IOException) { return null; }
        }

        private static void SaveLanguage(string lang)
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(LangKey))
                    k?.SetValue("Language", lang);
            }
            catch (Exception e) when (e is System.Security.SecurityException || e is UnauthorizedAccessException || e is IOException) { }
        }

        private void BuildLanguageMenu()
        {
            for (int i = 0; i < Strings.Languages.Length; i++)
            {
                string code = Strings.Languages[i];
                var it = new ToolStripMenuItem(LangNames[i]) { Tag = code };
                it.Click += (o, e) => SetLanguage(code);
                _langItems.Add(it);
                _miLang.DropDownItems.Add(it);
            }
        }

        private void SetLanguage(string code)
        {
            if (code == _s.Language) return;
            _s = LoadStrings(code);
            SaveLanguage(code);
            ApplyTexts();
            Render(_last);
        }

        /// <summary>Til o'zgarganda statik menyu matnlari (holat/versiya qatorlari Render'da).</summary>
        private void ApplyTexts()
        {
            _miReconnect.Text = _s["menu_reconnect"];
            string dg = _last?.Diag ?? "";
            _miDiag.Text = dg == "sending" ? _s["diag_sending"] : dg == "sent" ? _s["diag_sent"] : dg == "failed" ? _s["diag_failed"] : dg == "queued" ? _s["diag_queued"] : _s["menu_diag"];
            _miDiag.Enabled = dg != "sending";
            var um = UpdateMenu.Line(_s, _last);
            _miUpdate.Text = um.Text;
            _miUpdate.Enabled = _last != null && um.Enabled;
            _miLinkOk.Text = _s["link_ask_ok"];
            _miLinkNo.Text = _s["link_ask_no"];
            _miExit.Text = _s["menu_exit"];
            _miLang.Text = _s["menu_language"];
            foreach (var it in _langItems) it.Checked = (string)it.Tag! == _s.Language;
            _miAbout.Text = _s["menu_about"];
            _miAbout.DropDownItems.Clear();
            string host = "";
            try { if (_boot != null) host = new Uri(_boot.BaseUrl).Host; }
            catch (UriFormatException) { }
            foreach (var line in new[] { _s["app_title"] + " " + (OwnVersion.Length > 0 ? OwnVersion : ""), _s["about_desc"], host.Length > 0 ? _s["about_site"] + ": " + host : "" })
                if (line.Trim().Length > 0) _miAbout.DropDownItems.Add(new ToolStripMenuItem(line.Trim()) { Enabled = false });
        }

        /// <summary>
        /// Windows 11: yangi tray belgisi "yashirin belgilar" (^) ichida turadi va foydalanuvchi uni ko'rmaydi ("ilova ishlamayapti" tuyg'usi).
        /// Belgini vazifalar panelining burchagiga BIR MARTA chiqaramiz (HKCU NotifyIconSettings, IsPromoted=1); keyin foydalanuvchi
        /// yashirsa qayta majburlamaymiz (HKCU Software ObOvoz IconPinned=1). Yozuv belgi birinchi ko'ringandan keyin paydo bo'ladi: bir necha urinish.
        /// </summary>
        private void PinIcon()
        {
            if (_pinTries >= 12) return;
            _pinTries++;
            try
            {
                using (var cfg = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(LangKey))
                {
                    if (cfg == null || cfg.GetValue("IconPinned") != null) { _pinTries = 12; return; }
                    string self = Assembly.GetExecutingAssembly().Location;
                    using (var root = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Control Panel\NotifyIconSettings", true))
                    {
                        if (root == null) { _pinTries = 12; return; }   // Windows 10: bunday sozlama yo'q
                        foreach (var name in root.GetSubKeyNames())
                        {
                            using (var k = root.OpenSubKey(name, true))
                            {
                                var path = k?.GetValue("ExecutablePath") as string;
                                if (path == null) continue;
                                // o'z yo'lim yoki {Program Files GUID}\ObOvoz\ObOvoz.exe ko'rinishi
                                bool mine = string.Equals(path, self, StringComparison.OrdinalIgnoreCase)
                                    || (path.StartsWith("{", StringComparison.Ordinal) && path.EndsWith(@"\ObOvoz\ObOvoz.exe", StringComparison.OrdinalIgnoreCase));
                                if (!mine) continue;
                                k!.SetValue("IsPromoted", 1, Microsoft.Win32.RegistryValueKind.DWord);
                                cfg.SetValue("IconPinned", 1, Microsoft.Win32.RegistryValueKind.DWord);
                                _pinTries = 12;
                                // Explorer IsPromoted'ni belgi QO'SHILGANDA o'qiydi (ishlab turgan belgiga yozish ta'sir qilmaydi, tekshirilgan 2026-11-30):
                                // belgini qayta ro'yxatdan o'tkazamiz, shunda burchakda darhol chiqadi
                                _tray.Visible = false;
                                _tray.Visible = true;
                                return;
                            }
                        }
                    }
                }
            }
            catch (Exception e) when (e is System.Security.SecurityException || e is UnauthorizedAccessException || e is IOException || e is ArgumentException) { _pinTries = 12; }
        }

        private static string OwnVersionString()
        {
            var v = Assembly.GetExecutingAssembly().GetName().Version;
            return v == null ? "" : v.Major + "." + v.Minor + "." + v.Build;
        }

        /// <summary>
        /// Yangilash/qayta o'rnatishdan keyin diskdagi exe versiyasi ishlayotgan tray'nikidan farq qilsa, tray o'zi chiqadi (eski kod yangi belgi/menyuni
        /// to'sib qo'ymasin); xizmat faol sessiyada yangi tray'ni qayta ishga tushiradi.
        /// </summary>
        private void ExitIfStale()
        {
            try
            {
                var fv = FileVersionInfo.GetVersionInfo(Assembly.GetExecutingAssembly().Location);
                string disk = fv.FileMajorPart + "." + fv.FileMinorPart + "." + fv.FileBuildPart;
                if (_startVersion.Length > 0 && disk != _startVersion) ExitThread();
            }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException || e is FileNotFoundException) { }
        }

        private void Render(PipeStatus? st)
        {
            _last = st;
            // havola rad etilsa jim qolmaymiz: bir martalik bildirishnoma (faqat kod, URL/qiymat yo'q)
            if (st != null)
            {
                if (_linkSeq >= 0 && st.LinkErrSeq != _linkSeq && st.LinkErr.Length > 0)
                {
                    try { _tray.ShowBalloonTip(8000, _s["app_title"], _s[ReasonCodes.TextKey(st.LinkErr)] + " (" + st.LinkErr + ")", ToolTipIcon.Warning); }
                    catch (InvalidOperationException) { }
                }
                _linkSeq = st.LinkErrSeq;
                // W5: obvote havolasi tasdiqni kutyapti (oyna yo'q: tray balloon + menyu qatori); bosilmaguncha hech narsa yuborilmaydi
                _miLinkOk.Visible = _miLinkNo.Visible = st.LinkAsk;
                bool hint = st.LinkAsk && st.LinkHint.Length > 0;
                _miLinkOk.Text = hint ? _s["link_ask_ok_hint"].Replace("{0}", st.LinkHint) : _s["link_ask_ok"];
                if (st.LinkAsk && st.LinkAskSeq != _askSeq)
                {
                    try { _tray.ShowBalloonTip(15000, _s["app_title"], hint ? _s["link_ask_hint"].Replace("{0}", st.LinkHint) : _s["link_ask"], ToolTipIcon.Info); }
                    catch (InvalidOperationException) { }
                    _askSeq = st.LinkAskSeq;
                }
            }
            // xizmat qayta ishga tushganda Global\ hodisa yangi obyekt bo'ladi: eski dastakka qarab turmaymiz, keyingi javobda qayta ochamiz
            if (st == null && _quit != null) { try { _quit.Dispose(); } catch (ObjectDisposedException) { } _quit = null; }
            if (st != null) WatchQuit();
            string line = Line(_s, st);
            _miState.Text = _s["state_label"] + ": " + line;
            _updateUrl = st != null && st.UpdateUrl.Length > 0 && Official(st.UpdateUrl) ? st.UpdateUrl : null;
            _miState.Enabled = _updateUrl != null; // faqat yangilash sahifasini ochish uchun bosiladi
            _miVersion.Text = VersionText.Line(_s, st, OwnVersion);
            var upm = UpdateMenu.Line(_s, st);
            _miUpdate.Text = upm.Text;
            _miUpdate.Enabled = upm.Enabled;
            _miVersion.Enabled = _updateUrl != null;   // yangi versiya bor / majburiy bo'lsa bosib yuklash sahifasi ochiladi
            string tip = _s["app_title"] + ": " + line;
            _tray.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip; // NotifyIcon chegarasi
            var color = Code(st) == ReasonCodes.Updating ? Theme.StateColor("update_required", true, false) : Theme.StateColor(st?.State ?? "", st != null, st?.Blocked == true);
            string key = color.ToArgb().ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (key == _iconKey) return;
            _iconKey = key;
            var old = _icon;
            _icon = Theme.TrayIcon(_baseIcon, color);
            _tray.Icon = _icon;
            old?.Dispose();
        }

        /// <summary>Faqat bootstrap'dagi sayt hosti yoki rasmiy yuklash hosti (pipe'dan kelgan URL ishonchsiz deb tekshiriladi).</summary>
        private bool Official(string url)
        {
            if (_boot == null || !Uri.TryCreate(url, UriKind.Absolute, out var u) || u.UserInfo.Length > 0) return false;
            if (u.Scheme != Uri.UriSchemeHttps && !(u.Scheme == Uri.UriSchemeHttp && _boot.DevAllowHttp)) return false;
            return u.Host == new Uri(_boot.BaseUrl).Host || u.Host == _boot.DownloadHost;
        }

        private void OpenUpdatePage()
        {
            var u = _updateUrl;
            if (u == null) return;
            try { Process.Start(new ProcessStartInfo(u) { UseShellExecute = true })?.Dispose(); }
            catch (System.ComponentModel.Win32Exception) { }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _timer.Dispose();
                _tray.Visible = false;
                _tray.Dispose();
                _menu.Dispose();
                _icon?.Dispose();
                _quit?.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
