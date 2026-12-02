using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace ObCompanion.App.Ui
{
    /// <summary>Tray belgisi: asosiy belgi + holat rangidagi nuqta (oyna yo'q).</summary>
    internal static class Theme
    {
        /// <summary>Holat kodi -&gt; rang: yashil onlayn, sariq jarayonda, ko'k yangilash, kulrang xizmat yo'q/o'chiq, qizil muammo.</summary>
        public static Color StateColor(string state, bool serviceUp, bool blocked)
        {
            if (!serviceUp) return Color.FromArgb(120, 120, 120);
            if (blocked) return Color.FromArgb(196, 43, 28);
            switch (state)
            {
                case "online": return Color.FromArgb(16, 137, 62);
                case "starting": case "registering": case "connecting": return Color.FromArgb(202, 138, 4);
                case "update_required": return Color.FromArgb(37, 99, 235);
                case "disabled": return Color.FromArgb(120, 120, 120);
                default: return Color.FromArgb(196, 43, 28);
            }
        }

        public static Icon TrayIcon(Icon baseIcon, Color color)
        {
            var size = SystemInformation.SmallIconSize;
            using (var bmp = new Bitmap(size.Width, size.Height))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                    using (var bi = new Icon(baseIcon, size)) g.DrawIcon(bi, new Rectangle(Point.Empty, size));
                    int d = Math.Max(6, size.Width / 2);
                    var r = new Rectangle(size.Width - d, size.Height - d, d - 1, d - 1);
                    using (var br = new SolidBrush(color)) g.FillEllipse(br, r);
                    using (var pen = new Pen(Color.White, Math.Max(1f, size.Width / 16f))) g.DrawEllipse(pen, r);
                }
                IntPtr h = bmp.GetHicon();
                try { return (Icon)Icon.FromHandle(h).Clone(); }
                finally { DestroyIcon(h); }
            }
        }

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyIcon(IntPtr h);
    }
}
