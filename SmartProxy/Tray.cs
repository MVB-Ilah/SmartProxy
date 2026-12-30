using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using WF = System.Windows.Forms;

namespace SmartProxy
{
    // Notification-area icon. A green dot on it means the proxy is running.
    sealed class Tray : IDisposable
    {
        readonly WF.NotifyIcon icon = new WF.NotifyIcon();
        readonly WF.ToolStripMenuItem toggleItem;
        readonly Icon offIcon, onIcon;
        bool tipShown;

        public Tray(Action open, Action toggle, Action exit)
        {
            using (var s = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/app.ico")).Stream)
                offIcon = new Icon(s, WF.SystemInformation.SmallIconSize);
            onIcon = WithDot(offIcon);

            var menu = new WF.ContextMenuStrip();
            var openItem = new WF.ToolStripMenuItem("Mở SmartProxy", null, (s, e) => open());
            openItem.Font = new Font(openItem.Font, FontStyle.Bold);
            toggleItem = new WF.ToolStripMenuItem("Bật", null, (s, e) => toggle());
            menu.Items.AddRange(new WF.ToolStripItem[] { openItem, toggleItem, new WF.ToolStripSeparator(),
                new WF.ToolStripMenuItem("Thoát", null, (s, e) => exit()) });

            icon.ContextMenuStrip = menu;
            icon.MouseClick += (s, e) => { if (e.Button == WF.MouseButtons.Left) open(); };
            SetRunning(false);
            icon.Visible = true;
        }

        public void SetRunning(bool on)
        {
            icon.Icon = on ? onIcon : offIcon;
            icon.Text = "SmartProxy – " + (on ? "Đang chạy" : "Đang tắt");
            toggleItem.Text = on ? "Tắt" : "Bật";
        }

        // Said once per run, the first time the window goes to the tray.
        public void TipOnce()
        {
            if (tipShown) return;
            tipShown = true;
            icon.ShowBalloonTip(3000, "SmartProxy vẫn đang chạy", "Ứng dụng đã thu nhỏ xuống khay hệ thống. Bấm vào icon để mở lại.", WF.ToolTipIcon.None);
        }

        public void Tip(string title, string text) => icon.ShowBalloonTip(8000, title, text, WF.ToolTipIcon.Info);

        static Icon WithDot(Icon baseIcon)
        {
            using (var bmp = baseIcon.ToBitmap())
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    float d = bmp.Width * 0.5f, x = bmp.Width - d - 0.5f;
                    g.FillEllipse(Brushes.White, x - 1.5f, x - 1.5f, d + 3, d + 3);
                    using (var green = new SolidBrush(Color.FromArgb(0x16, 0xA3, 0x4A))) g.FillEllipse(green, x, x, d, d);
                }
                return Icon.FromHandle(bmp.GetHicon()); // made once per run, so the handle is never freed on purpose
            }
        }

        public void Dispose()
        {
            icon.Visible = false; // otherwise a dead icon stays in the tray until the mouse passes over it
            icon.Dispose();
        }
    }
}
