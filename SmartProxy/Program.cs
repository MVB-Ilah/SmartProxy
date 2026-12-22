using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows;
using System.Windows.Interop;

namespace SmartProxy
{
    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            // started by "Cập nhật ngay": wait for the old copy to quit, or the one-copy check below would hand over to it
            int after = Array.IndexOf(args, "--after");
            if (after >= 0 && after + 1 < args.Length && int.TryParse(args[after + 1], out int oldPid))
            {
                try { using (var old = System.Diagnostics.Process.GetProcessById(oldPid)) old.WaitForExit(15000); }
                catch (ArgumentException) { } // already gone
            }
            try { System.IO.File.Delete(Updates.OldPath(System.Reflection.Assembly.GetEntryAssembly().Location)); } catch { } // left by an update; no-op otherwise

            // One copy per folder: opening the exe again while it hides in the tray brings that window back
            // instead of starting a second proxy that fails on the busy port.
            string id;
            using (var sha = SHA256.Create())
                id = "SmartProxy-" + BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(Core.Dir.ToLowerInvariant()))).Replace("-", "");
            var wake = new EventWaitHandle(false, EventResetMode.AutoReset, id, out bool first);
            if (!first) { wake.Set(); return; }

            var app = new Application();
            var window = new MainWindow(autostart: args.Contains("--start"));
            app.SessionEnding += (s, e) => { window.Quitting = true; window.Stop(); }; // log off / shutdown: put the Windows proxy back, let the window close
            new Thread(() => { while (wake.WaitOne()) window.Dispatcher.BeginInvoke(new Action(window.ShowFromTray)); }) { IsBackground = true }.Start();
            if (args.Contains("--tray"))
            {
                new WindowInteropHelper(window).EnsureHandle(); // a real but hidden window: Close() and the tray work as usual
                app.Run();
            }
            else app.Run(window);
            GC.KeepAlive(wake);
        }
    }
}
