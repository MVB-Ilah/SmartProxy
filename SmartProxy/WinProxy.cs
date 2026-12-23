using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace SmartProxy
{
    /// <summary>Points Windows at our proxy, and puts the old setting back afterwards.</summary>
    sealed class WinProxy
    {
        internal static string KeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings"; // tests point this elsewhere
        static readonly string[] Names = { "ProxyEnable", "ProxyServer", "ProxyOverride" };
        Dictionary<string, (object value, RegistryValueKind kind)?> saved;

        public bool Active => saved != null;

        [DllImport("wininet.dll")]
        static extern bool InternetSetOption(IntPtr hInternet, int option, IntPtr buffer, int length);

        static void Notify() // tell browsers the setting changed
        {
            InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); // INTERNET_OPTION_SETTINGS_CHANGED
            InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0); // INTERNET_OPTION_REFRESH
        }

        static RegistryKey Open() => Registry.CurrentUser.CreateSubKey(KeyPath);

        // The setting Set replaced, kept on disk too: a power cut or a killed app never runs Restore,
        // and without this copy the user's own proxy (e.g. a company one and its exceptions) was lost.
        internal static string BackupFile => System.IO.Path.Combine(Core.Dir, "winproxy-backup.txt");

        /// <summary>
        /// If the app was killed while on, Windows still points at a dead proxy: put the user's setting back from the
        /// copy on disk, or (no copy) turn it off. Returns what was done for the log, or null if nothing was needed.
        /// </summary>
        public string ClearLeftover(string addr)
        {
            using (var k = Open())
            {
                bool Points(string a) => k.GetValue("ProxyServer") is string s && s == a && k.GetValue("ProxyEnable") is int on && on == 1;
                var backup = ReadBackup();
                if (backup != null)
                {
                    System.IO.File.Delete(BackupFile);
                    if (Points(backup.Value.ours)) // still ours: nobody changed it since, so it is safe to put back
                    {
                        Write(k, backup.Value.values);
                        Notify();
                        return "Đã khôi phục proxy Windows như trước khi app bị tắt ngang: "
                               + (k.GetValue("ProxyEnable") is int e && e == 1 ? k.GetValue("ProxyServer") as string : "không dùng proxy");
                    }
                }
                if (!Points(addr)) return null;
                k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            }
            Notify();
            return "Đã tắt proxy Windows còn sót lại từ lần chạy trước";
        }

        static void Write(RegistryKey k, Dictionary<string, (object value, RegistryValueKind kind)?> values)
        {
            foreach (var kv in values)
            {
                if (kv.Value.HasValue) k.SetValue(kv.Key, kv.Value.Value.value, kv.Value.Value.kind);
                else k.DeleteValue(kv.Key, false);
            }
        }

        // file: "ours<TAB>addr", then per value "name<TAB>-" (absent) or "name<TAB>kind<TAB>value"
        static void WriteBackup(string ours, Dictionary<string, (object value, RegistryValueKind kind)?> values) =>
            System.IO.File.WriteAllLines(BackupFile, new[] { "ours\t" + ours }.Concat(values.Select(kv =>
                kv.Key + "\t" + (kv.Value.HasValue ? kv.Value.Value.kind + "\t" + kv.Value.Value.value : "-"))));

        static (string ours, Dictionary<string, (object value, RegistryValueKind kind)?> values)? ReadBackup()
        {
            try
            {
                if (!System.IO.File.Exists(BackupFile)) return null;
                var lines = System.IO.File.ReadAllLines(BackupFile).Select(l => l.Split(new[] { '\t' }, 3)).ToList();
                if (lines.Count == 0 || lines[0][0] != "ours" || lines[0].Length < 2) return null;
                var values = new Dictionary<string, (object, RegistryValueKind)?>();
                foreach (var p in lines.Skip(1).Where(p => Names.Contains(p[0])))
                {
                    if (p.Length == 2 && p[1] == "-") { values[p[0]] = null; continue; }
                    if (p.Length < 3 || !Enum.TryParse(p[1], out RegistryValueKind kind)) return null;
                    if (kind == RegistryValueKind.DWord) values[p[0]] = (int.Parse(p[2]), kind);
                    else if (kind == RegistryValueKind.String || kind == RegistryValueKind.ExpandString) values[p[0]] = (p[2], kind);
                    else return null;
                }
                return (lines[0][1], values);
            }
            catch (Exception e) when (e is System.IO.IOException || e is UnauthorizedAccessException || e is FormatException || e is OverflowException) { return null; }
        }

        /// <summary>The proxy Windows uses now (e.g. a company one), unless it is ours: we must go through it too.</summary>
        public static (string server, string bypass) Current(string ours)
        {
            using (var k = Open())
                return k.GetValue("ProxyEnable") is int on && on == 1 && k.GetValue("ProxyServer") is string s && s != ours
                    ? (s, k.GetValue("ProxyOverride") as string) : (null, null);
        }

        public void Set(string addr)
        {
            using (var k = Open())
            {
                saved = new Dictionary<string, (object, RegistryValueKind)?>();
                foreach (var n in Names)
                {
                    var v = k.GetValue(n, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    saved[n] = v == null ? ((object, RegistryValueKind)?)null : (v, k.GetValueKind(n));
                }
                WriteBackup(addr, saved); // before touching anything, so even a crash right after can be undone
                k.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                k.SetValue("ProxyServer", addr, RegistryValueKind.String);
                k.SetValue("ProxyOverride", "<local>", RegistryValueKind.String);
            }
            Notify();
        }

        public void Restore()
        {
            if (saved == null) return;
            using (var k = Open()) Write(k, saved);
            saved = null;
            try { System.IO.File.Delete(BackupFile); } catch (Exception e) when (e is System.IO.IOException || e is UnauthorizedAccessException) { }
            Notify();
        }
    }

    /// <summary>Start with Windows: one value under HKCU\...\Run, so no admin rights are needed.</summary>
    static class AutoStart
    {
        // the env var lets the UI tests run the real exe without touching the real Run keys
        static readonly string testKey = Environment.GetEnvironmentVariable("SMARTPROXY_RUN_KEY");
        internal static string KeyPath = testKey ?? @"Software\Microsoft\Windows\CurrentVersion\Run";
        // where Task Manager's Startup tab records "Disabled" for Run entries
        internal static string ApprovedPath = testKey != null ? testKey + @"\Approved" : @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
        const string Name = "SmartProxy";

        public static string Command(string exe) => "\"" + exe + "\" --start --tray";

        // The Run entry starts this very exe: after moving the exe, turning it on again fixes the path.
        public static bool Registered(string exe)
        {
            using (var k = Registry.CurrentUser.OpenSubKey(KeyPath))
                return k?.GetValue(Name) as string == Command(exe);
        }

        // Task Manager writes 12 bytes; an odd first byte (03, 07) means disabled. No value = enabled.
        public static bool DisabledInTaskManager()
        {
            using (var k = Registry.CurrentUser.OpenSubKey(ApprovedPath))
                return k?.GetValue(Name) is byte[] b && b.Length > 0 && (b[0] & 1) == 1;
        }

        public static bool IsOn(string exe) => Registered(exe) && !DisabledInTaskManager();

        public static void Set(string exe, bool on)
        {
            using (var k = Registry.CurrentUser.CreateSubKey(KeyPath))
                if (on) k.SetValue(Name, Command(exe), RegistryValueKind.String);
                else k.DeleteValue(Name, false);
            // on: lift Task Manager's "Disabled"; off: leave nothing behind. Only our own value is touched.
            using (var k = Registry.CurrentUser.OpenSubKey(ApprovedPath, true))
                k?.DeleteValue(Name, false);
        }
    }
}
