using System;
using System.Collections.Generic;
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

        /// <summary>If the app was killed while on, Windows still points at a dead proxy: turn it off.</summary>
        public bool ClearLeftover(string addr)
        {
            using (var k = Open())
            {
                if (!(k.GetValue("ProxyServer") is string server && server == addr
                      && k.GetValue("ProxyEnable") is int enabled && enabled == 1)) return false;
                k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            }
            Notify();
            return true;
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
                k.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                k.SetValue("ProxyServer", addr, RegistryValueKind.String);
                k.SetValue("ProxyOverride", "<local>", RegistryValueKind.String);
            }
            Notify();
        }

        public void Restore()
        {
            if (saved == null) return;
            using (var k = Open())
                foreach (var kv in saved)
                {
                    if (kv.Value.HasValue) k.SetValue(kv.Key, kv.Value.Value.value, kv.Value.Value.kind);
                    else k.DeleteValue(kv.Key, false);
                }
            saved = null;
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
