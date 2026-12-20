using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;

namespace SmartProxy
{
    /// <summary>Light and dark palettes. The XAML uses DynamicResource, so swapping these recolors everything live.</summary>
    static class Theme
    {
        static readonly Dictionary<string, (string light, string dark)> Palette = new Dictionary<string, (string, string)>
        {
            ["WindowBg"] = ("#F3F4F6", "#0B0F17"),
            ["CardBg"] = ("#FFFFFF", "#151B26"),
            ["Line"] = ("#E5E7EB", "#263041"),
            ["Text"] = ("#111827", "#E5E7EB"),
            ["Muted"] = ("#6B7280", "#9CA3AF"),
            ["Subtle"] = ("#9CA3AF", "#6B7280"),
            ["InputBg"] = ("#FFFFFF", "#0F141D"),
            ["InputBorder"] = ("#D1D5DB", "#334155"),
            ["InputDisabledBg"] = ("#F9FAFB", "#121821"),
            ["SegmentBg"] = ("#F3F4F6", "#0F141D"),
            ["SegmentOn"] = ("#FFFFFF", "#263041"),
            ["SegmentText"] = ("#4B5563", "#9CA3AF"),
            ["Hover"] = ("#F9FAFB", "#1C2431"),
            ["Accent"] = ("#2563EB", "#3B82F6"),
            ["Danger"] = ("#DC2626", "#EF4444"),
            ["OnBack"] = ("#DCFCE7", "#052E1A"),
            ["OnDot"] = ("#16A34A", "#22C55E"),
            ["OnText"] = ("#15803D", "#4ADE80"),
            ["OffBack"] = ("#E5E7EB", "#1F2937"),
            ["OffDot"] = ("#9CA3AF", "#6B7280"),
            ["OffText"] = ("#4B5563", "#9CA3AF"),
            ["ChipForcedBack"] = ("#EFF6FF", "#172554"),
            ["ChipForcedFore"] = ("#1D4ED8", "#93C5FD"),
            ["ChipAutoBack"] = ("#FEF3C7", "#422006"),
            ["ChipAutoFore"] = ("#B45309", "#FCD34D"),
            ["CountBack"] = ("#EFF6FF", "#172554"),
            ["LogBg"] = ("#0F172A", "#05080D"),
            ["LogText"] = ("#CBD5E1", "#CBD5E1"),
            ["SwitchOff"] = ("#D1D5DB", "#374151"),
            ["DeleteHoverBack"] = ("#FEE2E2", "#450A0A"),
            ["DeleteHoverFore"] = ("#DC2626", "#F87171"),
            ["ScrollThumb"] = ("#CBD5E1", "#334155"),
        };

        [DllImport("dwmapi.dll")]
        static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

        public static bool SystemIsDark()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                    return k?.GetValue("AppsUseLightTheme") is int v && v == 0;
            }
            catch { return false; }
        }

        public static void Apply(Window w, bool dark)
        {
            foreach (var kv in Palette)
            {
                var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(dark ? kv.Value.dark : kv.Value.light));
                b.Freeze();
                w.Resources[kv.Key] = b;
            }
            SetTitleBar(w, dark);
        }

        public static void SetTitleBar(Window w, bool dark)
        {
            var hwnd = new WindowInteropHelper(w).Handle;
            if (hwnd == IntPtr.Zero) return; // not shown yet: SourceInitialized calls this again
            int on = dark ? 1 : 0;
            DwmSetWindowAttribute(hwnd, 20, ref on, sizeof(int)); // DWMWA_USE_IMMERSIVE_DARK_MODE (Windows 10 2004+)
        }
    }
}
