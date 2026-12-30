using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace SmartProxy
{
    public sealed class SiteItem
    {
        public string Host { get; set; }
        public string Key { get; set; }      // what the buttons act on: the site, or a device's IP
        public string Kind { get; set; }
        public bool Forced { get; set; }
        public bool IsDevice { get; set; }
        public bool Pending { get; set; }    // a device not allowed yet
    }

    public partial class MainWindow : Window
    {
        readonly ConcurrentQueue<string> logs = new ConcurrentQueue<string>();
        readonly WinProxy winProxy = new WinProxy();
        Server running;
        string shownKey;
        bool dark;
        string themeSetting; // "light" / "dark", or null = follow Windows

        static string ConfigFile => System.IO.Path.Combine(Core.Dir, "config.ini");

        readonly Tray tray;
        WindowState restoreState = WindowState.Normal;

        internal bool Quitting; // set by the tray's "Thoát" and by Windows logging off

        void Quit()
        {
            Quitting = true;
            Close();
        }

        void Quit_Click(object sender, RoutedEventArgs e) => Quit();

        public MainWindow(bool autostart)
        {
            InitializeComponent();
            tray = new Tray(ShowFromTray, Toggle, Quit);
            StateChanged += (s, e) =>
            {
                if (WindowState != WindowState.Minimized) { restoreState = WindowState; return; }
                Hide(); // minimize = go to the tray; the proxy keeps running
                tray.TipOnce();
            };
            Closed += (s, e) => tray.Dispose();
            Core.LogSink = logs.Enqueue; // network threads write here; the timer moves it to the UI
            if (Core.Dir != AppDomain.CurrentDomain.BaseDirectory)
                Core.Log("Thư mục chứa exe không ghi được, cài đặt lưu tại " + Core.Dir);
            if (Core.CopiedForced)
                Core.Log("Đã chép blocked.txt cạnh exe sang " + Core.Dir + " (chỉ lần đầu; từ giờ app dùng bản này)");
            Core.LoadLists();
            LoadConfig();
            OnMode();
            ApplyTheme(themeSetting == null ? Theme.SystemIsDark() : themeSetting == "dark");
            SourceInitialized += (s, e) => Theme.SetTitleBar(this, dark);

            var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
            timer.Tick += (s, e) => Poll();
            timer.Start();
            Closing += (s, e) =>
            {
                if (!Quitting)
                {
                    e.Cancel = true; // X = go to the tray like minimize; only the tray's "Thoát" exits
                    Hide();
                    tray.TipOnce();
                    return;
                }
                Stop();
            };

            try
            {
                var leftover = winProxy.ClearLeftover("127.0.0.1:" + Port.Text.Trim());
                if (leftover != null) Core.Log(leftover);
            }
            catch (Exception ex) { Core.Log("Không đọc được cài đặt proxy Windows: " + ex.Message); }
            // Checked/Unchecked also cover keyboard and UI Automation, Click does not
            AutoStartBox.Checked += AutoStart_Changed;
            AutoStartBox.Unchecked += AutoStart_Changed;
            RefreshAutoStart();
            Activated += (s, e) => RefreshAutoStart(); // the user may have changed it in Task Manager meanwhile
            VersionText.Text = "Phiên bản " + Updates.Show(Updates.Current);
            SettingsPath.Text = Core.Dir.TrimEnd('\\');
            if (!Updates.Configured)
            {
                UpdateStatus.Text = "Bản này chưa gắn nơi phát hành bản mới.";
                CheckUpdateButton.IsEnabled = false;
            }
            else
            {
                UpdateStatus.Text = "Bấm để kiểm tra phiên bản mới trên GitHub.";
                var updateTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) }; // soon after start, then daily (the app may live in the tray for weeks)
                updateTimer.Tick += async (s, e) => { updateTimer.Interval = TimeSpan.FromHours(24); await CheckUpdate(silent: true); };
                updateTimer.Start();
            }
            Poll();
            // not ContentRendered: with --tray the window is never shown
            if (autostart) Dispatcher.BeginInvoke(new Action(Toggle), DispatcherPriority.ApplicationIdle);
        }

        static string ExePath => System.Reflection.Assembly.GetEntryAssembly().Location;

        bool syncingAutoStart; // set while the code (not the user) moves the switch
        bool loggedTaskManagerOff;

        void RefreshAutoStart()
        {
            try
            {
                bool registered = AutoStart.Registered(ExePath), disabled = AutoStart.DisabledInTaskManager();
                syncingAutoStart = true;
                AutoStartBox.IsChecked = registered && !disabled;
                syncingAutoStart = false;
                if (registered && disabled && !loggedTaskManagerOff)
                    Core.Log("Tự chạy khi khởi động đang bị tắt trong Task Manager (tab Khởi động). Bật công tắc để bật lại.");
                loggedTaskManagerOff = registered && disabled;
            }
            catch (Exception ex) { syncingAutoStart = false; Core.Log("Không đọc được cài đặt tự chạy: " + ex.Message); }
        }

        void AutoStart_Changed(object sender, RoutedEventArgs e)
        {
            if (syncingAutoStart) return;
            bool on = AutoStartBox.IsChecked == true;
            try
            {
                AutoStart.Set(ExePath, on);
                Core.Log(on ? "Đã bật tự chạy khi khởi động Windows" : "Đã tắt tự chạy khi khởi động Windows");
            }
            catch (Exception ex)
            {
                syncingAutoStart = true;
                AutoStartBox.IsChecked = !on;
                syncingAutoStart = false;
                MessageBox.Show(this, "Không đổi được cài đặt tự chạy: " + ex.Message, "SmartProxy", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        public void ShowFromTray()
        {
            Show();
            WindowState = restoreState;
            Activate();
            RefreshAutoStart(); // Windows may refuse the focus while another program is in use, and then Activated never fires
        }

        void ApplyTheme(bool toDark)
        {
            dark = toDark;
            Theme.Apply(this, dark);
            ThemeButton.Content = dark ? "\uE706" : "\uE708"; // sun / moon: what a click switches to
        }

        void Theme_Click(object sender, RoutedEventArgs e)
        {
            ApplyTheme(!dark);
            themeSetting = dark ? "dark" : "light";
            SaveConfig();
        }

        void Tab_Changed(object sender, RoutedEventArgs e)
        {
            if (InfoPage == null) return; // fires while the XAML is still loading
            bool info = InfoTab.IsChecked == true;
            MainPage.Visibility = info ? Visibility.Collapsed : Visibility.Visible;
            InfoPage.Visibility = info ? Visibility.Visible : Visibility.Collapsed;
        }

        Version newer; // newest release found, if it is newer than this exe

        async void CheckUpdate_Click(object sender, RoutedEventArgs e) => await CheckUpdate(silent: false);

        // silent = the automatic check: errors are not shown (offline, GitHub down...)
        async Task CheckUpdate(bool silent)
        {
            CheckUpdateButton.IsEnabled = false;
            if (!silent) UpdateStatus.Text = "Đang kiểm tra…";
            try
            {
                var latest = await Updates.Latest();
                string cur = Updates.Show(Updates.Current);
                if (latest != null && latest > Updates.Current)
                {
                    if (newer != latest) Core.Log("Có phiên bản mới " + Updates.Show(latest) + " (đang dùng " + cur + "). Xem tab Thông tin.");
                    newer = latest;
                    UpdateStatus.Text = "Có phiên bản mới: " + Updates.Show(latest) + " (bạn đang dùng " + cur + ").";
                    DownloadButton.Visibility = UpdateDot.Visibility = Visibility.Visible;
                    UpdateButton.Visibility = Updates.CanInstall ? Visibility.Visible : Visibility.Collapsed;
                    if (!Updates.CanInstall) UpdateStatus.Text += " Bản này không có chữ ký nên app không tự cài được.";
                }
                else
                    UpdateStatus.Text = latest == null ? "Chưa có bản phát hành nào trên GitHub." : "Bạn đang dùng phiên bản mới nhất (" + cur + ").";
            }
            catch (Exception ex)
            {
                if (!silent)
                    UpdateStatus.Text = "Không kiểm tra được: " + (ex is TaskCanceledException ? "quá thời gian chờ." : ex.GetBaseException().Message);
            }
            finally { CheckUpdateButton.IsEnabled = true; }
        }

        async void Update_Click(object sender, RoutedEventArgs e)
        {
            if (newer == null) return;
            var v = newer;
            UpdateButton.IsEnabled = CheckUpdateButton.IsEnabled = false;
            UpdateStatus.Text = "Đang tải bản " + Updates.Show(v) + "…";
            try
            {
                var fresh = await Updates.Download(v, ExePath);
                Updates.Replace(ExePath, fresh);
            }
            catch (Exception ex)
            {
                var why = ex is UnauthorizedAccessException ? "không ghi được vào thư mục của app"
                        : ex is TaskCanceledException ? "quá thời gian chờ" : ex.GetBaseException().Message;
                try { System.IO.File.Delete(System.IO.Path.Combine(System.IO.Path.GetDirectoryName(ExePath), "SmartProxy.new.exe")); } catch { }
                UpdateStatus.Text = "Không cập nhật được: " + why + ". Bấm \"Mở trang tải bản mới\" để tải tay.";
                Core.Log("Không cập nhật được lên " + Updates.Show(v) + ": " + why);
                UpdateButton.IsEnabled = CheckUpdateButton.IsEnabled = true;
                return;
            }
            Core.Log("Đã tải và kiểm tra bản " + Updates.Show(v) + ", đang mở lại app");
            // the new copy waits for this one to quit, and turns the proxy back on if it was on
            System.Diagnostics.Process.Start(ExePath, "--after " + System.Diagnostics.Process.GetCurrentProcess().Id + (running != null ? " --start" : ""));
            Quit();
        }

        void Download_Click(object sender, RoutedEventArgs e) =>
            System.Diagnostics.Process.Start(newer != null ? Updates.ReleasePage(newer) : Updates.LatestPage);

        void Folder_Click(object sender, RoutedEventArgs e) =>
            System.Diagnostics.Process.Start(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), "\"" + Core.Dir.TrimEnd('\\') + "\"");

        string otherAddr = ""; // the address box is shared: the other mode's value waits here

        void Mode_Changed(object sender, RoutedEventArgs e)
        {
            if (AddrLabel == null) return; // also fires while the XAML is still loading
            (Addr.Text, otherAddr) = (otherAddr, Addr.Text);
            OnMode();
        }

        void OnMode()
        {
            bool client = ClientMode.IsChecked == true;
            var own = Core.OwnTailnetIp(Core.TailscaleIps()); // shown so the two machines' IPs don't get swapped
            AddrLabel.Text = client ? "IP Tailscale của máy ở xa : cổng" + (own == null ? "" : $"  (máy này là {own}, không nhập IP này)")
                                    : "IP Tailscale của chính máy này : cổng" + (own == null ? "" : $"  (máy này là {own})");
            if (!client && own != null)
            {
                // server mode listens on this machine: fill in its own tailnet IP unless one of its IPs is there already
                var text = Addr.Text.Trim();
                int colon = text.LastIndexOf(':');
                var port = colon < 0 || !int.TryParse(text.Substring(colon + 1), out var n) ? 1080 : n;
                if (!(System.Net.IPAddress.TryParse(HostOf(text), out var ip) && Core.LocalIps().Contains(ip))) Addr.Text = own + ":" + port;
            }
            if (client) FindServer();
            PortPanel.Visibility = SetProxy.Visibility = NoHttp.Visibility = AddPanel.Visibility = client ? Visibility.Visible : Visibility.Collapsed;
            PortColumn.Width = new GridLength(client ? 96 : 0);
            // the list shows sites here, and on the remote machine the devices that may use it
            ListTitle.Text = client ? "Danh sách trang" : "Thiết bị được dùng máy này";
            EmptyHint.Text = client ? "Chưa có trang nào.\nApp sẽ tự thêm khi phát hiện trang bị chặn."
                                    : "Chưa có thiết bị nào.\nKhi máy bị chặn kết nối tới, nó hiện ở đây để bạn cho phép.";
            Poll();
        }

        static string HostOf(string text)
        {
            int colon = text.LastIndexOf(':');
            return colon < 0 ? text : text.Substring(0, colon);
        }

        // client mode with no address, or with this machine's own: the remote machine has to be found
        bool NeedsServer()
        {
            var host = HostOf(Addr.Text.Trim());
            return ClientMode.IsChecked == true && running == null && (host.Length == 0
                || (System.Net.IPAddress.TryParse(host, out var ip) && !System.Net.IPAddress.IsLoopback(ip) && Core.LocalIps().Contains(ip)));
        }

        (string addr, string name) suggested; // found by the app, not yet accepted by the user

        // Any machine in the tailnet (also one shared in by someone else) can offer SOCKS: the user decides who sees their traffic.
        bool AcceptSuggested()
        {
            if (suggested.addr == null || Addr.Text.Trim() != suggested.addr) return true;
            if (!IsVisible) ShowFromTray();
            if (MessageBox.Show(this, $"Dùng \"{suggested.name}\" ({suggested.addr}) làm máy ở xa?\n\nApp tự tìm thấy máy này trong tailnet. "
                    + "Các trang bị chặn sẽ đi qua máy đó, nên nó thấy tên trang và nội dung các trang HTTP không mã hóa. Chỉ đồng ý nếu đây là máy bạn tin.",
                    "SmartProxy", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return false;
            suggested = (null, null);
            return true;
        }

        async void FindServer()
        {
            if (!NeedsServer()) return;
            Core.Log("Đang tìm máy ở xa trong tailnet...");
            List<(string ip, string name)> found;
            try { found = await Core.FindServers(1080); }
            catch (Exception ex) { Core.Log("Không tìm được máy ở xa: " + ex.Message); return; }
            if (!NeedsServer()) return; // an address was typed, or the mode changed, meanwhile
            if (found.Count == 0)
            {
                Core.Log("Không thấy máy nào trong tailnet đang chạy chế độ Máy ở xa (cổng 1080). Bật nó trên máy ở xa, hoặc tự nhập địa chỉ.");
                return;
            }
            suggested = (found[0].ip + ":1080", found[0].name);
            Addr.Text = suggested.addr;
            Core.Log("Tìm thấy máy ở xa: " + string.Join(", ", found.Select(f => $"{f.name} ({f.ip})")) + " -> đã điền " + found[0].name + ", app sẽ hỏi lại khi bật");
        }

        void SetRunning(bool on)
        {
            ToggleText.Text = on ? "Tắt" : "Bật";
            ToggleButton.SetResourceReference(BackgroundProperty, on ? "Danger" : "Accent");
            StatusPill.SetResourceReference(Border.BackgroundProperty, on ? "OnBack" : "OffBack");
            StatusDot.SetResourceReference(Shape.FillProperty, on ? "OnDot" : "OffDot");
            StatusText.SetResourceReference(TextBlock.ForegroundProperty, on ? "OnText" : "OffText");
            StatusText.Text = on ? "Đang chạy" : "Đang tắt";
            foreach (var c in new Control[] { ClientMode, ServerMode, Addr, Port, SetProxy }) c.IsEnabled = !on;
            tray.SetRunning(on);
        }

        void Toggle_Click(object sender, RoutedEventArgs e) => Toggle();

        void Toggle()
        {
            if (running != null) { Stop(); return; }
            try
            {
                var (host, p) = Core.HostPort(Addr.Text.Trim(), 1080);
                if (host.Length == 0) throw new ArgumentException("Hãy nhập địa chỉ.");
                if (ServerMode.IsChecked == true)
                {
                    var serve = Core.ServeHost(host, Core.TailscaleIps());
                    if (serve != host)
                    {
                        Core.Log($"{host} là IP Tailscale của máy khác -> dùng IP Tailscale của máy này: {serve}");
                        Addr.Text = serve + ":" + p;
                    }
                    running = Server.StartSocks(serve, p);
                }
                else
                {
                    Core.CheckSocksTarget(host, Core.LocalIps());
                    if (!AcceptSuggested()) return;
                    var (up, bypass) = WinProxy.Current("127.0.0.1:" + Port.Text.Trim()); // read before Set replaces it
                    Core.SetUpstream(up, bypass);
                    if (Core.Upstream != null) Core.Log($"Mạng này ra Internet qua proxy {up}: kết nối thẳng sẽ đi qua proxy đó");
                    running = Server.StartClient(host, p, int.Parse(Port.Text.Trim()));
                    if (SetProxy.IsChecked == true)
                    {
                        winProxy.Set("127.0.0.1:" + Port.Text.Trim());
                        Core.Log("Đã đặt proxy Windows");
                    }
                }
            }
            catch (Exception ex)
            {
                Stop();
                if (!IsVisible) ShowFromTray(); // started from the tray menu: the error needs a visible window
                MessageBox.Show(this, "Không bật được: " + ex.Message, "SmartProxy", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }
            SaveConfig();
            SetRunning(true);
        }

        public void Stop()
        {
            try
            {
                if (winProxy.Active)
                {
                    winProxy.Restore();
                    Core.Log("Đã trả lại proxy Windows như cũ");
                }
            }
            catch (Exception ex) { Core.Log("Không trả lại được proxy Windows: " + ex.Message); }
            if (running != null)
            {
                running.Dispose();
                running = null;
                Core.Log("Đã tắt");
            }
            SetRunning(false);
        }

        void NewDomain_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter) AddDomain();
        }

        void Add_Click(object sender, RoutedEventArgs e) => AddDomain();
        void AddDirect_Click(object sender, RoutedEventArgs e) => AddDomain(direct: true);

        void AddDomain(bool direct = false)
        {
            var d = NewDomain.Text.Trim().ToLowerInvariant();
            int i = d.IndexOf("://", StringComparison.Ordinal);
            if (i >= 0) d = d.Substring(i + 3); // accept a pasted URL
            d = d.Split('/')[0];
            if (d.StartsWith("*.")) d = d.Substring(2);
            if (d.Length == 0) return;
            if (direct)
            {
                Core.Direct[d] = 0;
                Core.SaveDirect();
                if (Core.Forced.TryRemove(d, out _)) Core.SaveForced();
                if (Core.Blocked.TryRemove(d, out _)) Core.SaveLearned();
            }
            else
            {
                Core.Forced[d] = 0;
                Core.SaveForced();
                if (Core.Direct.TryRemove(d, out _)) Core.SaveDirect();
                if (Core.StaysInside(d)) Core.Log(d + " là địa chỉ nội bộ nên vẫn luôn đi thẳng, không qua máy ở xa");
            }
            NewDomain.Clear();
            Poll();
        }

        void Allow_Click(object sender, RoutedEventArgs e)
        {
            var ip = (string)((Button)sender).Tag;
            if (!Core.Waiting.TryRemove(ip, out var name)) return;
            Core.Devices[ip] = name ?? ip;
            Core.SaveDevices();
            Core.Log($"Đã cho phép {name} ({ip}) dùng máy này");
            Poll();
        }

        void NoHttp_Changed(object sender, RoutedEventArgs e)
        {
            Core.NoHttpDetour = NoHttp.IsChecked == true;
            if (IsLoaded) SaveConfig(); // not while the settings are being loaded
        }

        readonly HashSet<string> announced = new HashSet<string>(); // devices the tray already told about

        List<SiteItem> DeviceItems()
        {
            var waiting = Core.Waiting.Where(d => d.Value != null).OrderBy(d => d.Value).ToList(); // null: its name is still being looked up
            foreach (var d in waiting.Where(d => announced.Add(d.Key)))
                tray.Tip("Thiết bị mới muốn dùng máy này", $"{d.Value} ({d.Key}). Mở SmartProxy để cho phép hoặc bỏ qua.");
            return waiting.Select(d => new SiteItem { Host = d.Value, Key = d.Key, Kind = "chờ duyệt", IsDevice = true, Pending = true })
                .Concat(Core.Devices.OrderBy(d => d.Value).Select(d => new SiteItem { Host = d.Value, Key = d.Key, Kind = "được phép", IsDevice = true, Forced = true }))
                .ToList();
        }

        static List<SiteItem> SiteItems() =>
            Core.Direct.Keys.OrderBy(h => h).Select(h => new SiteItem { Host = h, Key = h, Kind = "không vòng" })
                .Concat(Core.Forced.Keys.Where(h => !Core.IsDirect(h)).OrderBy(h => h)
                    .Select(h => new SiteItem { Host = h, Key = h, Kind = "luôn", Forced = true }))
                .Concat(Core.Blocked.Keys.Where(h => !Core.Forced.ContainsKey(h) && !Core.IsDirect(h)).OrderBy(h => h)
                    .Select(h => new SiteItem { Host = h, Key = h, Kind = "tự phát hiện" }))
                .ToList();

        void Remove_Click(object sender, RoutedEventArgs e)
        {
            var host = (string)((Button)sender).Tag;
            if (ServerMode.IsChecked == true)
            {
                Core.Waiting.TryRemove(host, out _); // comes back if the device tries again
                if (Core.Devices.TryRemove(host, out var name))
                {
                    Core.SaveDevices();
                    Core.Log($"Không cho {name} ({host}) dùng máy này nữa");
                }
                Poll();
                return;
            }
            if (Core.Forced.TryRemove(host, out _)) Core.SaveForced();
            if (Core.Direct.TryRemove(host, out _)) Core.SaveDirect();
            if (Core.Blocked.TryRemove(host, out _)) Core.SaveLearned();
            Poll();
        }

        void Poll()
        {
            var sb = new StringBuilder();
            while (logs.TryDequeue(out var line)) sb.Append(line).Append('\n');
            if (sb.Length > 0)
            {
                Log.AppendText(sb.ToString());
                if (Log.Text.Length > 200000) Log.Text = Log.Text.Substring(Log.Text.Length - 100000); // keep it light
                Log.ScrollToEnd();
            }

            var items = ServerMode.IsChecked == true ? DeviceItems() : SiteItems();
            var key = string.Join("|", items.Select(x => x.Host + x.Key + x.Kind));
            if (key == shownKey) return;
            shownKey = key;
            Sites.ItemsSource = items;
            ListCount.Text = items.Count.ToString();
            EmptyHint.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        void LoadConfig()
        {
            if (!File.Exists(ConfigFile)) return;
            var kv = new Dictionary<string, string>();
            foreach (var line in File.ReadAllLines(ConfigFile))
            {
                var p = line.Split(new[] { '=' }, 2);
                if (p.Length == 2) kv[p[0].Trim()] = p[1].Trim();
            }
            if (kv.TryGetValue("mode", out var m) && m == "server") ServerMode.IsChecked = true;
            if (kv.TryGetValue("addr", out var a)) Addr.Text = a;
            if (kv.TryGetValue("port", out var port)) Port.Text = port;
            if (kv.TryGetValue("setproxy", out var sp)) SetProxy.IsChecked = sp == "1";
            if (kv.TryGetValue("nohttp", out var nh)) NoHttp.IsChecked = nh == "1";
            if (kv.TryGetValue("theme", out var t) && (t == "dark" || t == "light")) themeSetting = t;
        }

        void SaveConfig()
        {
            var lines = new List<string>
            {
                "mode=" + (ServerMode.IsChecked == true ? "server" : "client"),
                "addr=" + (Addr.Text.Trim() == suggested.addr ? "" : Addr.Text.Trim()), // not accepted yet: ask again next time
                "port=" + Port.Text.Trim(),
                "setproxy=" + (SetProxy.IsChecked == true ? "1" : "0"),
                "nohttp=" + (NoHttp.IsChecked == true ? "1" : "0"),
            };
            if (themeSetting != null) lines.Add("theme=" + themeSetting);
            File.WriteAllLines(ConfigFile, lines);
        }
    }
}
