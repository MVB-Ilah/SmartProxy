// Drives the real SmartProxy.exe window through UI Automation, the way a user would.
// The "set Windows proxy" switch is turned off first, so the real system setting is never touched.
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Automation;
using SmartProxy;

static partial class Tests
{
    sealed class App : IDisposable
    {
        public readonly Process Proc;
        public readonly AutomationElement Win;
        public readonly string Dir;

        readonly IDisposable readOnly;

        public App(string exe, string dir, string args = "", System.Collections.Generic.Dictionary<string, string> env = null, bool readOnly = false, bool hidden = false)
        {
            Dir = dir;
            Directory.CreateDirectory(dir);
            System.IO.File.Copy(exe, Path.Combine(dir, "SmartProxy.exe"), true);
            if (readOnly) this.readOnly = DenyWrite(dir);
            var psi = new ProcessStartInfo(Path.Combine(dir, "SmartProxy.exe"), args) { WorkingDirectory = dir, UseShellExecute = false };
            if (env != null) foreach (var kv in env) psi.EnvironmentVariables[kv.Key] = kv.Value;
            Proc = Process.Start(psi);
            if (!hidden) Win = WaitFor(FindWin, "app window");
        }

        public AutomationElement FindWin() => AutomationElement.RootElement.FindFirst(TreeScope.Children,
            new AndCondition(new PropertyCondition(AutomationElement.ProcessIdProperty, Proc.Id),
                             new PropertyCondition(AutomationElement.NameProperty, "SmartProxy")));

        public AutomationElement El(string id) =>
            Win.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.AutomationIdProperty, id));
        public AutomationElement Must(string id) => WaitFor(() => El(id), id);
        public void Click(string id) => ((InvokePattern)Must(id).GetCurrentPattern(InvokePattern.Pattern)).Invoke();
        public void Type(string id, string text) => ((ValuePattern)Must(id).GetCurrentPattern(ValuePattern.Pattern)).SetValue(text);
        public string Value(string id) => ((ValuePattern)Must(id).GetCurrentPattern(ValuePattern.Pattern)).Current.Value;
        public string Text(string id) => Must(id).Current.Name;
        public void Select(string id) => ((SelectionItemPattern)Must(id).GetCurrentPattern(SelectionItemPattern.Pattern)).Select();
        public bool IsOn(string id) => ((TogglePattern)Must(id).GetCurrentPattern(TogglePattern.Pattern)).Current.ToggleState == ToggleState.On;
        public void Toggle(string id) => ((TogglePattern)Must(id).GetCurrentPattern(TogglePattern.Pattern)).Toggle();
        public string File(string name) { var p = Path.Combine(Dir, name); return System.IO.File.Exists(p) ? System.IO.File.ReadAllText(p) : ""; }
        public bool Wait(Func<bool> cond, int ms = 8000)
        {
            var end = DateTime.Now.AddMilliseconds(ms);
            while (DateTime.Now < end) { try { if (cond()) return true; } catch { } Thread.Sleep(100); }
            return false;
        }

        public void Dispose()
        {
            try { if (!Proc.HasExited) { Proc.Kill(); Proc.WaitForExit(5000); } } catch { } // exe stays locked until it is really gone
            readOnly?.Dispose();
        }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);

    // Finds an open Explorer window showing this folder and closes it.
    static bool CloseExplorerAt(string dir)
    {
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application"));
        foreach (dynamic w in shell.Windows())
        {
            string path = null;
            try { path = w.Document.Folder.Self.Path; } catch { }
            if (path != null && string.Equals(path.TrimEnd('\\'), dir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) { w.Quit(); return true; }
        }
        return false;
    }

    static T WaitFor<T>(Func<T> get, string what, int ms = 10000) where T : class
    {
        var end = DateTime.Now.AddMilliseconds(ms);
        while (DateTime.Now < end)
        {
            try { var v = get(); if (v != null) return v; } catch { }
            Thread.Sleep(100);
        }
        throw new TimeoutException("UI element not found: " + what);
    }

    static async Task UiTests(string exe)
    {
        Reset();
        string root = Path.Combine(Core.Dir, "ui");
        int appSocksPort = FreePort(), proxyPort = FreePort();
        var ver = Updates.Show(Version.Parse(FileVersionInfo.GetVersionInfo(exe).FileVersion)); // the exe under test, not this build
        // every app started below asks this fake GitHub, never the real one
        using (var github = new Fake(GitHub(200, "{\"tag_name\":\"v99.0.0\"}")))
        using (var githubSame = new Fake(GitHub(200, "{\"tag_name\":\"v" + ver + "\"}")))
        {
        Environment.SetEnvironmentVariable("SMARTPROXY_UPDATE_REPO", "test/SmartProxy");
        Environment.SetEnvironmentVariable("SMARTPROXY_UPDATE_API", "http://127.0.0.1:" + github.Port);
        // ...and an empty fake tailnet: an app with no address must not find (and fill in) a real machine mid-test
        Environment.SetEnvironmentVariable("SMARTPROXY_TAILSCALE_STATUS", "{\"Peer\":{}}");
        Environment.SetEnvironmentVariable("SMARTPROXY_MY_IP", "203.0.113.9"); // ...and must not ask the real service for its public IP
        // the real app in remote mode refuses loopback, where the fake sites are, so the clients use this one (Reset() lifts the rule)
        var remoteLog = new System.Collections.Generic.List<string>();
        Core.LogSink = l => { lock (remoteLog) remoteLog.Add(l); };
        Core.ConnectDns = h => h == "forced.example" ? Task.FromResult(new[] { System.Net.IPAddress.Loopback }) : System.Net.Dns.GetHostAddressesAsync(h);
        using (var remote = Server.StartSocks("127.0.0.1", 0))
        using (var origin = new Fake(TlsOrHttpEcho))
        using (var server = new App(exe, Path.Combine(root, "server"), env: new System.Collections.Generic.Dictionary<string, string>
            { ["SMARTPROXY_TAILSCALE_STATUS"] = Status(("laptop", "127.0.0.5", true)) }))
        {
            int socksPort = remote.Port;
            // ---- remote machine (SOCKS server) ----
            var ownIp = Core.OwnTailnetIp(Core.TailscaleIps());
            server.Type("Addr", "100.64.9.9:1080");
            server.Select("ServerMode");
            Check(server.Wait(() => server.Value("Addr") == (ownIp == null ? "" : ownIp + ":1080")),
                  "server mode fills in this machine's own tailnet IP (" + (ownIp ?? "none here") + ")");
            server.Select("ClientMode");
            Check(server.Wait(() => server.Value("Addr") == "100.64.9.9:1080"), "back to client mode: the remote address is still there");
            server.Select("ServerMode");
            Check(server.Wait(() => server.El("Port") == null && server.El("SetProxy") == null && server.El("NoHttp") == null && server.El("NewDomain") == null),
                  "server mode hides port, client switches and the box for adding sites");
            Check(server.Text("ListTitle").Contains("Thiết bị") && server.Text("EmptyHint").Contains("Chưa có thiết bị"), "server mode: the list is about devices");
            Check(server.Text("AddrLabel").Contains("IP Tailscale"), "server mode label asks for this machine's Tailscale IP");
            Check(server.El("AutoStartBox") != null, "server mode keeps the start-with-Windows switch");

            server.Type("Addr", "8.8.8.8:1080");
            server.Click("ToggleButton");
            var dialog = WaitFor(() => server.Win.FindFirst(TreeScope.Children,
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window)), "error dialog");
            var msg = string.Join(" ", dialog.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text))
                .Cast<AutomationElement>().Select(e => e.Current.Name));
            Check(msg.Contains("Không bật được") && msg.Contains("8.8.8.8"), "public IP refused with a clear message");
            ((InvokePattern)dialog.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, "OK"))
                .GetCurrentPattern(InvokePattern.Pattern)).Invoke();
            Check(server.Wait(() => server.Text("StatusText") == "Đang tắt"), "after the error the app stays off");

            server.Type("Addr", "127.0.0.1:" + appSocksPort);
            server.Click("ToggleButton");
            Check(server.Wait(() => server.Text("StatusText") == "Đang chạy"), "server: status pill shows 'Đang chạy'");
            Check(server.Wait(() => server.Value("Log").Contains("SOCKS5 server on 127.0.0.1:" + appSocksPort)), "server: log shows it is listening");
            var refused = await SocksRequest(appSocksPort, 1, new byte[] { 1, 127, 0, 0, 1 }, origin.Port);
            lastSocks.Close();
            Check(refused.Length == 10 && refused[1] == 2 && server.Wait(() => server.Value("Log").Contains("TỪ CHỐI 127.0.0.1:" + origin.Port)),
                  "server: the real app refuses an internal address and logs it");
            Check(server.Wait(() => server.Value("Log").Contains("IP công cộng của mạng này: 203.0.113.9")), "server: finds out this network's public IP");
            refused = await SocksRequest(appSocksPort, 1, new byte[] { 1, 203, 0, 113, 9 }, 80);
            lastSocks.Close();
            Check(refused.Length == 10 && refused[1] == 2, "server: ...and refuses it");
            refused = await SocksRequest(appSocksPort, 1, new byte[] { 1, 8, 8, 8, 8 }, 445);
            lastSocks.Close();
            Check(refused.Length == 10 && refused[1] == 2, "server: file-sharing port refused");

            // a device nobody approved yet
            refused = await SocksRequest(appSocksPort, 1, new byte[] { 1, 127, 0, 0, 1 }, origin.Port, "127.0.0.5");
            lastSocks.Close();
            Check(refused.Length == 2 && refused[1] == 0xFF, "server: a new device is turned away");
            AutomationElement named(string n) => server.Win.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, n));
            Check(server.Wait(() => named("laptop") != null && named("127.0.0.5") != null && server.El("AllowButton") != null), "server: it shows up by name and IP, waiting");
            server.Click("AllowButton");
            Check(server.Wait(() => server.File("devices.txt").Contains("127.0.0.5 # laptop") && named("được phép") != null && server.El("AllowButton") == null), "server: 'Cho phép' lets it in and saves it");
            refused = await SocksRequest(appSocksPort, 1, new byte[] { 1, 127, 0, 0, 1 }, origin.Port, "127.0.0.5");
            lastSocks.Close();
            Check(refused.Length == 10, "server: the device is served now (the internal address is still refused: code " + refused.Last() + ")");
            ((InvokePattern)WaitFor(() => server.Must("Sites").FindFirst(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.HelpTextProperty, "Xóa khỏi danh sách")), "remove button").GetCurrentPattern(InvokePattern.Pattern)).Invoke();
            Check(server.Wait(() => !server.File("devices.txt").Contains("127.0.0.5") && server.Text("ListCount") == "0"), "server: × takes the permission away");
            refused = await SocksRequest(appSocksPort, 1, new byte[] { 1, 127, 0, 0, 1 }, origin.Port, "127.0.0.5");
            lastSocks.Close();
            Check(refused.Length == 2, "server: ...and it is turned away again");
            Check(!server.Must("Addr").Current.IsEnabled && !server.Must("ClientMode").Current.IsEnabled, "server: inputs locked while running");

            // ---- blocked machine (client) ----
            using (var client = new App(exe, Path.Combine(root, "client")))
            {
                Check(client.Wait(() => client.El("ClientMode") != null &&
                    ((SelectionItemPattern)client.Must("ClientMode").GetCurrentPattern(SelectionItemPattern.Pattern)).Current.IsSelected),
                      "first run defaults to 'Máy bị chặn'");
                Check(client.Value("Port") == "8899" && client.IsOn("SetProxy"), "first run defaults: port 8899, Windows-proxy switch on");
                Check(client.Wait(() => client.El("EmptyHint") != null && client.Text("ListCount") == "0"), "empty list shows the hint and count 0");

                string runCmd() { using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(AutoStart.KeyPath)) return k?.GetValue("SmartProxy") as string; }
                Check(!client.IsOn("AutoStartBox") && runCmd() == null, "start-with-Windows is off at first");
                client.Toggle("AutoStartBox");
                Check(client.Wait(() => runCmd() == "\"" + Path.Combine(client.Dir, "SmartProxy.exe") + "\" --start --tray"),
                      "start-with-Windows on: Run entry starts this exe with --start --tray");
                Check(client.Wait(() => client.Value("Log").Contains("Đã bật tự chạy")), "start-with-Windows on: logged");
                client.Toggle("AutoStartBox");
                Check(client.Wait(() => runCmd() == null), "start-with-Windows off: Run entry removed");

                client.Toggle("SetProxy"); // keep the real Windows setting untouched
                Check(!client.IsOn("SetProxy"), "switch turns off");
                Check(!client.IsOn("NoHttp"), "keeping plain HTTP off the remote machine is off at first");
                client.Toggle("NoHttp");
                Check(client.Wait(() => client.File("config.ini").Contains("nohttp=1")), "no-HTTP switch saved at once");
                client.Toggle("NoHttp");
                Check(client.Wait(() => client.File("config.ini").Contains("nohttp=0")), "no-HTTP switch off saved");
                client.Type("Addr", "127.0.0.1:" + socksPort);
                client.Type("Port", proxyPort.ToString());
                client.Click("ToggleButton");
                bool on = client.Wait(() => client.Text("StatusText") == "Đang chạy");
                Check(on, "client: status pill shows 'Đang chạy'");
                if (!on) Console.WriteLine("       the app says: " + string.Join(" | ", client.Win.FindAll(TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text)).Cast<AutomationElement>().Select(e => e.Current.Name).Take(5)) + " / log: " + client.Value("Log"));
                Check(client.Wait(() => client.Text("ToggleText") == "Tắt"), "client: big button now says 'Tắt'");
                Check(!client.Must("Addr").Current.IsEnabled && !client.Must("Port").Current.IsEnabled, "client: inputs locked while running");

                Check(await ConnectVia(proxyPort, "127.0.0.1", origin.Port) == TlsEcho, "client: a working site loads directly through the app");

                client.Type("NewDomain", "https://Forced.Example/some/page");
                client.Click("AddButton");
                Check(client.Wait(() => client.Text("ListCount") == "1"), "adding a pasted URL adds one site");
                Check(client.Wait(() => client.Win.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, "forced.example")) != null),
                      "list shows 'forced.example' (URL trimmed, lower-cased)");
                Check(client.Win.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, "luôn")) != null, "site tagged 'luôn'");
                Check(client.Value("NewDomain") == "", "input box cleared after adding");
                Check(client.File("blocked.txt").Contains("forced.example"), "added site saved to blocked.txt");

                Check(await ConnectVia(proxyPort, "forced.example", origin.Port) == TlsEcho, "forced site still loads");
                Check(client.Wait(() => { lock (remoteLog) return remoteLog.Any(l => l.Contains("via forced.example:" + origin.Port)); }), "forced site really went through the SOCKS server");

                var remove = WaitFor(() => client.Must("Sites").FindFirst(TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.HelpTextProperty, "Xóa khỏi danh sách")), "remove button");
                ((InvokePattern)remove.GetCurrentPattern(InvokePattern.Pattern)).Invoke();
                Check(client.Wait(() => client.Text("ListCount") == "0" && client.El("EmptyHint") != null), "× removes the site; empty hint is back");
                Check(!client.File("blocked.txt").Contains("forced.example"), "removal saved to blocked.txt");

                client.Type("NewDomain", "corp.example");
                client.Click("AddButton");
                Check(client.Wait(() => client.File("blocked.txt").Contains("corp.example")), "'Luôn đi vòng' adds to blocked.txt");
                client.Type("NewDomain", "corp.example");
                client.Click("AddDirectButton");
                Check(client.Wait(() => client.File("direct.txt").Contains("corp.example") && !client.File("blocked.txt").Contains("corp.example")
                          && client.Text("ListCount") == "1"), "'Không đi vòng' moves the site to direct.txt");
                Check(client.Win.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, "không vòng")) != null, "site tagged 'không vòng'");
                ((InvokePattern)WaitFor(() => client.Must("Sites").FindFirst(TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.HelpTextProperty, "Xóa khỏi danh sách")), "remove button").GetCurrentPattern(InvokePattern.Pattern)).Invoke();
                Check(client.Wait(() => client.Text("ListCount") == "0" && !client.File("direct.txt").Contains("corp.example")), "× removes it from direct.txt");

                string before = client.File("config.ini");
                client.Click("ThemeButton");
                Check(client.Wait(() => client.File("config.ini").Contains("theme=")), "theme button saves the choice");
                string first = client.File("config.ini").Contains("theme=dark") ? "dark" : "light";
                client.Click("ThemeButton");
                Check(client.Wait(() => client.File("config.ini").Contains("theme=" + (first == "dark" ? "light" : "dark"))), "theme button flips light <-> dark");

                // ---- info tab ----
                client.Select("InfoTab");
                Check(client.Wait(() => client.El("VersionText") != null && client.El("Sites") == null), "Thông tin tab replaces the main page");
                Check(client.Text("VersionText") == "Phiên bản " + ver, "info: version " + ver + " shown");
                Check(client.Value("SettingsPath") == client.Dir.TrimEnd('\\'), "info: settings folder shown");
                client.Click("CheckUpdateButton");
                Check(client.Wait(() => client.Text("UpdateStatus").Contains("Có phiên bản mới: 99.0.0") && client.El("DownloadButton") != null),
                      "info: 'check for updates' finds 99.0.0 and shows the download button");
                Check(client.El("UpdateButton") == null, "release without an exe + SHA-256: no 'Cập nhật ngay', only the release page");
                client.Select("MainTab");
                Check(client.Wait(() => client.El("Sites") != null && client.El("VersionText") == null), "Kết nối tab brings the main page back");
                Check(client.Wait(() => client.Value("Log").Contains("Có phiên bản mới 99.0.0")), "new version noted in the log");

                // ---- tray ----
                var hwnd = new IntPtr(client.Win.Current.NativeWindowHandle);
                var winPat = (WindowPattern)client.Win.GetCurrentPattern(WindowPattern.Pattern);
                winPat.SetWindowVisualState(WindowVisualState.Minimized);
                Check(client.Wait(() => !IsWindowVisible(hwnd)), "minimize hides the window to the tray");
                Check(!client.Proc.HasExited, "app keeps running while in the tray");
                Check(await ConnectVia(proxyPort, "127.0.0.1", origin.Port) == TlsEcho, "proxy keeps working while in the tray");
                var second = Process.Start(new ProcessStartInfo(Path.Combine(client.Dir, "SmartProxy.exe")) { UseShellExecute = false });
                Check(second.WaitForExit(5000), "opening the exe again does not start a second copy");
                Check(client.Wait(() => IsWindowVisible(hwnd) && winPat.Current.WindowVisualState == WindowVisualState.Normal),
                      "opening the exe again brings the hidden window back");

                client.Click("ToggleButton");
                Check(client.Wait(() => client.Text("StatusText") == "Đang tắt" && client.Text("ToggleText") == "Bật"), "client: turning off updates status and button");
                Check(Throws<SocketException>(() => new TcpClient("127.0.0.1", proxyPort)), "client: proxy port closed after turning off");
                Check(client.Must("Addr").Current.IsEnabled, "client: inputs unlocked after turning off");

                ((WindowPattern)client.Win.GetCurrentPattern(WindowPattern.Pattern)).Close();
                Check(client.Wait(() => !IsWindowVisible(hwnd)) && !client.Proc.WaitForExit(1500), "X hides the window to the tray, the app keeps running");
                var cfg = client.File("config.ini");
                Check(cfg.Contains("mode=client") && cfg.Contains("addr=127.0.0.1:" + socksPort) && cfg.Contains("port=" + proxyPort) && cfg.Contains("setproxy=0"),
                      "config.ini remembers mode, address, port and the switch");
            }

            // ---- restart with --start: settings and learned sites come back ----
            System.IO.File.WriteAllText(Path.Combine(root, "client", "learned.txt"), "persisted.example\n");
            // registered to start with Windows, but disabled in Task Manager's Startup tab
            var tmOff = new byte[12];
            tmOff[0] = 3;
            void taskManager(byte[] v) { using (var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(AutoStart.ApprovedPath)) k.SetValue("SmartProxy", v, Microsoft.Win32.RegistryValueKind.Binary); }
            AutoStart.Set(Path.Combine(root, "client", "SmartProxy.exe"), true);
            taskManager(tmOff);
            using (var again = new App(exe, Path.Combine(root, "client"), "--start"))
            {
                Check(!again.IsOn("AutoStartBox"), "disabled in Task Manager: the switch shows off");
                Check(again.Wait(() => again.Value("Log").Contains("bị tắt trong Task Manager")), "disabled in Task Manager: the log explains why");
                again.Toggle("AutoStartBox");
                Check(again.Wait(() => AutoStart.IsOn(Path.Combine(again.Dir, "SmartProxy.exe"))), "switch on: Task Manager's 'Disabled' lifted");

                var winPat = (WindowPattern)again.Win.GetCurrentPattern(WindowPattern.Pattern);
                winPat.SetWindowVisualState(WindowVisualState.Minimized);
                Check(again.Wait(() => again.FindWin() == null), "back in the tray");
                taskManager(tmOff); // the user disables it in Task Manager while the app sits in the tray
                Process.Start(new ProcessStartInfo(Path.Combine(again.Dir, "SmartProxy.exe")) { UseShellExecute = false }).WaitForExit(5000);
                Check(again.Wait(() => again.FindWin() != null && !again.IsOn("AutoStartBox")), "window opened again: the switch re-reads Task Manager and shows off");

                Check(again.Wait(() => again.Text("StatusText") == "Đang chạy"), "--start turns the proxy on by itself");
                Check(again.Value("Addr") == "127.0.0.1:" + socksPort && again.Value("Port") == proxyPort.ToString() && !again.IsOn("SetProxy"),
                      "settings restored on restart");
                Check(again.Wait(() => again.Text("ListCount") == "1" &&
                    again.Win.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, "tự phát hiện")) != null),
                      "learned.txt shown after restart, tagged 'tự phát hiện'");
                Check(await ConnectVia(proxyPort, "127.0.0.1", origin.Port) == TlsEcho, "proxy works after restart");
                again.Proc.Kill();
                again.Proc.WaitForExit(5000);
            }

            // ---- what Windows runs at logon: --start --tray ----
            using (var boot = new App(exe, Path.Combine(root, "client"), "--start --tray", hidden: true))
            {
                bool up = false;
                for (int i = 0; i < 80 && !up; i++)
                {
                    try { up = await ConnectVia(proxyPort, "127.0.0.1", origin.Port) == TlsEcho; } catch { }
                    if (!up) await Task.Delay(100);
                }
                Check(up, "--start --tray: the proxy turns on by itself");
                Check(!boot.Proc.HasExited && boot.FindWin() == null, "--start --tray: no window, only the tray icon");
                Process.Start(new ProcessStartInfo(Path.Combine(boot.Dir, "SmartProxy.exe")) { UseShellExecute = false }).WaitForExit(5000);
                var w = WaitFor(boot.FindWin, "window after opening the exe again");
                Check(w.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.AutomationIdProperty, "StatusText")).Current.Name == "Đang chạy",
                      "--start --tray: opening the exe shows the window, proxy still on");
                ((WindowPattern)w.GetCurrentPattern(WindowPattern.Pattern)).Close();
                Check(boot.Wait(() => boot.FindWin() == null) && !boot.Proc.WaitForExit(1500), "--start --tray: X hides the window again, the app keeps running");
                Check(await ConnectVia(proxyPort, "127.0.0.1", origin.Port) == TlsEcho, "--start --tray: proxy still works after X");
            }

            // ---- a remote machine the app found by itself: used only after the user agrees ----
            TcpListener offered = new TcpListener(System.Net.IPAddress.Parse("127.0.0.77"), 1080); // the app always looks on port 1080
            offered.Start();
            _ = Task.Run(async () => { try { while (true) { var c = await offered.AcceptTcpClientAsync(); _ = Core.HandleSocks(c); } } catch { } });
            using (var ask = new App(exe, Path.Combine(root, "ask"), env: new System.Collections.Generic.Dictionary<string, string>
                { ["SMARTPROXY_TAILSCALE_STATUS"] = Status(("stranger", "127.0.0.77", true)) }))
            {
                AutomationElement box() => ask.Win.FindFirst(TreeScope.Children, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window));
                void press(string id) => ((InvokePattern)WaitFor(box, "question").FindFirst(TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.AutomationIdProperty, id)).GetCurrentPattern(InvokePattern.Pattern)).Invoke(); // 6 = Yes, 7 = No
                ask.Toggle("SetProxy");
                ask.Type("Port", proxyPort.ToString());
                Check(ask.Wait(() => ask.Value("Addr") == "127.0.0.77:1080"), "found machine: address filled in");
                ask.Click("ThemeButton");
                Check(ask.Wait(() => ask.File("config.ini").Contains("theme=")) && !ask.File("config.ini").Contains("127.0.0.77"), "found machine: not saved before the user agrees");
                ask.Click("ToggleButton");
                press("7");
                Check(ask.Wait(() => box() == null) && ask.Text("StatusText") == "Đang tắt", "found machine: 'No' leaves the app off");
                ask.Click("ToggleButton");
                press("6");
                Check(ask.Wait(() => ask.Text("StatusText") == "Đang chạy") && ask.File("config.ini").Contains("127.0.0.77"), "found machine: 'Yes' starts and remembers it");
                ask.Click("ToggleButton");
                Check(ask.Wait(() => ask.Text("StatusText") == "Đang tắt"), "found machine: off again");
                ask.Click("ToggleButton");
                Check(ask.Wait(() => ask.Text("StatusText") == "Đang chạy"), "found machine: not asked twice");
            }
            offered.Stop();

            // ---- invalid input ----
            using (var bad = new App(exe, Path.Combine(root, "bad"),
                env: new System.Collections.Generic.Dictionary<string, string> { ["SMARTPROXY_UPDATE_API"] = "http://127.0.0.1:" + githubSame.Port }))
            {
                bad.Toggle("SetProxy");
                bad.Type("Addr", "");
                bad.Click("ToggleButton");
                var d = WaitFor(() => bad.Win.FindFirst(TreeScope.Children, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window)), "empty-address dialog");
                Check(d != null, "empty address shows an error instead of starting");
                ((InvokePattern)d.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, "OK"))
                    .GetCurrentPattern(InvokePattern.Pattern)).Invoke();

                var self = Core.LocalIps().First(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !System.Net.IPAddress.IsLoopback(a));
                bad.Type("Addr", self + ":1080");
                bad.Click("ToggleButton");
                d = WaitFor(() => bad.Win.FindFirst(TreeScope.Children, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window)), "own-IP dialog");
                var selfMsg = string.Join(" ", d.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text))
                    .Cast<AutomationElement>().Select(e => e.Current.Name));
                Check(selfMsg.Contains("chính máy này") && selfMsg.Contains(self.ToString()), $"client pointed at this machine's own IP ({self}) refused with a clear message");
                ((InvokePattern)d.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, "OK"))
                    .GetCurrentPattern(InvokePattern.Pattern)).Invoke();

                bad.Type("Addr", "127.0.0.1:" + socksPort);
                bad.Type("Port", "abc");
                bad.Click("ToggleButton");
                d = WaitFor(() => bad.Win.FindFirst(TreeScope.Children, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window)), "bad-port dialog");
                Check(d != null, "non-numeric port shows an error");
                ((InvokePattern)d.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, "OK"))
                    .GetCurrentPattern(InvokePattern.Pattern)).Invoke();
                Check(bad.Wait(() => bad.Text("StatusText") == "Đang tắt"), "still off after bad input");

                bad.Type("Port", proxyPort.ToString());
                var busy = new TcpListener(System.Net.IPAddress.Loopback, proxyPort);
                try
                {
                    busy.Start();
                    bad.Click("ToggleButton");
                    d = WaitFor(() => bad.Win.FindFirst(TreeScope.Children, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window)), "port-busy dialog");
                    Check(d != null, "port already in use shows an error");
                    ((InvokePattern)d.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, "OK"))
                        .GetCurrentPattern(InvokePattern.Pattern)).Invoke();
                }
                finally { busy.Stop(); }

                bad.Select("InfoTab");
                bad.Click("CheckUpdateButton");
                Check(bad.Wait(() => bad.Text("UpdateStatus") == "Bạn đang dùng phiên bản mới nhất (" + ver + ")." && bad.El("DownloadButton") == null),
                      "info: same version on GitHub -> 'mới nhất', no download button");

                bad.Select("MainTab");
                bad.Type("Addr", "127.0.0.1:" + socksPort);
                bad.Click("ToggleButton");
                Check(bad.Wait(() => bad.Text("StatusText") == "Đang chạy"), "quit button: proxy on before quitting");
                bad.Click("QuitButton");
                Check(bad.Proc.WaitForExit(5000), "quit button exits the app for real");
                Check(Throws<SocketException>(() => new TcpClient("127.0.0.1", proxyPort)), "quit button: proxy port closed");
            }

            // ---- one-click update ----
            // the exe under test pretends to be 1.0.0; the fake release is the same exe, tagged with its real version
            var exeBytes = System.IO.File.ReadAllBytes(exe);
            string exeSha;
            using (var h = System.Security.Cryptography.SHA256.Create()) exeSha = BitConverter.ToString(h.ComputeHash(exeBytes)).Replace("-", "").ToLowerInvariant();
            const string assetUrl = "http://127.0.0.1:{port}/test/SmartProxy/releases/download/v/SmartProxy.exe";
            using (var relBad = new Fake(GitHubWithExe(ReleaseJson("v" + ver, assetUrl, "sha256:" + new string('a', 64)), exeBytes)))
            using (var upBad = new App(exe, Path.Combine(root, "update-bad"),
                env: new System.Collections.Generic.Dictionary<string, string> { ["SMARTPROXY_UPDATE_API"] = "http://127.0.0.1:" + relBad.Port, ["SMARTPROXY_FAKE_VERSION"] = "1.0.0" }))
            {
                upBad.Select("InfoTab");
                upBad.Click("CheckUpdateButton");
                Check(upBad.Wait(() => upBad.El("UpdateButton") != null && upBad.El("DownloadButton") != null),
                      "update: release with exe + SHA-256 shows 'Cập nhật ngay' next to the release page button");
                upBad.Click("UpdateButton");
                Check(upBad.Wait(() => upBad.Text("UpdateStatus").Contains("Không cập nhật được: file tải về sai mã SHA-256")),
                      "update: wrong SHA-256 is refused and said so");
                Check(!upBad.Proc.HasExited && System.IO.File.ReadAllBytes(Path.Combine(upBad.Dir, "SmartProxy.exe")).SequenceEqual(exeBytes)
                      && !System.IO.File.Exists(Path.Combine(upBad.Dir, "SmartProxy.new.exe")) && !System.IO.File.Exists(Path.Combine(upBad.Dir, "SmartProxy.old.exe")),
                      "update: after a refused download the app keeps running, exe untouched, no files left");
                Check(upBad.Must("UpdateButton").Current.IsEnabled, "update: button usable again after a failure");
            }

            using (var relForged = new Fake(GitHubWithExe(ReleaseJson("v" + ver, assetUrl, "sha256:" + exeSha), exeBytes, Sign(new byte[] { 1 }))))
            using (var upForged = new App(exe, Path.Combine(root, "update-forged"),
                env: new System.Collections.Generic.Dictionary<string, string> { ["SMARTPROXY_UPDATE_API"] = "http://127.0.0.1:" + relForged.Port, ["SMARTPROXY_FAKE_VERSION"] = "1.0.0" }))
            {
                upForged.Select("InfoTab");
                upForged.Click("CheckUpdateButton");
                upForged.Click("UpdateButton");
                Check(upForged.Wait(() => upForged.Text("UpdateStatus").Contains("chữ ký của bản mới không đúng")), "update: a release not signed with the release key is refused and said so");
                Check(!upForged.Proc.HasExited && System.IO.File.ReadAllBytes(Path.Combine(upForged.Dir, "SmartProxy.exe")).SequenceEqual(exeBytes)
                      && !System.IO.File.Exists(Path.Combine(upForged.Dir, "SmartProxy.new.exe")), "update: ...nothing changed on disk");
            }

            using (var rel = new Fake(GitHubWithExe(ReleaseJson("v" + ver, assetUrl, "sha256:" + exeSha), exeBytes)))
            {
                var upEnv = new System.Collections.Generic.Dictionary<string, string> { ["SMARTPROXY_UPDATE_API"] = "http://127.0.0.1:" + rel.Port, ["SMARTPROXY_FAKE_VERSION"] = "1.0.0" };
                string upDir = Path.Combine(root, "update"), upExe = Path.Combine(upDir, "SmartProxy.exe");
                Process fresh = null;
                try
                {
                    using (var up = new App(exe, upDir, env: upEnv))
                    {
                        up.Toggle("SetProxy");
                        up.Type("Addr", "127.0.0.1:" + socksPort);
                        up.Type("Port", proxyPort.ToString());
                        up.Click("ToggleButton");
                        Check(up.Wait(() => up.Text("StatusText") == "Đang chạy"), "update: proxy on before updating");
                        up.Select("InfoTab");
                        up.Click("CheckUpdateButton");
                        up.Click("UpdateButton");
                        Check(up.Proc.WaitForExit(15000), "update: the old copy quits after downloading");
                        Check(up.Wait(() => (fresh = Process.GetProcessesByName("SmartProxy").FirstOrDefault(pr =>
                              { try { return string.Equals(pr.MainModule.FileName, upExe, StringComparison.OrdinalIgnoreCase); } catch { return false; } })) != null, 10000),
                              "update: the new copy starts from the same path");
                        Check(up.Wait(() => !System.IO.File.Exists(Path.Combine(upDir, "SmartProxy.old.exe")), 10000)
                              && !System.IO.File.Exists(Path.Combine(upDir, "SmartProxy.new.exe")) && System.IO.File.ReadAllBytes(upExe).SequenceEqual(exeBytes),
                              "update: new exe in place, SmartProxy.old.exe cleaned up by the new copy");
                        Check(up.Wait(() => { try { using (new TcpClient("127.0.0.1", proxyPort)) return true; } catch { return false; } }, 10000)
                              && await ConnectVia(proxyPort, "127.0.0.1", origin.Port) == TlsEcho,
                              "update: the proxy was on, so the new copy turns it back on");
                        Check(up.File("config.ini").Contains("setproxy=0"), "update: settings kept (Windows-proxy switch still off)");
                    }
                }
                finally { try { if (fresh != null && !fresh.HasExited) { fresh.Kill(); fresh.WaitForExit(5000); } } catch { } }
            }

            // ---- exe in a read-only folder: settings go to AppData ----
            string appData = Path.Combine(root, "appdata"), fbDir = Path.Combine(appData, "SmartProxy"), roDir = Path.Combine(root, "readonly");
            Directory.CreateDirectory(roDir);
            System.IO.File.WriteAllText(Path.Combine(roDir, "blocked.txt"), "shipped.example\n");
            using (var ro = new App(exe, roDir, env: new System.Collections.Generic.Dictionary<string, string> { ["APPDATA"] = appData, ["SMARTPROXY_UPDATE_REPO"] = " " }, readOnly: true))
            {
                Check(ro.Wait(() => ro.Value("Log").Contains("cài đặt lưu tại " + fbDir)), "read-only exe folder: the log says where settings are saved");
                Check(ro.Value("Log").Contains("Đã chép blocked.txt cạnh exe sang " + fbDir), "read-only exe folder: the log says blocked.txt was copied");
                Check(ro.Wait(() => ro.Text("ListCount") == "1" &&
                    ro.Win.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, "shipped.example")) != null),
                      "read-only exe folder: blocked.txt next to the exe shows up in the list");
                ro.Type("NewDomain", "ro.example");
                ro.Click("AddButton");
                ro.Click("ThemeButton");
                Check(ro.Wait(() => System.IO.File.Exists(Path.Combine(fbDir, "config.ini")) &&
                                    System.IO.File.ReadAllText(Path.Combine(fbDir, "blocked.txt")).Contains("ro.example") &&
                                    System.IO.File.ReadAllText(Path.Combine(fbDir, "blocked.txt")).Contains("shipped.example")),
                      "read-only exe folder: list (copied + added) and config.ini saved in AppData");
                ro.Select("InfoTab");
                Check(ro.Wait(() => ro.Value("SettingsPath") == fbDir), "info: settings folder shows the AppData path");
                Check(ro.Text("UpdateStatus").Contains("chưa gắn nơi phát hành") && !ro.Must("CheckUpdateButton").Current.IsEnabled,
                      "info: no release repo set -> says so, check button off");
                ro.Select("MainTab");
                ro.Click("FolderButton");
                Check(ro.Wait(() => CloseExplorerAt(fbDir)), "folder button opens the settings folder (AppData) in Explorer");
                Check(Directory.GetFiles(ro.Dir).Length == 2 &&System.IO.File.ReadAllText(Path.Combine(roDir, "blocked.txt")) == "shipped.example\n",
                      "read-only exe folder: nothing written next to the exe");
            }
        }
        }
    }
}
