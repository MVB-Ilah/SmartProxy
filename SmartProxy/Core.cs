// Smart proxy core: try each site directly; if it is blocked, send it through a SOCKS5 server
// on another machine in the tailnet. No UI code here, so the tests can compile this file alone.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SmartProxy
{
    public static class Core
    {
        public static int TimeoutMs = 4000;                         // direct connect / TLS reply wait before calling it blocked
        public static TimeSpan Retest = TimeSpan.FromMinutes(30);   // retry a learned-blocked site directly after this
        public static int SocksTimeoutMs = 12000;                   // SOCKS reply waits for the server's own connect (up to 10 s)
        public static string Dir = PickDir(AppDomain.CurrentDomain.BaseDirectory,
            Path.Combine(Environment.GetEnvironmentVariable("APPDATA") ?? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "SmartProxy"));
        public static string LearnedFile => Path.Combine(Dir, "learned.txt"); // found automatically; retested
        public static string ForcedFile => Path.Combine(Dir, "blocked.txt");  // added by hand; always via tailnet
        public static string DirectFile => Path.Combine(Dir, "direct.txt");   // added by hand; never leaves this network
        public static readonly ConcurrentDictionary<string, DateTime> Blocked = new ConcurrentDictionary<string, DateTime>();
        public static readonly ConcurrentDictionary<string, byte> Forced = new ConcurrentDictionary<string, byte>(); // a set
        public static readonly ConcurrentDictionary<string, byte> Direct = new ConcurrentDictionary<string, byte>(); // a set
        public static Action<string> LogSink = Console.WriteLine;  // the GUI swaps this out
        internal static Func<string, int, Task<TcpClient>> OpenDirect = (h, p) => Connect(h, p, TimeoutMs); // test hook
        // The network's own proxy (e.g. a company proxy set in Windows before we replaced it): "direct" goes through it.
        internal static (string host, int port)? Upstream;
        internal static string[] Bypass = new string[0]; // its exceptions (Windows ProxyOverride): really direct
        // A VPN's DNS may answer with an internal IP that this VPN can't reach; the public answer often works.
        public static readonly ConcurrentDictionary<string, (IPAddress ip, DateTime when)> Rerouted = new ConcurrentDictionary<string, (IPAddress, DateTime)>();
        internal static Func<string, Task<IPAddress[]>> SystemDns = Dns.GetHostAddressesAsync;              // test hook
        internal static Func<string, Task<IPAddress[]>> PublicDns = h => QueryA(h, "1.1.1.1", 2000);        // test hook
        internal static Func<string, Task<IPAddress[]>> ConnectDns = Dns.GetHostAddressesAsync;             // test hook
        internal static string SocksHost;
        internal static int SocksPort;
        static readonly object saveLock = new object();
        static readonly Encoding Latin1 = Encoding.GetEncoding("ISO-8859-1");

        public static void Log(string msg) => LogSink(DateTime.Now.ToString("HH:mm:ss ") + msg);

        // Settings live next to the exe (portable); if that folder is read-only (e.g. Program Files), in AppData.
        internal static bool CopiedForced; // set by PickDir, which runs before any log sink exists; the window logs it

        internal static string PickDir(string exeDir, string fallback)
        {
            CopiedForced = false;
            try
            {
                var probe = Path.Combine(exeDir, ".write-test-" + Guid.NewGuid().ToString("N"));
                File.WriteAllText(probe, "");
                File.Delete(probe);
                return exeDir;
            }
            catch (Exception e) when (e is UnauthorizedAccessException || e is IOException)
            {
                Directory.CreateDirectory(fallback);
                // a list shipped next to the exe seeds AppData once; never overwrite what the user has there
                foreach (var name in new[] { "blocked.txt", "direct.txt" })
                {
                    string src = Path.Combine(exeDir, name), dst = Path.Combine(fallback, name);
                    try { if (File.Exists(src) && !File.Exists(dst)) { File.Copy(src, dst); if (name == "blocked.txt") CopiedForced = true; } }
                    catch (Exception ce) when (ce is UnauthorizedAccessException || ce is IOException) { } // unreadable: start empty
                }
                return fallback;
            }
        }

        // ---------- remote mode: who may use it, and for what ----------

        public static string DevicesFile => Path.Combine(Dir, "devices.txt"); // "100.x.y.z # name", one per line
        public static string PortsFile => Path.Combine(Dir, "ports.txt");     // non-web ports opened again, one per line
        public static readonly ConcurrentDictionary<string, string> Devices = new ConcurrentDictionary<string, string>(); // tailnet IP -> name
        public static readonly ConcurrentDictionary<string, string> Waiting = new ConcurrentDictionary<string, string>(); // not allowed yet; name null while it is looked up
        static HashSet<int> openPorts = new HashSet<int>();

        // Not used by websites, but by worms, spam and password guessing: this machine's address must not be lent for that.
        static readonly HashSet<int> RiskyPorts = new HashSet<int> { 21, 22, 23, 25, 111, 135, 137, 138, 139, 389, 445, 465, 587, 636, 1433, 1521, 2049,
            2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 11211, 27017 };

        internal static bool PortAllowed(int port) => !RiskyPorts.Contains(port) || openPorts.Contains(port);

        public static void LoadServeLists()
        {
            if (File.Exists(DevicesFile))
                foreach (var l in File.ReadAllLines(DevicesFile))
                {
                    var p = l.Split(new[] { '#' }, 2);
                    if (IPAddress.TryParse(p[0].Trim(), out var ip)) Devices[ip.ToString()] = p.Length > 1 ? p[1].Trim() : ip.ToString();
                }
            openPorts = new HashSet<int>(ReadDomains(PortsFile).Select(l => int.TryParse(l, out var n) ? n : -1));
        }

        public static void SaveDevices()
        {
            lock (saveLock)
                File.WriteAllLines(DevicesFile, new[] { "# Tailnet devices that may use this machine (remote mode), one IP per line." }
                    .Concat(Devices.OrderBy(d => d.Key).Select(d => d.Key + " # " + d.Value)));
        }

        // Tailscale proves who is behind a tailnet IP, so the IP is enough to recognize a device.
        internal static bool DeviceAllowed(IPAddress from)
        {
            if (from.IsIPv4MappedToIPv6) from = from.MapToIPv4();
            var ip = from.ToString();
            if (from.Equals(IPAddress.Loopback) || from.Equals(IPAddress.IPv6Loopback) || Devices.ContainsKey(ip)) return true;
            if (Waiting.Count < 100 && Waiting.TryAdd(ip, null)) Announce(ip);
            return false;
        }

        static async void Announce(string ip)
        {
            string name = null;
            try { name = OnlinePeers(await TailscaleJson()).FirstOrDefault(p => p.ip == ip).name; } catch { }
            name = new string((name ?? ip).Where(c => !char.IsControl(c)).ToArray());
            if (Waiting.TryUpdate(ip, name, null)) Log($"Thiết bị {name} ({ip}) muốn dùng máy này nhưng chưa được cho phép");
        }

        // The home router answers on its public IP too, sometimes with its admin page. Only an outside service knows that IP.
        internal static volatile IPAddress[] MyPublicIps = new IPAddress[0];
        internal static Func<Task<IPAddress[]>> AskMyIp = () =>
        {
            var fake = Environment.GetEnvironmentVariable("SMARTPROXY_MY_IP"); // the UI tests never ask the real service
            return fake != null ? Task.FromResult(new[] { IPAddress.Parse(fake) }) : QueryA("myip.opendns.com", "208.67.222.222", 2000);
        };
        internal static Task MyIpTask; // the last lookup; repeated every 10 minutes because the provider may change the IP
        static DateTime myIpAt;
        static readonly object myIpLock = new object();

        internal static Task FreshMyIp()
        {
            lock (myIpLock)
            {
                if (MyIpTask != null && DateTime.UtcNow - myIpAt < TimeSpan.FromMinutes(10)) return MyIpTask;
                myIpAt = DateTime.UtcNow;
                return MyIpTask = LookUpMyIp(first: MyIpTask == null);
            }
        }

        static async Task LookUpMyIp(bool first)
        {
            IPAddress[] ips;
            try { ips = await AskMyIp(); } catch { ips = new IPAddress[0]; }
            if (ips.Length == 0)
            {
                if (first) Log("Không hỏi được IP công cộng của mạng này, nên chưa chặn được trang quản trị router qua IP đó");
                return; // keep what was known
            }
            if (!ips.SequenceEqual(MyPublicIps)) Log("IP công cộng của mạng này: " + string.Join(", ", ips.Select(i => i.ToString())) + " (không mở cho tailnet)");
            MyPublicIps = ips;
        }

        // ---------- lists ----------

        static IEnumerable<string> ReadDomains(string path) =>
            !File.Exists(path) ? Enumerable.Empty<string>() :
            File.ReadAllLines(path)
                .Select(l => l.Split('#')[0].Trim().ToLowerInvariant())
                .Select(l => l.StartsWith("*.") ? l.Substring(2) : l)
                .Where(l => l.Length > 0);

        public static void LoadLists()
        {
            foreach (var h in ReadDomains(ForcedFile)) Forced[h] = 0;
            foreach (var h in ReadDomains(DirectFile)) Direct[h] = 0;
            foreach (var h in ReadDomains(LearnedFile)) Blocked.TryAdd(h, DateTime.UtcNow); // via tailnet now, retest later
            LoadServeLists();
        }

        public static void SaveLearned()
        {
            lock (saveLock) File.WriteAllLines(LearnedFile, Blocked.Keys.OrderBy(h => h));
        }

        public static void SaveForced()
        {
            lock (saveLock)
                File.WriteAllLines(ForcedFile, new[] { "# Domains that always go via tailnet (subdomains too), one per line." }
                    .Concat(Forced.Keys.OrderBy(h => h)));
        }

        public static void SaveDirect()
        {
            lock (saveLock)
                File.WriteAllLines(DirectFile, new[] { "# Domains that never go via tailnet or public DNS (subdomains too), one per line. Wins over blocked.txt." }
                    .Concat(Direct.Keys.OrderBy(h => h)));
        }

        public static bool IsForced(string host) => InList(Forced, host);
        public static bool IsDirect(string host) => InList(Direct, host);

        static bool InList(ConcurrentDictionary<string, byte> list, string host)
        {
            var parts = host.ToLowerInvariant().TrimEnd('.').Split('.');
            for (int i = 0; i < parts.Length; i++)
                if (list.ContainsKey(string.Join(".", parts, i, parts.Length - i))) return true;
            return false;
        }

        public static (string host, int port) HostPort(string s, int defaultPort)
        {
            int i = s.LastIndexOf(':');
            if (i < 0 || s.EndsWith("]")) return (s.Trim('[', ']'), defaultPort);
            return (s.Substring(0, i).Trim('[', ']'), int.Parse(s.Substring(i + 1)));
        }

        public static void CheckServeAddr(string host)
        {
            // An open SOCKS server on a public IP gets abused within hours: only allow tailnet/loopback.
            var ok = IPAddress.TryParse(host, out var ip) && (IPAddress.IsLoopback(ip) || IsTailnet(ip));
            if (!ok) throw new ArgumentException($"SOCKS server phải nghe trên IP Tailscale của máy này (100.x.y.z), không phải \"{host}\"");
        }

        static bool IsTailnet(IPAddress ip)
        {
            var b = ip.GetAddressBytes();
            return (b.Length == 4 && b[0] == 100 && (b[1] & 0xC0) == 64)                           // 100.64.0.0/10
                   || (b.Length == 16 && b[0] == 0xfd && b[1] == 0x7a && b[2] == 0x11 && b[3] == 0x5c
                       && b[4] == 0xa1 && b[5] == 0xe0);                                         // fd7a:115c:a1e0::/48
        }

        // The remote's tailnet IP is the one the client side uses, so it is easy to type here by mistake:
        // a tailnet IP of another machine becomes this machine's own. Anything else is left for CheckServeAddr.
        public static string ServeHost(string host, IEnumerable<IPAddress> mine)
        {
            if (!IPAddress.TryParse(host, out var ip) || !IsTailnet(ip) || mine.Contains(ip)) return host;
            var own = OwnTailnetIp(mine);
            if (own == null)
                throw new ArgumentException($"{host} là IP Tailscale của máy khác, còn máy này chưa có IP Tailscale (Tailscale đã bật và đăng nhập chưa?)");
            return own;
        }

        // The client must point at the remote machine; this machine's own IP (also easy to type) leads nowhere.
        public static void CheckSocksTarget(string host, IEnumerable<IPAddress> mine)
        {
            if (IPAddress.TryParse(host, out var ip) && !IPAddress.IsLoopback(ip) && mine.Contains(ip))
                throw new ArgumentException($"{host} là IP của chính máy này. Hãy nhập IP Tailscale của máy ở xa (máy đang chạy chế độ Máy ở xa).");
        }

        // ---------- finding the remote machine ----------

        // Output of "tailscale status --json", or null when Tailscale isn't installed or running. Test hook.
        internal static Func<Task<string>> TailscaleJson = () => Task.Run(() =>
        {
            // the UI tests start the real exe: they hand it a fake status so it never probes the real tailnet
            var fake = Environment.GetEnvironmentVariable("SMARTPROXY_TAILSCALE_STATUS");
            if (fake != null) return fake;
            // only the installed one: a bare "tailscale" would also run a tailscale.exe planted next to this app
            var exe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Tailscale", "tailscale.exe");
            if (!File.Exists(exe)) return null;
            try
            {
                var psi = new System.Diagnostics.ProcessStartInfo(exe, "status --json")
                { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true, StandardOutputEncoding = Encoding.UTF8 };
                using (var p = System.Diagnostics.Process.Start(psi))
                {
                    var read = p.StandardOutput.ReadToEndAsync();
                    if (!p.WaitForExit(5000)) { p.Kill(); return null; }
                    return p.ExitCode == 0 ? read.Result : null;
                }
            }
            catch (Exception e) when (e is System.ComponentModel.Win32Exception || e is InvalidOperationException) { return null; }
        });

#pragma warning disable 0649 // filled in by the JSON serializer
        [System.Runtime.Serialization.DataContract] sealed class TsStatus
        {
            [System.Runtime.Serialization.DataMember] public Dictionary<string, TsPeer> Peer;
        }

        [System.Runtime.Serialization.DataContract] sealed class TsPeer
        {
            [System.Runtime.Serialization.DataMember] public string HostName;
            [System.Runtime.Serialization.DataMember] public string DNSName; // "minhvb-z690.tailxxxx.ts.net.": unique, unlike HostName
            [System.Runtime.Serialization.DataMember] public string[] TailscaleIPs;
            [System.Runtime.Serialization.DataMember] public bool Online;
        }
#pragma warning restore 0649

        internal static List<(string ip, string name)> OnlinePeers(string json)
        {
            if (string.IsNullOrEmpty(json)) return new List<(string, string)>();
            var ser = new System.Runtime.Serialization.Json.DataContractJsonSerializer(typeof(TsStatus),
                new System.Runtime.Serialization.Json.DataContractJsonSerializerSettings { UseSimpleDictionaryFormat = true });
            TsStatus st;
            using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(json))) st = (TsStatus)ser.ReadObject(ms);
            return (st?.Peer?.Values ?? Enumerable.Empty<TsPeer>())
                .Where(p => p != null && p.Online)
                .Select(p => (ip: p.TailscaleIPs?.FirstOrDefault(s => IPAddress.TryParse(s, out var a) && a.AddressFamily == AddressFamily.InterNetwork),
                              name: string.IsNullOrEmpty(p.DNSName) ? p.HostName : p.DNSName.Split('.')[0]))
                .Where(p => p.ip != null)
                .Select(p => (p.ip, p.name ?? p.ip))
                .ToList();
        }

        // A SOCKS5 server answers the greeting with 05 00, or 05 FF when it has not allowed this machine yet; nothing else is sent.
        internal static async Task<bool> IsSocksServer(string ip, int port)
        {
            try
            {
                using (var c = await Connect(ip, port, 2000))
                {
                    var s = c.GetStream();
                    await s.WriteAsync(new byte[] { 5, 1, 0 }, 0, 3);
                    var r = ReadExactly(s, 2);
                    return await Task.WhenAny(r, Task.Delay(2000)) == r && r.Result[0] == 5 && (r.Result[1] == 0 || r.Result[1] == 0xFF);
                }
            }
            catch { return false; }
        }

        /// <summary>Online tailnet machines with a SOCKS server on the port, i.e. running the remote mode.</summary>
        public static async Task<List<(string ip, string name)>> FindServers(int port)
        {
            var peers = OnlinePeers(await TailscaleJson());
            var ok = await Task.WhenAll(peers.Select(p => IsSocksServer(p.ip, port)));
            return peers.Where((p, i) => ok[i]).ToList();
        }

        public static string OwnTailnetIp(IEnumerable<IPAddress> mine) =>
            mine.Where(IsTailnet).OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).FirstOrDefault()?.ToString();

        static IEnumerable<System.Net.NetworkInformation.NetworkInterface> UpAdapters() =>
            System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up);

        public static IPAddress[] LocalIps() => UpAdapters()
            .SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(u => u.Address).ToArray();

        // By adapter, not by range: some Internet providers hand out 100.64.0.0/10 addresses too, and there a
        // SOCKS server without a password would be open to the provider's other customers.
        public static IPAddress[] TailscaleIps() => UpAdapters()
            .Where(n => (n.Name + " " + n.Description).IndexOf("Tailscale", StringComparison.OrdinalIgnoreCase) >= 0)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(u => u.Address).Where(IsTailnet).ToArray();

        // ---------- network helpers ----------

        // Tries every address of the name at once and keeps the first that answers: one dead address
        // (e.g. an internal IP that a VPN's DNS lists first) must not use up the whole wait.
        // allow: checked on the very addresses connected to, so a name can't resolve to something else afterwards.
        internal static async Task<TcpClient> Connect(string host, int port, int timeoutMs, Func<IPAddress, bool> allow = null)
        {
            var deadline = Task.Delay(timeoutMs);
            IPAddress[] addrs;
            if (IPAddress.TryParse(host, out var literal)) addrs = new[] { literal };
            else
            {
                var dns = ConnectDns(host);
                if (await Task.WhenAny(dns, deadline) != dns) throw new TimeoutException("connect timeout");
                addrs = await dns;
                if (addrs.Length == 0) throw new SocketException(11001); // host not found
            }
            if (allow != null && (addrs = addrs.Where(allow).ToArray()).Length == 0) throw new UnauthorizedAccessException("internal address");
            var clients = addrs.Select(_ => new TcpClient(AddressFamily.InterNetworkV6) { Client = { DualMode = true } }).ToList(); // reach IPv4 and IPv6 alike
            var tries = clients.Select((c, i) => c.ConnectAsync(addrs[i], port)).ToList();
            var pending = new List<Task>(tries);
            Exception last = null;
            TcpClient won = null;
            while (pending.Count > 0 && won == null)
            {
                var done = await Task.WhenAny(pending.Append(deadline));
                if (done == deadline) break;
                pending.Remove(done);
                if (done.Status == TaskStatus.RanToCompletion) won = clients[tries.IndexOf((Task)done)];
                else last = done.Exception?.InnerException;
            }
            foreach (var c in clients.Where(c => c != won)) c.Close(); // aborts the attempts still waiting
            foreach (var t in pending) _ = t.ContinueWith(x => x.Exception, TaskContinuationOptions.OnlyOnFaulted); // observed, not rethrown
            if (won == null) throw pending.Count > 0 || last == null ? new TimeoutException("connect timeout") : last;
            won.NoDelay = true;
            return won;
        }

        // server/bypass as Windows stores them: "host:port", "http://host:port" or "http=h:p;https=h:p"; "a.com;*.b.com;<local>"
        public static void SetUpstream(string server, string bypass)
        {
            Upstream = null;
            Intranet.Clear(); // learned against the previous network's proxy
            Bypass = (bypass ?? "").Split(';').Select(b => b.Trim()).Where(b => b.Length > 0).ToArray();
            var entries = (server ?? "").Split(';').Select(e => e.Trim()).ToArray();
            var s = entries.FirstOrDefault(e => e.StartsWith("https=", StringComparison.OrdinalIgnoreCase))
                    ?? entries.FirstOrDefault(e => e.StartsWith("http=", StringComparison.OrdinalIgnoreCase))
                    ?? entries.FirstOrDefault(e => e.Length > 0 && !e.Contains("="));
            if (s == null) return; // none, or only socks=/ftp=
            s = s.Substring(s.IndexOf('=') + 1);
            int k = s.IndexOf("://");
            if (k >= 0) s = s.Substring(k + 3);
            var up = HostPort(s.TrimEnd('/'), 80);
            // a loopback proxy nobody listens on is a leftover (ours on an old port, or a closed tool): no way out there
            if (IsLoopback(up.host) && !System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties()
                    .GetActiveTcpListeners().Any(ep => ep.Port == up.port))
            {
                Log($"Bỏ qua proxy Windows {server}: không có gì đang chạy ở đó");
                return;
            }
            Upstream = up;
        }

        static bool IsLoopback(string host) =>
            host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip));

        // like Windows, loopback never goes through the proxy, listed or not
        internal static bool Bypassed(string host) => IsLoopback(host) || Bypass.Any(b => b == "<local>" ? !host.Contains(".") && !host.Contains(":")
            : System.Text.RegularExpressions.Regex.IsMatch(host, "^" + System.Text.RegularExpressions.Regex.Escape(b).Replace(@"\*", ".*") + "$",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase));

        // decided on the site's name: a public-IP retry for a bypassed site must stay direct too
        internal static bool ViaProxy(string host) => Upstream != null && !Bypassed(host) && !Intranet.ContainsKey(host);

        // intranet sites the network's proxy turned away but that answered directly: direct from then on (a set)
        internal static readonly ConcurrentDictionary<string, byte> Intranet = new ConcurrentDictionary<string, byte>();

        // shortcut: CONNECT even for port 80; a proxy that only allows CONNECT to 443 sends plain-HTTP sites via tailnet
        static async Task<TcpClient> ViaUpstream(string host, int port)
        {
            var c = await Connect(Upstream.Value.host, Upstream.Value.port, TimeoutMs);
            try
            {
                var s = c.GetStream();
                var target = (host.Contains(":") ? "[" + host + "]" : host) + ":" + port;
                var req = Encoding.ASCII.GetBytes($"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
                await s.WriteAsync(req, 0, req.Length);
                var rt = ReadHead(s);
                if (await Task.WhenAny(rt, Task.Delay(TimeoutMs)) != rt) throw new TimeoutException("proxy " + Upstream.Value.host + " timeout");
                var status = Latin1.GetString((await rt).head).Split(new[] { "\r\n" }, StringSplitOptions.None)[0];
                // a refusal (e.g. 403 for a site the company proxy filters) counts as blocked
                if (status.Split(' ').ElementAtOrDefault(1) != "200") throw new IOException("proxy " + Upstream.Value.host + ": " + status);
                return c;
            }
            catch { c.Close(); throw; }
        }

        static async Task<byte[]> ReadExactly(Stream s, int n)
        {
            var buf = new byte[n];
            for (int got = 0; got < n;)
            {
                int r = await s.ReadAsync(buf, got, n - got);
                if (r == 0) throw new EndOfStreamException();
                got += r;
            }
            return buf;
        }

        static async Task Pump(Stream from, Stream to, Action seen = null)
        {
            var buf = new byte[65536];
            try
            {
                int n;
                while ((n = await from.ReadAsync(buf, 0, buf.Length)) > 0)
                {
                    seen?.Invoke();
                    await to.WriteAsync(buf, 0, n);
                }
            }
            catch { }
        }

        // Pumps both ways until one side ends, or nothing has moved for IdleMs.
        static async Task Relay(Stream a, Stream b)
        {
            var quiet = System.Diagnostics.Stopwatch.StartNew();
            var ended = Task.WhenAny(Pump(a, b, quiet.Restart), Pump(b, a, quiet.Restart));
            while (await Task.WhenAny(ended, Task.Delay(Math.Min(IdleMs, 60000))) != ended)
                if (quiet.ElapsedMilliseconds >= IdleMs) return;
        }

        static int IndexOf(byte[] buf, int len, byte[] pat)
        {
            for (int i = 0; i + pat.Length <= len; i++)
            {
                int j = 0;
                while (j < pat.Length && buf[i + j] == pat[j]) j++;
                if (j == pat.Length) return i;
            }
            return -1;
        }

        static byte[] Slice(byte[] b, int start, int len)
        {
            var r = new byte[len];
            Buffer.BlockCopy(b, start, r, 0, len);
            return r;
        }

        // ---------- client side ----------

        internal static async Task<TcpClient> OpenSocks(string host, int port)
        {
            var c = await Connect(SocksHost, SocksPort, TimeoutMs);
            try
            {
                var hs = SocksHandshake(c.GetStream(), host, port);
                if (await Task.WhenAny(hs, Task.Delay(SocksTimeoutMs)) != hs) throw new TimeoutException("SOCKS timeout");
                await hs;
                return c;
            }
            catch { c.Close(); throw; }
        }

        static async Task SocksHandshake(NetworkStream s, string host, int port)
        {
            await s.WriteAsync(new byte[] { 5, 1, 0 }, 0, 3);
            var auth = await ReadExactly(s, 2);
            if (auth[0] == 5 && auth[1] == 0xFF) throw new IOException("máy ở xa chưa cho phép máy này. Mở SmartProxy trên máy ở xa và bấm \"Cho phép\"");
            if (auth[0] != 5 || auth[1] != 0) throw new IOException("SOCKS server refused");
            var h = Encoding.ASCII.GetBytes(host); // send the name, so DNS is resolved on the unblocked side
            var req = new List<byte> { 5, 1, 0, 3, (byte)h.Length };
            req.AddRange(h);
            req.Add((byte)(port >> 8));
            req.Add((byte)port);
            await s.WriteAsync(req.ToArray(), 0, req.Count);
            var rep = await ReadExactly(s, 4);
            if (rep[1] != 0) throw new IOException("SOCKS connect failed, code " + rep[1]);
            int n = rep[3] == 1 ? 4 : rep[3] == 4 ? 16 : (await ReadExactly(s, 1))[0];
            await ReadExactly(s, n + 2);
        }

        internal static async Task<(TcpClient conn, byte[] reply)> TryDirect(string host, int port, byte[] first, bool viaProxy = false)
        {
            var c = await (viaProxy ? ViaUpstream(host, port) : OpenDirect(host, port));
            var s = c.GetStream();
            if (first.Length == 0 || first[0] != 0x16)
            {
                // not TLS: only a failed connect counts; resending a plain request could submit it twice
                if (first.Length > 0) await s.WriteAsync(first, 0, first.Length);
                return (c, new byte[0]);
            }
            try
            {
                await s.WriteAsync(first, 0, first.Length);
                var buf = new byte[65536];
                var rt = s.ReadAsync(buf, 0, buf.Length);
                if (await Task.WhenAny(rt, Task.Delay(TimeoutMs)) != rt) throw new TimeoutException("no TLS reply");
                int n = await rt;
                if (n == 0 || (buf[0] != 0x15 && buf[0] != 0x16)) // a real TLS server answers with a TLS record
                    throw new IOException(n == 0 ? "closed" : "bad TLS reply");
                return (c, Slice(buf, 0, n));
            }
            catch { c.Close(); throw; }
        }

        // What the remote mode must not open for the tailnet: this machine, its LAN, the company network, other tailnet machines.
        // shortcut: goes by address range, the subnets this machine sits on and the network's public IP; an internal network
        // numbered with public IPs behind another router is not recognized (a Tailscale ACL can block that)
        internal static bool IsInternal(IPAddress ip)
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (MyPublicIps.Contains(ip)) return true;
            var b = ip.GetAddressBytes();
            if (b.Length == 16)
            {
                // an IPv4 address carried in an IPv6 one: judge the IPv4 it leads to
                if (SamePrefix(b, IPAddress.Parse("64:ff9b::").GetAddressBytes(), 96)) return IsInternal(new IPAddress(Slice(b, 12, 4))); // NAT64
                if (b[0] == 0x20 && b[1] == 0x02) return IsInternal(new IPAddress(Slice(b, 2, 4)));                                      // 6to4
                if ((b[0] & 0xE0) != 0x20) return true; // outside 2000::/3 nothing is public: loopback, link-local, private, Tailscale...
            }
            else if (IsPrivate(ip) || IsTailnet(ip) || IPAddress.IsLoopback(ip) || b[0] == 0 || (b[0] == 169 && b[1] == 254)) return true;
            return UpAdapters().SelectMany(n => n.GetIPProperties().UnicastAddresses).Any(u => OnSubnet(b, u.Address.GetAddressBytes(), u.PrefixLength));
        }

        // Devices at home have public IPv6 addresses, so a range check alone lets them through: same subnet = internal.
        internal static bool OnSubnet(byte[] ip, byte[] own, int prefix)
        {
            if (ip.Length != own.Length) return false;
            if (ip.Length == 16) prefix = 64;       // the size of an IPv6 LAN, also when DHCPv6 gave this machine a single /128
            else if (prefix < 8) prefix = 32;       // no real subnet (some VPNs report 0): just this machine
            return SamePrefix(ip, own, prefix);
        }

        static bool SamePrefix(byte[] a, byte[] b, int bits)
        {
            for (int i = 0; i < bits; i++)
                if (((a[i / 8] ^ b[i / 8]) & (0x80 >> (i % 8))) != 0) return false;
            return true;
        }

        // Sites that only exist on this network: detouring could not work, and would hand their name (or a plain-HTTP
        // request with its cookies) to a machine elsewhere. Also a test hook: the fake sites are on localhost.
        internal static Func<string, bool> StaysInside = host =>
        {
            if (IPAddress.TryParse(host, out var ip)) return IsInternal(ip);
            var h = host.ToLowerInvariant().TrimEnd('.');
            return !h.Contains(".") || new[] { ".local", ".localhost", ".lan", ".internal", ".home.arpa" }.Any(h.EndsWith);
        };

        internal static Func<IPAddress, bool> ServeAllows = ip => !IsInternal(ip); // test hook: the fake sites are on loopback

        // ---------- split DNS (VPN) ----------

        internal static bool IsPrivate(IPAddress ip)
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            var b = ip.GetAddressBytes();
            if (b.Length == 16) return (b[0] & 0xFE) == 0xFC;                                  // fc00::/7
            return b[0] == 10 || (b[0] == 172 && (b[1] & 0xF0) == 16) || (b[0] == 192 && b[1] == 168);
        }

        // shortcut: plain UDP to port 53; a network that blocks outside DNS defeats it, DoH would not
        internal static async Task<IPAddress[]> QueryA(string host, string server, int timeoutMs)
        {
            var id = new byte[2]; // unguessable, or a forged reply could be slipped in
            using (var rng = System.Security.Cryptography.RandomNumberGenerator.Create()) rng.GetBytes(id);
            var q = new List<byte> { id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 }; // recursion desired, 1 question
            foreach (var label in host.TrimEnd('.').Split('.'))
            {
                var b = Encoding.ASCII.GetBytes(label);
                q.Add((byte)b.Length);
                q.AddRange(b);
            }
            q.AddRange(new byte[] { 0, 0, 1, 0, 1 }); // end of name, type A, class IN
            using (var u = new UdpClient(server, 53))
            {
                await u.SendAsync(q.ToArray(), q.Count);
                var rt = u.ReceiveAsync();
                if (await Task.WhenAny(rt, Task.Delay(timeoutMs)) != rt) throw new TimeoutException("DNS timeout");
                var m = (await rt).Buffer;
                if (m.Length < 12 || m[0] != q[0] || m[1] != q[1]) throw new IOException("bad DNS reply");
                return ParseA(m);
            }
        }

        internal static IPAddress[] ParseA(byte[] m)
        {
            int answers = m[6] << 8 | m[7];
            int i = SkipName(m, 12) + 4; // the one question: name, type, class
            var list = new List<IPAddress>();
            for (int k = 0; k < answers; k++)
            {
                i = SkipName(m, i);
                int type = m[i] << 8 | m[i + 1], len = m[i + 8] << 8 | m[i + 9];
                i += 10;
                if (type == 1 && len == 4) list.Add(new IPAddress(Slice(m, i, 4)));
                i += len;
            }
            return list.ToArray();
        }

        static int SkipName(byte[] m, int i)
        {
            while (m[i] != 0)
            {
                if ((m[i] & 0xC0) == 0xC0) return i + 2; // compression pointer ends the name
                i += m[i] + 1;
            }
            return i + 1;
        }

        // Direct failed: if this machine's DNS gave an internal IP, try the IP public DNS gives instead.
        // The network's proxy refused a site that this machine's DNS puts on an internal IP: an intranet site the
        // proxy can't reach (its exception may be missing from the Windows list), so try it directly, e.g. over a VPN.
        static async Task<(TcpClient conn, byte[] reply)?> TryInternalDirect(string host, int port, byte[] first)
        {
            if (IPAddress.TryParse(host, out _)) return null;
            try
            {
                if (!(await SystemDns(host)).Any(IsPrivate)) return null;
                var r = await TryDirect(host, port, first);
                if (Intranet.TryAdd(host, 0))
                    Log($"{host}: proxy {Upstream?.host} không vào được trang nội bộ này -> từ giờ đi thẳng (nên thêm vào ngoại lệ proxy Windows)");
                return r;
            }
            catch { return null; }
        }

        static async Task<(TcpClient conn, byte[] reply)?> TryPublicIp(string host, int port, byte[] first)
        {
            if (IPAddress.TryParse(host, out _)) return null;
            try
            {
                var mine = await SystemDns(host);
                if (!mine.Any(IsPrivate)) return null;
                var pub = (await PublicDns(host)).FirstOrDefault(a => !IsPrivate(a) && !mine.Contains(a));
                if (pub == null) return null;
                var r = await TryDirect(pub.ToString(), port, first);
                Rerouted[host] = (pub, DateTime.UtcNow);
                Log($"DNS {host}: {mine.First(IsPrivate)} (DNS máy/VPN) không vào được -> dùng {pub} (DNS công cộng)");
                return r;
            }
            catch { return null; }
        }

        public static bool NoHttpDetour; // the user's choice: the remote machine could read and change unencrypted pages

        internal static bool IsPlainHttp(byte[] first) =>
            System.Text.RegularExpressions.Regex.IsMatch(Latin1.GetString(first, 0, Math.Min(first.Length, 16)), "^[A-Z]{3,12} ");

        internal static async Task<(TcpClient conn, byte[] reply)> Pick(string host, int port, byte[] first)
        {
            if (IsDirect(host) || StaysInside(host)) return await Unblocked(host, (await OpenInside(host, port, first), new byte[0]));
            bool forced = IsForced(host);
            bool keepHere = NoHttpDetour && IsPlainHttp(first);
            bool known = !forced && !keepHere && Blocked.TryGetValue(host, out var when) && DateTime.UtcNow - when <= Retest;
            if (!forced && !known)
            {
                var r = await TryDirectWays(host, port, first);
                if (r != null) return r.Value;
            }
            if (keepHere) throw new IOException("trang HTTP không mã hóa, không gửi qua máy ở xa theo cài đặt của bạn");
            try
            {
                var c = await OpenSocks(host, port);
                if (first.Length > 0) await c.GetStream().WriteAsync(first, 0, first.Length);
                return (c, new byte[0]);
            }
            catch when (known)
            {
                // tailnet unreachable: the remembered block may be stale (learned on another network, or by mistake)
                var r = await TryDirectWays(host, port, first);
                if (r != null) return r.Value;
                throw;
            }
        }

        // A site on the never-detour list: this network only, whatever the answer looks like. Its name goes to no one else.
        static async Task<TcpClient> OpenInside(string host, int port, byte[] first)
        {
            TcpClient c;
            try { c = await (ViaProxy(host) ? ViaUpstream(host, port) : OpenDirect(host, port)); }
            catch when (ViaProxy(host)) { c = await OpenDirect(host, port); } // the company proxy often can't reach intranet sites
            if (first.Length > 0) await c.GetStream().WriteAsync(first, 0, first.Length);
            return c;
        }

        // Direct, the remembered public IP, then a fresh public-DNS IP; null (site marked blocked) if none works.
        static async Task<(TcpClient conn, byte[] reply)?> TryDirectWays(string host, int port, byte[] first)
        {
            bool viaProxy = ViaProxy(host);
            if (!viaProxy && Rerouted.TryGetValue(host, out var alt) && DateTime.UtcNow - alt.when < Retest)
            {
                try { return await Unblocked(host, await TryDirect(alt.ip.ToString(), port, first)); }
                catch { Rerouted.TryRemove(host, out _); }
            }
            try
            {
                return await Unblocked(host, await TryDirect(host, port, first, viaProxy));
            }
            catch (Exception e)
            {
                var other = viaProxy ? await TryInternalDirect(host, port, first) : await TryPublicIp(host, port, first);
                if (other != null) return await Unblocked(host, other.Value);
                bool isNew = !Blocked.ContainsKey(host);
                Blocked[host] = DateTime.UtcNow;
                Log($"BLOCKED {host}:{port} ({e.GetType().Name}: {e.Message}) -> via tailnet");
                if (isNew) SaveLearned();
                return null;
            }
        }

        static Task<(TcpClient conn, byte[] reply)> Unblocked(string host, (TcpClient conn, byte[] reply) r)
        {
            if (Blocked.TryRemove(host, out _)) { Log("UNBLOCKED " + host); SaveLearned(); }
            return Task.FromResult(r);
        }

        static byte[] ForceClose(byte[] head)
        {
            var lines = Latin1.GetString(head).Split(new[] { "\r\n" }, StringSplitOptions.None)
                .Where(l => !(l.StartsWith("connection:", StringComparison.OrdinalIgnoreCase)
                              || l.StartsWith("proxy-connection:", StringComparison.OrdinalIgnoreCase)
                              || l.StartsWith("keep-alive:", StringComparison.OrdinalIgnoreCase)))
                .ToList();
            lines.Insert(1, "Connection: close"); // one request per connection, so each one gets its own host check
            return Latin1.GetBytes(string.Join("\r\n", lines));
        }

        static async Task<(byte[] head, byte[] extra)> ReadHead(Stream s)
        {
            var buf = new byte[65536];
            var end = new byte[] { 13, 10, 13, 10 };
            int len = 0;
            while (true)
            {
                int n = await s.ReadAsync(buf, len, buf.Length - len);
                if (n == 0) throw new EndOfStreamException("client closed");
                len += n;
                int i = IndexOf(buf, len, end);
                if (i >= 0) return (Slice(buf, 0, i + 4), Slice(buf, i + 4, len - i - 4));
                if (len == buf.Length) throw new IOException("header too large");
            }
        }

        internal static async Task HandleClient(TcpClient client)
        {
            string host = "?";
            TcpClient up = null;
            try
            {
                client.NoDelay = true;
                var cs = client.GetStream();
                var headTask = ReadHead(cs);
                if (await Task.WhenAny(headTask, Task.Delay(30000)) != headTask) return;
                var (head, extra) = await headTask;
                var parts = Latin1.GetString(head).Split(new[] { "\r\n" }, StringSplitOptions.None)[0].Split(' ');
                int port;
                byte[] first;
                if (parts[0] == "CONNECT")
                {
                    (host, port) = HostPort(parts[1], 443);
                    var ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                    await cs.WriteAsync(ok, 0, ok.Length);
                    first = extra;
                    // wait for the TLS hello without a pending read (a timed-out read can't be cancelled here)
                    if (first.Length == 0 && await Task.Run(() => client.Client.Poll(TimeoutMs * 1000, SelectMode.SelectRead)))
                    {
                        var buf = new byte[65536];
                        first = Slice(buf, 0, await cs.ReadAsync(buf, 0, buf.Length));
                    }
                }
                else
                {
                    var u = new Uri(parts[1]);
                    host = u.DnsSafeHost;
                    port = u.Port;
                    first = ForceClose(head).Concat(extra).ToArray();
                }
                var (conn, reply) = await Pick(host, port, first);
                up = conn;
                if (reply.Length > 0) await cs.WriteAsync(reply, 0, reply.Length);
                var us = up.GetStream();
                await Task.WhenAny(Pump(cs, us), Pump(us, cs));
            }
            catch (Exception e)
            {
                Log($"FAIL {host}: {e.Message}");
            }
            finally
            {
                client.Close();
                up?.Close();
            }
        }

        // ---------- server side (SOCKS5, CONNECT only; no password: Tailscale tells who connects, devices.txt who may) ----------

        // One tailnet device must not be able to use up this machine: at most MaxServed connections, none of them stuck.
        internal static int MaxServed = 512, HandshakeMs = 30000, IdleMs = 30 * 60000;
        static int served, refusing;

        static async Task<(byte cmd, string host, int port)> SocksRequest(Stream s)
        {
            var hello = await ReadExactly(s, 2);
            await ReadExactly(s, hello[1]);
            await s.WriteAsync(new byte[] { 5, 0 }, 0, 2);
            var req = await ReadExactly(s, 4);
            string host;
            switch (req[3])
            {
                case 1: host = new IPAddress(await ReadExactly(s, 4)).ToString(); break;
                case 3: host = Encoding.ASCII.GetString(await ReadExactly(s, (await ReadExactly(s, 1))[0])); break;
                case 4: host = new IPAddress(await ReadExactly(s, 16)).ToString(); break;
                default: throw new IOException("bad SOCKS address type");
            }
            var pb = await ReadExactly(s, 2);
            return (req[1], host, pb[0] << 8 | pb[1]);
        }

        // Says "no" in a way the other side's app can explain. Kept apart from MaxServed, so refused devices can't fill that up.
        static async Task Refuse(TcpClient c)
        {
            try
            {
                if (Interlocked.Increment(ref refusing) > 32) return;
                var s = c.GetStream();
                var hello = ReadExactly(s, 3);
                if (await Task.WhenAny(hello, Task.Delay(2000)) != hello) return;
                await hello;
                await s.WriteAsync(new byte[] { 5, 0xFF }, 0, 2);
            }
            catch { }
            finally
            {
                Interlocked.Decrement(ref refusing);
                c.Close();
            }
        }

        internal static async Task HandleSocks(TcpClient c)
        {
            bool allowed;
            try { allowed = DeviceAllowed(((IPEndPoint)c.Client.RemoteEndPoint).Address); }
            catch { c.Close(); return; } // already gone
            if (!allowed) { await Refuse(c); return; }
            TcpClient up = null;
            int now = Interlocked.Increment(ref served);
            try
            {
                if (now > MaxServed)
                {
                    if (now == MaxServed + 1) Log($"Quá {MaxServed} kết nối cùng lúc, tạm từ chối kết nối mới");
                    return;
                }
                var s = c.GetStream();
                var asked = SocksRequest(s);
                if (await Task.WhenAny(asked, Task.Delay(HandshakeMs)) != asked) return;
                var (cmd, host, port) = await asked;
                var reply = new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
                if (cmd != 1) reply[1] = 7; // command not supported
                else if (!PortAllowed(port))
                {
                    reply[1] = 2;
                    Log($"TỪ CHỐI {host}:{port}: cổng này không dùng cho web (cần thì thêm {port} vào ports.txt)");
                }
                else
                {
                    await FreshMyIp();
                    try { up = await Connect(host, port, 10000, ServeAllows); }
                    catch (UnauthorizedAccessException)
                    {
                        reply[1] = 2; // not allowed by ruleset
                        Log($"TỪ CHỐI {host}:{port}: địa chỉ nội bộ, không mở cho tailnet");
                    }
                    catch { reply[1] = 5; }    // connection refused
                }
                await s.WriteAsync(reply, 0, reply.Length);
                if (up == null) return;
                Log($"via {host}:{port}");
                var us = up.GetStream();
                await Relay(s, us);
            }
            catch { }
            finally
            {
                Interlocked.Decrement(ref served);
                c.Close();
                up?.Close();
            }
        }
    }

    public sealed class Server : IDisposable
    {
        readonly TcpListener listener;
        public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

        Server(IPAddress ip, int port, Func<TcpClient, Task> handler)
        {
            listener = new TcpListener(ip, port);
            listener.Start();
            AcceptLoop(handler);
        }

        async void AcceptLoop(Func<TcpClient, Task> handler)
        {
            while (true)
            {
                TcpClient c;
                try { c = await listener.AcceptTcpClientAsync(); }
                catch { return; } // stopped
                _ = handler(c);
            }
        }

        public static Server StartClient(string socksHost, int socksPort, int listenPort)
        {
            Core.SocksHost = socksHost;
            Core.SocksPort = socksPort;
            Core.LoadLists();
            var s = new Server(IPAddress.Loopback, listenPort, Core.HandleClient);
            Core.Log($"proxy on 127.0.0.1:{s.Port}, fallback SOCKS5 {socksHost}:{socksPort}, " +
                     $"{Core.Forced.Count} forced + {Core.Blocked.Count} learned blocked domains");
            return s;
        }

        public static Server StartSocks(string host, int port)
        {
            Core.CheckServeAddr(host);
            Core.LoadServeLists();
            _ = Core.FreshMyIp();
            var s = new Server(IPAddress.Parse(host), port, Core.HandleSocks);
            Core.Log($"SOCKS5 server on {host}:{s.Port}");
            return s;
        }

        public void Dispose() => listener.Stop();
    }
}
