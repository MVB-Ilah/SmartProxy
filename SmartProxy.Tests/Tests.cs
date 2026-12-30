using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32;
using SmartProxy;

static partial class Tests
{
    static readonly Func<string, bool> realStaysInside = Core.StaysInside; // Reset() swaps it out

    // the tests sign their fake releases with a key of their own, never the real one
    static readonly ECDsa testKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    static readonly string testPublicKey = PublicOf(testKey);
    static string PublicOf(ECDsa k) { var q = k.ExportParameters(false).Q; return Convert.ToBase64String(q.X.Concat(q.Y).ToArray()); }
    static string Sign(byte[] data) => Convert.ToBase64String(testKey.SignData(data, HashAlgorithmName.SHA256));

    static int passed, failed;
    static readonly Stopwatch sinceLast = Stopwatch.StartNew();
    static readonly List<string> failures = new List<string>();

    static void Check(bool ok, string name)
    {
        Console.WriteLine((ok ? "  ok   " : "  FAIL ") + name + (sinceLast.ElapsedMilliseconds > 3000 ? $"  [{sinceLast.Elapsed.TotalSeconds:F1}s]" : "")); // slow steps show their time
        sinceLast.Restart();
        if (ok) passed++; else { failed++; failures.Add(name); }
    }

    static async Task Run(string name, Func<Task> test)
    {
        try { await test(); }
        catch (Exception e) { Check(false, $"{name} crashed: {e.GetType().Name}: {e.Message}"); }
    }

    static async Task<int> Main(string[] args)
    {
        Core.TimeoutMs = 1000; // fast tests; the app uses 4000
        Core.SocksTimeoutMs = 5000;
        // never the real Run key; the env var reaches the exe the UI tests start
        const string runTestKey = @"Software\SmartProxyTestRun";
        Environment.SetEnvironmentVariable("SMARTPROXY_RUN_KEY", runTestKey);
        // set both by hand: AutoStart's static fields may be initialized before the line above runs
        Environment.SetEnvironmentVariable("SMARTPROXY_UPDATE_KEY", testPublicKey); // honored only with a fake GitHub on this machine
        AutoStart.KeyPath = runTestKey;
        AutoStart.ApprovedPath = runTestKey + @"\Approved";
        WinProxy.KeyPath = @"Software\SmartProxyTest";
        foreach (var p in new[] { AutoStart.KeyPath, AutoStart.ApprovedPath, WinProxy.KeyPath })
            if (!p.StartsWith(@"Software\SmartProxyTest")) { Console.WriteLine("refusing to run: real registry key " + p); return 2; }
        Core.Dir = Path.Combine(Path.GetTempPath(), "smartproxy-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Core.Dir);
        var log = new List<string>();
        Core.LogSink = l => { lock (log) log.Add(l); };
        var sw = Stopwatch.StartNew();
        try
        {
            Console.WriteLine("Helpers");
            await Run("helpers", HelperTests);
            Console.WriteLine("Direct / fallback decisions");
            await Run("decisions", DecisionTests);
            Console.WriteLine("Split DNS (VPN gives an unreachable internal IP)");
            await Run("splitdns", SplitDnsTests);
            Console.WriteLine("Finding the remote machine (fake tailscale status)");
            await Run("find", FindTests);
            Console.WriteLine("HTTP proxy front end");
            await Run("http", HttpTests);
            Console.WriteLine("SOCKS5 server");
            await Run("socks", SocksTests);
            Console.WriteLine("Remote mode: devices, ports, public IP; plain HTTP");
            await Run("remote", RemoteTests);
            Console.WriteLine("Load and data integrity");
            await Run("load", LoadTests);
            Console.WriteLine("Lists, files, lifecycle");
            await Run("files", FileTests);
            Console.WriteLine("Windows proxy setting (test registry key)");
            await Run("winproxy", WinProxyTests);
            Console.WriteLine("Update check (fake GitHub API)");
            await Run("updates", UpdateTests);
            int ui = Array.IndexOf(args, "--ui");
            if (ui >= 0)
            {
                Console.WriteLine("App window (UI automation)");
                await Run("ui", () => UiTests(Path.GetFullPath(args[ui + 1])));
            }
        }
        finally
        {
            try { Directory.Delete(Core.Dir, true); } catch { }
            Registry.CurrentUser.DeleteSubKeyTree(runTestKey, false);
        }
        Console.WriteLine($"\n{passed} passed, {failed} failed in {sw.Elapsed.TotalSeconds:F1}s");
        foreach (var f in failures) Console.WriteLine("  FAILED: " + f);
        return failed == 0 ? 0 : 1;
    }

    sealed class Undo : IDisposable
    {
        readonly Action undo;
        public Undo(Action undo) { this.undo = undo; }
        public void Dispose() => undo();
    }

    // Makes a folder read-only for the current user, like Program Files for a normal user.
    static IDisposable DenyWrite(string dir)
    {
        var di = new DirectoryInfo(dir);
        var rule = new System.Security.AccessControl.FileSystemAccessRule(System.Security.Principal.WindowsIdentity.GetCurrent().User,
            System.Security.AccessControl.FileSystemRights.CreateFiles, System.Security.AccessControl.AccessControlType.Deny);
        var sec = di.GetAccessControl();
        sec.AddAccessRule(rule);
        di.SetAccessControl(sec);
        return new Undo(() => { var s = di.GetAccessControl(); s.RemoveAccessRule(rule); di.SetAccessControl(s); });
    }

    static void Reset()
    {
        Core.Blocked.Clear();
        Core.Forced.Clear();
        Core.Direct.Clear();
        Core.ServeAllows = _ => true; // the fake sites are on loopback, which the remote mode refuses
        Core.StaysInside = _ => false; // ...and which never detours
        Core.Devices.Clear();
        Core.Waiting.Clear();
        Core.NoHttpDetour = false;
        Core.AskMyIp = () => Task.FromResult(new IPAddress[0]); // tests never ask the real service
        Core.MyIpTask = null;
        Core.MyPublicIps = new IPAddress[0];
        Core.Retest = TimeSpan.FromMinutes(30);
        Core.OpenDirect = (h, p) => Core.Connect(h, p, Core.TimeoutMs);
        Core.Rerouted.Clear();
        Core.SetUpstream(null, null);
        Core.SystemDns = Dns.GetHostAddressesAsync;
        Core.PublicDns = h => Task.FromResult(new IPAddress[0]); // tests never query the real 1.1.1.1
    }

    // ---------------- helpers ----------------

    static Task HelperTests()
    {
        foreach (var bad in new[] { "0.0.0.0", "8.8.8.8", "192.168.1.5", "abc", "", "100.128.0.1", "100.63.255.255", "::" })
            Check(Throws<ArgumentException>(() => Core.CheckServeAddr(bad)), $"serve address refuses \"{bad}\"");
        foreach (var good in new[] { "100.64.0.1", "100.127.255.255", "127.0.0.1", "::1", "fd7a:115c:a1e0::1" })
            Check(!Throws<Exception>(() => Core.CheckServeAddr(good)), $"serve address allows {good}");

        var mine = new[] { "10.1.2.3", "fd7a:115c:a1e0::5", "100.100.1.1", "127.0.0.1" }.Select(IPAddress.Parse).ToArray();
        Check(Core.ServeHost("100.64.9.9", mine) == "100.100.1.1", "serve host: another machine's tailnet IP -> this machine's own (IPv4 first)");
        Check(Core.ServeHost("100.100.1.1", mine) == "100.100.1.1", "serve host: own tailnet IP kept");
        foreach (var keep in new[] { "8.8.8.8", "10.9.9.9", "127.0.0.1", "abc" })
            Check(Core.ServeHost(keep, mine) == keep, $"serve host: \"{keep}\" left for the safety check");
        Check(Throws<ArgumentException>(() => Core.ServeHost("100.64.9.9", new[] { IPAddress.Parse("10.1.2.3") })),
              "serve host: no tailnet IP on this machine -> clear error");
        Check(Core.LocalIps().Contains(IPAddress.Loopback), "local IPs include loopback");
        Check(Core.TailscaleIps().All(ip => Core.LocalIps().Contains(ip) && !IPAddress.IsLoopback(ip)), "Tailscale IPs: only from its own adapter (" + Core.TailscaleIps().Length + " here)");
        Check(Throws<ArgumentException>(() => Core.CheckSocksTarget("100.100.1.1", mine)), "client: this machine's own tailnet IP as SOCKS server refused");
        foreach (var ok in new[] { "100.64.9.9", "127.0.0.1", "my-server" })
            Check(!Throws<Exception>(() => Core.CheckSocksTarget(ok, mine)), $"client: SOCKS server \"{ok}\" allowed");
        Check(Core.OwnTailnetIp(mine) == "100.100.1.1" && Core.OwnTailnetIp(new[] { IPAddress.Loopback }) == null, "own tailnet IP: IPv4 first, none -> null");

        Reset();
        Core.Forced["example.com"] = 0;
        Check(Core.IsForced("example.com"), "forced: exact match");
        Check(Core.IsForced("a.b.EXAMPLE.com"), "forced: deep subdomain, any case");
        Check(!Core.IsForced("notexample.com"), "forced: no match on name suffix");
        Check(!Core.IsForced("example.com.evil.net"), "forced: no match on prefix");

        Check(Core.HostPort("a.com:8443", 443) == ("a.com", 8443), "hostport with port");
        Check(Core.HostPort("a.com", 443) == ("a.com", 443), "hostport default port");
        Check(Core.HostPort("[::1]:443", 1) == ("::1", 443), "hostport bracketed IPv6");
        Check(Core.HostPort("[::1]", 80) == ("::1", 80), "hostport bracketed IPv6, no port");
        Check(Throws<FormatException>(() => Core.HostPort("a.com:abc", 1)), "hostport rejects non-numeric port");
        return Task.CompletedTask;
    }

    static bool Throws<T>(Action a) where T : Exception
    {
        try { a(); return false; } catch (T) { return true; } catch { return typeof(T) == typeof(Exception); }
    }

    static async Task<bool> ThrowsAsync<T>(Func<Task> a) where T : Exception
    {
        try { await a(); return false; } catch (T) { return true; } catch { return false; }
    }

    // ---------------- fake servers ----------------

    sealed class Fake : IDisposable
    {
        public readonly TcpListener L;
        public int Port => ((IPEndPoint)L.LocalEndpoint).Port;
        public Fake(Func<TcpClient, Task> handler, IPAddress ip = null)
        {
            L = new TcpListener(ip ?? IPAddress.Loopback, 0);
            L.Start();
            Task.Run(async () =>
            {
                while (true)
                {
                    TcpClient c;
                    try { c = await L.AcceptTcpClientAsync(); } catch { return; }
                    _ = Task.Run(async () => { try { await handler(c); } catch { } finally { c.Close(); } });
                }
            });
        }
        public void Dispose() => L.Stop();
    }

    // Answers TLS-looking data with a TLS-looking record, plain data as an HTTP echo.
    static async Task TlsOrHttpEcho(TcpClient c)
    {
        var s = c.GetStream();
        var buf = new byte[65536];
        int n = await s.ReadAsync(buf, 0, buf.Length);
        if (n == 0) return;
        byte[] reply;
        if (buf[0] == 0x16) { reply = new byte[n + 1]; reply[0] = 0x16; Buffer.BlockCopy(buf, 0, reply, 1, n); }
        else
        {
            var text = Encoding.ASCII.GetString(buf, 0, n);
            int need = 0;
            var m = System.Text.RegularExpressions.Regex.Match(text, @"Content-Length: (\d+)", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (m.Success) need = int.Parse(m.Groups[1].Value) - (n - text.IndexOf("\r\n\r\n") - 4);
            while (need > 0) { int r = await s.ReadAsync(buf, 0, buf.Length); if (r == 0) break; text += Encoding.ASCII.GetString(buf, 0, r); need -= r; }
            reply = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {text.Length}\r\n\r\n{text}");
        }
        await s.WriteAsync(reply, 0, reply.Length);
    }

    static async Task Echo(TcpClient c)
    {
        var s = c.GetStream();
        var buf = new byte[65536];
        int n;
        while ((n = await s.ReadAsync(buf, 0, buf.Length)) > 0) await s.WriteAsync(buf, 0, n);
    }

    static Task Silent(TcpClient c) => Task.Delay(15000); // accepts, never answers

    static async Task ResetAfterHello(TcpClient c)
    {
        await c.GetStream().ReadAsync(new byte[1024], 0, 1024);
        c.Client.LingerState = new LingerOption(true, 0); // close with RST, like a censor box
        c.Client.Close();
    }

    static async Task Reply(TcpClient c, byte[] reply)
    {
        await c.GetStream().ReadAsync(new byte[1024], 0, 1024);
        await c.GetStream().WriteAsync(reply, 0, reply.Length);
    }

    static async Task<string> ReadAll(Stream s, int timeoutMs = 15000)
    {
        var ms = new MemoryStream();
        var buf = new byte[65536];
        while (true)
        {
            var t = s.ReadAsync(buf, 0, buf.Length);
            if (await Task.WhenAny(t, Task.Delay(timeoutMs)) != t) throw new TimeoutException("test read timed out");
            int n = await t;
            if (n == 0) return Encoding.ASCII.GetString(ms.ToArray());
            ms.Write(buf, 0, n);
        }
    }

    static async Task<string> ConnectVia(int proxyPort, string host, int port, bool sendHello = true)
    {
        using (var c = new TcpClient("127.0.0.1", proxyPort))
        {
            var s = c.GetStream();
            var req = Encoding.ASCII.GetBytes($"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
            await s.WriteAsync(req, 0, req.Length);
            if (sendHello) await s.WriteAsync(new byte[] { 0x16, (byte)'h', (byte)'i' }, 0, 3);
            var all = await ReadAll(s);
            int i = all.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            return i < 0 ? all : all.Substring(i + 4);
        }
    }

    const string TlsEcho = "\x16\x16hi";

    // Core.Pick with a fresh start; returns whether direct was attempted.
    static Func<string, int, Task<TcpClient>> Spy(List<string> calls, Func<string, int, Task<TcpClient>> inner) =>
        (h, p) => { lock (calls) calls.Add(h); return inner(h, p); };

    // ---------------- finding the remote machine ----------------

    static string Status(params (string name, string ip, bool online)[] peers) =>
        "{\"Self\":{\"HostName\":\"me\",\"TailscaleIPs\":[\"100.100.0.1\"]},\"Peer\":{" + string.Join(",", peers.Select((p, i) =>
            $"\"nodekey:{i}\":{{\"HostName\":\"{p.name}\",\"TailscaleIPs\":[\"fd7a:115c:a1e0::{i + 1}\",\"{p.ip}\"],\"Online\":{(p.online ? "true" : "false")}}}")) + "}}";

    static async Task FindTests()
    {
        var peers = Core.OnlinePeers(Status(("remote", "100.64.0.7", true), ("phone", "100.64.0.8", false)));
        Check(peers.Count == 1 && peers[0] == ("100.64.0.7", "remote"), "status: online peers only, IPv4 address, host name");
        Check(Core.OnlinePeers(null).Count == 0 && Core.OnlinePeers("{\"Peer\":null}").Count == 0, "status: Tailscale missing or no peers -> empty");
        var named = Core.OnlinePeers("{\"Peer\":{\"k\":{\"HostName\":\"PC\",\"DNSName\":\"pc-office.tail1.ts.net.\",\"TailscaleIPs\":[\"100.64.0.9\"],\"Online\":true}}}");
        Check(named.Count == 1 && named[0].name == "pc-office", "status: tailnet name preferred over the (often duplicated) Windows host name");

        using (var socks = Server.StartSocks("127.0.0.1", 0))
        using (var echo = new Fake(Echo))
        {
            Check(await Core.IsSocksServer("127.0.0.1", socks.Port), "probe: SmartProxy's SOCKS server recognized");
            Check(!await Core.IsSocksServer("127.0.0.1", echo.Port), "probe: some other service on the port is not");
            var gone = new TcpListener(IPAddress.Loopback, 0);
            gone.Start();
            int closed = ((IPEndPoint)gone.LocalEndpoint).Port;
            gone.Stop();
            Check(!await Core.IsSocksServer("127.0.0.1", closed), "probe: closed port is not");

            var real = Core.TailscaleJson;
            try
            {
                Core.TailscaleJson = () => Task.FromResult(Status(("remote", "127.0.0.1", true), ("other", "127.0.0.2", true), ("off", "127.0.0.3", false)));
                var found = await Core.FindServers(socks.Port);
                Check(found.Count == 1 && found[0] == ("127.0.0.1", "remote"), "find: only the online machine running the remote mode");
                Core.TailscaleJson = () => Task.FromResult<string>(null);
                Check((await Core.FindServers(socks.Port)).Count == 0, "find: no Tailscale -> nothing, no error");
            }
            finally { Core.TailscaleJson = real; }
        }
    }

    // ---------------- split DNS ----------------

    static Func<string, Task<IPAddress[]>> Answers(params string[] ips) => h => Task.FromResult(ips.Select(IPAddress.Parse).ToArray());

    static async Task SplitDnsTests()
    {
        foreach (var p in new[] { "10.2.65.167", "172.16.0.1", "172.31.255.255", "192.168.1.1", "fd7a:115c:a1e0::1", "::ffff:10.0.0.1" })
            Check(Core.IsPrivate(IPAddress.Parse(p)), $"private: {p}");
        foreach (var p in new[] { "117.6.146.36", "172.32.0.1", "172.15.0.1", "8.8.8.8", "127.0.0.1", "100.64.0.1", "2606:4700::1111" })
            Check(!Core.IsPrivate(IPAddress.Parse(p)), $"not private: {p}");

        // reply for a.b: CNAME to c.b (pointer-compressed names), then A 117.6.146.36 and A 1.2.3.4
        var msg = new byte[] { 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0,
            1, (byte)'a', 1, (byte)'b', 0, 0, 1, 0, 1,
            0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 1, (byte)'c', 0xC0, 14,
            0xC0, 33, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 117, 6, 146, 36,
            0xC0, 33, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4 };
        Check(string.Join(",", Core.ParseA(msg).Select(a => a.ToString())) == "117.6.146.36,1.2.3.4", "DNS reply parser: skips CNAME, reads A records");
        Check(Core.ParseA(new byte[] { 0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0, 1, (byte)'x', 0, 0, 1, 0, 1 }).Length == 0, "DNS reply parser: NXDOMAIN gives no address");

        var logs = new List<string>();
        var oldSink = Core.LogSink;
        Core.LogSink = l => { lock (logs) logs.Add(l); oldSink(l); };
        try
        {
            using (var origin = new Fake(TlsOrHttpEcho))
            using (var socks = Server.StartSocks("127.0.0.1", 0))
            using (var proxy = Server.StartClient("127.0.0.1", socks.Port, 0))
            {
                // like dangnhap.demozone.vn on the VPN: internal IP times out, the public one answers
                Reset();
                var calls = new List<string>();
                Core.SystemDns = Answers("10.2.65.167");
                Core.PublicDns = Answers("127.0.0.1");
                Core.OpenDirect = Spy(calls, (h, p) => h == "intranet.test" ? throw new TimeoutException("connect timeout") : Core.Connect(h, p, Core.TimeoutMs));
                Check(await ConnectVia(proxy.Port, "intranet.test", origin.Port) == TlsEcho, "internal IP unreachable -> public DNS IP used, page loads");
                Check(!Core.Blocked.ContainsKey("intranet.test") && Core.Rerouted.ContainsKey("intranet.test"), "rerouted site is remembered, not marked blocked");
                Check(logs.Any(l => l.Contains("DNS intranet.test: 10.2.65.167") && l.Contains("127.0.0.1")), "reroute is logged with both IPs");

                calls.Clear();
                Check(await ConnectVia(proxy.Port, "intranet.test", origin.Port) == TlsEcho && calls.SequenceEqual(new[] { "127.0.0.1" }),
                      "next visit goes straight to the public IP, no wait");

                // the remembered IP stops working: forget it, try again from the start
                Reset();
                Core.Rerouted["localhost"] = (IPAddress.Parse("127.0.0.2"), DateTime.UtcNow);
                calls.Clear();
                Core.OpenDirect = Spy(calls, (h, p) => h == "127.0.0.2" ? throw new SocketException(10061) : Core.Connect(h, p, Core.TimeoutMs));
                Check(await ConnectVia(proxy.Port, "localhost", origin.Port) == TlsEcho && !Core.Rerouted.ContainsKey("localhost")
                      && calls.SequenceEqual(new[] { "127.0.0.2", "localhost" }), "remembered IP fails -> forgotten, normal direct try");

                // a public IP from the machine's DNS is a real block: no public DNS query, straight to tailnet
                Reset();
                int publicQueries = 0;
                Core.SystemDns = Answers("117.6.146.36");
                Core.PublicDns = h => { publicQueries++; return Answers("1.2.3.4")(h); };
                Core.OpenDirect = (h, p) => h == "localhost" ? throw new SocketException(10054) : Core.Connect(h, p, Core.TimeoutMs);
                Check(await ConnectVia(proxy.Port, "localhost", origin.Port) == TlsEcho && publicQueries == 0 && Core.Blocked.ContainsKey("localhost"),
                      "machine DNS gives a public IP -> no public DNS query, falls back to tailnet");

                // public DNS unreachable (outside DNS blocked) -> tailnet as before
                Reset();
                Core.SystemDns = Answers("10.0.0.5");
                Core.PublicDns = h => Task.FromException<IPAddress[]>(new TimeoutException("DNS timeout"));
                Core.OpenDirect = (h, p) => h == "localhost" ? throw new SocketException(10054) : Core.Connect(h, p, Core.TimeoutMs);
                Check(await ConnectVia(proxy.Port, "localhost", origin.Port) == TlsEcho && Core.Blocked.ContainsKey("localhost"),
                      "public DNS fails -> falls back to tailnet");

                // public DNS gives the same internal answer -> nothing new to try
                Reset();
                calls.Clear();
                Core.SystemDns = Answers("10.0.0.5");
                Core.PublicDns = Answers("10.0.0.5");
                Core.OpenDirect = Spy(calls, (h, p) => h == "localhost" ? throw new SocketException(10054) : Core.Connect(h, p, Core.TimeoutMs));
                Check(await ConnectVia(proxy.Port, "localhost", origin.Port) == TlsEcho && calls.SequenceEqual(new[] { "localhost" }),
                      "public DNS also gives an internal IP -> not tried, tailnet");

                // an IP literal has no DNS to second-guess
                Reset();
                int sysQueries = 0;
                Core.SystemDns = h => { sysQueries++; return Answers("10.0.0.5")(h); };
                Core.OpenDirect = (h, p) => throw new SocketException(10054);
                await ConnectVia(proxy.Port, "127.0.0.1", origin.Port);
                Check(sysQueries == 0, "IP address target -> no DNS lookups");
            }
        }
        finally { Core.LogSink = oldSink; Reset(); }
    }

    // ---------------- decisions ----------------

    static async Task DecisionTests()
    {
        using (var origin = new Fake(TlsOrHttpEcho))
        using (var socks = Server.StartSocks("127.0.0.1", 0))
        using (var proxy = Server.StartClient("127.0.0.1", socks.Port, 0))
        {
            Reset();
            Check(await ConnectVia(proxy.Port, "127.0.0.1", origin.Port) == TlsEcho && Core.Blocked.IsEmpty,
                  "direct when the site works; nothing marked blocked");

            // all addresses at once: localhost's ::1 is refused (slowly, on Windows) while 127.0.0.1 answers
            var swc = Stopwatch.StartNew();
            using (var c = await Core.Connect("localhost", origin.Port, 3000))
                Check(c.Connected && swc.ElapsedMilliseconds < 800, $"connect tries every address at once ({swc.ElapsedMilliseconds} ms)");
            Check(await ThrowsAsync<SocketException>(() => Core.Connect("localhost", FreePort(), 3000)), "connect: all addresses refused -> the refusal, not a timeout");

            Reset();
            Core.OpenDirect = (h, p) => h == "localhost" ? throw new SocketException(10054) : Core.Connect(h, p, Core.TimeoutMs);
            Check(await ConnectVia(proxy.Port, "localhost", origin.Port) == TlsEcho, "connect reset -> falls back to SOCKS, page still loads");
            Check(Core.Blocked.ContainsKey("localhost"), "connect reset -> site marked blocked");
            Check(File.ReadAllText(Core.LearnedFile).Trim() == "localhost", "blocked site written to learned.txt");

            var calls = new List<string>();
            Core.OpenDirect = Spy(calls, (h, p) => throw new Exception("must not be called"));
            Check(await ConnectVia(proxy.Port, "localhost", origin.Port) == TlsEcho && calls.Count == 0,
                  "known-blocked site within 30 min skips the direct try");

            Reset();
            Core.Blocked["127.0.0.1"] = DateTime.UtcNow.AddHours(-1);
            Core.SaveLearned();
            Core.Retest = TimeSpan.FromMinutes(30);
            Check(await ConnectVia(proxy.Port, "127.0.0.1", origin.Port) == TlsEcho && !Core.Blocked.ContainsKey("127.0.0.1"),
                  "after 30 min the site is retried directly and unblocked when it works");
            Check(File.ReadAllText(Core.LearnedFile).Trim() == "", "unblocked site removed from learned.txt");

            Reset();
            Core.Forced["localhost"] = 0;
            calls.Clear();
            Core.OpenDirect = Spy(calls, (h, p) => throw new Exception("must not be called"));
            Check(await ConnectVia(proxy.Port, "localhost", origin.Port) == TlsEcho && calls.Count == 0,
                  "forced site goes straight to SOCKS");

            Reset();
            Core.Forced["example.test"] = 0;
            calls.Clear();
            Core.OpenDirect = Spy(calls, (h, p) => throw new Exception("must not be called"));
            await ConnectVia(proxy.Port, "www.example.test", 443);
            Check(calls.Count == 0, "forced domain also covers its subdomains");

            // never-detour list: this network or nothing
            Reset();
            Core.Direct["corp.test"] = 0;
            Check(Core.IsDirect("a.CORP.test") && Core.IsDirect("corp.test.") && !Core.IsDirect("notcorp.test"), "never-detour: subdomains, any case, no suffix mix-up");
            Core.Forced["corp.test"] = 0;
            Core.Blocked["www.corp.test"] = DateTime.UtcNow;
            calls.Clear();
            var asked = new List<string>();
            Core.SystemDns = Answers("10.2.3.4");
            Core.PublicDns = h => { asked.Add(h); return Task.FromResult(new[] { IPAddress.Loopback }); };
            int socksPort = Core.SocksPort;
            var leaked = new List<string>();
            using (var spySocks = new Fake(c => { lock (leaked) leaked.Add("hit"); return Task.CompletedTask; }))
            {
                Core.SocksPort = spySocks.Port;
                Core.OpenDirect = Spy(calls, (h, p) => throw new SocketException(10060));
                Check(await ConnectVia(proxy.Port, "www.corp.test", 443) == "" && calls.Count == 1, "never-detour site down: fails, tried once on this network");
                Check(leaked.Count == 0 && asked.Count == 0, "never-detour: name sent neither to the tailnet nor to public DNS, even if also in blocked.txt");
                Core.OpenDirect = Spy(calls, (h, p) => Core.Connect("127.0.0.1", origin.Port, Core.TimeoutMs));
                Check(await ConnectVia(proxy.Port, "www.corp.test", 443) == TlsEcho && !Core.Blocked.ContainsKey("www.corp.test"), "never-detour site up: loads directly");
            }
            Core.SocksPort = socksPort;
            Reset();
            Core.Direct["corp.test"] = 0;
            Core.SaveDirect();
            Core.Direct.Clear();
            Core.LoadLists();
            Check(Core.IsDirect("x.corp.test"), "never-detour list survives a restart (direct.txt)");
            File.Delete(Core.DirectFile);

            // tailnet server down: a remembered block (maybe stale, from another network) must not lock the site out
            var gone = new TcpListener(IPAddress.Loopback, 0);
            gone.Start();
            int deadSocks = ((IPEndPoint)gone.LocalEndpoint).Port;
            gone.Stop();
            using (var noTailnet = Server.StartClient("127.0.0.1", deadSocks, 0))
            {
                Reset();
                Core.Blocked["127.0.0.1"] = DateTime.UtcNow;
                Core.SaveLearned();
                Check(await ConnectVia(noTailnet.Port, "127.0.0.1", origin.Port) == TlsEcho && !Core.Blocked.ContainsKey("127.0.0.1"),
                      "learned-blocked site + tailnet down -> tries direct, loads, and is unblocked");
                Check(File.ReadAllText(Core.LearnedFile).Trim() == "", "stale block removed from learned.txt");

                Reset();
                Core.Blocked["localhost"] = DateTime.UtcNow;
                Core.OpenDirect = (h, p) => throw new SocketException(10054);
                Check(await ConnectVia(noTailnet.Port, "localhost", origin.Port) == "" && Core.Blocked.ContainsKey("localhost"),
                      "learned-blocked site + tailnet down + direct blocked -> fails cleanly, stays blocked");
                Core.Forced["localhost"] = 0;
                var tried = new List<string>();
                Core.OpenDirect = Spy(tried, (h, p) => throw new Exception("must not be called"));
                await ConnectVia(noTailnet.Port, "localhost", origin.Port);
                Check(tried.Count == 0, "forced site never falls back to direct, even with tailnet down");
            }
            Core.SocksPort = socks.Port; // StartClient set the shared SOCKS address; give the main proxy its server back

            // a company network where only its proxy reaches the Internet (403 for sites it filters)
            var corpSeen = new List<string>();
            using (var corp = new Fake(async c =>
            {
                var s = c.GetStream();
                var buf = new byte[4096];
                int n = await s.ReadAsync(buf, 0, buf.Length);
                var target = Encoding.ASCII.GetString(buf, 0, n).Split(' ')[1];
                lock (corpSeen) corpSeen.Add(target);
                var ok = Encoding.ASCII.GetBytes(target.StartsWith("filtered.test") ? "HTTP/1.1 403 Forbidden\r\n\r\n" : "HTTP/1.1 200 Connection established\r\n\r\n");
                if (target.StartsWith("filtered.test")) { await s.WriteAsync(ok, 0, ok.Length); return; }
                await s.WriteAsync(ok, 0, ok.Length);
                using (var up = new TcpClient("127.0.0.1", origin.Port))
                    await Task.WhenAny(s.CopyToAsync(up.GetStream()), up.GetStream().CopyToAsync(s));
            }))
            {
                Reset();
                Core.SetUpstream("http=127.0.0.1:1;https=http://127.0.0.1:" + corp.Port + "/", "*.intra.test;<local>");
                Check(Core.Upstream == ("127.0.0.1", corp.Port), "upstream: takes the https= entry, strips scheme and slash");
                Check(Core.Bypassed("a.intra.test") && Core.Bypassed("pc1") && !Core.Bypassed("intra.test") && !Core.Bypassed("x.com"),
                      "upstream: bypass list with wildcard and <local>");
                Check(Core.Bypassed("127.0.0.1") && Core.Bypassed("::1") && Core.Bypassed("localhost"), "upstream: loopback always bypassed, like Windows");
                Check(await ConnectVia(proxy.Port, "site.test", origin.Port) == TlsEcho && Core.Blocked.IsEmpty
                      && corpSeen.Contains("site.test:" + origin.Port), "company proxy: normal site loads through it, not marked blocked");
                await ConnectVia(proxy.Port, "filtered.test", origin.Port); // the test SOCKS server can't resolve it; only the decision matters
                Check(Core.Blocked.ContainsKey("filtered.test"), "company proxy 403 -> site marked blocked (via tailnet)");
                corpSeen.Clear();
                Core.SetUpstream("127.0.0.1:" + corp.Port, "localhost");
                var direct0 = new List<string>();
                Core.OpenDirect = Spy(direct0, (h, p) => Core.Connect("127.0.0.1", p, Core.TimeoutMs)); // localhost tries ::1 first, slow on Windows
                Check(await ConnectVia(proxy.Port, "localhost", origin.Port) == TlsEcho && corpSeen.Count == 0 && direct0.SequenceEqual(new[] { "localhost" }),
                      "company proxy: bypassed host connects really direct");
                Core.SetUpstream("127.0.0.1:" + corp.Port, "*.intra.test");
                Check(await ConnectVia(proxy.Port, "127.0.0.1", origin.Port) == TlsEcho && corpSeen.Count == 0 && !Core.Blocked.ContainsKey("127.0.0.1"),
                      "company proxy: loopback connects direct even when not listed");
                // a VPN site in the exceptions: internal IP times out, the public IP must be tried directly, not via the company proxy
                Reset();
                corpSeen.Clear();
                var direct = new List<string>();
                Core.SetUpstream("127.0.0.1:" + corp.Port, "*.vpn.test");
                Core.SystemDns = Answers("10.0.0.5");
                Core.PublicDns = Answers("127.0.0.1");
                Core.OpenDirect = Spy(direct, (h, p) => h == "login.vpn.test" ? throw new TimeoutException("connect timeout") : Core.Connect(h, p, Core.TimeoutMs));
                Check(await ConnectVia(proxy.Port, "login.vpn.test", origin.Port) == TlsEcho && direct.SequenceEqual(new[] { "login.vpn.test", "127.0.0.1" })
                      && corpSeen.Count == 0 && !Core.Blocked.ContainsKey("login.vpn.test"),
                      "company proxy + VPN exception: public-IP retry stays direct, page loads");
                direct.Clear();
                Check(await ConnectVia(proxy.Port, "login.vpn.test", origin.Port) == TlsEcho && direct.SequenceEqual(new[] { "127.0.0.1" }) && corpSeen.Count == 0,
                      "company proxy + VPN exception: next visit uses the remembered public IP directly");
                // a public site the company proxy refuses: no direct try (direct is blocked here), no public DNS, straight to tailnet
                var publicAsked = false;
                Core.SystemDns = h => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") });
                Core.PublicDns = h => { publicAsked = true; return Task.FromResult(new IPAddress[0]); };
                direct.Clear();
                await ConnectVia(proxy.Port, "filtered.test", origin.Port);
                Check(!publicAsked && direct.Count == 0 && Core.Blocked.ContainsKey("filtered.test"),
                      "company proxy refuses a public site -> straight to tailnet, no direct or public-DNS try");

                // an intranet site whose exception went missing from the Windows list: the proxy refuses (503),
                // this machine's DNS says internal IP -> straight over the VPN, not marked blocked
                Reset();
                corpSeen.Clear();
                direct.Clear();
                Core.SetUpstream("127.0.0.1:" + corp.Port, "*.other.test");
                Core.SystemDns = h => Task.FromResult(new[] { IPAddress.Parse("10.2.65.10") });
                Core.OpenDirect = Spy(direct, (h, p) => Core.Connect("127.0.0.1", p, Core.TimeoutMs)); // "the VPN" answers
                Check(await ConnectVia(proxy.Port, "filtered.test.intra", origin.Port) == TlsEcho && corpSeen.Count == 1
                      && direct.SequenceEqual(new[] { "filtered.test.intra" }) && !Core.Blocked.ContainsKey("filtered.test.intra"),
                      "company proxy refuses an intranet site (internal IP) -> tried directly, page loads, not blocked");
                corpSeen.Clear();
                direct.Clear();
                Check(await ConnectVia(proxy.Port, "filtered.test.intra", origin.Port) == TlsEcho && corpSeen.Count == 0 && direct.Count == 1,
                      "next visit to that intranet site goes straight, without asking the proxy again");

                Core.SetUpstream("socks=127.0.0.1:" + corp.Port, null);
                Check(Core.Upstream == null, "upstream: socks-only setting is ignored");

                // the app was killed while on port 8899, then started on another port: that dead proxy is no way out
                Core.SetUpstream("127.0.0.1:" + FreePort(), null);
                Check(Core.Upstream == null, "upstream: a loopback proxy nobody listens on (a leftover) is ignored");
                Core.SetUpstream("LOCALHOST:" + FreePort(), null);
                Check(Core.Upstream == null, "upstream: same for 'localhost', any case");
                Core.SetUpstream("localhost:" + corp.Port, null);
                Check(Core.Upstream == ("localhost", corp.Port), "upstream: a live local proxy (e.g. Fiddler) is still used");
            }
        }

        Reset();
        using (var silent = new Fake(Silent))
        {
            var sw = Stopwatch.StartNew();
            bool timedOut = await ThrowsAsync<TimeoutException>(() => Core.TryDirect("127.0.0.1", silent.Port, new byte[] { 0x16, 1 }));
            Check(timedOut && sw.ElapsedMilliseconds < Core.TimeoutMs + 1500, $"no TLS reply -> blocked after the timeout ({sw.ElapsedMilliseconds} ms)");
        }
        using (var rst = new Fake(ResetAfterHello))
            Check(await ThrowsAsync<Exception>(() => Core.TryDirect("127.0.0.1", rst.Port, new byte[] { 0x16, 1 })),
                  "connection reset after the TLS hello -> blocked");
        using (var page = new Fake(c => Reply(c, Encoding.ASCII.GetBytes("HTTP/1.1 302 Found\r\nLocation: http://block.page/\r\n\r\n"))))
            Check(await ThrowsAsync<IOException>(() => Core.TryDirect("127.0.0.1", page.Port, new byte[] { 0x16, 1 })),
                  "ISP block page (HTTP answer to TLS) -> blocked");
        using (var alert = new Fake(c => Reply(c, new byte[] { 0x15, 3, 3, 0, 2, 2, 40 })))
        {
            var (conn, reply) = await Core.TryDirect("127.0.0.1", alert.Port, new byte[] { 0x16, 1 });
            conn.Close();
            Check(reply[0] == 0x15, "TLS alert from the real server counts as reachable");
        }
        int closedPort = FreePort();
        var sw2 = Stopwatch.StartNew();
        Check(await ThrowsAsync<Exception>(() => Core.TryDirect("127.0.0.1", closedPort, new byte[] { 0x16, 1 })),
              "connection refused -> blocked");
        using (var plain = new Fake(Silent))
        {
            var (conn, reply) = await Core.TryDirect("127.0.0.1", plain.Port, Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\n\r\n"));
            conn.Close();
            Check(reply.Length == 0, "plain HTTP is not resent: a slow reply is not treated as blocked");
        }
    }

    static int FreePort()
    {
        // below the range Windows hands out by itself (49152+), or another connection could take it before the app does
        while (true)
        {
            int p = 20000 + (int)(BitConverter.ToUInt32(Guid.NewGuid().ToByteArray(), 0) % 20000);
            var l = new TcpListener(IPAddress.Loopback, p);
            try { l.Start(); l.Stop(); return p; } catch (SocketException) { } // in use
        }
    }

    // ---------------- HTTP front end ----------------

    static async Task HttpTests()
    {
        Reset();
        using (var origin = new Fake(TlsOrHttpEcho))
        using (var banner = new Fake(async c =>
        {
            var hi = Encoding.ASCII.GetBytes("220 hello\r\n");
            await c.GetStream().WriteAsync(hi, 0, hi.Length);
        }))
        using (var socks = Server.StartSocks("127.0.0.1", 0))
        using (var proxy = Server.StartClient("127.0.0.1", socks.Port, 0))
        {
            using (var c = new TcpClient("127.0.0.1", proxy.Port))
            {
                var s = c.GetStream();
                var req = Encoding.ASCII.GetBytes($"GET http://127.0.0.1:{origin.Port}/x HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Connection: keep-alive\r\nKeep-Alive: 300\r\nUser-Agent: test\r\n\r\n");
                await s.WriteAsync(req, 0, req.Length);
                var body = await ReadAll(s);
                Check(body.Contains("Connection: close"), "plain HTTP: adds Connection: close");
                Check(!body.Contains("Proxy-Connection") && !body.Contains("Keep-Alive"), "plain HTTP: strips proxy/keep-alive headers");
                Check(body.Contains("User-Agent: test") && body.Contains("GET http://127.0.0.1"), "plain HTTP: keeps the other headers");
            }

            using (var c = new TcpClient("127.0.0.1", proxy.Port))
            {
                var s = c.GetStream();
                var head = Encoding.ASCII.GetBytes($"POST http://127.0.0.1:{origin.Port}/form HTTP/1.1\r\nHost: x\r\nContent-Length: 20\r\n\r\nfirst-half");
                await s.WriteAsync(head, 0, head.Length);
                await Task.Delay(200);
                var rest = Encoding.ASCII.GetBytes("secondhalf");
                await s.WriteAsync(rest, 0, rest.Length);
                var body = await ReadAll(s);
                Check(body.Contains("first-halfsecondhalf"), "plain HTTP POST: body (sent in two parts) arrives whole");
            }

            var sw = Stopwatch.StartNew();
            var got = await ConnectVia(proxy.Port, "127.0.0.1", banner.Port, sendHello: false);
            Check(got.StartsWith("220 hello"), $"CONNECT where the server speaks first still works ({sw.ElapsedMilliseconds} ms)");

            using (var c = new TcpClient("127.0.0.1", proxy.Port))
            {
                var junk = new byte[300];
                new Random(1).NextBytes(junk);
                var gs = c.GetStream();
                await gs.WriteAsync(junk, 0, junk.Length);
                c.Client.Shutdown(SocketShutdown.Send);
                string got2;
                try { got2 = await ReadAll(gs, 5000); } catch (IOException) { got2 = ""; }
                Check(got2 == "", "garbage request: connection closed");
            }
            Check(await ConnectVia(proxy.Port, "127.0.0.1", origin.Port) == TlsEcho, "proxy still works after garbage");

            using (var c = new TcpClient("127.0.0.1", proxy.Port))
            {
                var big = Encoding.ASCII.GetBytes("GET http://x/ HTTP/1.1\r\nX: " + new string('a', 70000));
                var bs = c.GetStream();
                try { await bs.WriteAsync(big, 0, big.Length); } catch { }
                string rest;
                try { rest = await ReadAll(bs, 5000); } catch (IOException) { rest = ""; }
                Check(rest == "", "header over 64 KB: connection closed");
            }

            Reset();
            Core.Forced["localhost"] = 0;
            int closed = FreePort();
            var sw3 = Stopwatch.StartNew();
            var r = await ConnectVia(proxy.Port, "localhost", closed);
            Check(r == "" && sw3.ElapsedMilliseconds < 15000, "site unreachable even via SOCKS: closes cleanly, no hang");

            Reset();
            int deadSocks = FreePort();
            using (var proxy2 = Server.StartClient("127.0.0.1", deadSocks, 0))
            {
                Core.Forced["localhost"] = 0;
                Check(await ConnectVia(proxy2.Port, "localhost", origin.Port) == "", "SOCKS server down: closes cleanly");
            }
        }
    }

    // ---------------- SOCKS server ----------------

    static async Task RemoteTests()
    {
        byte[] name(string n) => new byte[] { 3, (byte)n.Length }.Concat(Encoding.ASCII.GetBytes(n)).ToArray();
        var logs = new List<string>();
        var oldSink = Core.LogSink;
        var oldStatus = Core.TailscaleJson;
        Core.LogSink = l => { lock (logs) logs.Add(l); oldSink(l); };
        bool logged(string part) { lock (logs) return logs.Any(l => l.Contains(part)); }
        try
        {
            Reset();
            Core.TailscaleJson = () => Task.FromResult(Status(("laptop", "127.0.0.5", true)));
            using (var origin = new Fake(TlsOrHttpEcho))
            using (var socks = Server.StartSocks("127.0.0.1", 0))
            {
                var home = new byte[] { 1, 127, 0, 0, 1 };
                for (int i = 0; i < 2; i++)
                {
                    var no = await SocksRequest(socks.Port, 1, home, origin.Port, "127.0.0.5");
                    Check(no.Length == 2 && no[1] == 0xFF, "devices: an unknown one is turned away in the greeting");
                    lastSocks.Close();
                }
                for (int i = 0; i < 20 && !logged("laptop (127.0.0.5)"); i++) await Task.Delay(50);
                Check(Core.Waiting.TryGetValue("127.0.0.5", out var who) && who == "laptop", "devices: it waits for approval under its tailnet name");
                lock (logs) Check(logs.Count(l => l.Contains("laptop (127.0.0.5)")) == 1, "devices: logged once, not at every try");
                Core.Devices["127.0.0.5"] = "laptop";
                Core.SaveDevices();
                var rep = await SocksRequest(socks.Port, 1, home, origin.Port, "127.0.0.5");
                Check(rep.Length == 10 && rep[1] == 0, "devices: allowed -> served");
                lastSocks.Close();
                rep = await SocksRequest(socks.Port, 1, home, origin.Port, "127.0.0.6");
                Check(rep.Length == 2, "devices: ...but only that one");
                lastSocks.Close();
                Core.Devices.Clear();
                Core.LoadServeLists();
                Check(Core.Devices.Count == 1 && Core.Devices["127.0.0.5"] == "laptop" && Core.DeviceAllowed(IPAddress.Parse("::ffff:127.0.0.5")), "devices: devices.txt survives a restart");
                Core.Devices.TryRemove("127.0.0.5", out _);
                Check(!Core.DeviceAllowed(IPAddress.Parse("127.0.0.5")), "devices: removed -> refused again");

                foreach (var p in new[] { 22, 25, 445, 3389 })
                {
                    rep = await SocksRequest(socks.Port, 1, home, p);
                    Check(rep.Length == 10 && rep[1] == 2 && logged("TỪ CHỐI 127.0.0.1:" + p), $"ports: {p} refused and logged");
                    lastSocks.Close();
                }
                Check(Core.PortAllowed(80) && Core.PortAllowed(443) && Core.PortAllowed(5443) && Core.PortAllowed(8080), "ports: web ports, usual and unusual, stay open");
                File.WriteAllText(Core.PortsFile, "# mine\n22\n");
                Core.LoadServeLists();
                Check(Core.PortAllowed(22) && !Core.PortAllowed(25), "ports: ports.txt opens just the ports it lists");
                File.Delete(Core.PortsFile);
                Core.LoadServeLists();
            }
            File.Delete(Core.DevicesFile);

            using (var picky = new Fake(async c => { var s = c.GetStream(); await s.ReadAsync(new byte[8], 0, 8); await s.WriteAsync(new byte[] { 5, 0xFF }, 0, 2); }))
            {
                Core.SocksHost = "127.0.0.1";
                Core.SocksPort = picky.Port;
                string why = "";
                try { await Core.OpenSocks("x.com", 443); } catch (IOException e) { why = e.Message; }
                Check(why.Contains("chưa cho phép máy này"), "client: a refusal says what to do on the remote machine");
                Check(await Core.IsSocksServer("127.0.0.1", picky.Port), "probe: a server that has not allowed this machine yet is still found");
            }

            Reset();
            int asks = 0;
            Core.AskMyIp = () => { asks++; return Task.FromResult(new[] { IPAddress.Parse("8.8.4.4") }); };
            Core.ServeAllows = ip => !Core.IsInternal(ip);
            Core.ConnectDns = h => Task.FromResult(new[] { IPAddress.Parse("8.8.4.4") });
            try
            {
                using (var socks = Server.StartSocks("127.0.0.1", 0))
                    foreach (var a in new[] { new byte[] { 1, 8, 8, 4, 4 }, name("router.example") })
                    {
                        var rep = await SocksRequest(socks.Port, 1, a, 80);
                        Check(rep.Length == 10 && rep[1] == 2, "public IP of this network refused, by " + (a[0] == 1 ? "address" : "name"));
                        lastSocks.Close();
                    }
            }
            finally { Core.ConnectDns = Dns.GetHostAddressesAsync; }
            Check(asks == 1, "public IP: asked once, then remembered");
            Check(Core.IsInternal(IPAddress.Parse("::ffff:8.8.4.4")) && Core.IsInternal(IPAddress.Parse("64:ff9b::8.8.4.4")) && !Core.IsInternal(IPAddress.Parse("8.8.8.8")),
                  "public IP: IPv6 spellings of it too, other addresses not");
            Reset();
            Core.AskMyIp = () => throw new TimeoutException("no answer");
            await Core.FreshMyIp();
            Check(logged("Không hỏi được IP công cộng"), "public IP: lookup failing is said, and does not stop the server");

            Reset();
            Core.NoHttpDetour = true;
            Core.OpenDirect = (h, p) => throw new TimeoutException("blocked");
            using (var origin = new Fake(TlsOrHttpEcho))
            using (var socks = Server.StartSocks("127.0.0.1", 0))
            {
                Core.SocksHost = "127.0.0.1";
                Core.SocksPort = socks.Port;
                var get = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\n\r\n");
                Core.Forced["forced.example"] = 0;
                foreach (var h in new[] { "localhost", "localhost", "forced.example" }) // first try, remembered as blocked, forced
                    Check(await ThrowsAsync<IOException>(() => Core.Pick(h, origin.Port, get)), "no-HTTP option: plain page not detoured (" + h + ")");
                Check(!logged("via localhost:" + origin.Port), "no-HTTP option: the remote machine never saw it");
                (await Core.Pick("localhost", origin.Port, new byte[] { 0x16, 1 })).conn.Close();
                for (int i = 0; i < 20 && !logged("via localhost:" + origin.Port); i++) await Task.Delay(50);
                Check(logged("via localhost:" + origin.Port), "no-HTTP option: HTTPS still detours");
                Core.NoHttpDetour = false;
                (await Core.Pick("localhost", origin.Port, get)).conn.Close();
                Check(true, "option off: plain pages detour as before");
            }
            Check(Core.IsPlainHttp(Encoding.ASCII.GetBytes("POST /x")) && !Core.IsPlainHttp(Encoding.ASCII.GetBytes("SSH-2.0-x")) && !Core.IsPlainHttp(new byte[0]), "plain HTTP told apart from other traffic");
        }
        finally { Core.LogSink = oldSink; Core.TailscaleJson = oldStatus; Reset(); }
    }

    static async Task<byte[]> SocksRequest(int socksPort, byte cmd, byte[] addr, int port, string from = "127.0.0.1")
    {
        var c = new TcpClient(new IPEndPoint(IPAddress.Parse(from), 0));
        await c.ConnectAsync(IPAddress.Loopback, socksPort);
        var s = c.GetStream();
        await s.WriteAsync(new byte[] { 5, 1, 0 }, 0, 3);
        var auth = new byte[2];
        await s.ReadAsync(auth, 0, 2);
        if (auth[1] != 0) { lastSocks = c; return auth; } // turned away in the greeting
        var req = new List<byte> { 5, cmd, 0 };
        req.AddRange(addr);
        req.Add((byte)(port >> 8));
        req.Add((byte)port);
        await s.WriteAsync(req.ToArray(), 0, req.Count);
        var rep = new byte[10];
        int n = 0;
        while (n < 10) { int r = await s.ReadAsync(rep, n, 10 - n); if (r == 0) break; n += r; }
        rep = rep.Take(n).ToArray();
        lastSocks = c;
        return rep;
    }

    static TcpClient lastSocks;

    static async Task SocksTests()
    {
        foreach (var ip in new[] { "10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "127.9.9.9", "169.254.1.1", "0.0.0.0", "100.64.0.1",
                                   "::1", "::", "fe80::1", "fd00::1", "fd7a:115c:a1e0::1", "::ffff:10.1.2.3", "::ffff:127.0.0.1",
                                   "64:ff9b::192.168.1.1", "2002:c0a8:101::1", "64:ff9b:1::1" })
            Check(Core.IsInternal(IPAddress.Parse(ip)), $"remote mode: {ip} is internal");
        foreach (var ip in new[] { "8.8.8.8", "117.6.146.36", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "64:ff9b::8.8.8.8" })
            Check(!Core.IsInternal(IPAddress.Parse(ip)), $"remote mode: {ip} is public");
        bool on(string ip, string own, int prefix) => Core.OnSubnet(IPAddress.Parse(ip).GetAddressBytes(), IPAddress.Parse(own).GetAddressBytes(), prefix);
        Check(on("2606:4700:1:2:aaaa::5", "2606:4700:1:2::9", 128) && !on("2606:4700:1:3::5", "2606:4700:1:2::9", 64), "same subnet: IPv6 by its /64, also with a /128 address");
        Check(on("20.20.20.7", "20.20.20.1", 24) && !on("20.20.21.7", "20.20.20.1", 24), "same subnet: public IPv4 numbers used inside");
        Check(on("8.8.4.4", "8.8.4.4", 0) && !on("8.8.8.8", "8.8.4.4", 0) && !on("8.8.8.8", "::1", 0), "same subnet: prefix 0 means only this machine");
        // a neighbour of this machine's real public IPv6 address, if it has one (nothing is contacted)
        var global6 = Core.LocalIps().Select(a => a.GetAddressBytes()).FirstOrDefault(b => b.Length == 16 && (b[0] & 0xE0) == 0x20);
        if (global6 != null)
        {
            global6[15] ^= 0x55;
            Check(Core.IsInternal(new IPAddress(global6)), "remote mode: another device in this machine's public IPv6 subnet is internal");
        }
        else Console.WriteLine("  (no public IPv6 here: neighbour check skipped)");

        foreach (var h in new[] { "nas", "NAS.Local.", "router.lan", "x.internal", "pc.home.arpa", "localhost", "192.168.1.5", "::1", "100.64.0.1" })
            Check(realStaysInside(h), $"never detours by itself: {h}");
        foreach (var h in new[] { "example.com", "local.example.com", "mylan.vn", "8.8.8.8" })
            Check(!realStaysInside(h), $"may detour: {h}");
        Reset();
        Core.StaysInside = realStaysInside;
        Core.Forced["nas"] = 0;
        var tried = new List<string>();
        var asked = new List<string>();
        Core.OpenDirect = Spy(tried, (h, p) => throw new TimeoutException("down"));
        Core.PublicDns = h => { asked.Add(h); return Task.FromResult(new[] { IPAddress.Loopback }); };
        using (var trap = new Fake(c => { lock (asked) asked.Add("tailnet"); return Task.CompletedTask; }))
        {
            Core.SocksHost = "127.0.0.1";
            Core.SocksPort = trap.Port;
            foreach (var h in new[] { "nas", "printer.local", "192.168.1.5" })
                Check(await ThrowsAsync<TimeoutException>(() => Core.Pick(h, 80, Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\n\r\n"))), $"{h} down: fails here, no detour");
        }
        Check(tried.Count == 3 && asked.Count == 0, "...and neither the tailnet nor public DNS heard of them");
        Reset();

        int oldMax = Core.MaxServed, oldHs = Core.HandshakeMs, oldIdle = Core.IdleMs;
        try
        {
            using (var echo = new Fake(Echo))
            using (var socks = Server.StartSocks("127.0.0.1", 0))
            {
                Core.HandshakeMs = 300;
                using (var mute = new TcpClient("127.0.0.1", socks.Port))
                    Check(await ReadAll(mute.GetStream(), 3000) == "", "limits: a client that says nothing is dropped");
                Core.HandshakeMs = 30000;

                Core.IdleMs = 500;
                await SocksRequest(socks.Port, 1, new byte[] { 1, 127, 0, 0, 1 }, echo.Port);
                var es = lastSocks.GetStream();
                int echoed = 0;
                for (int i = 0; i < 6; i++) { es.WriteByte(7); echoed += es.ReadByte() == 7 ? 1 : 0; await Task.Delay(200); }
                Check(echoed == 6, "limits: a busy connection outlives the idle limit");
                Check(await ReadAll(es, 3000) == "", "limits: a quiet one is closed");
                lastSocks.Close();
                await Task.Delay(200);

                Core.IdleMs = 60000;
                Core.MaxServed = 1;
                var one = await SocksRequest(socks.Port, 1, new byte[] { 1, 127, 0, 0, 1 }, echo.Port);
                var holder = lastSocks;
                using (var two = new TcpClient("127.0.0.1", socks.Port))
                    Check(one.Length == 10 && one[1] == 0 && await ReadAll(two.GetStream(), 3000) == "", "limits: one connection too many is refused");
                holder.Close();
                await Task.Delay(300);
                one = await SocksRequest(socks.Port, 1, new byte[] { 1, 127, 0, 0, 1 }, echo.Port);
                Check(one.Length == 10 && one[1] == 0, "limits: the place is free again afterwards");
                lastSocks.Close();
            }
        }
        finally { Core.MaxServed = oldMax; Core.HandshakeMs = oldHs; Core.IdleMs = oldIdle; }

        var realRule = Core.ServeAllows; // Reset() swaps it out
        Core.ServeAllows = ip => !Core.IsInternal(ip);
        var hits = new List<string>();
        using (var inside = new Fake(async c => { lock (hits) hits.Add("hit"); await TlsOrHttpEcho(c); }))
        using (var socks = Server.StartSocks("127.0.0.1", 0))
        {
            var lh = Encoding.ASCII.GetBytes("localhost");
            var rep = await SocksRequest(socks.Port, 1, new byte[] { 1, 127, 0, 0, 1 }, inside.Port);
            Check(rep.Length == 10 && rep[1] == 2, "remote mode refuses an internal IP (code 2)");
            lastSocks.Close();
            rep = await SocksRequest(socks.Port, 1, new byte[] { 3, (byte)lh.Length }.Concat(lh).ToArray(), inside.Port);
            Check(rep.Length == 10 && rep[1] == 2, "remote mode refuses a name that resolves to an internal IP");
            lastSocks.Close();
            Check(hits.Count == 0, "the internal service was never contacted");
        }
        Core.ServeAllows = realRule;
        Reset();
        using (var origin = new Fake(TlsOrHttpEcho))
        using (var origin6 = new Fake(TlsOrHttpEcho, IPAddress.IPv6Loopback))
        using (var socks = Server.StartSocks("127.0.0.1", 0))
        {
            var rep = await SocksRequest(socks.Port, 1, new byte[] { 1, 127, 0, 0, 1 }, origin.Port);
            Check(rep.Length == 10 && rep[1] == 0, "SOCKS CONNECT by IPv4 address: success");
            await lastSocks.GetStream().WriteAsync(new byte[] { 0x16, 7 }, 0, 2);
            var back = new byte[3];
            await lastSocks.GetStream().ReadAsync(back, 0, 3);
            Check(back[0] == 0x16 && back[2] == 7, "SOCKS CONNECT by IPv4 address: data flows");
            lastSocks.Close();

            var v6 = new byte[17];
            v6[0] = 4;
            v6[16] = 1; // ::1
            rep = await SocksRequest(socks.Port, 1, v6, origin6.Port);
            Check(rep.Length == 10 && rep[1] == 0, "SOCKS CONNECT by IPv6 address: success");
            lastSocks.Close();

            var name = Encoding.ASCII.GetBytes("localhost");
            rep = await SocksRequest(socks.Port, 1, new byte[] { 3, (byte)name.Length }.Concat(name).ToArray(), origin.Port);
            Check(rep.Length == 10 && rep[1] == 0, "SOCKS CONNECT by name (DNS on the server side): success");
            lastSocks.Close();

            rep = await SocksRequest(socks.Port, 2, new byte[] { 1, 127, 0, 0, 1 }, origin.Port);
            Check(rep.Length == 10 && rep[1] == 7, "SOCKS BIND is refused (code 7)");
            lastSocks.Close();

            rep = await SocksRequest(socks.Port, 1, new byte[] { 1, 127, 0, 0, 1 }, FreePort());
            Check(rep.Length == 10 && rep[1] == 5, "SOCKS to a closed port answers 'refused' (code 5)");
            lastSocks.Close();
        }

        using (var needsAuth = new Fake(async c =>
        {
            await c.GetStream().ReadAsync(new byte[3], 0, 3);
            await c.GetStream().WriteAsync(new byte[] { 5, 0xFF }, 0, 2);
        }))
        {
            Core.SocksHost = "127.0.0.1";
            Core.SocksPort = needsAuth.Port;
            Check(await ThrowsAsync<IOException>(() => Core.OpenSocks("x.com", 443)), "client gives up on a SOCKS server that wants a password");
        }
        using (var mute = new Fake(Silent))
        {
            Core.SocksHost = "127.0.0.1";
            Core.SocksPort = mute.Port;
            var sw = Stopwatch.StartNew();
            Check(await ThrowsAsync<TimeoutException>(() => Core.OpenSocks("x.com", 443)) && sw.ElapsedMilliseconds < Core.SocksTimeoutMs + 1500,
                  "client times out on a SOCKS server that never answers");
        }
    }

    // ---------------- load ----------------

    static async Task<bool> RoundTrip(int proxyPort, string host, int port, int size)
    {
        using (var c = new TcpClient("127.0.0.1", proxyPort))
        {
            var s = c.GetStream();
            var req = Encoding.ASCII.GetBytes($"CONNECT {host}:{port} HTTP/1.1\r\n\r\n");
            await s.WriteAsync(req, 0, req.Length);
            var hdr = new byte[39]; // "HTTP/1.1 200 Connection Established\r\n\r\n"
            for (int got = 0; got < hdr.Length;) got += await s.ReadAsync(hdr, got, hdr.Length - got);
            var data = new byte[size];
            new Random(size).NextBytes(data);
            data[0] = 0x16; // looks like TLS so the direct check passes
            var send = s.WriteAsync(data, 0, data.Length);
            var back = new byte[size];
            int n = 0;
            while (n < size)
            {
                var t = s.ReadAsync(back, n, size - n);
                if (await Task.WhenAny(t, Task.Delay(20000)) != t) return false;
                int r = await t;
                if (r == 0) return false;
                n += r;
            }
            await send;
            using (var sha = SHA256.Create())
                return sha.ComputeHash(data).SequenceEqual(sha.ComputeHash(back));
        }
    }

    static async Task LoadTests()
    {
        Reset();
        using (var echo = new Fake(Echo))
        using (var socks = Server.StartSocks("127.0.0.1", 0))
        using (var proxy = Server.StartClient("127.0.0.1", socks.Port, 0))
        {
            var sw = Stopwatch.StartNew();
            Check(await RoundTrip(proxy.Port, "127.0.0.1", echo.Port, 8 << 20), $"8 MB direct, byte-for-byte identical ({sw.ElapsedMilliseconds} ms)");
            Core.Forced["localhost"] = 0;
            sw.Restart();
            Check(await RoundTrip(proxy.Port, "localhost", echo.Port, 8 << 20), $"8 MB via SOCKS, byte-for-byte identical ({sw.ElapsedMilliseconds} ms)");
            Core.Forced.Clear();

            sw.Restart();
            var direct = await Task.WhenAll(Enumerable.Range(0, 100).Select(_ => RoundTrip(proxy.Port, "127.0.0.1", echo.Port, 64 << 10)));
            Check(direct.All(x => x), $"100 parallel connections direct: {direct.Count(x => x)}/100 ok ({sw.ElapsedMilliseconds} ms)");

            Core.Forced["127.0.0.1"] = 0;
            sw.Restart();
            var viaSocks = await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => RoundTrip(proxy.Port, "127.0.0.1", echo.Port, 64 << 10)));
            Check(viaSocks.All(x => x), $"50 parallel connections via SOCKS: {viaSocks.Count(x => x)}/50 ok ({sw.ElapsedMilliseconds} ms)");
            Core.Forced.Clear();
        }
    }

    // ---------------- files / lifecycle ----------------

    static async Task FileTests()
    {
        Reset();
        File.WriteAllText(Core.ForcedFile, "# comment\r\n\r\n*.Wild.COM\r\n  spaced.org  # trailing comment\r\nplain.net\r\n");
        File.WriteAllText(Core.LearnedFile, "learned.one\nLEARNED.TWO\n");
        Core.LoadLists();
        Check(Core.Forced.Keys.OrderBy(x => x).SequenceEqual(new[] { "plain.net", "spaced.org", "wild.com" }),
              "blocked.txt: comments, blanks, *. prefix, case and spaces handled");
        Check(Core.Blocked.ContainsKey("learned.one") && Core.Blocked.ContainsKey("learned.two"), "learned.txt loaded");
        Check(Core.Blocked.Values.All(t => (DateTime.UtcNow - t).TotalSeconds < 5), "loaded sites go via tailnet right away (fresh timestamp)");

        Core.SaveForced();
        Core.Forced.Clear();
        Core.LoadLists();
        Check(Core.Forced.Count == 3, "blocked.txt survives a save/load round trip");

        Reset();
        await Task.WhenAll(Enumerable.Range(0, 50).Select(i => Task.Run(() => { Core.Blocked["h" + i] = DateTime.UtcNow; Core.SaveLearned(); })));
        Check(File.ReadAllLines(Core.LearnedFile).Length == 50, "50 threads saving learned.txt at once: no errors, file complete");

        Reset();
        File.Delete(Core.ForcedFile);
        File.Delete(Core.LearnedFile);
        Core.LoadLists();
        Check(Core.Forced.IsEmpty && Core.Blocked.IsEmpty, "missing list files are fine (first run)");

        string okDir = Path.Combine(Core.Dir, "exe-ok"), roDir = Path.Combine(Core.Dir, "exe-ro"), fb = Path.Combine(Core.Dir, "appdata", "SmartProxy");
        Directory.CreateDirectory(okDir);
        Directory.CreateDirectory(roDir);
        Check(Core.PickDir(okDir, fb) == okDir && Directory.GetFiles(okDir).Length == 0 && !Directory.Exists(fb),
              "writable exe folder is used; the write test leaves no file behind");
        using (DenyWrite(roDir))
            Check(Core.PickDir(roDir, fb) == fb && Directory.Exists(fb), "read-only exe folder falls back to AppData (folder created)");
        Check(!File.Exists(Path.Combine(fb, "blocked.txt")) && !Core.CopiedForced, "no blocked.txt next to the exe: nothing copied, nothing to log");

        string seedDir = Path.Combine(Core.Dir, "exe-seed"), fb2 = Path.Combine(Core.Dir, "appdata2", "SmartProxy");
        Directory.CreateDirectory(seedDir);
        File.WriteAllText(Path.Combine(seedDir, "blocked.txt"), "shipped.example\n");
        using (DenyWrite(seedDir))
        {
            Core.PickDir(seedDir, fb2);
            Check(File.ReadAllText(Path.Combine(fb2, "blocked.txt")) == "shipped.example\n" && Core.CopiedForced,
                  "blocked.txt next to the exe is copied to AppData and flagged for the log");
            File.WriteAllText(Path.Combine(fb2, "blocked.txt"), "user.edit\n");
            Core.PickDir(seedDir, fb2);
            Check(File.ReadAllText(Path.Combine(fb2, "blocked.txt")) == "user.edit\n" && !Core.CopiedForced,
                  "next start: the AppData list is kept, not overwritten, no copy logged");
        }

        var s = Server.StartSocks("127.0.0.1", 0);
        int port = s.Port;
        s.Dispose();
        Check(Throws<SocketException>(() => new TcpClient("127.0.0.1", port)), "stopping releases the port");

        using (var p = Server.StartClient("127.0.0.1", 1, 0))
            Check(Throws<SocketException>(() => Server.StartClient("127.0.0.1", 1, p.Port).Dispose()), "port already in use: clear error");
    }

    // ---------------- updates ----------------

    // Answers like api.github.com and keeps each raw request.
    static Func<TcpClient, Task> GitHub(int code, string body, List<string> requests = null) => async c =>
    {
        var s = c.GetStream();
        var buf = new byte[8192];
        int n = await s.ReadAsync(buf, 0, buf.Length);
        if (requests != null) lock (requests) requests.Add(Encoding.ASCII.GetString(buf, 0, n));
        var b = Encoding.UTF8.GetBytes(body);
        var head = Encoding.ASCII.GetBytes($"HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {b.Length}\r\nConnection: close\r\n\r\n");
        await s.WriteAsync(head, 0, head.Length);
        await s.WriteAsync(b, 0, b.Length);
    };

    // Like GitHub(), plus a release asset: any path with /download/ gets the exe bytes. {port} in the JSON = this server.
    // sig: what SmartProxy.exe.sig holds; by default the right signature.
    static Func<TcpClient, Task> GitHubWithExe(string json, byte[] exe, string sig = null) => async c =>
    {
        var s = c.GetStream();
        var buf = new byte[8192];
        int n = await s.ReadAsync(buf, 0, buf.Length);
        var line = Encoding.ASCII.GetString(buf, 0, n).Split('\n')[0];
        bool asset = line.Contains("/download/");
        var b = line.Contains(".sig ") ? Encoding.ASCII.GetBytes(sig ?? Sign(exe)) : asset ? exe : Encoding.UTF8.GetBytes(json.Replace("{port}", ((IPEndPoint)c.Client.LocalEndPoint).Port.ToString()));
        var head = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {(asset ? "application/octet-stream" : "application/json")}\r\nContent-Length: {b.Length}\r\nConnection: close\r\n\r\n");
        await s.WriteAsync(head, 0, head.Length);
        await s.WriteAsync(b, 0, b.Length);
    };

    static string ReleaseJson(string tag, string url, string digest, bool sig = true) =>
        "{\"tag_name\":\"" + tag + "\",\"author\":{\"login\":\"x\"},\"assets\":[" +
        "{\"name\":\"notes.txt\",\"digest\":\"sha256:" + new string('0', 64) + "\",\"browser_download_url\":\"http://x/notes.txt\"}," +
        "{\"name\":\"SmartProxy.exe\",\"uploader\":{\"login\":\"x\",\"id\":1},\"size\":5" +
        (digest == null ? "" : ",\"digest\":\"" + digest + "\"") + ",\"browser_download_url\":\"" + url + "\"}" +
        (sig ? ",{\"name\":\"SmartProxy.exe.sig\",\"browser_download_url\":\"" + url + ".sig\"}" : "") + "]}";

    static async Task UpdateTests()
    {
        Check(Updates.ParseTag("v1.2.0") == new Version(1, 2, 0, 0) && Updates.ParseTag("1.2") == new Version(1, 2, 0, 0)
              && Updates.ParseTag("V3") == new Version(3, 0, 0, 0) && Updates.ParseTag(" v1.2.3.4 ") == new Version(1, 2, 3, 4),
              "tags v1.2.0, 1.2, V3, 1.2.3.4 understood");
        Check(new[] { "", null, "latest", "v1.2-beta", "1.2.3.4.5", "v" }.All(t => Updates.ParseTag(t) == null), "non-version tags refused");
        Check(Updates.ParseTag("v1.10.0") > Updates.ParseTag("v1.9.0"), "versions compare as numbers (1.10 > 1.9)");
        Check(Updates.ParseTag("v1.0") == Updates.ParseTag("1.0.0"), "v1.0 equals 1.0.0 (no false 'new version')");
        Check(Updates.Show(new Version(1, 2, 0, 0)) == "1.2.0" && Updates.Show(new Version(1, 2, 3, 4)) == "1.2.3.4", "versions shown as 1.2.0");
        Check(Updates.TagIn("{\"url\":\"x\",\"tag_name\": \"v2.1.0\",\"name\":\"SmartProxy 2.1\"}") == new Version(2, 1, 0, 0), "tag_name read from the GitHub answer");

        string oldRepo = Updates.Repo, oldApi = Updates.ApiBase;
        var reqs = new List<string>();
        try
        {
            Updates.Repo = "someone/SmartProxy";
            Check(Updates.Configured && Updates.LatestPage == "https://github.com/someone/SmartProxy/releases/latest"
                  && Updates.ReleasePage(new Version(1, 2, 0, 0)) == "https://github.com/someone/SmartProxy/releases/tag/v1.2.0", "release page links");
            using (var gh = new Fake(GitHub(200, "{\"tag_name\":\"v9.8.7\",\"draft\":false}", reqs)))
            {
                Updates.ApiBase = "http://127.0.0.1:" + gh.Port;
                Check(await Updates.Latest() == new Version(9, 8, 7, 0), "latest release read from the API");
                Check(reqs.Last().StartsWith("GET /repos/someone/SmartProxy/releases/latest HTTP/1.1") && reqs.Last().Contains("User-Agent: SmartProxy"),
                      "asks /repos/<owner>/<repo>/releases/latest with a User-Agent (GitHub requires one)");
            }
            using (var gh = new Fake(GitHub(404, "{\"message\":\"Not Found\"}")))
            {
                Updates.ApiBase = "http://127.0.0.1:" + gh.Port;
                Check(await Updates.Latest() == null, "no release yet (404): 'none', not an error");
            }
            using (var gh = new Fake(GitHub(500, "oops")))
            {
                Updates.ApiBase = "http://127.0.0.1:" + gh.Port;
                Check(await ThrowsAsync<System.Net.Http.HttpRequestException>(() => Updates.Latest()), "server error: reported as an error");
            }
            using (var gh = new Fake(GitHub(200, "{\"tag_name\":\"nightly\"}")))
            {
                Updates.ApiBase = "http://127.0.0.1:" + gh.Port;
                Check(await ThrowsAsync<FormatException>(() => Updates.Latest()), "tag that is not a version: clear error");
            }
            Updates.ApiBase = "http://127.0.0.1:" + FreePort();
            Check(await ThrowsAsync<Exception>(() => Updates.Latest()), "offline: error, no crash");

            // ---- one-click update: find the exe, download, check, swap ----
            string hexA = new string('a', 64);
            Check(Updates.ExeIn(ReleaseJson("v2.0.0", "http://h/SmartProxy.exe", "sha256:" + hexA.ToUpper())) == ("http://h/SmartProxy.exe", hexA),
                  "release exe and its SHA-256 read from the GitHub answer (other assets, nested uploader ignored)");
            Check(Updates.ExeIn(ReleaseJson("v2.0.0", "http://h/SmartProxy.exe", null)) == (null, null), "no digest from GitHub: no one-click update");
            Check(Updates.ExeIn(ReleaseJson("v2.0.0", "http://h/SmartProxy.exe", "md5:abc")) == (null, null)
                  && Updates.ExeIn("{\"tag_name\":\"v2.0.0\"}") == (null, null) && Updates.ExeIn("not json") == (null, null),
                  "odd digest, no assets, broken JSON: no one-click update, no crash");

            var me = typeof(Updates).Assembly.Location; // a real SmartProxy.exe of version Updates.Current
            var bytes = File.ReadAllBytes(me);
            string sha;
            using (var h = System.Security.Cryptography.SHA256.Create()) sha = BitConverter.ToString(h.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
            var dir = Path.Combine(Path.GetTempPath(), "smartproxy-upd-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            var exe = Path.Combine(dir, "SmartProxy.exe");
            var fresh = Path.Combine(dir, "SmartProxy.new.exe");
            try
            {
                string tag = "v" + Updates.Show(Updates.Current);
                using (var gh = new Fake(GitHubWithExe(ReleaseJson(tag, "http://127.0.0.1:{port}/dl/download/v/SmartProxy.exe", "sha256:" + sha), bytes)))
                using (var bad = new Fake(GitHubWithExe(ReleaseJson(tag, "http://127.0.0.1:{port}/dl/download/v/SmartProxy.exe", "sha256:" + hexA), bytes)))
                using (var wrongVer = new Fake(GitHubWithExe(ReleaseJson("v99.0.0", "http://127.0.0.1:{port}/dl/download/v/SmartProxy.exe", "sha256:" + sha), bytes)))
                {
                    async Task<Version> latestFrom(Fake f)
                    {
                        Updates.ApiBase = "http://127.0.0.1:" + f.Port;
                        return await Updates.Latest();
                    }
                    File.WriteAllText(exe, "old exe");
                    var good = await latestFrom(gh);
                    Check(Updates.ExeSha256 == sha, "Latest() keeps the release exe's hash for the update button");
                    var got = await Updates.Download(good, exe);
                    Check(got == fresh && File.ReadAllBytes(fresh).SequenceEqual(bytes), "download: checked file saved as SmartProxy.new.exe next to the exe");
                    Updates.Replace(exe, fresh);
                    Check(File.ReadAllBytes(exe).SequenceEqual(bytes) && File.ReadAllText(Updates.OldPath(exe)) == "old exe" && !File.Exists(fresh),
                          "replace: new exe in place, old one kept as SmartProxy.old.exe");
                    Check(Updates.OldPath(exe) == Path.Combine(dir, "SmartProxy.old.exe"), "old copy is SmartProxy.old.exe");

                    File.WriteAllText(exe, "old exe 2");
                    File.WriteAllBytes(fresh, bytes);
                    Updates.Replace(exe, fresh);
                    Check(File.ReadAllText(Updates.OldPath(exe)) == "old exe 2", "replace again: a leftover .old.exe is overwritten");
                    File.WriteAllText(exe, "old exe 3");
                    Check(Throws<IOException>(() => Updates.Replace(exe, fresh)) && File.ReadAllText(exe) == "old exe 3",
                          "replace fails (no new file): the old exe is put back");

                    // ---- signature ----
                    using (var unsigned = new Fake(GitHubWithExe(ReleaseJson(tag, "http://127.0.0.1:{port}/dl/download/v/SmartProxy.exe", "sha256:" + sha, sig: false), bytes)))
                    using (var forged = new Fake(GitHubWithExe(ReleaseJson(tag, "http://127.0.0.1:{port}/dl/download/v/SmartProxy.exe", "sha256:" + sha), bytes, Sign(new byte[] { 1 }))))
                    using (var junk = new Fake(GitHubWithExe(ReleaseJson(tag, "http://127.0.0.1:{port}/dl/download/v/SmartProxy.exe", "sha256:" + sha), bytes, "<html>")))
                    {
                        File.Delete(fresh);
                        await latestFrom(unsigned);
                        Check(Updates.ExeUrl != null && !Updates.CanInstall && await ThrowsAsync<InvalidDataException>(() => Updates.Download(good, exe)) && !File.Exists(fresh),
                              "release without a signature: no one-click update");
                        await latestFrom(forged);
                        Check(Updates.CanInstall && await ThrowsAsync<InvalidDataException>(() => Updates.Download(good, exe)) && !File.Exists(fresh),
                              "right SHA-256 but wrong signature (a hijacked GitHub account): refused, nothing written");
                        await latestFrom(junk);
                        Check(await ThrowsAsync<InvalidDataException>(() => Updates.Download(good, exe)) && !File.Exists(fresh), "signature file that is garbage: refused");
                    }
                    Check(Updates.Signed(bytes, Sign(bytes)), "signature: the test key counts with a fake GitHub on this machine");
                    foreach (var api in new[] { "https://api.github.com", "http://127.0.0.1:1@api.github.com" })
                    {
                        Updates.ApiBase = api;
                        Check(!Updates.Signed(bytes, Sign(bytes)), "signature: ...and never with " + api);
                    }

                    await latestFrom(bad);
                    Check(await ThrowsAsync<InvalidDataException>(() => Updates.Download(good, exe)) && !File.Exists(fresh),
                          "wrong SHA-256: refused, nothing written");
                    var v99 = await latestFrom(wrongVer);
                    Check(await ThrowsAsync<InvalidDataException>(() => Updates.Download(v99, exe)) && !File.Exists(fresh),
                          "file is not the version the release says: refused and deleted");
                    using (var none = new Fake(GitHub(200, "{\"tag_name\":\"v99.0.0\"}")))
                    {
                        await latestFrom(none);
                        Check(Updates.ExeUrl == null && await ThrowsAsync<InvalidOperationException>(() => Updates.Download(v99, exe)),
                              "release without the exe: no download");
                    }
                }
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
        }
        finally { Updates.Repo = oldRepo; Updates.ApiBase = oldApi; Updates.ExeUrl = Updates.ExeSha256 = null; }
    }

    // ---------------- WinProxy ----------------

    static Task WinProxyTests()
    {
        const string testKey = @"Software\SmartProxyTest";
        WinProxy.KeyPath = testKey;
        try
        {
            using (var k = Registry.CurrentUser.CreateSubKey(testKey))
            {
                k.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                k.SetValue("ProxyServer", "corp-proxy:3128", RegistryValueKind.String);
                k.DeleteValue("ProxyOverride", false);
            }
            var wp = new WinProxy();
            wp.Set("127.0.0.1:8899");
            using (var k = Registry.CurrentUser.OpenSubKey(testKey))
                Check((int)k.GetValue("ProxyEnable") == 1 && (string)k.GetValue("ProxyServer") == "127.0.0.1:8899"
                      && (string)k.GetValue("ProxyOverride") == "<local>", "Set points Windows at the app");
            Check(wp.Active, "Set remembers the old setting");
            wp.Restore();
            using (var k = Registry.CurrentUser.OpenSubKey(testKey))
                Check((int)k.GetValue("ProxyEnable") == 1 && (string)k.GetValue("ProxyServer") == "corp-proxy:3128"
                      && k.GetValue("ProxyOverride") == null, "Restore brings back the user's own proxy exactly (and removes what was added)");
            Check(!wp.Active, "Restore clears the memory");
            wp.Restore();
            Check(true, "Restore twice is harmless");

            using (var k = Registry.CurrentUser.CreateSubKey(testKey))
                k.SetValue("ProxyOverride", "*.corp.local;<local>", RegistryValueKind.String);
            Check(WinProxy.Current("127.0.0.1:8899") == ("corp-proxy:3128", "*.corp.local;<local>"), "Current reads the company proxy and its exceptions");
            Check(WinProxy.Current("corp-proxy:3128") == (null, null), "Current ignores our own address (a leftover)");
            using (var k = Registry.CurrentUser.CreateSubKey(testKey))
                k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            Check(WinProxy.Current("127.0.0.1:8899") == (null, null), "Current ignores a proxy that is switched off");

            File.Delete(WinProxy.BackupFile);
            using (var k = Registry.CurrentUser.CreateSubKey(testKey)) { k.SetValue("ProxyEnable", 1, RegistryValueKind.DWord); k.SetValue("ProxyServer", "127.0.0.1:8899"); }
            Check(wp.ClearLeftover("127.0.0.1:8899") != null, "leftover from a crash is detected");
            using (var k = Registry.CurrentUser.OpenSubKey(testKey))
                Check((int)k.GetValue("ProxyEnable") == 0, "leftover proxy is switched off (no copy on disk)");
            using (var k = Registry.CurrentUser.CreateSubKey(testKey)) { k.SetValue("ProxyEnable", 1, RegistryValueKind.DWord); k.SetValue("ProxyServer", "corp-proxy:3128"); }
            Check(wp.ClearLeftover("127.0.0.1:8899") == null, "someone else's proxy is never touched");

            // power cut while on: Restore never ran, the copy on disk brings the company proxy and its exceptions back
            using (var k = Registry.CurrentUser.CreateSubKey(testKey))
            {
                k.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                k.SetValue("ProxyServer", "http://corp-proxy:3128");
                k.SetValue("ProxyOverride", "*.corp.local;intranet.example;10.1.2.3;<local>");
            }
            new WinProxy().Set("127.0.0.1:1080"); // this instance is then "killed": no Restore
            Check(File.Exists(WinProxy.BackupFile), "Set keeps a copy of the replaced setting on disk");
            var msg = new WinProxy().ClearLeftover("127.0.0.1:8899"); // restarted, even on another port
            using (var k = Registry.CurrentUser.OpenSubKey(testKey))
                Check((int)k.GetValue("ProxyEnable") == 1 && (string)k.GetValue("ProxyServer") == "http://corp-proxy:3128"
                      && (string)k.GetValue("ProxyOverride") == "*.corp.local;intranet.example;10.1.2.3;<local>" && msg.Contains("corp-proxy"),
                      "after a crash the company proxy and all its exceptions come back exactly");
            Check(!File.Exists(WinProxy.BackupFile), "the copy is used once, then removed");

            // the user changed the setting by hand after the crash: never overwrite that with the old copy
            new WinProxy().Set("127.0.0.1:1080");
            using (var k = Registry.CurrentUser.CreateSubKey(testKey)) k.SetValue("ProxyServer", "http://other-proxy:8080");
            Check(new WinProxy().ClearLeftover("127.0.0.1:1080") == null, "a setting changed by hand since is left alone");
            using (var k = Registry.CurrentUser.OpenSubKey(testKey))
                Check((string)k.GetValue("ProxyServer") == "http://other-proxy:8080" && !File.Exists(WinProxy.BackupFile), "...and the stale copy is dropped");

            var clean = new WinProxy();
            clean.Set("127.0.0.1:1080");
            clean.Restore();
            Check(!File.Exists(WinProxy.BackupFile), "a normal turn-off removes the copy");

            const string exeA = @"C:\Tools\Smart Proxy\SmartProxy.exe", exeB = @"D:\other\SmartProxy.exe";
            Check(!AutoStart.IsOn(exeA), "auto-start: off when nothing is registered");
            AutoStart.Set(exeA, true);
            using (var k = Registry.CurrentUser.OpenSubKey(AutoStart.KeyPath))
                Check((string)k.GetValue("SmartProxy") == "\"" + exeA + "\" --start --tray", "auto-start: quoted path (spaces ok) plus --start --tray");
            Check(AutoStart.IsOn(exeA) && !AutoStart.IsOn(exeB), "auto-start: on only for the exe it points at (a moved exe shows off)");
            AutoStart.Set(exeB, true);
            Check(AutoStart.IsOn(exeB) && !AutoStart.IsOn(exeA), "auto-start: turning it on from the moved exe fixes the path");
            AutoStart.Set(exeB, false);
            Check(!AutoStart.IsOn(exeB), "auto-start: turning it off removes the value");
            AutoStart.Set(exeB, false);
            Check(true, "auto-start: turning it off twice is harmless");

            // Task Manager's Startup tab: 12 bytes, odd first byte = disabled
            byte[] tmOff = { 3, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8 }, tmOn = new byte[12];
            tmOn[0] = 2;
            void approved(string name, byte[] v) { using (var k = Registry.CurrentUser.CreateSubKey(AutoStart.ApprovedPath)) k.SetValue(name, v, RegistryValueKind.Binary); }
            object approvedValue(string name) { using (var k = Registry.CurrentUser.OpenSubKey(AutoStart.ApprovedPath)) return k?.GetValue(name); }
            Check(!AutoStart.DisabledInTaskManager(), "Task Manager: nothing recorded counts as enabled");
            AutoStart.Set(exeA, true);
            approved("OtherApp", tmOff);
            approved("SmartProxy", tmOff);
            Check(AutoStart.Registered(exeA) && AutoStart.DisabledInTaskManager() && !AutoStart.IsOn(exeA), "Task Manager: disabled (03...) shows as off");
            approved("SmartProxy", tmOn);
            Check(AutoStart.IsOn(exeA), "Task Manager: enabled again (02...) shows as on");
            approved("SmartProxy", tmOff);
            AutoStart.Set(exeA, true);
            Check(AutoStart.IsOn(exeA) && approvedValue("SmartProxy") == null, "Task Manager: turning it on in the app lifts 'Disabled'");
            approved("SmartProxy", tmOff);
            AutoStart.Set(exeA, false);
            Check(!AutoStart.Registered(exeA) && approvedValue("SmartProxy") == null, "Task Manager: turning it off leaves nothing in either key");
            Check(approvedValue("OtherApp") is byte[] other && other[0] == 3, "Task Manager: other apps' entries are never touched");
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(testKey, false);
        }
        return Task.CompletedTask;
    }
}
