// Checks GitHub Releases for a newer version; on the user's click downloads it, checks its signature and swaps the exe.
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.Serialization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace SmartProxy
{
    static class Updates
    {
        // GitHub "owner/repo" whose Releases hold new versions. Must be a public repo. Empty = not set up yet.
        internal const string DefaultRepo = "MVB-Ilah/SmartProxy";
        // env vars: the UI tests point the real exe at a fake server
        internal static string Repo = (Environment.GetEnvironmentVariable("SMARTPROXY_UPDATE_REPO") ?? DefaultRepo).Trim();
        internal static string ApiBase = Environment.GetEnvironmentVariable("SMARTPROXY_UPDATE_API") ?? "https://api.github.com";

        // Public half of the release key (P-256: X then Y). The private half never goes to GitHub: tools/sign-release.ps1 signs
        // each release with it, so someone who takes over the GitHub account still can't push an update to the machines.
        const string ReleaseKey = "a2Bvn0U//GNL5y3jfG4LZWcawt4YBIX8srpFk74/D00hRIWSWgRdr+m4A0kvA2vHU9m/bt2FZs22BqgCtHqfBA==";
        // the tests sign with a key of their own, honored only together with their fake server on this machine
        static string Key => new Uri(ApiBase).IsLoopback ? Environment.GetEnvironmentVariable("SMARTPROXY_UPDATE_KEY") ?? ReleaseKey : ReleaseKey;

        internal static bool Signed(byte[] data, string signature)
        {
            try
            {
                var k = Convert.FromBase64String(Key);
                var q = new ECPoint { X = k.Take(32).ToArray(), Y = k.Skip(32).ToArray() };
                using (var ec = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = q }))
                    return ec.VerifyData(data, Convert.FromBase64String(signature.Trim()), HashAlgorithmName.SHA256);
            }
            catch (Exception e) when (e is FormatException || e is CryptographicException) { return false; }
        }

        public static bool Configured => Repo.Length > 0;
        // SMARTPROXY_FAKE_VERSION: the UI tests make the real exe look older, to run a whole one-click update
        public static Version Current => Norm(ParseTag(Environment.GetEnvironmentVariable("SMARTPROXY_FAKE_VERSION")) ?? typeof(Updates).Assembly.GetName().Version);
        public static string Show(Version v) => v.Revision > 0 ? v.ToString(4) : v.ToString(3);
        public static string ReleasePage(Version v) => "https://github.com/" + Repo + "/releases/tag/v" + Show(v);
        public static string LatestPage => "https://github.com/" + Repo + "/releases/latest";

        static Version Norm(Version v) => new Version(v.Major, v.Minor, Math.Max(v.Build, 0), Math.Max(v.Revision, 0));

        // "v1.2.0", "1.2", "V2" -> version; anything else -> null
        public static Version ParseTag(string tag)
        {
            var m = Regex.Match(tag ?? "", @"^\s*[vV]?(\d{1,9})(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?\s*$");
            if (!m.Success) return null;
            int part(int i) => m.Groups[i].Success ? int.Parse(m.Groups[i].Value) : 0;
            return new Version(part(1), part(2), part(3), part(4));
        }

#pragma warning disable 0649 // filled in by the JSON serializer
        [DataContract] sealed class Rel { [DataMember] public Asset[] assets; }
        [DataContract] sealed class Asset
        {
            [DataMember] public string name;
            [DataMember] public string digest; // "sha256:<hex>", GitHub computes it on upload
            [DataMember] public string browser_download_url;
        }
#pragma warning restore 0649

        // the release's SmartProxy.exe with its SHA-256, or (null, null) if it has none or GitHub gave no hash
        public static (string url, string sha256) ExeIn(string json)
        {
            var a = AssetIn(json, "SmartProxy.exe");
            var m = Regex.Match(a?.digest ?? "", "^sha256:([0-9a-fA-F]{64})$");
            return m.Success && a.browser_download_url != null ? (a.browser_download_url, m.Groups[1].Value.ToLowerInvariant()) : (null, null);
        }

        static Asset AssetIn(string json, string name)
        {
            try
            {
                using (var ms = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(json ?? "")))
                    return ((Rel)new System.Runtime.Serialization.Json.DataContractJsonSerializer(typeof(Rel)).ReadObject(ms))
                        ?.assets?.FirstOrDefault(x => string.Equals(x?.name, name, StringComparison.OrdinalIgnoreCase));
            }
            catch (SerializationException) { return null; }
        }

        // SmartProxy.exe of the release the last Latest() found, and its signature file; null = missing, so no one-click update
        public static string ExeUrl, ExeSha256, SigUrl;
        public static bool CanInstall => ExeUrl != null && SigUrl != null;

        public static Version TagIn(string json)
        {
            var m = Regex.Match(json ?? "", "\"tag_name\"\\s*:\\s*\"([^\"]*)\"");
            return m.Success ? ParseTag(m.Groups[1].Value) : null;
        }

        /// <summary>Newest published release (drafts and pre-releases are skipped by GitHub), or null if there is none yet.</summary>
        public static async Task<Version> Latest()
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; // GitHub refuses older TLS
            using (var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) }) // follows the Windows proxy, so it works through SmartProxy too
            {
                http.DefaultRequestHeaders.UserAgent.ParseAdd("SmartProxy-update-check"); // GitHub rejects requests without one
                http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
                using (var resp = await http.GetAsync(ApiBase + "/repos/" + Repo + "/releases/latest").ConfigureAwait(false))
                {
                    if (resp.StatusCode == HttpStatusCode.NotFound) return null; // repo has no release yet
                    resp.EnsureSuccessStatusCode();
                    var json = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                    var v = TagIn(json);
                    (ExeUrl, ExeSha256) = ExeIn(json);
                    SigUrl = AssetIn(json, "SmartProxy.exe.sig")?.browser_download_url;
                    if (v == null) throw new FormatException("tag_name của bản phát hành không phải số phiên bản (vd v1.2.0)");
                    return v;
                }
            }
        }

        /// <summary>Downloads the release's exe next to <paramref name="exe"/> as SmartProxy.new.exe and checks it:
        /// the SHA-256 GitHub published, the release key's signature, and that it really is version <paramref name="v"/>. Returns its path.</summary>
        public static async Task<string> Download(Version v, string exe)
        {
            if (ExeUrl == null) throw new InvalidOperationException("bản phát hành không có SmartProxy.exe kèm mã SHA-256");
            if (SigUrl == null) throw new InvalidDataException("bản phát hành không có chữ ký");
            string url = ExeUrl, sha = ExeSha256, sig;
            byte[] data;
            using (var http = new HttpClient { Timeout = TimeSpan.FromMinutes(2) })
            {
                http.DefaultRequestHeaders.UserAgent.ParseAdd("SmartProxy-update-check");
                data = await http.GetByteArrayAsync(url).ConfigureAwait(false);
                sig = await http.GetStringAsync(SigUrl).ConfigureAwait(false);
            }
            string got;
            using (var h = SHA256.Create()) got = BitConverter.ToString(h.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
            if (got != sha) throw new InvalidDataException("file tải về sai mã SHA-256, đã bỏ");
            if (!Signed(data, sig)) throw new InvalidDataException("chữ ký của bản mới không đúng, đã bỏ. Đừng cài bản này bằng tay cho tới khi biết rõ lý do");
            var path = Path.Combine(Path.GetDirectoryName(exe), "SmartProxy.new.exe");
            File.WriteAllBytes(path, data); // throws in a folder we cannot write: caller falls back to the release page
            Version inFile;
            try { inFile = Norm(System.Reflection.AssemblyName.GetAssemblyName(path).Version); }
            catch (BadImageFormatException) { inFile = null; }
            if (inFile != Norm(v))
            {
                File.Delete(path);
                throw new InvalidDataException("file tải về không phải SmartProxy " + Show(v) + ", đã bỏ");
            }
            return path;
        }

        public static string OldPath(string exe) => Path.Combine(Path.GetDirectoryName(exe), Path.GetFileNameWithoutExtension(exe) + ".old.exe");

        /// <summary>Puts <paramref name="fresh"/> in place of the running <paramref name="exe"/>: Windows lets a running exe
        /// be renamed but not overwritten. The old one stays as .old.exe until the new one starts and deletes it.</summary>
        public static void Replace(string exe, string fresh)
        {
            var old = OldPath(exe);
            if (File.Exists(old)) File.Delete(old);
            File.Move(exe, old);
            try { File.Move(fresh, exe); }
            catch { File.Move(old, exe); throw; }
        }
    }
}
