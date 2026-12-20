// Checks GitHub Releases for a newer version. Only reads; downloading stays a click on the release page.
using System;
using System.Net;
using System.Net.Http;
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

        public static bool Configured => Repo.Length > 0;
        public static Version Current => Norm(typeof(Updates).Assembly.GetName().Version);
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
                    var v = TagIn(await resp.Content.ReadAsStringAsync().ConfigureAwait(false));
                    if (v == null) throw new FormatException("tag_name của bản phát hành không phải số phiên bản (vd v1.2.0)");
                    return v;
                }
            }
        }
    }
}
