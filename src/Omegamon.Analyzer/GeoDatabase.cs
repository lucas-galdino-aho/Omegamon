using System.IO.Compression;
using System.Net;
using MaxMind.Db;
using Omegamon.Core;

namespace Omegamon.Analyzer;

public sealed class GeoDatabase : IDisposable
{
    public const string CityFile = "dbip-city-lite.mmdb";
    public const string AsnFile = "dbip-asn-lite.mmdb";

    private readonly string _dir;
    private Reader? _city;
    private Reader? _asn;

    public GeoDatabase(string dir)
    {
        _dir = dir;
        Reload();
    }

    public bool HasCity => _city != null;
    public bool HasAsn => _asn != null;
    public DateTime? BuiltAt { get; private set; }

    public void Reload()
    {
        var city = Open(Pick("*city*.mmdb", "*country*.mmdb"));
        var asn = Open(Pick("*asn*.mmdb"));
        var oldCity = Interlocked.Exchange(ref _city, city);
        var oldAsn = Interlocked.Exchange(ref _asn, asn);
        oldCity?.Dispose();
        oldAsn?.Dispose();
        BuiltAt = city?.Metadata.BuildDate;
    }

    public void Fill(IpIntel intel, IPAddress ip)
    {
        try
        {
            if (_city?.Find<Dictionary<string, object>>(ip) is { } c)
            {
                if (c.TryGetValue("country", out var co) && co is Dictionary<string, object> country)
                {
                    intel.CountryCode = country.TryGetValue("iso_code", out var iso) ? iso as string : null;
                    intel.Country = EnglishName(country);
                }
                if (c.TryGetValue("city", out var ci) && ci is Dictionary<string, object> city)
                    intel.City = EnglishName(city);
            }
            if (_asn?.Find<Dictionary<string, object>>(ip) is { } a)
            {
                if (a.TryGetValue("autonomous_system_number", out var num)) intel.Asn = Convert.ToInt64(num);
                if (a.TryGetValue("autonomous_system_organization", out var org)) intel.AsnOrg = org as string;
            }
        }
        catch
        {
        }
    }

    public (long? Asn, string? Org, int Prefix) LookupAsn(IPAddress ip)
    {
        var full = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        try
        {
            if (_asn?.Find<Dictionary<string, object>>(ip, out int prefix) is { } a)
            {
                if (full == 32 && prefix > 32) prefix -= 96;
                long? asn = a.TryGetValue("autonomous_system_number", out var num) ? Convert.ToInt64(num) : null;
                var org = a.TryGetValue("autonomous_system_organization", out var o) ? o as string : null;
                return (asn, org, Math.Clamp(prefix, 0, full));
            }
        }
        catch
        {
        }
        return (null, null, full);
    }

    public async Task<DateTime> UpdateFromDbIpAsync(HttpClient http, CancellationToken ct)
    {
        var month = DateTime.UtcNow;
        Exception? last = null;
        for (var i = 0; i < 2; i++, month = month.AddMonths(-1))
        {
            var stamp = month.ToString("yyyy-MM");
            try
            {
                await Download(http, $"https://download.db-ip.com/free/dbip-city-lite-{stamp}.mmdb.gz", CityFile, ct);
                await Download(http, $"https://download.db-ip.com/free/dbip-asn-lite-{stamp}.mmdb.gz", AsnFile, ct);
                Reload();
                return BuiltAt ?? DateTime.UtcNow;
            }
            catch (Exception ex) when (ex is HttpRequestException or InvalidDatabaseException or IOException)
            {
                last = ex;
            }
        }
        throw last ?? new InvalidOperationException("DB-IP download failed");
    }

    private async Task Download(HttpClient http, string url, string fileName, CancellationToken ct)
    {
        var tmp = Path.Combine(_dir, fileName + ".download");
        using (var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct))
        {
            resp.EnsureSuccessStatusCode();
            await using var src = await resp.Content.ReadAsStreamAsync(ct);
            await using var gz = new GZipStream(src, CompressionMode.Decompress);
            await using var dst = File.Create(tmp);
            await gz.CopyToAsync(dst, ct);
        }
        using (new Reader(tmp, FileAccessMode.Memory)) { }
        File.Move(tmp, Path.Combine(_dir, fileName), true);
    }

    private string? Pick(params string[] patterns)
    {
        if (!Directory.Exists(_dir)) return null;
        foreach (var p in patterns)
        {
            var f = Directory.GetFiles(_dir, p).OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
            if (f != null) return f;
        }
        return null;
    }

    private static Reader? Open(string? path)
    {
        if (path == null) return null;
        try { return new Reader(path, FileAccessMode.Memory); }
        catch { return null; }
    }

    private static string? EnglishName(Dictionary<string, object> node) =>
        node.TryGetValue("names", out var n) && n is Dictionary<string, object> names && names.TryGetValue("en", out var en) ? en as string : null;

    public void Dispose()
    {
        _city?.Dispose();
        _asn?.Dispose();
    }
}
