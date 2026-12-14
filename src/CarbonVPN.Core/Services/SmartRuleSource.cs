using System.Security.Cryptography;
using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

// Only the desktop process fetches public lists. The core never needs the network
// or access to the user's cache in order to parse a configuration.
internal sealed class SmartRuleSource(string root, bool direct)
{
    internal const int MaxBytes = 256 * 1024;
    private static readonly HttpClient Client = new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false
    }) { Timeout = TimeSpan.FromSeconds(12), MaxResponseContentBufferSize = MaxBytes };

    private readonly string _category = direct ? "category-ru" : "category-ads-all";
    private string CachePath => Path.Combine(root, "rules", _category + ".list");
    internal bool Updating { get; set; }
    internal bool Failed { get; set; }
    internal bool Enabled(AppConfig cfg) => direct ? cfg.RuDirectEnabled : cfg.AdBlockEnabled;
    internal void Enable(AppConfig cfg, bool value)
    {
        if (direct) cfg.RuDirectEnabled = value;
        else cfg.AdBlockEnabled = value;
    }

    internal SmartList? Get(AppConfig cfg) => direct ? cfg.SmartLists.RuDirect : cfg.SmartLists.AdBlock;
    internal void Set(AppConfig cfg, SmartList? list)
    {
        if (direct) cfg.SmartLists.RuDirect = list;
        else cfg.SmartLists.AdBlock = list;
    }

    internal SmartRuleStatus Status(AppConfig cfg, bool applied) =>
        new(Enabled(cfg), Get(cfg)?.UpdatedAt, Updating && Enabled(cfg), Failed && Enabled(cfg), applied);

    internal bool CanAffectRoute(AppConfig cfg) =>
        cfg.MainVpnEnabled && !(direct && cfg.GuardEnabled);

    internal bool Due(AppConfig cfg) => Enabled(cfg) && !Updating &&
        (Get(cfg) is not { } list || list.UpdatedAt > DateTimeOffset.UtcNow ||
         DateTimeOffset.UtcNow - list.UpdatedAt >= TimeSpan.FromDays(1));

    internal async Task<SmartList> DownloadAsync(CancellationToken ct, HttpClient? client = null)
    {
        string url = $"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{_category}.list";
        using var response = await (client ?? Client).GetAsync(url, ct).ConfigureAwait(false);
        if (response.StatusCode != System.Net.HttpStatusCode.OK) throw new InvalidDataException();
        byte[] bytes = await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
        if (bytes.Length > MaxBytes) throw new InvalidDataException();
        return Parse(Encoding.UTF8.GetString(bytes), DateTimeOffset.UtcNow);
    }

    private SmartList Parse(string body, DateTimeOffset updatedAt)
    {
        HashSet<string> entries = new(StringComparer.Ordinal);
        using var reader = new StringReader(body);
        while (reader.ReadLine() is { } line)
        {
            if (line.Length == 0) continue;
            string domain = line.ToLowerInvariant();
            if (!CoreYamlValidator.IsSmartDomain(domain)) throw new InvalidDataException();
            // Never route an arbitrary entire top-level domain directly.
            if (!domain.TrimStart('+', '.').Contains('.') &&
                !(direct && domain is "+.ru" or "+.su" or "+.moscow" or "+.yandex" or "+.tatar"
                    or "+.xn--p1ai" or "+.xn--p1acf" or "+.xn--d1acj3b" or "+.xn--c1avg"
                    or "+.xn--80aswg" or "+.xn--80asehdb" or "+.xn--80adxhks"))
                throw new InvalidDataException();
            entries.Add(domain);
            if (entries.Count > 10000) throw new InvalidDataException();
        }
        // Reject error pages, empty/truncated responses and swapped categories.
        if (entries.Count < 100 || !entries.Contains(direct ? "+.ru" : "+.doubleclick.net"))
            throw new InvalidDataException();
        return new([.. entries.Order(StringComparer.Ordinal)], updatedAt);
    }

    private static string Digest(string body) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(body)));

    internal SmartList? Load()
    {
        try
        {
            using var file = File.OpenRead(CachePath);
            if (file.Length is <= 65 or > MaxBytes + 65) return null;
            DateTimeOffset updatedAt = File.GetLastWriteTimeUtc(file.SafeFileHandle);
            using var reader = new StreamReader(file, Encoding.UTF8, detectEncodingFromByteOrderMarks: false);
            string? digest = reader.ReadLine();
            string body = reader.ReadToEnd();
            if (digest != Digest(body)) return null;
            return Parse(body, updatedAt);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return null;
        }
    }

    internal void Save(SmartList list)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(CachePath)!);
        string temp = CachePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        string body = string.Join('\n', list.Domains);
        try
        {
            File.WriteAllText(temp, Digest(body) + "\n" + body);
            File.SetLastWriteTimeUtc(temp, list.UpdatedAt.UtcDateTime);
            File.Move(temp, CachePath, overwrite: true);
        }
        finally { File.Delete(temp); }
    }
}
