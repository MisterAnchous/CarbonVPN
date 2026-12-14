using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Services;

public sealed record MihomoRuleInfo(string Type, string Payload, string Proxy);

public sealed class MihomoProxyInfo
{
    public string Name { get; set; } = string.Empty;
    public string Type { get; set; } = string.Empty;
    public string? Now { get; set; }
    public List<string> All { get; set; } = [];
    public int? LatestDelayMs { get; set; }
}

public sealed class MihomoConnectionMetadata
{
    [JsonPropertyName("network")]
    public string Network { get; set; } = string.Empty;

    [JsonPropertyName("host")]
    public string Host { get; set; } = string.Empty;

    [JsonPropertyName("sniffHost")]
    public string SniffHost { get; set; } = string.Empty;

    [JsonPropertyName("destinationIP")]
    public string DestinationIP { get; set; } = string.Empty;

    [JsonPropertyName("destinationPort")]
    public string DestinationPort { get; set; } = string.Empty;

    [JsonPropertyName("process")]
    public string Process { get; set; } = string.Empty;

    [JsonPropertyName("processPath")]
    public string ProcessPath { get; set; } = string.Empty;
}

public sealed class MihomoConnectionItem
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("metadata")]
    public MihomoConnectionMetadata Metadata { get; set; } = new();

    [JsonPropertyName("upload")]
    public long Upload { get; set; }

    [JsonPropertyName("download")]
    public long Download { get; set; }

    [JsonPropertyName("chains")]
    public List<string> Chains { get; set; } = [];

    [JsonPropertyName("rule")]
    public string Rule { get; set; } = string.Empty;

    [JsonPropertyName("rulePayload")]
    public string RulePayload { get; set; } = string.Empty;
}

public sealed class MihomoConnectionsSnapshot
{
    [JsonPropertyName("uploadTotal")]
    public long UploadTotal { get; set; }

    [JsonPropertyName("downloadTotal")]
    public long DownloadTotal { get; set; }

    [JsonPropertyName("connections")]
    public List<MihomoConnectionItem> Connections { get; set; } = [];
}

/// <summary>
/// HTTP REST client for Mihomo's external controller API.
/// </summary>
public sealed class MihomoApiClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly HttpClient _http;

    public MihomoApiClient(int port, string secret)
    {
        SocketsHttpHandler handler = new()
        {
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(3)
        };

        _http = new HttpClient(handler)
        {
            BaseAddress = new Uri($"http://127.0.0.1:{port}"),
            Timeout = TimeSpan.FromSeconds(10)
        };

        if (!string.IsNullOrWhiteSpace(secret))
        {
            _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        }
    }

    internal sealed record MainRoute(string Id, string[] Addresses, string? FirstHop = null)
    {
        internal string Endpoint => FirstHop ?? Id;
    }

    internal async Task<MainRoute> ReadMainAsync(bool resolve, CancellationToken ct) =>
        await _http.GetFromJsonAsync<MainRoute>(resolve ? "/carbon/main?resolve=1" : "/carbon/main", ct).ConfigureAwait(false)
        ?? throw new InvalidDataException();

    internal async Task<CoreTraffic> ReadTrafficAsync(CancellationToken ct, string? session = null, long cursor = 0) =>
        await _http.GetFromJsonAsync<CoreTraffic>($"/carbon/traffic?session={session}&after={cursor}", ct).ConfigureAwait(false)
        ?? throw new InvalidDataException(AppLocalization.T("insights.noTrafficData"));

    internal async Task ResetTrafficAsync(CancellationToken ct)
    {
        using var resp = await _http.DeleteAsync("/carbon/traffic", ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
    }

    internal async Task<string> StartDnsWatchAsync(CancellationToken ct)
    {
        using var resp = await _http.PostAsync("/carbon/dns", null, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        var result = await resp.Content.ReadFromJsonAsync<JsonElement>(ct).ConfigureAwait(false);
        return result.GetProperty("watch").GetString()!;
    }

    internal async Task<DnsQuery[]?> ReadDnsAsync(Guid watch, long after, CancellationToken ct)
    {
        using var resp = await _http.GetAsync($"/carbon/dns?watch={watch:D}&after={after}", ct).ConfigureAwait(false);
        if (resp.StatusCode == System.Net.HttpStatusCode.Gone) return null;
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<DnsQuery[]>(ct).ConfigureAwait(false);
    }

    internal async Task EndDnsWatchAsync(Guid watch)
    {
        using var resp = await _http.DeleteAsync($"/carbon/dns?watch={watch:D}").ConfigureAwait(false);
    }

    public async Task<List<MihomoRuleInfo>> GetRulesAsync(CancellationToken ct = default)
    {
        using HttpResponseMessage resp = await _http.GetAsync("/rules", ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using JsonDocument doc = JsonDocument.Parse(json);

        List<MihomoRuleInfo> rules = [];
        if (!doc.RootElement.TryGetProperty("rules", out JsonElement arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return rules;
        }

        foreach (JsonElement item in arr.EnumerateArray())
        {
            string type = item.TryGetProperty("type", out JsonElement t) ? (t.GetString() ?? string.Empty) : string.Empty;
            string payload = item.TryGetProperty("payload", out JsonElement p) ? (p.GetString() ?? string.Empty) : string.Empty;
            string proxy = item.TryGetProperty("proxy", out JsonElement px) ? (px.GetString() ?? string.Empty) : string.Empty;
            rules.Add(new MihomoRuleInfo(type, payload, proxy));
        }

        return rules;
    }

    public async Task<string?> GetVersionAsync(CancellationToken ct = default)
    {
        using HttpResponseMessage resp = await _http.GetAsync("/version", ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.TryGetProperty("version", out JsonElement v) ? v.GetString() : null;
    }

    internal async Task<JsonDocument> GetConfigsAsync(CancellationToken ct = default)
    {
        using HttpResponseMessage resp = await _http.GetAsync("/configs", ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        return JsonDocument.Parse(json);
    }

    public async Task<Dictionary<string, MihomoProxyInfo>> GetProxiesAsync(CancellationToken ct = default)
    {
        using HttpResponseMessage resp = await _http.GetAsync("/proxies", ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using JsonDocument doc = JsonDocument.Parse(json);

        Dictionary<string, MihomoProxyInfo> result = new(StringComparer.Ordinal);
        if (!doc.RootElement.TryGetProperty("proxies", out JsonElement proxiesElem) ||
            proxiesElem.ValueKind != JsonValueKind.Object)
        {
            return result;
        }

        foreach (JsonProperty prop in proxiesElem.EnumerateObject())
        {
            JsonElement obj = prop.Value;
            MihomoProxyInfo info = new()
            {
                Name = prop.Name,
                Type = obj.TryGetProperty("type", out JsonElement t) ? (t.GetString() ?? string.Empty) : string.Empty,
                Now = obj.TryGetProperty("now", out JsonElement now) ? now.GetString() : null
            };

            if (obj.TryGetProperty("all", out JsonElement all) && all.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in all.EnumerateArray())
                {
                    if (item.GetString() is { } s)
                    {
                        info.All.Add(s);
                    }
                }
            }

            if (obj.TryGetProperty("history", out JsonElement hist) && hist.ValueKind == JsonValueKind.Array)
            {
                int? latest = null;
                foreach (JsonElement entry in hist.EnumerateArray())
                {
                    if (entry.TryGetProperty("delay", out JsonElement d) && d.TryGetInt32(out int ms) && ms > 0)
                    {
                        latest = ms;
                    }
                }

                info.LatestDelayMs = latest;
            }

            result[prop.Name] = info;
        }

        return result;
    }

    public async Task SelectProxyAsync(string group, string name, CancellationToken ct = default)
    {
        string payload = JsonSerializer.Serialize(new { name });
        using StringContent content = new(payload, Encoding.UTF8, "application/json");
        using HttpResponseMessage resp = await _http.PutAsync(
            $"/proxies/{Uri.EscapeDataString(group)}", content, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new InvalidOperationException(
                $"Mihomo SelectProxy({group} -> {name}) failed ({(int)resp.StatusCode}): {body}");
        }
    }

    public async Task PutConfigsAsync(string configPath, bool force = false, CancellationToken ct = default)
    {
        string payload = JsonSerializer.Serialize(new { path = configPath });
        using StringContent content = new(payload, Encoding.UTF8, "application/json");
        using HttpResponseMessage resp = await _http.PutAsync(
            $"/configs?force={(force ? "true" : "false")}", content, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new InvalidOperationException(
                $"Mihomo PutConfigs failed ({(int)resp.StatusCode}): {body}");
        }
    }

    // A provider can reach the internet while filtering the Google connectivity check.
    public async Task<int?> MeasureServerDelayAsync(string name, CancellationToken ct)
    {
        var delay = await MeasureDelayAsync(name, timeoutMs: 3500, ct: ct).ConfigureAwait(false);
        if (delay.HasValue) return delay;
        ct.ThrowIfCancellationRequested();
        return await MeasureDelayAsync(name, "https://cp.cloudflare.com/generate_204", 2000, ct).ConfigureAwait(false);
    }

    public async Task<int?> MeasureDelayAsync(
        string proxyName,
        string url = "https://www.gstatic.com/generate_204",
        int timeoutMs = 4000,
        CancellationToken ct = default)
    {
        try
        {
            string reqUrl = $"/proxies/{Uri.EscapeDataString(proxyName)}/delay?url={Uri.EscapeDataString(url)}&timeout={timeoutMs}";
            using HttpResponseMessage resp = await _http.GetAsync(reqUrl, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return null;
            }

            string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using JsonDocument doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("delay", out JsonElement delayElem) &&
                delayElem.TryGetInt32(out int delay) &&
                delay > 0)
            {
                return delay;
            }

            return null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    public async Task<MihomoConnectionsSnapshot> GetConnectionsAsync(CancellationToken ct = default)
    {
        using HttpResponseMessage resp = await _http.GetAsync("/connections", ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        MihomoConnectionsSnapshot snap = JsonSerializer.Deserialize<MihomoConnectionsSnapshot>(json, JsonOptions)
            ?? new MihomoConnectionsSnapshot();
        snap.Connections ??= [];
        return snap;
    }

    public async Task CloseConnectionAsync(string id, CancellationToken ct = default)
    {
        using HttpResponseMessage resp = await _http.DeleteAsync(
            $"/connections/{Uri.EscapeDataString(id)}", ct).ConfigureAwait(false);
        // 404 is fine if connection already closed naturally.
        if (!resp.IsSuccessStatusCode && resp.StatusCode != System.Net.HttpStatusCode.NotFound)
        {
            resp.EnsureSuccessStatusCode();
        }
    }

    public void Dispose()
    {
        _http.Dispose();
    }
}
