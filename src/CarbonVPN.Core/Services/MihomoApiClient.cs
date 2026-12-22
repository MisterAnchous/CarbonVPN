using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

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
    [JsonPropertyName("dnsMode")]
    public string DnsMode { get; set; } = string.Empty;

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
    private readonly HttpClient _streamHttp;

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

        SocketsHttpHandler streamHandler = new()
        {
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(3)
        };

        _streamHttp = new HttpClient(streamHandler)
        {
            BaseAddress = new Uri($"http://127.0.0.1:{port}"),
            Timeout = Timeout.InfiniteTimeSpan
        };

        if (!string.IsNullOrWhiteSpace(secret))
        {
            var auth = new AuthenticationHeaderValue("Bearer", secret);
            _http.DefaultRequestHeaders.Authorization = auth;
            _streamHttp.DefaultRequestHeaders.Authorization = auth;
        }
    }

    internal sealed record MainRoute(string Id, string[] Addresses, string? FirstHop = null)
    {
        internal string Endpoint => FirstHop ?? Id;
    }

    internal async Task<MainRoute> ReadMainAsync(bool resolve, CancellationToken ct) =>
        await _http.GetFromJsonAsync<MainRoute>(resolve ? "/carbon/main?resolve=1" : "/carbon/main", ct).ConfigureAwait(false)
        ?? throw new InvalidDataException();

    internal async Task<int[][]> GameSamplesAsync(string region, string[] servers, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(13));
        using var request = new HttpRequestMessage(HttpMethod.Post, "/carbon/game")
            { Content = JsonContent.Create(new { region, servers }) };
        using var response = await _streamHttp.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        await response.Content.LoadIntoBufferAsync(4096, limit.Token).ConfigureAwait(false);
        var rows = await response.Content.ReadFromJsonAsync<int[][]>(limit.Token).ConfigureAwait(false);
        if (rows == null || rows.Length != servers.Length ||
            rows.Any(row => row is not { Length: 8 } || row.Any(v => v is < 0 or > 15000)))
            throw new InvalidDataException();
        return rows;
    }

    internal async Task<string[]> ReadHealthAsync(CancellationToken ct)
    {
        using var limit = ResponseDeadline(ct);
        using var response = await _http.GetAsync("/carbon/health", HttpCompletionOption.ResponseHeadersRead,
            limit.Token).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        await response.Content.LoadIntoBufferAsync(256 * 1024, limit.Token).ConfigureAwait(false);
        var hints = await response.Content.ReadFromJsonAsync<string[]>(limit.Token).ConfigureAwait(false);
        if (hints is not { Length: <= 256 } || hints.Any(s => s is not
            ("MAIN-VPN" or MihomoConfigGenerator.SmartGoogleAiGroupName or MihomoConfigGenerator.ChromeUdpGroup or
                Protection.GoogleServiceRules.WebGate or Protection.GoogleServiceRules.CodeGate) &&
            (s == null || !s.StartsWith("TUNNEL_", StringComparison.Ordinal) || !Protection.CoreConfigSchema.IsValidTunnelId(s[7..]))))
            throw new InvalidDataException();
        return hints;
    }

    internal async Task<string> SelectorAsync(string group, CancellationToken ct)
    {
        using var limit = ResponseDeadline(ct);
        using var response = await _http.GetAsync("/proxies/" + Uri.EscapeDataString(group),
            HttpCompletionOption.ResponseHeadersRead, limit.Token).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        await response.Content.LoadIntoBufferAsync(8 * 1024 * 1024, limit.Token).ConfigureAwait(false);
        using var data = await response.Content.ReadFromJsonAsync<JsonDocument>(limit.Token).ConfigureAwait(false);
        if (data == null || !data.RootElement.TryGetProperty("now", out var value) ||
            value.ValueKind != JsonValueKind.String || value.GetString() is not { Length: > 0 and <= 512 } name)
            throw new InvalidDataException();
        return name;
    }

    private static readonly string[] ExitChecks =
        ["https://cp.cloudflare.com/generate_204", "https://www.gstatic.com/generate_204"];

    internal Task<bool> CheckRouteAsync(string name, CancellationToken ct) => CheckRouteAsync(name, ExitChecks, ct);

    internal async Task<bool> CheckRouteAsync(string name, IReadOnlyList<string> urls, CancellationToken ct)
    {
        if (urls.Count is < 1 or > 2) throw new ArgumentOutOfRangeException(nameof(urls));
        foreach (var url in urls)
        {
            var result = await MeasureDelayDetailedAsync(name, url, 1400, "204", ct).ConfigureAwait(false);
            if (result.DelayMs > 0) return true;
            // A controller failure is not evidence that a proxy failed.
            if (result.HttpStatusCode is not (503 or 504)) throw new InvalidDataException();
        }
        return false;
    }

    internal async Task<CoreTraffic> ReadTrafficAsync(CancellationToken ct, string? session = null, long cursor = 0) =>
        await _http.GetFromJsonAsync<CoreTraffic>($"/carbon/traffic?session={session}&after={cursor}", ct).ConfigureAwait(false)
        ?? throw new InvalidDataException(AppLocalization.T("insights.noTrafficData"));

    internal async Task SetSpeedLimitsAsync(AppSpeedLimit[] limits, CancellationToken ct)
    {
        using var response = await _http.PutAsJsonAsync("/carbon/limits", limits, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
    }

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

    public async Task<string?> GetVersionAsync(CancellationToken ct = default) =>
        (await ReadStartupAsync(ct).ConfigureAwait(false)).Version;

    internal async Task<(string? Version, bool? ListenersReady)> ReadStartupAsync(CancellationToken ct)
    {
        using HttpResponseMessage resp = await _http.GetAsync("/version", ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using JsonDocument doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        string? version = root.TryGetProperty("version", out var v) ? v.GetString() : null;
        bool? ready = root.TryGetProperty("listenersReady", out var bound) && bound.ValueKind != JsonValueKind.Null
            ? bound.GetBoolean() : null;
        return (version, ready);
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
        using var deadline = ResponseDeadline(ct);
        ct = deadline.Token;
        using HttpResponseMessage resp = await _http.GetAsync("/proxies", HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using Stream stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using JsonDocument doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);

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

    /// <summary>
    /// Compact projection of /proxies retaining only selector/group -> active target ("now") mappings.
    /// Avoids retaining hundreds of server entries and their full "all" lists in memory.
    /// </summary>
    public async Task<Dictionary<string, string>> GetSelectorTargetsAsync(CancellationToken ct = default)
    {
        using var deadline = ResponseDeadline(ct);
        ct = deadline.Token;
        using HttpResponseMessage resp = await _http.GetAsync("/proxies", HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using Stream stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using JsonDocument doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);

        Dictionary<string, string> result = new(StringComparer.Ordinal);
        if (!doc.RootElement.TryGetProperty("proxies", out JsonElement proxiesElem) ||
            proxiesElem.ValueKind != JsonValueKind.Object)
        {
            return result;
        }

        foreach (JsonProperty prop in proxiesElem.EnumerateObject())
        {
            if (prop.Value.TryGetProperty("now", out JsonElement nowElem) &&
                nowElem.ValueKind == JsonValueKind.String)
            {
                string? target = nowElem.GetString();
                if (!string.IsNullOrWhiteSpace(target))
                {
                    result[prop.Name] = target;
                }
            }
        }

        return result;
    }

    /// <summary>
    /// Opens a passive quiet loopback stream (/logs?level=silent) that emits zero traffic while idle
    /// and completes immediately (EOF / socket reset) if mihomo exits unexpectedly.
    /// </summary>
    internal async Task<bool> WatchQuietLogStreamAsync(CancellationToken ct)
    {
        using HttpResponseMessage resp = await _streamHttp.GetAsync(
            "/logs?level=silent",
            HttpCompletionOption.ResponseHeadersRead,
            ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            return false;
        }

        await using Stream stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        byte[] buffer = new byte[256];
        while (!ct.IsCancellationRequested)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
            if (read == 0)
            {
                return true;
            }
        }

        return false;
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
        (int? delay, _, _) = await MeasureDelayDetailedAsync(proxyName, url, timeoutMs, expectedStatus: null, ct).ConfigureAwait(false);
        return delay;
    }

    public async Task<(int? DelayMs, int HttpStatusCode, string? Message)> MeasureDelayDetailedAsync(
        string proxyName,
        string url = "https://www.gstatic.com/generate_204",
        int timeoutMs = 4000,
        string? expectedStatus = null,
        CancellationToken ct = default)
    {
        try
        {
            string reqUrl = $"/proxies/{Uri.EscapeDataString(proxyName)}/delay?url={Uri.EscapeDataString(url)}&timeout={timeoutMs}";
            if (!string.IsNullOrWhiteSpace(expectedStatus))
            {
                reqUrl += $"&expected={Uri.EscapeDataString(expectedStatus.Trim())}";
            }

            using HttpResponseMessage resp = await _http.GetAsync(reqUrl, ct).ConfigureAwait(false);
            string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            string? message = null;
            int? delay = null;

            if (!string.IsNullOrWhiteSpace(json))
            {
                try
                {
                    using JsonDocument doc = JsonDocument.Parse(json);
                    if (doc.RootElement.ValueKind == JsonValueKind.Object)
                    {
                        if (doc.RootElement.TryGetProperty("delay", out JsonElement delayElem) &&
                            delayElem.TryGetInt32(out int parsedDelay) &&
                            parsedDelay > 0)
                        {
                            delay = parsedDelay;
                        }
                        if (doc.RootElement.TryGetProperty("message", out JsonElement msgElem) &&
                            msgElem.ValueKind == JsonValueKind.String)
                        {
                            message = msgElem.GetString();
                        }
                    }
                }
                catch (JsonException)
                {
                    message = json.Trim();
                }
            }

            return resp.IsSuccessStatusCode && delay.HasValue
                ? (delay, (int)resp.StatusCode, null)
                : (null, (int)resp.StatusCode, message);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return (null, 0, ex.Message);
        }
    }

    public async Task<(int Status, List<string> Answers)> QueryDnsAsync(
        string domain,
        string recordType = "A",
        CancellationToken ct = default)
    {
        try
        {
            string reqUrl = $"/dns/query?name={Uri.EscapeDataString(domain)}&type={Uri.EscapeDataString(recordType)}";
            using HttpResponseMessage resp = await _http.GetAsync(reqUrl, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return (-1, []);
            }

            string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using JsonDocument doc = JsonDocument.Parse(json);
            int status = doc.RootElement.TryGetProperty("Status", out JsonElement st) && st.TryGetInt32(out int code)
                ? code
                : -1;
            List<string> answers = [];
            if (doc.RootElement.TryGetProperty("Answer", out JsonElement arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in arr.EnumerateArray())
                {
                    if (item.TryGetProperty("data", out JsonElement dataElem) &&
                        dataElem.ValueKind == JsonValueKind.String &&
                        dataElem.GetString() is { Length: > 0 } value)
                    {
                        answers.Add(value);
                    }
                }
            }

            return (status, answers);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return (-1, []);
        }
    }

    private CancellationTokenSource ResponseDeadline(CancellationToken caller)
    {
        var deadline = CancellationTokenSource.CreateLinkedTokenSource(caller);
        deadline.CancelAfter(_http.Timeout);
        return deadline;
    }

    public async Task<MihomoConnectionsSnapshot> GetConnectionsAsync(CancellationToken ct = default)
    {
        using var deadline = ResponseDeadline(ct);
        ct = deadline.Token;
        using HttpResponseMessage resp = await _http.GetAsync("/connections", HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using Stream stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        MihomoConnectionsSnapshot snap = await JsonSerializer.DeserializeAsync<MihomoConnectionsSnapshot>(stream, JsonOptions, ct).ConfigureAwait(false)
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
        _streamHttp.Dispose();
        _http.Dispose();
    }
}
