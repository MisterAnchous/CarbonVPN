using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

// Per request only. No raw headers, addresses, identifiers or body data.
internal sealed class SubscriptionRequestTrace
{
    internal bool RetryTransient { get; set; }
    internal int? StatusCode { get; set; }
    internal bool? IdentitySent { get; set; } = false;
    internal bool CrossOrigin { get; set; }
}

internal sealed record UserAgentProfile(string Id, string UserAgent);

internal sealed record SubscriptionFetchResult(
    string RawBody,
    NormalizedSubscription Normalized,
    IReadOnlyDictionary<string, IEnumerable<string>> ResponseHeaders,
    string? ContentDispositionFileName,
    Uri FinalUri,
    bool RedirectedCrossOrigin,
    string SelectedUserAgent,
    bool UsedFallbackUserAgent,
    string? FallbackUserAgentId,
    string? FallbackReason,
    string? RawRoutingHeader);

/// <summary>
/// Hardened HTTP subscription downloader with:
/// - official CarbonVPN primary User-Agent (<c>CarbonVPN/&lt;ver&gt; mihomo/&lt;ver&gt; Windows/x64</c>)
///   plus controlled fallback for legacy panels with explicit diagnostics,
/// - manual redirect handling (HTTPS downgrade protection, scheme/UserInfo checks, cross-origin identity header stripping),
/// - bounded raw download and bounded decompression streams (gzip/deflate/brotli bomb defense),
/// - Remnawave HWID signal detection (missing HWID consent vs device limit reached vs numeric quota),
/// - multi-IP and IPv4/IPv6 resilient socket connection fallback across unreachable server addresses,
/// - zero transmission to external online converters.
/// </summary>
internal sealed class SubscriptionFetcher
{
    private const int ErrorSnippetMaxBytes = 64 * 1024;
    public const string MihomoCoreVersion = "1.19.34";

    public static string AppVersion { get; } = ResolveAppVersion();

    public static string PrimaryUserAgent => $"CarbonVPN/{AppVersion} mihomo/{MihomoCoreVersion} Windows/x64";

    internal static readonly UserAgentProfile[] DefaultUserAgentProfiles =
    [
        new("primary", PrimaryUserAgent),
        new("clash-verge", "clash-verge/v2.2.3"),
        new("flclashx", $"FlClashX/v0.5.10 core/{MihomoCoreVersion} Platform/windows"),
        new("v2rayn", "v2rayN/7.12")
    ];

    private readonly SubscriptionPipeline _pipeline;
    private readonly SubscriptionImportLimits _limits;
    private readonly IReadOnlyList<UserAgentProfile> _userAgents;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolveAddressesAsync;
    private readonly TimeSpan _requestTimeout;
    private readonly TimeSpan _perAddressConnectTimeout;
    private readonly Action<IPAddress>? _onConnectAttempt;
    private readonly Func<Socket, IPAddress, int, CancellationToken, ValueTask> _connectAsync;

    public static SubscriptionFetcher Default { get; } = new();

    public SubscriptionFetcher(
        SubscriptionPipeline? pipeline = null,
        SubscriptionImportLimits? limits = null,
        IReadOnlyList<string>? userAgents = null,
        Func<string, CancellationToken, Task<IPAddress[]>>? resolveAddressesAsync = null,
        TimeSpan? requestTimeout = null,
        TimeSpan? perAddressConnectTimeout = null,
        Action<IPAddress>? onConnectAttempt = null,
        Func<Socket, IPAddress, int, CancellationToken, ValueTask>? connectAsync = null)
    {
        _pipeline = pipeline ?? SubscriptionPipeline.Default;
        _limits = limits ?? SubscriptionImportLimits.Default;
        _userAgents = userAgents is { Count: > 0 }
            ? [.. userAgents.Select((ua, idx) => new UserAgentProfile(idx == 0 ? "primary" : $"fallback-{idx}", ua))]
            : DefaultUserAgentProfiles;
        _resolveAddressesAsync = resolveAddressesAsync ?? DefaultResolveAddressesAsync;
        _requestTimeout = requestTimeout ?? TimeSpan.FromSeconds(15);
        _perAddressConnectTimeout = perAddressConnectTimeout ?? TimeSpan.FromSeconds(5);
        _onConnectAttempt = onConnectAttempt;
        _connectAsync = connectAsync ?? ((socket, address, port, token) => socket.ConnectAsync(address, port, token));
    }

    public Task<SubscriptionFetchResult> FetchAsync(
        string url,
        int? localProxyPort,
        IReadOnlyDictionary<string, string>? identityHeaders,
        string? regionalDnsPreset,
        CancellationToken ct) =>
        FetchAsync(url, localProxyPort, identityHeaders, regionalDnsPreset, includePartial: false, ct);

    public async Task<SubscriptionFetchResult> FetchAsync(
        string url,
        int? localProxyPort,
        IReadOnlyDictionary<string, string>? identityHeaders,
        string? regionalDnsPreset,
        bool includePartial,
        CancellationToken ct,
        SubscriptionRequestTrace? trace = null)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(_requestTimeout);
        ct = budget.Token;
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? initialUri) ||
            initialUri.Scheme is not ("http" or "https") ||
            string.IsNullOrWhiteSpace(initialUri.Host) ||
            !string.IsNullOrEmpty(initialUri.UserInfo))
        {
            throw new InvalidDataException(AppLocalization.T("sub.invalidLinkSingle"));
        }

        string initialOrigin = HwidPrivacyStore.NormalizeOrigin(url)
            ?? $"{initialUri.Scheme.ToLowerInvariant()}://{initialUri.Authority.ToLowerInvariant()}";
        bool sentDeviceIdentity = identityHeaders?.ContainsKey("x-hwid") == true;

        if (ForbiddenTarget(initialUri) && !initialUri.IsLoopback ||
            localProxyPort is < 1 or > 65535)
            throw new InvalidDataException(AppLocalization.T("sub.invalidLinkSingle"));

        // An active mixed listener is authoritative. Never retry through a
        // physical NIC or probe WAN addresses after a panel request fails.
        using var handler = CreateHandler(initialUri.IsLoopback ? null : localProxyPort);
        using var client = new HttpClient(handler) { Timeout = _requestTimeout };
        string? primaryFallbackReason = null;
        Exception? lastException = null;
        bool receivedAnyHttp200 = false;
        bool receivedHtmlOnly = false;
        for (int uaIndex = 0; uaIndex < _userAgents.Count; uaIndex++)
        {
            UserAgentProfile uaProfile = _userAgents[uaIndex];
            HttpResponseMessage response;
            Uri finalUri;
            bool redirectedCrossOrigin;
            try
            {
                (response, finalUri, redirectedCrossOrigin) =
                    await SendWithManualRedirectsAsync(client, initialUri, uaProfile.UserAgent, identityHeaders, ct, trace).ConfigureAwait(false);
            }
            catch (HttpRequestException ex) when (trace?.RetryTransient == true &&
                ex.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError or HttpRequestError.ResponseEnded)
            {
                trace.RetryTransient = false;
                await Task.Delay(750, ct).ConfigureAwait(false);
                uaIndex--;
                continue;
            }
            catch (HttpRequestException ex)
            {
                throw new InvalidOperationException(AppLocalization.T("sub.fetchOrVerifyFailed"), ex);
            }
            using (response)
            {
                if (!response.IsSuccessStatusCode)
                {
                    string? errSnippet = await TryReadErrorSnippetAsync(response, ct).ConfigureAwait(false);
                    ThrowIfAccessDenied(response, errSnippet, sentDeviceIdentity, redirectedCrossOrigin, initialOrigin);

                    // Retry once in the original timeout, through the same handler and with the same identity.
                    if (trace?.RetryTransient == true && (int)response.StatusCode is 500 or 502 or 503 or 504 &&
                        !response.Headers.Contains("Retry-After"))
                    {
                        trace.RetryTransient = false;
                        await Task.Delay(750, ct).ConfigureAwait(false);
                        uaIndex--;
                        continue;
                    }
                    lastException = new HttpRequestException(
                        $"HTTP {(int)response.StatusCode} ({response.ReasonPhrase})",
                        null,
                        response.StatusCode);

                    // Only a format negotiation response permits another client format.
                    // A refusal is terminal, even if a different client might receive HTTP 200.
                    bool unsupported = errSnippet?.Trim().Equals("unsupported client", StringComparison.OrdinalIgnoreCase) == true;
                    if (response.StatusCode is HttpStatusCode.NotAcceptable or HttpStatusCode.UnsupportedMediaType ||
                        unsupported && response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Forbidden)
                    {
                        if (uaIndex == 0)
                        {
                            primaryFallbackReason = $"http_{(int)response.StatusCode}";
                        }
                        continue;
                    }

                    if (SubscriptionAccess.FinalFailure(lastException) is { } refusal)
                        throw new SubscriptionAccessException(refusal);
                    // Another network interface cannot fix an HTTP refusal.
                    throw new SubscriptionAccessException(SubscriptionIssue.SUBSCRIPTION_PROVIDER_ERROR);
                }

                // An explicit refusal takes priority over any parseable placeholder.
                ThrowIfAccessDenied(response, null, sentDeviceIdentity, redirectedCrossOrigin, initialOrigin);
                string body = await ReadResponseBodyBoundedAsync(response, ct).ConfigureAwait(false);
                receivedAnyHttp200 = true;
                NormalizedSubscription normalized = _pipeline.Parse(body, _limits, includePartial);
                if (SubscriptionAccess.StatusResponse(response.Headers, body, normalized, sentDeviceIdentity, redirectedCrossOrigin) is { } status)
                    ThrowIfAccessDenied(response, null, sentDeviceIdentity, redirectedCrossOrigin, initialOrigin, status);
                if (normalized.Nodes.Count > 0 || normalized.EffectivePartialCandidates.Count > 0)
                {
                    string? cdFileName = response.Content.Headers.ContentDisposition?.FileNameStar;
                    if (string.IsNullOrWhiteSpace(cdFileName))
                    {
                        cdFileName = response.Content.Headers.ContentDisposition?.FileName;
                    }

                    IReadOnlyDictionary<string, IEnumerable<string>> copiedHeaders = CopyHeaders(response.Headers, response.Content.Headers);
                    string? rawRouting = ExtractRawRoutingHeader(copiedHeaders) ?? normalized.DocumentMeta.InlineRoutingHeader;
                    bool usedFallback = uaIndex > 0;

                    return new SubscriptionFetchResult(
                        body,
                        normalized,
                        copiedHeaders,
                        cdFileName,
                        finalUri,
                        redirectedCrossOrigin,
                        uaProfile.UserAgent,
                        UsedFallbackUserAgent: usedFallback,
                        FallbackUserAgentId: usedFallback ? uaProfile.Id : null,
                        FallbackReason: usedFallback ? primaryFallbackReason : null,
                        RawRoutingHeader: rawRouting);
                }

                ThrowIfAccessDenied(response, body, sentDeviceIdentity, redirectedCrossOrigin, initialOrigin);

                bool isHtml = normalized.Format.Kind == SubscriptionFormatKind.Html || FormatDetector.LooksLikeHtml(body);
                if (isHtml)
                {
                    receivedHtmlOnly = true;
                }

                // Only an explicit legacy format hint warrants another GET.
                // Never replay a device ID on a captive portal or empty body.
                if (sentDeviceIdentity || !isHtml || uaIndex != 0 ||
                    !body.Contains("Clash Verge", StringComparison.OrdinalIgnoreCase)) break;
                primaryFallbackReason = "html_response";
            }
        }

        if (receivedAnyHttp200)
        {
            string hint = receivedHtmlOnly
                ? "Subscription response did not contain any valid proxy nodes (server returned an HTML page)."
                : "Subscription response did not contain any valid proxy nodes.";
            throw new SubscriptionAccessException(SubscriptionIssue.SUBSCRIPTION_PROVIDER_ERROR, hint);
        }

        throw new InvalidOperationException(
            AppLocalization.T("sub.fetchOrVerifyFailed"),
            lastException);
    }

    private static void ThrowIfAccessDenied(HttpResponseMessage response, string? errorText,
        bool sentIdentity, bool crossOrigin, string origin, SubscriptionIssue? status = null)
    {
        var issue = status ?? SubscriptionAccess.Classify(response.Headers, response.StatusCode,
            errorText, sentIdentity && !crossOrigin, crossOrigin);
        if (issue is null) return;
        // An unauthenticated success page containing a plain-text phrase
        // cannot revoke an existing subscription permanently.
        if (issue == SubscriptionIssue.SUBSCRIPTION_INACTIVE && response.IsSuccessStatusCode &&
            response.RequestMessage?.RequestUri?.Scheme != "https" && errorText?.TrimStart().StartsWith('{') != true)
            throw new SubscriptionAccessException(SubscriptionIssue.SUBSCRIPTION_PROVIDER_ERROR);
        if (issue == SubscriptionIssue.DEVICE_LIMIT)
        {
            SubscriptionMeta partial = new() { DeviceLimitReached = true };
            if (!crossOrigin) SubscriptionMetadataExtractor.ApplyHeadersToMeta(response.Headers, response.Content.Headers, partial);
            partial.DeviceLimitReached = true;
            partial.HwidConsentNeeded = false;
            string limitMsg = partial.DeviceLimit is > 0
                ? AppLocalization.F("sub.deviceLimitWithMax", partial.DeviceLimit)
                : AppLocalization.T("sub.deviceLimitGeneric");
            throw new SubscriptionDeviceLimitException(limitMsg, partial);
        }

        if (issue == SubscriptionIssue.HWID_CONSENT_REQUIRED)
        {
            SubscriptionMeta partial = new() { HwidActive = true, HwidConsentNeeded = true };
            if (!crossOrigin) SubscriptionMetadataExtractor.ApplyHeadersToMeta(response.Headers, response.Content.Headers, partial);
            partial.HwidActive = true;
            partial.DeviceLimitReached = false;
            partial.HwidConsentNeeded = true;
            string msg = AppLocalization.F("sub.hwidConsentRequired", origin);
            throw new SubscriptionHwidConsentRequiredException(msg, origin, profileId: null, partial);
        }
        if (issue == SubscriptionIssue.SUBSCRIPTION_RATE_LIMIT && response.Headers.RetryAfter is { } retry)
        {
            var now = DateTimeOffset.UtcNow;
            var delay = retry.Delta ?? retry.Date - now;
            if (delay is { } wait && wait > TimeSpan.Zero)
                throw new SubscriptionAccessException(issue.Value)
                    { RetryAfter = now.Add(wait > TimeSpan.FromDays(1) ? TimeSpan.FromDays(1) : wait) };
        }
        throw new SubscriptionAccessException(issue.Value);
    }

    internal static bool IsSameOrigin(Uri left, Uri right) =>
        string.Equals(left.Scheme, right.Scheme, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(left.IdnHost, right.IdnHost, StringComparison.OrdinalIgnoreCase) &&
        left.Port == right.Port;

    private async Task<(HttpResponseMessage Response, Uri FinalUri, bool RedirectedCrossOrigin)> SendWithManualRedirectsAsync(
        HttpClient client,
        Uri initialUri,
        string userAgent,
        IReadOnlyDictionary<string, string>? identityHeaders,
        CancellationToken ct, SubscriptionRequestTrace? trace)
    {
        Uri currentUri = initialUri;
        bool allowIdentityHeaders = identityHeaders is { Count: > 0 };
        bool redirectedCrossOrigin = false;

        for (int redirectCount = 0; ; redirectCount++)
        {
            using HttpRequestMessage request = new(HttpMethod.Get, currentUri);
            request.Headers.TryAddWithoutValidation("User-Agent", userAgent);
            request.Headers.TryAddWithoutValidation("Accept-Encoding", "gzip, deflate, br");

            if (allowIdentityHeaders && identityHeaders is not null)
            {
                foreach (KeyValuePair<string, string> kv in identityHeaders)
                {
                    request.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
                }
            }

            bool sendsId = request.Headers.Contains("x-hwid");
            if (trace != null && sendsId && trace.IdentitySent != true)
                trace.IdentitySent = null; // No response yet. Transmission is unknown.
            HttpResponseMessage response = await client
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct)
                .ConfigureAwait(false);

            if (trace != null)
            {
                trace.StatusCode = (int)response.StatusCode;
                if (sendsId) trace.IdentitySent = true;
            }
            if (!IsRedirectStatus(response.StatusCode))
            {
                return (response, currentUri, redirectedCrossOrigin);
            }

            using (response)
            {
                if (redirectCount >= _limits.MaxRedirects)
                {
                    throw new SubscriptionRedirectException(AppLocalization.T("sub.tooManyRedirects"));
                }

                Uri? location = response.Headers.Location;
                if (location is null)
                {
                    throw new SubscriptionRedirectException(AppLocalization.T("sub.invalidRedirect"));
                }

                Uri nextUri;
                try
                {
                    nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
                }
                catch
                {
                    throw new SubscriptionRedirectException(AppLocalization.T("sub.invalidRedirect"));
                }

                ValidateRedirectTarget(currentUri, nextUri);

                if (!IsSameOrigin(initialUri, nextUri))
                {
                    allowIdentityHeaders = false;
                    redirectedCrossOrigin = true;
                    if (trace != null) trace.CrossOrigin = true;
                }

                currentUri = nextUri;
            }
        }
    }

    private static bool IsRedirectStatus(HttpStatusCode statusCode) => statusCode is
        HttpStatusCode.MovedPermanently or
        HttpStatusCode.Found or
        HttpStatusCode.SeeOther or
        HttpStatusCode.TemporaryRedirect or
        HttpStatusCode.PermanentRedirect;

    private static void ValidateRedirectTarget(Uri currentUri, Uri nextUri)
    {
        string raw = nextUri.OriginalString;
        if (!nextUri.IsAbsoluteUri ||
            nextUri.Scheme is not ("http" or "https") ||
            string.IsNullOrWhiteSpace(nextUri.Host) ||
            !string.IsNullOrEmpty(nextUri.UserInfo) ||
            raw.Any(char.IsControl) ||
            ForbiddenTarget(nextUri) && !(currentUri.IsLoopback && nextUri.IsLoopback))
        {
            throw new SubscriptionRedirectException(AppLocalization.T("sub.invalidRedirect"));
        }

        // Prevent HTTPS -> HTTP downgrade on redirects.
        if (string.Equals(currentUri.Scheme, "https", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(nextUri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
        {
            throw new SubscriptionRedirectException(AppLocalization.T("sub.insecureRedirect"));
        }
    }

    private async Task<string> ReadResponseBodyBoundedAsync(HttpResponseMessage response, CancellationToken ct, bool error = false)
    {
        int wireLimit = error ? Math.Min(_limits.MaxDownloadBytes, ErrorSnippetMaxBytes) : _limits.MaxDownloadBytes;
        int decodedLimit = error ? Math.Min(_limits.MaxDecompressedBytes, ErrorSnippetMaxBytes) : _limits.MaxDecompressedBytes;
        if (response.Content.Headers.ContentLength is long declaredLength &&
            declaredLength > wireLimit)
        {
            throw new SubscriptionSizeLimitException("download", AppLocalization.T("sub.payloadTooLarge"));
        }

        await using Stream rawStream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using BoundedReadStream boundedWire = new(rawStream, wireLimit, "download");

        List<string> encodings = [.. response.Content.Headers.ContentEncoding
            .Where(e => !string.IsNullOrWhiteSpace(e))
            .Select(e => e.Trim().ToLowerInvariant())];

        if (encodings.Count > 2)
        {
            throw new SubscriptionSizeLimitException("decompressed", AppLocalization.T("sub.payloadTooLarge"));
        }

        Stream effectiveStream = boundedWire;
        List<Stream> ownedDecoders = [];
        try
        {
            // Decode encodings in reverse order per RFC 9110.
            for (int i = encodings.Count - 1; i >= 0; i--)
            {
                string enc = encodings[i];
                if (enc is "identity")
                {
                    continue;
                }

                Stream decoder = enc switch
                {
                    "gzip" or "x-gzip" => new GZipStream(effectiveStream, CompressionMode.Decompress, leaveOpen: true),
                    "deflate" => new DeflateStream(effectiveStream, CompressionMode.Decompress, leaveOpen: true),
                    "br" => new BrotliStream(effectiveStream, CompressionMode.Decompress, leaveOpen: true),
                    _ => throw new InvalidDataException(AppLocalization.T("sub.fetchOrVerifyFailed"))
                };
                ownedDecoders.Add(decoder);
                effectiveStream = decoder;
            }

            await using BoundedReadStream boundedDecompressed = new(effectiveStream, decodedLimit, "decompressed");
            using StreamReader reader = new(boundedDecompressed, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 16384, leaveOpen: true);
            return await reader.ReadToEndAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            for (int i = ownedDecoders.Count - 1; i >= 0; i--)
            {
                await ownedDecoders[i].DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private async Task<string?> TryReadErrorSnippetAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try { return await ReadResponseBodyBoundedAsync(response, ct, error: true).ConfigureAwait(false); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or InvalidDataException or HttpRequestException or SubscriptionSizeLimitException)
        {
            // Header decisions and status codes remain usable for unreadable bodies.
            return null;
        }
    }

    private SocketsHttpHandler CreateHandler(int? proxyPort)
    {
        SocketsHttpHandler handler = new()
        {
            ConnectTimeout = TimeSpan.FromSeconds(10),
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            UseProxy = proxyPort.HasValue,
            Proxy = proxyPort.HasValue
                ? new WebProxy($"http://127.0.0.1:{proxyPort.Value}")
                : null
        };

        handler.ConnectCallback = async (context, token) =>
        {
            var destination = context.DnsEndPoint;
            if (proxyPort.HasValue && (destination.Host != "127.0.0.1" || destination.Port != proxyPort))
                throw new HttpRequestException(AppLocalization.T("sub.fetchOrVerifyFailed"));
            return await ConnectWithFallbackAsync(destination.Host, destination.Port, token).ConfigureAwait(false);
        };
        return handler;
    }

    private static bool ForbiddenAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.IPv6Any) ||
            address.IsIPv6LinkLocal || address.IsIPv6Multicast) return true;
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        var bytes = address.GetAddressBytes();
        return bytes[0] is 0 or >= 224 || bytes[0] == 169 && bytes[1] == 254;
    }

    private static bool ForbiddenTarget(Uri uri) => uri.IsLoopback ||
        uri.IdnHost.TrimEnd('.').EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
        IPAddress.TryParse(uri.IdnHost, out var address) && ForbiddenAddress(address);

    internal async Task<Stream> ConnectWithFallbackAsync(string host, int port, CancellationToken ct)
    {
        IPAddress[] resolved;
        if (IPAddress.TryParse(host.Trim('[', ']'), out IPAddress? literalIp))
        {
            resolved = [literalIp];
        }
        else
        {
            resolved = await _resolveAddressesAsync(host, ct).ConfigureAwait(false);
        }

        bool local = literalIp != null ? IPAddress.IsLoopback(literalIp)
            : host.TrimEnd('.').Equals("localhost", StringComparison.OrdinalIgnoreCase);
        // Check the actual addresses used for this connection, not an earlier
        // DNS lookup. A local panel may only resolve to loopback.
        var candidates = OrderCandidateAddresses([.. resolved.Where(address =>
            local ? IPAddress.IsLoopback(address) : !ForbiddenAddress(address))]);
        if (candidates.Count == 0)
        {
            throw new SocketException((int)SocketError.HostNotFound);
        }

        if (candidates.Count == 1) return await DialAsync(candidates[0], ct).ConfigureAwait(false);

        // Stagger TCP attempts to the same host. Only the winning stream reaches
        // HttpClient, so no subscription path or identity is sent to a runner-up.
        using var race = CancellationTokenSource.CreateLinkedTokenSource(ct);
        List<Task<Stream>> pending = new(2);
        int next = 0;
        try
        {
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                if (next < candidates.Count)
                    pending.Add(DialAsync(candidates[next++], race.Token));
                if (pending.Count == 1 && next < candidates.Count && !pending[0].IsCompleted &&
                    await Task.WhenAny(pending[0], Task.Delay(250, race.Token)).ConfigureAwait(false) != pending[0])
                    continue;

                var finished = await Task.WhenAny(pending).ConfigureAwait(false);
                pending.Remove(finished);
                try { return await finished.ConfigureAwait(false); }
                catch (Exception) when (!ct.IsCancellationRequested && (pending.Count > 0 || next < candidates.Count))
                {
                    // Refill a failed slot immediately, without delaying a healthy address.
                }
            }
        }
        finally
        {
            race.Cancel();
            foreach (var other in pending)
            {
                try { (await other.ConfigureAwait(false)).Dispose(); }
                catch (Exception) when (other.IsCanceled || other.IsFaulted) { }
            }
        }

        async Task<Stream> DialAsync(IPAddress address, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            _onConnectAttempt?.Invoke(address);
            Socket socket = new(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                socket.NoDelay = true;

                using CancellationTokenSource attemptCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                attemptCts.CancelAfter(_perAddressConnectTimeout);
                await _connectAsync(socket, address, port, attemptCts.Token).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
    }

    private static List<IPAddress> OrderCandidateAddresses(IPAddress[] resolved)
    {
        if (resolved.Length == 0)
        {
            return [];
        }

        List<IPAddress> ipv4 = [];
        List<IPAddress> ipv6 = [];
        HashSet<IPAddress> seen = [];
        foreach (IPAddress addr in resolved)
        {
            if (!seen.Add(addr))
            {
                continue;
            }

            if (addr.AddressFamily == AddressFamily.InterNetwork)
            {
                ipv4.Add(addr);
            }
            else if (addr.AddressFamily == AddressFamily.InterNetworkV6)
            {
                ipv6.Add(addr);
            }
        }

        ipv4.AddRange(ipv6);
        return ipv4;
    }

    private static Task<IPAddress[]> DefaultResolveAddressesAsync(string host, CancellationToken ct) =>
        Dns.GetHostAddressesAsync(host, ct);

    private static string? ExtractRawRoutingHeader(IReadOnlyDictionary<string, IEnumerable<string>> headers)
    {
        if (headers.TryGetValue("routing", out IEnumerable<string>? values))
        {
            string joined = string.Join("", values).Trim();
            if (!string.IsNullOrEmpty(joined) && !HappRoutingParser.IsControlCommand(joined))
            {
                return joined;
            }
        }

        return null;
    }

    private static IReadOnlyDictionary<string, IEnumerable<string>> CopyHeaders(
        HttpResponseHeaders responseHeaders,
        HttpContentHeaders contentHeaders)
    {
        Dictionary<string, IEnumerable<string>> map = new(StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<string, IEnumerable<string>> header in responseHeaders)
        {
            map[header.Key] = header.Value.ToArray();
        }

        foreach (KeyValuePair<string, IEnumerable<string>> header in contentHeaders)
        {
            if (!map.ContainsKey(header.Key))
            {
                map[header.Key] = header.Value.ToArray();
            }
        }

        return map;
    }

    private static string ResolveAppVersion()
    {
        Version? ver = typeof(SubscriptionFetcher).Assembly.GetName().Version;
        if (ver is null || ver.Major <= 0)
        {
            return "2.1.4";
        }

        return $"{ver.Major}.{Math.Max(0, ver.Minor)}.{Math.Max(0, ver.Build)}";
    }

    /// <summary>
    /// Stream wrapper that enforces a strict cumulative byte limit and fails immediately
    /// with <see cref="SubscriptionSizeLimitException"/> when exceeded.
    /// </summary>
    private sealed class BoundedReadStream(Stream inner, int maxBytes, string limitKind) : Stream
    {
        private long _totalBytesRead;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _totalBytesRead; set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = inner.Read(buffer, offset, count);
            AccountBytes(read);
            return read;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int read = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            AccountBytes(read);
            return read;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        private void AccountBytes(int read)
        {
            if (read <= 0)
            {
                return;
            }

            _totalBytesRead += read;
            if (_totalBytesRead > maxBytes)
            {
                throw new SubscriptionSizeLimitException(limitKind, AppLocalization.T("sub.payloadTooLarge"));
            }
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
