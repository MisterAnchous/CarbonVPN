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
    private const int ErrorSnippetMaxBytes = 4096;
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

    internal sealed record FetchStrategy(string? LocalBindIp, int? ProxyPort);

    private readonly SubscriptionPipeline _pipeline;
    private readonly SubscriptionImportLimits _limits;
    private readonly IReadOnlyList<UserAgentProfile> _userAgents;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolveAddressesAsync;
    private readonly Func<string?, CancellationToken, Task<List<AdapterCandidate>>> _probeAdaptersAsync;
    private readonly TimeSpan _requestTimeout;
    private readonly TimeSpan _perAddressConnectTimeout;
    private readonly Action<IPAddress>? _onConnectAttempt;

    public static SubscriptionFetcher Default { get; } = new();

    public SubscriptionFetcher(
        SubscriptionPipeline? pipeline = null,
        SubscriptionImportLimits? limits = null,
        IReadOnlyList<string>? userAgents = null,
        Func<string, CancellationToken, Task<IPAddress[]>>? resolveAddressesAsync = null,
        Func<string?, CancellationToken, Task<List<AdapterCandidate>>>? probeAdaptersAsync = null,
        TimeSpan? requestTimeout = null,
        TimeSpan? perAddressConnectTimeout = null,
        Action<IPAddress>? onConnectAttempt = null)
    {
        _pipeline = pipeline ?? SubscriptionPipeline.Default;
        _limits = limits ?? SubscriptionImportLimits.Default;
        _userAgents = userAgents is { Count: > 0 }
            ? [.. userAgents.Select((ua, idx) => new UserAgentProfile(idx == 0 ? "primary" : $"fallback-{idx}", ua))]
            : DefaultUserAgentProfiles;
        _resolveAddressesAsync = resolveAddressesAsync ?? DefaultResolveAddressesAsync;
        _probeAdaptersAsync = probeAdaptersAsync ?? HotspotNetworkAdvisor.ProbeAdaptersAsync;
        _requestTimeout = requestTimeout ?? TimeSpan.FromSeconds(15);
        _perAddressConnectTimeout = perAddressConnectTimeout ?? TimeSpan.FromSeconds(5);
        _onConnectAttempt = onConnectAttempt;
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

        List<FetchStrategy> attempts = [];
        bool loopback = initialUri.IsLoopback;

        // Strategy 1: Bind directly to physical uplink IPv4(s) to bypass any foreign VPN TUN that strict CDNs/WAFs may drop.
        try
        {
            List<AdapterCandidate> adapters = loopback ? [] : await _probeAdaptersAsync(regionalDnsPreset, ct).ConfigureAwait(false);
            foreach (AdapterCandidate ad in adapters.Where(a => a.IsUp && a.HasDefaultGateway && !string.IsNullOrWhiteSpace(a.IpAddress)))
            {
                attempts.Add(new FetchStrategy(ad.IpAddress, null));
            }
        }
        catch
        {
            // Continue with standard direct / proxy strategies.
        }

        // Strategy 2: Standard direct connection without proxy (multi-IP + IPv4/IPv6 resilient).
        attempts.Add(new FetchStrategy(null, null));

        // Strategy 3: Local proxy fallback (own CarbonVPN mixedPort when core is running).
        if (!loopback && localProxyPort is > 0 and <= 65535)
        {
            attempts.Add(new FetchStrategy(null, localProxyPort));
        }

        Exception? lastException = null;
        bool receivedAnyHttp200 = false;
        bool receivedHtmlOnly = false;

        foreach (FetchStrategy strategy in attempts.Distinct())
        {
            using SocketsHttpHandler handler = CreateHandlerForStrategy(strategy);
            using HttpClient client = new(handler)
            {
                Timeout = _requestTimeout
            };

            bool transportFailed = false;
            string? primaryFallbackReason = null;

            for (int uaIndex = 0; uaIndex < _userAgents.Count; uaIndex++)
            {
                UserAgentProfile uaProfile = _userAgents[uaIndex];
                try
                {
                    (HttpResponseMessage response, Uri finalUri, bool redirectedCrossOrigin) =
                        await SendWithManualRedirectsAsync(client, initialUri, uaProfile.UserAgent, identityHeaders, ct, trace).ConfigureAwait(false);
                    using (response)
                    {
                        if (!response.IsSuccessStatusCode)
                        {
                            string? errSnippet = await TryReadErrorSnippetAsync(response, ct).ConfigureAwait(false);
                            ThrowIfAccessDenied(response, errSnippet, sentDeviceIdentity, redirectedCrossOrigin, initialOrigin);

                            lastException = new HttpRequestException(
                                $"HTTP {(int)response.StatusCode} ({response.ReasonPhrase})",
                                null,
                                response.StatusCode);

                            // Some legacy panels reject unknown User-Agents with 400/403/406/415; try controlled fallback UA.
                            if (response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Forbidden or HttpStatusCode.NotAcceptable or HttpStatusCode.UnsupportedMediaType)
                            {
                                if (uaIndex == 0)
                                {
                                    primaryFallbackReason = $"http_{(int)response.StatusCode}";
                                }
                                continue;
                            }

                            transportFailed = true;
                            break;
                        }

                        // An explicit refusal takes priority over any parseable placeholder.
                        ThrowIfAccessDenied(response, null, sentDeviceIdentity, redirectedCrossOrigin, initialOrigin);
                        receivedAnyHttp200 = true;
                        string body = await ReadResponseBodyBoundedAsync(response, ct).ConfigureAwait(false);
                        NormalizedSubscription normalized = _pipeline.Parse(body, _limits, includePartial);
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

                        if (uaIndex == 0)
                        {
                            primaryFallbackReason = isHtml ? "html_response" : "empty_or_unsupported";
                        }
                    }
                }
                catch (SubscriptionAccessException)
                {
                    throw;
                }
                catch (SubscriptionSizeLimitException)
                {
                    throw;
                }
                catch (SubscriptionRedirectException)
                {
                    throw;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    lastException = ex;
                    transportFailed = true;
                    break;
                }
            }

            if (receivedAnyHttp200 && !transportFailed)
            {
                break;
            }
        }

        if (receivedAnyHttp200)
        {
            string hint = receivedHtmlOnly
                ? "Subscription response did not contain any valid proxy nodes (server returned an HTML page)."
                : "Subscription response did not contain any valid proxy nodes.";
            throw new InvalidOperationException(hint);
        }

        throw new InvalidOperationException(
            $"Failed to fetch subscription: {lastException?.Message}",
            lastException);
    }

    private static void ThrowIfAccessDenied(HttpResponseMessage response, string? errorText,
        bool sentIdentity, bool crossOrigin, string origin)
    {
        var issue = SubscriptionAccess.Classify(response.Headers, response.StatusCode,
            errorText, sentIdentity && !crossOrigin, crossOrigin);
        if (issue is null) return;
        if (issue == SubscriptionIssue.DEVICE_LIMIT)
        {
            SubscriptionMeta partial = new() { DeviceLimitReached = true };
            SubscriptionMetadataExtractor.ApplyHeadersToMeta(response.Headers, response.Content.Headers, partial);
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
            SubscriptionMetadataExtractor.ApplyHeadersToMeta(response.Headers, response.Content.Headers, partial);
            partial.HwidActive = true;
            partial.DeviceLimitReached = false;
            partial.HwidConsentNeeded = true;
            string msg = AppLocalization.F("sub.hwidConsentRequired", origin);
            throw new SubscriptionHwidConsentRequiredException(msg, origin, profileId: null, partial);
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
            raw.Any(char.IsControl))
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

    private async Task<string> ReadResponseBodyBoundedAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.Content.Headers.ContentLength is long declaredLength &&
            declaredLength > _limits.MaxDownloadBytes)
        {
            throw new SubscriptionSizeLimitException("download", AppLocalization.T("sub.payloadTooLarge"));
        }

        await using Stream rawStream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using BoundedReadStream boundedWire = new(rawStream, _limits.MaxDownloadBytes, "download");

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

            await using BoundedReadStream boundedDecompressed = new(effectiveStream, _limits.MaxDecompressedBytes, "decompressed");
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

    private static async Task<string?> TryReadErrorSnippetAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            await using Stream rawStream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            byte[] buffer = new byte[ErrorSnippetMaxBytes];
            int totalRead = 0;
            while (totalRead < buffer.Length)
            {
                int read = await rawStream.ReadAsync(buffer.AsMemory(totalRead, buffer.Length - totalRead), ct).ConfigureAwait(false);
                if (read <= 0)
                {
                    break;
                }

                totalRead += read;
            }

            if (totalRead == 0)
            {
                return null;
            }

            string text = Encoding.UTF8.GetString(buffer, 0, totalRead);
            return text.Length > 512 ? text[..512] : text;
        }
        catch (OperationCanceledException) { throw; }
        catch
        {
            return null;
        }
    }

    private SocketsHttpHandler CreateHandlerForStrategy(FetchStrategy strategy)
    {
        SocketsHttpHandler handler = new()
        {
            ConnectTimeout = TimeSpan.FromSeconds(10),
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            UseProxy = strategy.ProxyPort.HasValue,
            Proxy = strategy.ProxyPort.HasValue
                ? new WebProxy($"http://127.0.0.1:{strategy.ProxyPort.Value}")
                : null
        };

        if (strategy.ProxyPort.HasValue)
        {
            return handler;
        }

        IPAddress? bindIp = null;
        if (!string.IsNullOrWhiteSpace(strategy.LocalBindIp) &&
            IPAddress.TryParse(strategy.LocalBindIp, out IPAddress? parsedBind) &&
            parsedBind.AddressFamily == AddressFamily.InterNetwork)
        {
            bindIp = parsedBind;
        }

        handler.ConnectCallback = async (context, token) =>
            await ConnectWithFallbackAsync(context.DnsEndPoint.Host, context.DnsEndPoint.Port, bindIp, token).ConfigureAwait(false);

        return handler;
    }

    internal async Task<Stream> ConnectWithFallbackAsync(
        string host,
        int port,
        IPAddress? localBindIpv4,
        CancellationToken ct)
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

        List<IPAddress> candidates = OrderCandidateAddresses(resolved, localBindIpv4);
        if (candidates.Count == 0)
        {
            throw new SocketException((int)SocketError.HostNotFound);
        }

        Exception? lastError = null;
        foreach (IPAddress address in candidates)
        {
            ct.ThrowIfCancellationRequested();
            _onConnectAttempt?.Invoke(address);
            Socket socket = new(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                socket.NoDelay = true;
                if (localBindIpv4 is not null && address.AddressFamily == AddressFamily.InterNetwork)
                {
                    socket.Bind(new IPEndPoint(localBindIpv4, 0));
                }

                using CancellationTokenSource attemptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                attemptCts.CancelAfter(_perAddressConnectTimeout);
                await socket.ConnectAsync(address, port, attemptCts.Token).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                socket.Dispose();
                throw;
            }
            catch (Exception ex)
            {
                socket.Dispose();
                lastError = ex;
            }
        }

        throw lastError ?? new SocketException((int)SocketError.HostUnreachable);
    }

    private static List<IPAddress> OrderCandidateAddresses(IPAddress[] resolved, IPAddress? localBindIpv4)
    {
        if (resolved.Length == 0)
        {
            return [];
        }

        if (localBindIpv4 is not null)
        {
            return [.. resolved.Where(a => a.AddressFamily == AddressFamily.InterNetwork).Distinct()];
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
            return "2.1.2";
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
