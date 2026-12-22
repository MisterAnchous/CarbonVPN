using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed record WebDavEndpoint(
    string NormalizedServerUrl,
    string NormalizedRemotePath,
    string OriginKey,
    Uri BaseCollectionUri,
    Uri[] FolderCollectionUris,
    Uri BackupFileUri);

internal sealed record WebDavCredentials(string Username, string Password);

/// <summary>
/// Minimal RFC 4918 WebDAV client supporting Yandex.Disk, Nextcloud/ownCloud, Koofr,
/// and standard HTTPS WebDAV servers with strict redirect, size, and secret hygiene.
/// </summary>
internal sealed class WebDavClient
{
    private const int MaxServerUrlLength = 512;
    private const int MaxRemotePathLength = 200;
    private const int MaxFolderDepth = 8;
    private const int MaxSegmentLength = 80;
    private const int MaxPropfindBytes = 64 * 1024;
    private const int MaxSameOriginRedirects = 2;
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(25);
    private static readonly HttpMethod PropfindMethod = new("PROPFIND");
    private static readonly HttpMethod MkcolMethod = new("MKCOL");
    private static readonly byte[] PropfindBodyBytes =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/></d:prop></d:propfind>"u8.ToArray();

    private static readonly char[] ForbiddenSegmentChars = ['<', '>', ':', '"', '|', '?', '*', '\\'];
    private static readonly string[] ExplicitFileExtensions = [".enc", ".cvpnenc", ".carbonbackup"];

    private readonly Func<int?, HttpMessageHandler>? _handlerFactoryOverride;
    private readonly TimeSpan _timeout;

    public WebDavClient(Func<int?, HttpMessageHandler>? handlerFactoryOverride = null, TimeSpan? timeout = null)
    {
        _handlerFactoryOverride = handlerFactoryOverride;
        _timeout = timeout ?? DefaultTimeout;
    }

    public static WebDavEndpoint ValidateEndpoint(string? rawServerUrl, string? rawRemotePath, bool allowTestLoopback = false)
    {
        if (string.IsNullOrWhiteSpace(rawServerUrl))
        {
            throw new InvalidDataException(AppLocalization.T("webdav.urlRequired"));
        }

        string trimmedUrl = rawServerUrl.Trim();
        if (trimmedUrl.Length > MaxServerUrlLength || trimmedUrl.Any(char.IsControl))
        {
            throw new InvalidDataException(AppLocalization.T("webdav.urlInvalidChars"));
        }

        if (!Uri.TryCreate(trimmedUrl, UriKind.Absolute, out Uri? uri) || string.IsNullOrWhiteSpace(uri.Host))
        {
            throw new InvalidDataException(AppLocalization.T("webdav.urlInvalidFormat"));
        }

        if (Uri.UnescapeDataString(uri.AbsolutePath).Any(char.IsControl))
            throw new InvalidDataException(AppLocalization.T("webdav.urlInvalidChars"));

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new InvalidDataException(AppLocalization.T("webdav.urlNoUserInfo"));
        }

        if (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new InvalidDataException(AppLocalization.T("webdav.urlNoQuery"));
        }

        bool isHttps = uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        bool isLoopbackHttp = allowTestLoopback && uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && uri.IsLoopback;
        if (!isHttps && !isLoopbackHttp)
        {
            throw new InvalidDataException(AppLocalization.T("webdav.httpsRequired"));
        }

        string originKey = GetOriginKey(uri);
        string basePath = uri.AbsolutePath;
        if (string.IsNullOrEmpty(basePath))
        {
            basePath = "/";
        }

        string normalizedPath = basePath.TrimEnd('/');
        UriBuilder baseBuilder = new(uri)
        {
            Path = normalizedPath + "/",
            Query = string.Empty,
            Fragment = string.Empty
        };
        Uri baseCollectionUri = baseBuilder.Uri;

        string normalizedServerUrl = normalizedPath.Length == 0
            ? uri.GetLeftPart(UriPartial.Authority)
            : uri.GetLeftPart(UriPartial.Authority) + normalizedPath;

        (string normalizedRemotePath, string[] folderSegments, string fileName) = ParseRemotePath(rawRemotePath);

        List<Uri> folderUris = [];
        Uri current = baseCollectionUri;
        foreach (string segment in folderSegments)
        {
            current = new Uri(current, Uri.EscapeDataString(segment) + "/");
            folderUris.Add(current);
        }

        Uri backupFileUri = new(current, Uri.EscapeDataString(fileName));

        return new WebDavEndpoint(
            normalizedServerUrl,
            normalizedRemotePath,
            originKey,
            baseCollectionUri,
            [.. folderUris],
            backupFileUri);
    }

    public static void ValidateCredentials(string? username, string? password)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            throw new InvalidDataException(AppLocalization.T("webdav.usernameRequired"));
        }

        string trimmedUser = username.Trim();
        if (trimmedUser.Length > 256 || trimmedUser.Any(char.IsControl) || trimmedUser.Contains(':'))
        {
            throw new InvalidDataException(AppLocalization.T("webdav.usernameInvalid"));
        }

        if (string.IsNullOrWhiteSpace(password))
        {
            throw new InvalidDataException(AppLocalization.T("webdav.passwordRequired"));
        }

        if (password.Length > 256 || password.Any(char.IsControl))
        {
            throw new InvalidDataException(AppLocalization.T("webdav.passwordInvalid"));
        }
    }

    public static string GetOriginKey(Uri uri) =>
        $"{uri.Scheme.ToLowerInvariant()}://{uri.IdnHost.ToLowerInvariant()}:{uri.Port}";

    public async Task<CloudBackupTestResult> TestConnectionAsync(
        WebDavEndpoint endpoint,
        WebDavCredentials credentials,
        int? localProxyPort,
        CancellationToken ct)
    {
        await ExecuteAsync(endpoint, localProxyPort, async (client, token) =>
        {
            using HttpResponseMessage rootResponse = await SendWithSameOriginRedirectsAsync(
                client,
                endpoint.BaseCollectionUri,
                endpoint.OriginKey,
                credentials,
                CreatePropfindRequest,
                token).ConfigureAwait(false);

            if (rootResponse.StatusCode == HttpStatusCode.MethodNotAllowed)
            {
                using HttpResponseMessage optionsResponse = await SendWithSameOriginRedirectsAsync(
                    client,
                    endpoint.BaseCollectionUri,
                    endpoint.OriginKey,
                    credentials,
                    uri => new HttpRequestMessage(HttpMethod.Options, uri),
                    token).ConfigureAwait(false);

                bool hasDavHeader = optionsResponse.Headers.Contains("DAV");
                if (!optionsResponse.IsSuccessStatusCode || !hasDavHeader)
                {
                    ThrowForHttpStatus(rootResponse.StatusCode, isBaseCheck: true);
                }
            }
            else if (rootResponse.StatusCode is not (HttpStatusCode.MultiStatus or HttpStatusCode.OK or HttpStatusCode.NoContent))
            {
                ThrowForHttpStatus(rootResponse.StatusCode, isBaseCheck: true);
            }

            return true;
        }, ct).ConfigureAwait(false);

        return await ExecuteAsync(endpoint, localProxyPort, async (client, token) =>
        {
            using HttpResponseMessage fileResponse = await SendWithSameOriginRedirectsAsync(
                client,
                endpoint.BackupFileUri,
                endpoint.OriginKey,
                credentials,
                CreatePropfindRequest,
                token).ConfigureAwait(false);

            if (fileResponse.StatusCode == HttpStatusCode.MethodNotAllowed)
            {
                using HttpResponseMessage headResponse = await SendWithSameOriginRedirectsAsync(
                    client,
                    endpoint.BackupFileUri,
                    endpoint.OriginKey,
                    credentials,
                    uri => new HttpRequestMessage(HttpMethod.Head, uri),
                    token).ConfigureAwait(false);

                if (headResponse.StatusCode == HttpStatusCode.OK)
                {
                    long? size = headResponse.Content.Headers.ContentLength;
                    DateTimeOffset? modified = headResponse.Content.Headers.LastModified;
                    return new CloudBackupTestResult(
                        Ok: true,
                        RemoteBackupExists: true,
                        RemoteBackupSizeBytes: size,
                        RemoteBackupModifiedAt: modified,
                        Message: FormatExistingBackupMessage(size, modified));
                }

                if (headResponse.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Conflict)
                {
                    return new CloudBackupTestResult(
                        Ok: true,
                        RemoteBackupExists: false,
                        RemoteBackupSizeBytes: null,
                        RemoteBackupModifiedAt: null,
                        Message: AppLocalization.T("webdav.testOkNoBackup"));
                }

                ThrowForHttpStatus(headResponse.StatusCode, isBaseCheck: false);
            }

            if (fileResponse.StatusCode is HttpStatusCode.MultiStatus or HttpStatusCode.OK)
            {
                byte[] body = await ReadBoundedBytesAsync(fileResponse, MaxPropfindBytes, token).ConfigureAwait(false);
                (long? xmlSize, DateTimeOffset? xmlModified) = TryParsePropfindMetadata(body);
                long? size = xmlSize ?? fileResponse.Content.Headers.ContentLength;
                DateTimeOffset? modified = xmlModified ?? fileResponse.Content.Headers.LastModified;
                return new CloudBackupTestResult(
                    Ok: true,
                    RemoteBackupExists: true,
                    RemoteBackupSizeBytes: size,
                    RemoteBackupModifiedAt: modified,
                    Message: FormatExistingBackupMessage(size, modified));
            }

            if (fileResponse.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Conflict)
            {
                return new CloudBackupTestResult(
                    Ok: true,
                    RemoteBackupExists: false,
                    RemoteBackupSizeBytes: null,
                    RemoteBackupModifiedAt: null,
                    Message: AppLocalization.T("webdav.testOkNoBackup"));
            }

            ThrowForHttpStatus(fileResponse.StatusCode, isBaseCheck: false);
            return new CloudBackupTestResult(true, false, null, null, AppLocalization.T("webdav.testOk"));
        }, ct).ConfigureAwait(false);
    }

    private static string? StrongTag(HttpResponseMessage response) =>
        response.Headers.ETag is { IsWeak: false, Tag: not "*" } etag && etag.Tag.Length <= 512 ? etag.Tag : null;

    public Task<string?> UploadAsync(
        WebDavEndpoint endpoint,
        WebDavCredentials credentials,
        byte[] encryptedPayload,
        int? localProxyPort,
        CancellationToken ct,
        string? expectedTag = null)
    {
        if (encryptedPayload.Length is <= 0 or > CloudBackupCrypto.MaxEncryptedBytes)
        {
            throw new InvalidDataException(AppLocalization.T("cloud.crypto.encryptedTooLarge"));
        }

        return ExecuteAsync(endpoint, localProxyPort, async (client, token) =>
        {
            foreach (Uri folderUri in endpoint.FolderCollectionUris)
            {
                using HttpResponseMessage mkcolResponse = await SendWithSameOriginRedirectsAsync(
                    client,
                    folderUri,
                    endpoint.OriginKey,
                    credentials,
                    uri => new HttpRequestMessage(MkcolMethod, uri),
                    token).ConfigureAwait(false);

                if (mkcolResponse.StatusCode is HttpStatusCode.Created
                    or HttpStatusCode.OK
                    or HttpStatusCode.NoContent
                    or HttpStatusCode.MethodNotAllowed)
                {
                    continue;
                }

                if (mkcolResponse.StatusCode == HttpStatusCode.Conflict)
                {
                    using HttpResponseMessage checkResponse = await SendWithSameOriginRedirectsAsync(
                        client,
                        folderUri,
                        endpoint.OriginKey,
                        credentials,
                        CreatePropfindRequest,
                        token).ConfigureAwait(false);

                    if (checkResponse.StatusCode is HttpStatusCode.MultiStatus or HttpStatusCode.OK)
                    {
                        continue;
                    }

                    throw new InvalidOperationException(AppLocalization.T("webdav.mkdirConflict"));
                }

                ThrowForHttpStatus(mkcolResponse.StatusCode, isBaseCheck: false);
            }

            using HttpResponseMessage putResponse = await SendWithSameOriginRedirectsAsync(
                client,
                endpoint.BackupFileUri,
                endpoint.OriginKey,
                credentials,
                uri =>
                {
                    HttpRequestMessage req = new(HttpMethod.Put, uri)
                    {
                        Content = new ByteArrayContent(encryptedPayload)
                    };
                    if (expectedTag == null) req.Headers.IfNoneMatch.Add(EntityTagHeaderValue.Any);
                    else if (EntityTagHeaderValue.TryParse(expectedTag, out var tag) && !tag.IsWeak && tag.Tag != "*")
                        req.Headers.IfMatch.Add(tag);
                    else throw new InvalidOperationException(AppLocalization.T("webdav.conflict"));
                    req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                    return req;
                },
                token).ConfigureAwait(false);

            if (putResponse.StatusCode == HttpStatusCode.PreconditionFailed)
                throw new InvalidOperationException(AppLocalization.T("webdav.conflict"));
            if (putResponse.StatusCode is not (HttpStatusCode.OK or HttpStatusCode.Created or HttpStatusCode.NoContent))
            {
                ThrowForHttpStatus(putResponse.StatusCode, isBaseCheck: false);
            }

            return StrongTag(putResponse);
        }, ct);
    }

    public Task<(byte[] Payload, string? ETag)> DownloadAsync(
        WebDavEndpoint endpoint,
        WebDavCredentials credentials,
        int? localProxyPort,
        CancellationToken ct)
    {
        return ExecuteAsync(endpoint, localProxyPort, async (client, token) =>
        {
            using HttpResponseMessage response = await SendWithSameOriginRedirectsAsync(
                client,
                endpoint.BackupFileUri,
                endpoint.OriginKey,
                credentials,
                uri => new HttpRequestMessage(HttpMethod.Get, uri),
                token).ConfigureAwait(false);

            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                throw new InvalidOperationException(AppLocalization.T("webdav.backupNotFound"));
            }

            if (response.StatusCode != HttpStatusCode.OK)
            {
                ThrowForHttpStatus(response.StatusCode, isBaseCheck: false);
            }

            if (response.Content.Headers.ContentLength is > CloudBackupCrypto.MaxEncryptedBytes)
            {
                throw new InvalidDataException(AppLocalization.T("cloud.crypto.encryptedTooLarge"));
            }

            byte[] bytes = await ReadBoundedBytesAsync(response, CloudBackupCrypto.MaxEncryptedBytes, token).ConfigureAwait(false);
            if (bytes.Length == 0)
            {
                throw new InvalidDataException(AppLocalization.T("webdav.backupEmpty"));
            }

            return (bytes, StrongTag(response));
        }, ct);
    }

    private async Task<T> ExecuteAsync<T>(
        WebDavEndpoint endpoint,
        int? localProxyPort,
        Func<HttpClient, CancellationToken, Task<T>> action,
        CancellationToken ct)
    {
        // A running core owns the route. Retrying directly would expose
        // credentials or silently bypass a block (and could duplicate a PUT).
        if (localProxyPort is < 1 or > 65535)
            throw new InvalidOperationException(AppLocalization.T("webdav.connectFailed"));
        bool loopback = endpoint.BaseCollectionUri.IsLoopback;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(_timeout);
        using var client = CreateHttpClient(loopback ? null : localProxyPort, loopback);
        try { return await action(client, budget.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new InvalidOperationException(AppLocalization.T("webdav.timeout"));
        }
        catch (HttpRequestException)
        {
            ct.ThrowIfCancellationRequested();
            throw new InvalidOperationException(AppLocalization.T("webdav.connectFailed"));
        }
    }

    private HttpClient CreateHttpClient(int? proxyPort, bool isLoopback)
    {
        HttpMessageHandler handler = _handlerFactoryOverride is not null
            ? _handlerFactoryOverride(proxyPort)
            : new HttpClientHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                AutomaticDecompression = DecompressionMethods.None,
                UseProxy = !isLoopback && proxyPort.HasValue,
                Proxy = !isLoopback && proxyPort.HasValue
                    ? new WebProxy($"http://127.0.0.1:{proxyPort.Value}")
                    : null
            };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = _timeout
        };
    }

    private static async Task<HttpResponseMessage> SendWithSameOriginRedirectsAsync(
        HttpClient client,
        Uri initialUri,
        string expectedOrigin,
        WebDavCredentials credentials,
        Func<Uri, HttpRequestMessage> requestFactory,
        CancellationToken ct)
    {
        Uri currentUri = initialUri;
        string basicToken = EncodeBasicAuth(credentials.Username, credentials.Password);

        for (int attempt = 0; attempt <= MaxSameOriginRedirects; attempt++)
        {
            using HttpRequestMessage request = requestFactory(currentUri);
            request.Headers.ExpectContinue = false;
            request.Headers.UserAgent.Clear();
            request.Headers.UserAgent.ParseAdd($"CarbonVPN-WebDAV/{AppUpdateService.GetCurrentVersion(typeof(WebDavClient).Assembly)}");
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", basicToken);

            HttpResponseMessage response = await client
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct)
                .ConfigureAwait(false);

            if (!IsRedirectStatus(response.StatusCode))
            {
                return response;
            }

            Uri? location = response.Headers.Location;
            response.Dispose();

            if (location is null || attempt == MaxSameOriginRedirects)
            {
                throw new InvalidOperationException(AppLocalization.T("webdav.invalidRedirect"));
            }

            if (!Uri.TryCreate(currentUri, location, out Uri? nextUri) ||
                nextUri.UserInfo.Length != 0 || nextUri.Query.Length != 0 || nextUri.Fragment.Length != 0 ||
                location.OriginalString.Any(char.IsControl) ||
                Uri.UnescapeDataString(nextUri.AbsolutePath).Any(char.IsControl))
            {
                throw new InvalidOperationException(AppLocalization.T("webdav.invalidRedirect"));
            }

            if (!string.Equals(GetOriginKey(nextUri), expectedOrigin, StringComparison.Ordinal) ||
                !string.Equals(nextUri.Scheme, initialUri.Scheme, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(AppLocalization.T("webdav.crossOriginRedirect"));
            }

            currentUri = nextUri;
        }

        throw new InvalidOperationException(AppLocalization.T("webdav.tooManyRedirects"));
    }

    private static HttpRequestMessage CreatePropfindRequest(Uri uri)
    {
        HttpRequestMessage req = new(PropfindMethod, uri)
        {
            Content = new ByteArrayContent(PropfindBodyBytes)
        };
        req.Headers.Add("Depth", "0");
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/xml")
        {
            CharSet = "utf-8"
        };
        return req;
    }

    private static string EncodeBasicAuth(string username, string password)
    {
        byte[] raw = Encoding.UTF8.GetBytes($"{username.Trim()}:{password}");
        try
        {
            return Convert.ToBase64String(raw);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    private static bool IsRedirectStatus(HttpStatusCode code) => code is
        HttpStatusCode.MovedPermanently or
        HttpStatusCode.Found or
        HttpStatusCode.SeeOther or
        HttpStatusCode.TemporaryRedirect or
        HttpStatusCode.PermanentRedirect;

    private static async Task<byte[]> ReadBoundedBytesAsync(HttpResponseMessage response, int maxBytes, CancellationToken ct)
    {
        await using Stream stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var output = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        int total = 0;

        while (true)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > maxBytes)
            {
                throw new InvalidDataException(AppLocalization.T("webdav.responseTooLarge"));
            }

            output.Write(buffer, 0, read);
        }

        return output.ToArray();
    }

    private static (long? SizeBytes, DateTimeOffset? ModifiedAt) TryParsePropfindMetadata(byte[] body)
    {
        if (body.Length == 0)
        {
            return (null, null);
        }

        try
        {
            using var ms = new MemoryStream(body, writable: false);
            using var reader = XmlReader.Create(ms, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaxPropfindBytes,
                IgnoreComments = true,
                IgnoreWhitespace = true
            });

            long? size = null;
            DateTimeOffset? modified = null;

            while (reader.Read())
            {
                if (reader.NodeType != XmlNodeType.Element)
                {
                    continue;
                }

                if (size is null && reader.LocalName.Equals("getcontentlength", StringComparison.OrdinalIgnoreCase))
                {
                    string text = reader.ReadElementContentAsString().Trim();
                    if (long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedSize) && parsedSize >= 0)
                    {
                        size = parsedSize;
                    }
                }
                else if (modified is null && reader.LocalName.Equals("getlastmodified", StringComparison.OrdinalIgnoreCase))
                {
                    string text = reader.ReadElementContentAsString().Trim();
                    if (DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset parsedDate))
                    {
                        modified = parsedDate;
                    }
                }
            }

            return (size, modified);
        }
        catch
        {
            return (null, null);
        }
    }

    private static (string NormalizedPath, string[] FolderSegments, string FileName) ParseRemotePath(string? rawRemotePath)
    {
        string value = rawRemotePath is null
            ? CloudBackupProviders.DefaultRemotePath
            : rawRemotePath.Trim();

        if (value.Length > MaxRemotePathLength || value.Any(char.IsControl))
        {
            throw new InvalidDataException(AppLocalization.T("webdav.pathTooLong"));
        }

        if (value.Contains('\\'))
        {
            throw new InvalidDataException(AppLocalization.T("webdav.pathForwardSlash"));
        }

        string trimmed = value.Trim('/');
        if (trimmed.Length == 0)
        {
            return (string.Empty, [], CloudBackupProviders.DefaultBackupFileName);
        }

        string[] parts = trimmed.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length > MaxFolderDepth + 1)
        {
            throw new InvalidDataException(AppLocalization.F("webdav.pathTooDeep", MaxFolderDepth));
        }

        foreach (string part in parts)
        {
            if (part is "." or ".." || part.Length > MaxSegmentLength || part.IndexOfAny(ForbiddenSegmentChars) >= 0)
            {
                throw new InvalidDataException(AppLocalization.T("webdav.pathInvalidSegments"));
            }
        }

        string last = parts[^1];
        bool isExplicitFile = ExplicitFileExtensions.Any(ext => last.EndsWith(ext, StringComparison.OrdinalIgnoreCase));
        if (isExplicitFile)
        {
            if (last.Length <= 4)
            {
                throw new InvalidDataException(AppLocalization.T("webdav.fileNameInvalid"));
            }

            string[] folders = parts[..^1];
            return (string.Join('/', parts), folders, last);
        }

        if (parts.Length > MaxFolderDepth)
        {
            throw new InvalidDataException(AppLocalization.F("webdav.pathTooDeep", MaxFolderDepth));
        }

        return (string.Join('/', parts), parts, CloudBackupProviders.DefaultBackupFileName);
    }

    private static string FormatExistingBackupMessage(long? sizeBytes, DateTimeOffset? modifiedAt)
    {
        CultureInfo culture = AppLanguages.GetCulture(AppLocalization.CurrentLanguage);
        if (sizeBytes is > 0)
        {
            string sizeText = sizeBytes.Value >= 1024
                ? AppLocalization.F("webdav.sizeKb", Math.Round(sizeBytes.Value / 1024.0, 1).ToString("0.#", culture))
                : AppLocalization.F("webdav.sizeB", sizeBytes.Value);
            return AppLocalization.F("webdav.testOkBackupFoundDetail", sizeText);
        }

        if (modifiedAt.HasValue)
        {
            string dateFormat = AppLocalization.CurrentLanguage switch
            {
                AppLanguages.ZhCn => "yyyy/MM/dd HH:mm",
                AppLanguages.En => "yyyy-MM-dd HH:mm",
                _ => "dd.MM.yyyy HH:mm"
            };
            string dateText = modifiedAt.Value.ToLocalTime().ToString(dateFormat, culture);
            return AppLocalization.F("webdav.testOkBackupFoundDetail", dateText);
        }

        return AppLocalization.T("webdav.testOkBackupFound");
    }

    private static void ThrowForHttpStatus(HttpStatusCode statusCode, bool isBaseCheck)
    {
        int code = (int)statusCode;
        throw statusCode switch
        {
            HttpStatusCode.Unauthorized => new InvalidOperationException(AppLocalization.T("webdav.http401")),
            HttpStatusCode.Forbidden => new InvalidOperationException(AppLocalization.T("webdav.http403")),
            HttpStatusCode.NotFound => new InvalidOperationException(
                isBaseCheck ? AppLocalization.T("webdav.http404Url") : AppLocalization.T("webdav.http404Path")),
            HttpStatusCode.MethodNotAllowed => new InvalidOperationException(AppLocalization.T("webdav.http405")),
            HttpStatusCode.TooManyRequests => new InvalidOperationException(AppLocalization.T("webdav.http429")),
            HttpStatusCode.InsufficientStorage => new InvalidOperationException(AppLocalization.T("webdav.http507")),
            _ when code >= 500 => new InvalidOperationException(AppLocalization.F("webdav.http5xx", code)),
            _ => new InvalidOperationException(AppLocalization.F("webdav.httpOther", code))
        };
    }
}
