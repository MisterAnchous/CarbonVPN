using System.Diagnostics;
using System.IO;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Microsoft.Web.WebView2.Core;

namespace CarbonVPN.App;

public partial class MainWindow
{
    internal sealed record IpcResponse(
        string Id, bool Ok, object? Data = null, string? Error = null, string? Code = null, object? Details = null)
    {
        public string Type => "response";
    }

    private async void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        if (!string.Equals(e.Source, EntryUrl, StringComparison.OrdinalIgnoreCase)) return;
        string rawJson;
        try
        {
            rawJson = e.TryGetWebMessageAsString();
        }
        catch (ArgumentException)
        {
            // Only string messages belong to the IPC protocol.
            return;
        }

        var response = await HandleIpcMessageAsync(rawJson);
        if (_closingDisposed || (!response.Ok && response.Id.Length == 0)) return;

        string json;
        try
        {
            json = JsonSerializer.Serialize(response, JsonOptions);
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException)
        {
            json = JsonSerializer.Serialize(
                new IpcResponse(response.Id, false, Error: MihomoConfigGenerator.SanitizeUiError(ex.Message)), JsonOptions);
        }
        PostJsonOnUiThread(json, reliable: true);
    }

    internal async Task<IpcResponse> HandleIpcMessageAsync(string rawJson)
    {
        string id = string.Empty;
        string action = string.Empty;
        var started = Stopwatch.GetTimestamp();
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;
            id = root.TryGetProperty("id", out var idProp) ? idProp.GetString() ?? string.Empty : string.Empty;
            action = root.TryGetProperty("action", out var actionProp) ? actionProp.GetString() ?? string.Empty : string.Empty;
            var payload = root.TryGetProperty("payload", out var payloadProp) ? payloadProp.Clone() : default;
            return new IpcResponse(id, true, await DispatchIpcActionAsync(action, payload));
        }
        catch (SubscriptionPartialConfirmRequiredException ex)
        {
            Reports?.Record(ReportKind.IpcFault, ReportEvent.CommandArea(action), ex);
            return new IpcResponse(id, false, Error: MihomoConfigGenerator.SanitizeUiError(ex.Message),
                Code: "PARTIAL_COMPATIBILITY_CONFIRM", Details: ex.Report);
        }
        catch (SubscriptionHwidConsentRequiredException ex)
        {
            Reports?.Record(ReportKind.IpcFault, ReportEvent.CommandArea(action), ex);
            return new IpcResponse(id, false, Error: MihomoConfigGenerator.SanitizeUiError(ex.Message),
                Code: ex.Issue.ToString(), Details: new
                {
                    origin = ex.Origin,
                    profileId = ex.ProfileId,
                    deviceLimit = ex.PartialMeta.DeviceLimit
                });
        }
        catch (SubscriptionAccessException ex)
        {
            Reports?.Record(ReportKind.IpcFault, ReportEvent.CommandArea(action), ex);
            return new IpcResponse(id, false, Error: MihomoConfigGenerator.SanitizeUiError(ex.Message), Code: ex.Issue.ToString());
        }
        catch (Exception ex)
        {
            Reports?.Record(ReportKind.IpcFault, ReportEvent.CommandArea(action), ex);
            return new IpcResponse(id, false, Error: MihomoConfigGenerator.SanitizeUiError(ex.Message));
        }
        finally
        {
            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            if (elapsed >= 3000)
                Reports?.Record(ReportKind.IpcSlow, ReportEvent.CommandArea(action), value: (int)Math.Min(elapsed, 600000));
        }
    }

    internal async Task<object?> DispatchIpcActionAsync(string action, JsonElement payload) =>
        action switch
        {
            "getReports" => Reports?.Choice,
            "setReports" => await (Reports ?? throw new InvalidOperationException("Reports unavailable")).SetAsync(GetRequiredBool(payload, "enabled")),
            "reportUiFault" => ReportUiFault(payload),
            "openFeedback" => OpenFeedback(),
            "getUiPreferences" => PresentationState(),
            "getUiSessionState" => _sessionState.ToIpcDto(),
            "syncUiSessionState" => SyncUiSessionState(payload),
            "setAccent" => SetAccent(payload),
            "setLanguage" => await SetLanguageAsync(payload),
            "getState" => GetInitialState(),
            "uiReady" => UiReady(),
            "uiFailed" => ShowUiFailure("uiFailed"),

            "startCore" => await _startCoreHandler(GetOptionalBool(payload, "bypassForeignCheck") ?? false),
            "stopCore" => await _controller.StopCoreAsync(),
            "recheckForeignVpn" => await _controller.RecheckEnvironmentAsync(),
            "toggleMainVpn" => await ToggleMainVpnAsync(payload),
            "selectMainCountry" => await SelectMainCountryAsync(payload),
            "setMainRecovery" => await _controller.SetMainRecoveryAsync(
                payload.Deserialize<RecoveryPolicy>(JsonOptions) ?? throw new ArgumentException(AppLocalization.T("recovery.invalid"))),
            "retryRoutes" => _controller.RetryRoutes(),
            "personalServer" => await _controller.VpsAsync(
                payload.Deserialize<VpsChange>(JsonOptions) ?? throw new ArgumentException(),
                onTesting: () => PostIpcEvent("vpsTesting", true)),
            "game" => await _controller.GameAsync(
                payload.Deserialize<GameChange>(JsonOptions) ?? throw new ArgumentException()),
            "zapret" => await _controller.ChangeZapretAsync(
                payload.Deserialize<ZapretChange>(JsonOptions) ?? throw new ArgumentException()),
            "setExpiryReminders" => await _controller.SetExpiryRemindersAsync(GetRequiredBool(payload, "enabled")),
            "setSimpleMode" => await _controller.SetSimpleModeAsync(
                payload.Deserialize<SimpleModeSettings>(JsonOptions) ?? throw new ArgumentException()),
            "toggleHotspotLte" => await ToggleHotspotLteAsync(payload),

            "exportBackup" => await ExportBackupAsync(),
            "canUndoBackup" => _controller.CanUndoRestore,
            "previewBackup" => PreviewBackup(GetOptionalBool(payload, "undo") ?? false),
            "restoreBackup" => await ApplyBackupAsync(),
            "cancelRestore" => CancelRestore(),
            "saveCloudBackupConfig" => await _controller.SaveCloudBackupConfigAsync(ParseCloudBackupSaveRequest(payload)),
            "clearCloudBackupConfig" => await _controller.ClearCloudBackupConfigAsync(),
            "testCloudBackup" => await _controller.TestCloudBackupAsync(TryParseOptionalCloudBackupRequest(payload)),
            "uploadCloudBackup" => await _controller.UploadCloudBackupAsync(),
            "previewCloudBackup" => await PreviewCloudBackupAsync(),

            "beginCamera" => BeginCamera(),
            "dismissWelcome" => DismissWelcome(),
            "verifyFirstConnection" => await _controller.VerifyFirstConnectionAsync(GetRequiredString(payload, "id")),
            "inspectSource" => _importSession.StageSource(GetRequiredString(payload, "source")),
            "reviewImport" => await ReviewImportAsync(payload),
            "acceptImport" => await AcceptImportAsync(payload),
            "supportFile" => await ShowSupportFileAsync(GetRequiredBool(payload, "create")),
            "previewDiagnostics" => _diagnostics = SafeDiagnostics.Render(_controller.GetSnapshot()),
            "saveDiagnostics" => await SaveDiagnosticsAsync(),
            "scanQr" => await ScanQrAsync(payload),
            "importConfigFile" => await ImportConfigFileAsync(),
            "forgetQr" => ForgetQr(GetOptionalString(payload, "token")),
            "getPendingDeepLink" => ConsumePendingDeepLink(),
            "openSubscriptionUrl" => OpenSubscriptionExternalUrl(payload),
            "getProtocolRegistration" => GetProtocolRegistrationStatus(),
            "registerProtocolHandlers" => RegisterProtocolHandlers(payload),
            "manageSubscription" => await ManageSubscriptionAsync(payload),
            "refreshSubscription" => await _controller.RefreshSubscriptionAsync(GetOptionalString(payload, "subscriptionUrl")),

            "createChain" =>
                await _controller.ChangeChainAsync(null, GetRequiredString(payload, "firstId"), GetRequiredString(payload, "exitId")),
            "deleteChain" => await _controller.ChangeChainAsync(GetRequiredString(payload, "id"), "", ""),
            "saveTunnel" => await SaveTunnelAsync(payload),
            "setTunnelFavorite" => await SetTunnelFavoriteAsync(payload),
            "setFavoriteServers" => await _controller.SetFavoriteServersAsync(ReadNames(payload, "serverNames")),
            "previewPriority" => await _controller.PreviewPriorityAsync(ReadPriority(payload)),
            "applyPriority" => await _controller.ApplyPriorityAsync(ReadPriority(payload)),
            "reorderTunnels" => await _controller.ReorderTunnelsAsync(ReadNames(payload, "tunnelIds")),
            "deleteTunnel" => await _controller.DeleteTunnelAsync(GetRequiredString(payload, "id")),

            "cancelPingRun" => CancelPingRun(payload),
            "getPingRunStatus" => _controller.GetPingRunStatus(),
            "pingServer" => await PingServerAsync(payload),
            "pingCountryServers" => await _controller.PingCountryServersAsync(GetOptionalString(payload, "countryCode")),
            "startPingRun" =>
                await _controller.StartPingRunAsync(GetRequiredString(payload, "runId"), ReadNames(payload, "names").ToArray()),
            "pingServersBatch" => await _controller.PingServersBatchAsync(ReadNames(payload, "names")),

            "chooseExecutable" => ChooseExecutable(),
            "getRunningApps" => await _controller.GetRunningAppsAsync(),
            "getRadar" => await _controller.GetRadarAsync(),
            "getTraffic" => await _controller.GetTrafficAsync(payload.TryGetProperty("year", out var year) && year.GetBoolean()),
            "clearTraffic" => await ClearTrafficAsync(),
            "startDns" => await _controller.StartDnsAsync(),
            "getDns" => await GetDnsAsync(payload),
            "stopDns" => await StopDnsAsync(payload),
            "undoRoute" => await _controller.UndoRouteAsync(),
            "analyzeRoute" => await AnalyzeRouteAsync(payload),
            "reassignRadarItem" => await ReassignRadarItemAsync(payload),

            "setAutostart" => await SetAutostartAsync(payload),
            "setGuard" => await _controller.SetGuardAsync(GetRequiredBool(payload, "enabled")),
            "setConnectionMode" => await SetConnectionModeAsync(payload),
            "setSpeedLimit" => await _controller.SetSpeedLimitAsync(GetRequiredString(payload, "process"),
                payload.GetProperty("download").GetInt32(), payload.GetProperty("upload").GetInt32()),
            "previewProviderRules" => await _controller.PreviewRulesAsync(GetRequiredString(payload, "fingerprint"), payload.GetProperty("offset").GetInt32()),
            "previewRegionalList" => await _controller.PreviewRegionalListAsync(),
            "reviewSmartRule" => await _controller.ReviewSmartRuleAsync(GetRequiredString(payload, "rule")),
            "approveSmartRule" => await _controller.ApproveSmartRuleAsync(GetRequiredString(payload, "rule"),
                Guid.ParseExact(GetRequiredString(payload, "token"), "D")),
            "setSmartRule" =>
                await _controller.SetSmartRuleAsync(GetRequiredString(payload, "rule"), GetRequiredBool(payload, "enabled")),
            "setProviderRules" => await _controller.SetProviderRulesAsync(GetRequiredBool(payload, "enabled"),
                reviewed: payload.TryGetProperty("reviewed", out var reviewed)
                    ? reviewed.Deserialize<string[]>(JsonOptions) ?? throw new ArgumentException() : []),
            "setDnsSettings" => await SetDnsSettingsAsync(payload),
            "setDnsFakeIp" => await _controller.SetDnsFakeIpAsync(GetRequiredBool(payload, "enabled")),
            "setIpv6Enabled" => await _controller.SetIpv6EnabledAsync(GetRequiredBool(payload, "enabled")),
            "setAllowLan" => await _controller.SetAllowLanAsync(GetRequiredBool(payload, "enabled")),
            "resumeSubscriptionRequests" => await _controller.ResumeSubscriptionRequestsAsync(),
            "setHideDeviceHwid" => await _controller.SetHideDeviceHwidAsync(GetRequiredBool(payload, "enabled")),
            "setAntiDpiSettings" => await SetAntiDpiSettingsAsync(payload),

            "diagnoseNodeCompatibility" =>
                await _controller.DiagnoseNodeCompatibilityAsync(GetRequiredString(payload, "serverId")),
            "autoTuneNodeCompatibility" =>
                await _controller.AutoTuneNodeCompatibilityAsync(GetRequiredString(payload, "serverId")),
            "clearNodeCompatibilityOverride" =>
                await _controller.ClearNodeCompatibilityOverrideAsync(GetRequiredString(payload, "serverId")),
            "setChromeCompatibility" => await _controller.SetChromeCompatibilityAsync(GetRequiredBool(payload, "enabled")),
            "setAutoPing" => await _controller.SetAutoPingEnabledAsync(GetRequiredBool(payload, "enabled")),
            "setAutoUpdateSubscription" => await SetAutoUpdateSubscriptionAsync(payload),
            "setFaceitRoutingSettings" => await SetFaceitRoutingSettingsAsync(payload),
            "setGeminiCalibrationSettings" =>
                await _controller.SetGeminiCalibrationSettingsAsync(GetRequiredBool(payload, "enabled")),
            "runGeminiCalibration" => await _controller.RunGeminiCalibrationNowAsync(),
            "switchGeminiServer" => await _controller.SwitchGeminiServerAsync(),
            "setSubscriptionUrl" => await _controller.SetSubscriptionUrlAsync(GetRequiredString(payload, "url")),

            "scheduleUpdate" => await _controller.ScheduleUpdateAsync(GetRequiredBool(payload, "enabled"),
                GetRequiredString(payload, "version"), GetRequiredString(payload, "sha256")),
            "setAppMaintenance" => await _controller.SetAppMaintenanceAsync(GetRequiredString(payload, "mode")),
            "checkAppUpdate" => await _controller.CheckForUpdatesAsync(),
            "downloadAppUpdate" => await _controller.DownloadAppUpdateAsync(),
            "cancelAppUpdate" => _controller.CancelAppUpdate(),
            "installAppUpdate" => await InstallAppUpdateAsync(payload),
            "openReleasePage" => OpenReleasePage(payload),
            "windowAction" => ApplyWindowAction(payload),
            _ => throw new NotSupportedException($"Unknown IPC action: {action}")
        };

    private object ReportUiFault(JsonElement payload)
    {
        var kind = GetRequiredString(payload, "kind") switch
        {
            "script" => ReportKind.WebFault,
            "promise" => ReportKind.PromiseFault,
            "stall" => ReportKind.UiStall,
            _ => throw new ArgumentException("Unknown UI fault")
        };
        Reports?.Record(kind, ReportArea.Window);
        return new { ok = true };
    }

    private static object OpenFeedback()
    {
        Process.Start(new ProcessStartInfo("https://t.me/rakbotik") { UseShellExecute = true });
        return new { ok = true };
    }

    private object SyncUiSessionState(JsonElement payload)
    {
        _sessionState.ApplySyncPayload(payload);
        if (Reports is { } reports) reports.Screen = _sessionState.ActiveTab;
        _lifecycleCallbacks?.OnSessionStateSynced(this);
        return new { ok = true };
    }

    private object SetAccent(JsonElement payload)
    {
        var accent = GetRequiredString(payload, "accent");
        var color = UiPreferences.ColorOf(accent) ?? throw new ArgumentException(AppLocalization.T("app.unknownAccent"));
        _preferences = _preferencesStore.Update(current => current with { Accent = accent });
        ApplyAccent(color);
        return PresentationState();
    }

    private async Task<AppStateSnapshot> SetLanguageAsync(JsonElement payload)
    {
        var language = GetRequiredString(payload, "language");
        var snapshot = await _controller.SetLanguageAsync(language);
        ApplyLocalizedChrome();
        UpdatePresentation();
        return snapshot;
    }

    private AppStateSnapshot GetInitialState()
    {
        var snapshot = _controller.GetSnapshot();
        SelfTestGetStateVerified = true;
        _firstGetStateTcs.TrySetResult(true);
        return snapshot;
    }

    private object UiReady()
    {
        if (!_firstGetStateTcs.Task.IsCompletedSuccessfully || _uiFailed || _closingDisposed)
            throw new InvalidOperationException(AppLocalization.T("app.webview.failed"));
        UiReadyReceived = true;
        Reports?.Record(ReportKind.UiReady, ReportArea.Window);
        if (_navigationCompletedTcs.Task.IsCompletedSuccessfully && _navigationCompletedTcs.Task.Result)
            RevealWebViewAndHideSplash();
        return new { ok = true };
    }

    private Task<AppStateSnapshot> SelectMainCountryAsync(JsonElement payload)
    {
        var countryCode = GetRequiredString(payload, "countryCode");
        var pinnedServer = GetOptionalString(payload, "pinnedServer");
        return _controller.SelectMainCountryAsync(countryCode, pinnedServer);
    }

    private Task<AppStateSnapshot> ToggleHotspotLteAsync(JsonElement payload)
    {
        var enabled = GetRequiredBool(payload, "enabled");
        var interfaceName = GetOptionalString(payload, "interfaceName");
        return _controller.ToggleHotspotLteAsync(enabled, interfaceName);
    }

    private bool CancelRestore()
    {
        _importSession.ClearPendingRestore();
        return true;
    }

    private bool BeginCamera()
    {
        _cameraPermitUntil = DateTimeOffset.UtcNow.AddSeconds(12);
        return true;
    }

    private bool DismissWelcome()
    {
        _controller.DismissWelcome();
        return true;
    }

    private CancellationTokenSource? _reviewCancellation;

    private async Task<ReviewedImport> ReviewImportAsync(JsonElement payload)
    {
        var change = ReadSubscriptionChange(payload);
        string token = GetRequiredString(payload, "importToken");
        string source = _importSession.ResolveImportToken(token);
        using var request = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        _reviewCancellation?.Cancel();
        _reviewCancellation = request;
        _review = null;
        try
        {
            var review = await _controller.ReviewImportAsync(change with { Source = source }, request.Token);
            request.Token.ThrowIfCancellationRequested();
            // A new QR or deep link may have replaced this source while the request was in flight.
            _importSession.ResolveImportToken(token);
            _review = (token, review);
            return review;
        }
        finally { if (_reviewCancellation == request) _reviewCancellation = null; }
    }

    private Task<AppStateSnapshot> AcceptImportAsync(JsonElement payload)
    {
        if (_review is not { } pending || pending.Review.Token != GetRequiredString(payload, "token"))
            throw new InvalidOperationException(AppLocalization.T("qr.tokenExpired"));
        _review = null;
        _importSession.ResolveImportToken(pending.SourceToken);
        bool? refresh = payload.TryGetProperty("autoUpdate", out _) ? GetRequiredBool(payload, "autoUpdate") : null;
        if (payload.TryGetProperty("setup", out var setup))
        {
            if (refresh.HasValue) throw new ArgumentException(AppLocalization.T("app.invalidSubscriptionPayload"));
            return _controller.AcceptFirstConnectionAsync(pending.Review,
                new FirstConnectionOptions(GetRequiredBool(setup, "recovery"), GetRequiredBool(setup, "autoUpdate"),
                    setup.TryGetProperty("allowMetered", out _) && GetRequiredBool(setup, "allowMetered")));
        }
        return _controller.AcceptImportAsync(pending.Review, autoUpdate: refresh);
    }

    private bool ForgetQr(string? token)
    {
        _cameraPermitUntil = default;
        if (!_importSession.ForgetQr(token)) return false;
        _reviewCancellation?.Cancel();
        _review = null;
        return true;
    }

    private async Task<AppStateSnapshot> ManageSubscriptionAsync(JsonElement payload)
    {
        var change = ReadSubscriptionChange(payload);
        if (change.ImportToken != null) change = change with { Source = _importSession.ResolveImportToken(change.ImportToken) };
        var result = await _controller.ManageSubscriptionAsync(change);
        if (change.ImportToken != null) _importSession.ForgetQr(change.ImportToken);
        return result;
    }

    private Task<AppStateSnapshot> SaveTunnelAsync(JsonElement payload)
    {
        var rule = payload.Deserialize<TunnelRule>(JsonOptions)
            ?? throw new InvalidOperationException("Invalid tunnel rule payload.");
        return _controller.SaveTunnelAsync(rule, confirmDirect: GetOptionalBool(payload, "confirmDirect") ?? false);
    }

    private Task<AppStateSnapshot> SetTunnelFavoriteAsync(JsonElement payload)
    {
        var tunnelId = GetRequiredString(payload, "id");
        var isFavorite = GetRequiredBool(payload, "isFavorite");
        return _controller.SetTunnelFavoriteAsync(tunnelId, isFavorite);
    }

    private object CancelPingRun(JsonElement payload)
    {
        _controller.CancelPingRun(GetRequiredString(payload, "runId"));
        return new { ok = true };
    }

    private async Task<object> PingServerAsync(JsonElement payload)
    {
        var name = GetRequiredString(payload, "name");
        var pingMs = await _controller.PingServerAsync(name);
        return new { name, pingMs };
    }

    private async Task<bool> ClearTrafficAsync()
    {
        await _controller.ClearTrafficAsync();
        return true;
    }

    private Task<DnsQuery[]?> GetDnsAsync(JsonElement payload)
    {
        return _controller.GetDnsAsync(Guid.Parse(GetRequiredString(payload, "watch")),
            payload.GetProperty("after").GetInt64());
    }

    private async Task<bool> StopDnsAsync(JsonElement payload)
    {
        await _controller.StopDnsAsync(Guid.Parse(GetRequiredString(payload, "watch")));
        return true;
    }

    private Task<RouteReport> AnalyzeRouteAsync(JsonElement payload)
    {
        return _controller.AnalyzeRouteAsync(
            payload.TryGetProperty("query", out var q) ? q.Deserialize<RouteQuery>(JsonOptions) : null,
            payload.TryGetProperty("tunnel", out var draft) ? draft.Deserialize<TunnelRule>(JsonOptions) : null,
            payload.TryGetProperty("ids", out var order) ? order.Deserialize<string[]>(JsonOptions) : null,
            payload.TryGetProperty("assignment", out var edit) ? edit.Deserialize<RouteAssignment>(JsonOptions) : null,
            GetOptionalBool(payload, "undo") ?? false);
    }

    private Task<AppStateSnapshot> ReassignRadarItemAsync(JsonElement payload)
    {
        var edit = payload.Deserialize<RouteAssignment>(JsonOptions) ?? throw new ArgumentException();
        return _controller.AssignRouteAsync(edit);
    }

    private Task<AppStateSnapshot> SetAutostartAsync(JsonElement payload)
    {
        var enabled = GetRequiredBool(payload, "enabled");
        var startMinimized = GetOptionalBool(payload, "startMinimized") ?? true;
        return _controller.SetAutostartAsync(enabled, startMinimized,
            moveExisting: GetOptionalBool(payload, "moveExisting") ?? false);
    }

    private Task<AppStateSnapshot> SetConnectionModeAsync(JsonElement payload)
    {
        var mode = GetRequiredString(payload, "mode");
        var startCore = GetOptionalBool(payload, "startCore") ?? false;
        var bypassForeignCheck = GetOptionalBool(payload, "bypassForeignCheck") ?? false;
        return _controller.SetConnectionModeAsync(mode, startCore, bypassForeignCheck);
    }

    private Task<AppStateSnapshot> SetDnsSettingsAsync(JsonElement payload)
    {
        var dnsPreset = GetOptionalString(payload, "dnsPreset");
        var regionalDnsPreset = GetOptionalString(payload, "regionalDnsPreset");
        List<string>? customServers = null;
        if (payload.ValueKind == JsonValueKind.Object &&
            payload.TryGetProperty("customDnsServers", out var serversProp) &&
            serversProp.ValueKind == JsonValueKind.Array)
        {
            customServers = [];
            foreach (var el in serversProp.EnumerateArray())
            {
                if (el.ValueKind == JsonValueKind.String && el.GetString() is { } item)
                {
                    customServers.Add(item);
                }
            }
        }
        return _controller.SetDnsSettingsAsync(dnsPreset, customServers, regionalDnsPreset);
    }

    private Task<AppStateSnapshot> SetAntiDpiSettingsAsync(JsonElement payload)
    {
        int? smuxMaxConn = payload.ValueKind == JsonValueKind.Object &&
                           payload.TryGetProperty("smuxMaxConnections", out var maxConnProp) &&
                           maxConnProp.ValueKind == JsonValueKind.Number &&
                           maxConnProp.TryGetInt32(out var parsedMaxConn)
            ? parsedMaxConn
            : null;
        return _controller.SetAntiDpiSettingsAsync(
            tlsFragmentEnabled: GetOptionalBool(payload, "tlsFragmentEnabled"),
            tlsFragmentPreset: GetOptionalString(payload, "tlsFragmentPreset"),
            tlsFragmentLength: GetOptionalString(payload, "tlsFragmentLength"),
            tlsFragmentInterval: GetOptionalString(payload, "tlsFragmentInterval"),
            echEnabled: GetOptionalBool(payload, "echEnabled"),
            echQueryServerName: GetOptionalString(payload, "echQueryServerName"),
            echConfig: GetOptionalString(payload, "echConfig"),
            smuxEnabled: GetOptionalBool(payload, "smuxEnabled"),
            smuxProtocol: GetOptionalString(payload, "smuxProtocol"),
            smuxMaxConnections: smuxMaxConn,
            smuxPadding: GetOptionalBool(payload, "smuxPadding"),
            smuxOnlyTcp: GetOptionalBool(payload, "smuxOnlyTcp"));
    }

    private Task<AppStateSnapshot> SetAutoUpdateSubscriptionAsync(JsonElement payload)
    {
        var enabled = GetRequiredBool(payload, "enabled");
        int? intervalHours = payload.ValueKind == JsonValueKind.Object &&
                             payload.TryGetProperty("intervalHours", out var intervalProp) &&
                             intervalProp.ValueKind == JsonValueKind.Number &&
                             intervalProp.TryGetInt32(out var parsedHours)
            ? parsedHours
            : null;
        return _controller.SetAutoUpdateSubscriptionAsync(enabled, intervalHours);
    }

    private Task<AppStateSnapshot> SetFaceitRoutingSettingsAsync(JsonElement payload)
    {
        var enabled = GetRequiredBool(payload, "enabled");
        var moscowServer = GetOptionalString(payload, "moscowServer");
        var farServer = GetOptionalString(payload, "farServer");
        return _controller.SetFaceitRoutingSettingsAsync(enabled, moscowServer, farServer);
    }

    private Task<AppStateSnapshot> ToggleMainVpnAsync(JsonElement payload)
    {
        bool enabled = GetRequiredBool(payload, "enabled");
        return _controller.ToggleMainVpnAsync(enabled, expectedGuard: enabled ? null : GetRequiredBool(payload, "expectedGuard"));
    }

    private async Task<AppStateSnapshot> InstallAppUpdateAsync(JsonElement payload)
    {
        string version = GetRequiredString(payload, "version");
        string sha256 = GetRequiredString(payload, "sha256");
        if (!ReleaseManifestVerifier.IsPackageIdentity(version, sha256))
            throw new ArgumentException(AppLocalization.T("update.packageChanged"));

        Interlocked.Increment(ref _inFlightCriticalOps);
        try
        {
            return await _installUpdateHandler(new(version, sha256));
        }
        finally
        {
            Interlocked.Decrement(ref _inFlightCriticalOps);
        }
    }

    private object OpenReleasePage(JsonElement payload)
    {
        var url = GetRequiredString(payload, "url");
        if (!AppUpdateService.TryNormalizeTrustedReleasePageUrl(url, out string safeUrl))
        {
            throw new InvalidOperationException(AppLocalization.T("update.untrustedUrl"));
        }

        if (!_controller.IsPreviewMode && !_controller.IsSelfTestMode)
        {
            Process.Start(new ProcessStartInfo(safeUrl) { UseShellExecute = true });
        }

        return new { ok = true };
    }

    private object ApplyWindowAction(JsonElement payload)
    {
        var winAction = GetRequiredString(payload, "action");
        HandleWindowAction(winAction);
        return new { ok = true };
    }

    private static SubscriptionChange ReadSubscriptionChange(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException(AppLocalization.T("app.invalidSubscriptionPayload"));
        var change = payload.Deserialize<SubscriptionChange>(JsonOptions);
        if (change == null || change.Action is not ("add" or "replace" or "remove" or "edit" or "link" or "refresh" or "retryLocal" or "recoverLocal" or "dismissRecovery") ||
            change.RenewHwid && change.HwidConsent != true ||
            change.HwidConsent.HasValue && !(change.Action is "add" or "replace" ||
                change.Action == "refresh" && !string.IsNullOrEmpty(change.Id)))
            throw new InvalidDataException(AppLocalization.T("app.invalidSubscriptionPayload"));
        return change;
    }

    private static string[] ReadPriority(JsonElement payload) =>
        payload.GetProperty("ids").Deserialize<string[]>(JsonOptions) ?? [];

    private static List<string> ReadNames(JsonElement payload, string key)
    {
        List<string> names = [];
        if (payload.ValueKind != JsonValueKind.Object || !payload.TryGetProperty(key, out var array) ||
            array.ValueKind != JsonValueKind.Array) return names;

        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } name)
                names.Add(name);
        }
        return names;
    }

    private static string GetRequiredString(JsonElement payload, string propertyName)
    {
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty(propertyName, out var prop) ||
            prop.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException($"Missing required string property '{propertyName}'.");
        }

        return prop.GetString() ?? string.Empty;
    }

    private static string? GetOptionalString(JsonElement payload, string propertyName)
    {
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty(propertyName, out var prop) ||
            prop.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return null;
        }

        return prop.ValueKind == JsonValueKind.String ? prop.GetString() : prop.ToString();
    }

    private static bool GetRequiredBool(JsonElement payload, string propertyName)
    {
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty(propertyName, out var prop) ||
            prop.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new ArgumentException($"Missing required boolean property '{propertyName}'.");
        }

        return prop.GetBoolean();
    }

    private static bool? GetOptionalBool(JsonElement payload, string propertyName)
    {
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty(propertyName, out var prop))
        {
            return null;
        }

        return prop.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null
        };
    }
}
