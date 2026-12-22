using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Microsoft.Win32;

namespace CarbonVPN.App;

internal sealed record ReportChoice(bool Decided, string? ClientId);

internal sealed class DiagnosticReports(VpnController controller, string directory, bool preview)
{
    private readonly ReportStore _store = new(directory);
    private readonly SemaphoreSlim _changes = new(1, 1);
    private volatile ReportSession? _session;
    private volatile ReportChoice _choice = new(false, null);
    private RouteSample? _previous;
    private long _start;
    private bool _closed;
    internal int WebView;
    internal string Screen = "none";
    internal ReportChoice Choice => _choice;

    internal void Initialize()
    {
        if (preview) return;
        string? value = _store.ReadChoice();
        if (value is null) return;
        if (value == "off")
        {
            _choice = new(true, null);
            try { _store.Clear(); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            return;
        }
        Begin(value, false);
    }

    private void Begin(string client, bool fresh)
    {
        _choice = new(true, client);
        if (preview) return;
        _previous = null;
        _start = Stopwatch.GetTimestamp();
        controller.SetReportTransportEnabled(true);
        _session = new ReportSession(_store, client, controller.GetSnapshot, controller.GetReportProxyPort,
            controller.VerifyReportRouteAsync);
        controller.TrayStateChanged += State;
        controller.ConnectionProgress += Progress;
        try
        {
            NetworkChange.NetworkAddressChanged += Network;
            SystemEvents.PowerModeChanged += Power;
            if (File.Exists(_store.Marker)) Record(ReportKind.Interrupted);
            File.WriteAllBytes(_store.Marker, []);
        }
        catch (Exception) { /* Optional OS events and abnormal shutdown detection. */ }
        Record(fresh ? ReportKind.Enabled : ReportKind.Launch);
    }

    internal Task<ReportChoice> SetAsync(bool enabled) => Task.Run(async () =>
    {
        await _changes.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_closed) throw new ObjectDisposedException(nameof(DiagnosticReports));
            if (enabled)
            {
                if (_choice.ClientId != null) return _choice;
                string client = RandomNumberGenerator.GetString(ReportStore.Alphabet, 12);
                if (!preview)
                {
                    _store.SaveChoice("off");
                    _store.Clear();
                    _store.SaveChoice(client);
                }
                Begin(client, true);
            }
            else
            {
                var stopping = EndAsync();
                _choice = new(true, null);
                try { if (!preview) _store.SaveChoice("off"); }
                finally
                {
                    await stopping.ConfigureAwait(false);
                    if (!preview) _store.Clear();
                }
            }
            return _choice;
        }
        finally { _changes.Release(); }
    });

    internal async Task CloseAsync()
    {
        await _changes.WaitAsync().ConfigureAwait(false);
        try
        {
            _closed = true;
            if (_session is null) return;
            Record(ReportKind.Exit);
            await EndAsync().ConfigureAwait(false);
            File.Delete(_store.Marker);
        }
        finally { _changes.Release(); }
    }

    private async Task EndAsync()
    {
        var session = Interlocked.Exchange(ref _session, null);
        if (session is null) return;
        controller.SetReportTransportEnabled(false);
        controller.TrayStateChanged -= State;
        controller.ConnectionProgress -= Progress;
        try
        {
            NetworkChange.NetworkAddressChanged -= Network;
            SystemEvents.PowerModeChanged -= Power;
        }
        finally { await session.StopAsync().ConfigureAwait(false); }
    }

    private void Network(object? sender, EventArgs args) => Record(ReportKind.Network);
    private void Power(object sender, PowerModeChangedEventArgs args)
    {
        if (args.Mode == PowerModes.Resume) Record(ReportKind.Resume);
        if (args.Mode == PowerModes.Suspend) Record(ReportKind.Suspend);
    }

    private void State(TrayState state)
    {
        var route = RouteSample.From(state);
        var previous = Interlocked.Exchange(ref _previous, route);
        if (previous == route) return;
        Record(ReportKind.State, route: route);
        if (route is { Running: true, Confirmed: true, Enabled: true, Direct: false, Blocked: false })
            _session?.Wake();
    }

    private void Progress(ConnectionStage stage, int code, Exception? error)
    {
        if (Enum.TryParse<ReportKind>(stage.ToString(), out var kind))
            Record(kind, ReportArea.Connect, error, code);
    }

    internal void Record(ReportKind kind, ReportArea area = ReportArea.None, Exception? error = null,
        int value = 0, RouteSample? route = null)
    {
        var session = _session;
        if (session is null) return;
        try
        {
            session.Record(new(kind, area, ReportEvent.Classify(error), value,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 60,
                (long)Stopwatch.GetElapsedTime(_start).TotalMilliseconds,
                route ?? RouteSample.From(controller.GetTrayState()), WebView, Screen));
        }
        catch (Exception) { /* Diagnostics cannot interrupt connection or window lifecycle. */ }
    }
}
