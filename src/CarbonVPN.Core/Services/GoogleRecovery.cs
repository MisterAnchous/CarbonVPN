using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

// One instance per service per recovery session. Never race exit probes on
// the same listener. A hint accelerates a check but cannot select an exit.
internal sealed class GoogleRecovery(GoogleService service)
{
    internal GoogleService Service => service;
    private HashSet<string> _waiting = [];
    private readonly Dictionary<string, long> _stalled = [];
    private Dictionary<string, (long Sent, long Received, bool Waiting)> _voice = [];
    private readonly Dictionary<string, long> _neededUntil = new(StringComparer.Ordinal);
    internal string DecisionHost { get; private set; } = service.Host;
    // Node order can change as the regular latency monitor refreshes. Keep
    // identities, not an index into a newly sorted list on each wakeup.
    private readonly HashSet<string> _tried = new(StringComparer.Ordinal);
    // A signed-in chat can reject a route which passed every anonymous test.
    // Keep that feedback only for the lifetime of this recovery session.
    private readonly HashSet<string> _declined = new(StringComparer.Ordinal);
    private string? _searchHost;
    private long _recheckCurrent;
    private bool _retry;
    private bool _unconfirmed;
    private string _retryReason = "retry";
    private int _slowOffset;
    internal bool Searching => _searchHost != null && !Unavailable;
    internal int Checked => _tried.Count;
    internal int Total { get; private set; }
    internal string? Failure { get; private set; }
    internal bool Needs(string host) => host == service.Host || host == service.Required || host == service.Companion ||
        host == _failedHost || Environment.TickCount64 < _neededUntil.GetValueOrDefault(host);

    // A verified standby is only a preference for a future failover. It does
    // not grant access and never changes the active selector on its own.
    private readonly HashSet<string> _sampled = new(StringComparer.Ordinal);
    private string? _standby;
    private long _refresh;
    private int _standbyTotal;
    private string _standbyState = "checking";
    private string[] _testedHosts = [];
    private DateTimeOffset? _sampleTime;

    internal GoogleRouteStatus Snapshot(string active)
    {
        if (Searching || Unavailable)
            return new(Unavailable ? "failed" : "recovering", active, null, Checked, Total);
        if (_retry) return new(_retryReason, active);
        return new(_unconfirmed ? "access" : _standbyState, active, _standbyState == "ready" ? _standby : null,
            _sampled.Count, _standbyTotal, _sampleTime);
    }

    private void InvalidateStandby()
    {
        _sampled.Clear();
        _standby = null;
        _testedHosts = [];
        _standbyState = "checking";
        _standbyTotal = 0;
        _refresh = 0;
        _sampleTime = null;
    }

    // At most two independent probes. Give the preferred exit a small tie
    // window, then release the losing listener before using the winner.
    private static async Task<(string? Winner, bool Pause)> SampleAsync(string[] batch, HashSet<string> checkedNodes,
        Func<string, CancellationToken, Task<GeminiProbeResult?>> verify, CancellationToken ct)
    {
        using var round = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var tasks = batch.Select(node => verify(node, round.Token)).ToArray();
        if (tasks.Length == 2)
        {
            var first = await Task.WhenAny(tasks).ConfigureAwait(false);
            if (first.IsCompletedSuccessfully && (await first.ConfigureAwait(false))?.Verdict == GeminiProbeVerdict.Clean)
            {
                var other = first == tasks[0] ? tasks[1] : tasks[0];
                if (!other.IsCompleted)
                    await Task.WhenAny(other, Task.Delay(MihomoConfigGenerator.SelectionToleranceMs, ct)).ConfigureAwait(false);
                round.Cancel();
            }
        }
        try { await Task.WhenAll(tasks).ConfigureAwait(false); }
        catch (OperationCanceledException) when (round.IsCancellationRequested && !ct.IsCancellationRequested) { }
        ct.ThrowIfCancellationRequested();
        string? winner = null;
        int bestMs = int.MaxValue;
        bool pause = false;
        for (int i = 0; i < tasks.Length; i++)
        {
            if (tasks[i].IsCanceled && round.IsCancellationRequested) continue;
            if (await tasks[i].ConfigureAwait(false) is not { } result) { pause = true; continue; }
            checkedNodes.Add(batch[i]);
            if (result.StatusCode is 429 or >= 500) pause = true;
            int ms = result.ElapsedMs ?? int.MaxValue;
            if (result.Verdict == GeminiProbeVerdict.Clean &&
                (winner == null || ms < bestMs - MihomoConfigGenerator.SelectionToleranceMs))
            {
                winner = batch[i];
                bestMs = ms;
            }
        }
        return (winner, pause);
    }

    private async Task PrepareStandbyAsync(string main, string? backup, string[] hosts, string[] candidates,
        Func<string, CancellationToken, Task<GeminiProbeResult?>> verify, CancellationToken ct)
    {
        long now = Environment.TickCount64;
        if (_standbyState == "ready" && now < _refresh && hosts.All(_testedHosts.Contains) &&
            candidates.Contains(_standby) && _standby != main && _standby != backup) return;
        if (_standbyState != "seeking") _sampled.Clear();
        var pool = candidates.Where(n => n != main && n != backup).Distinct(StringComparer.Ordinal).ToArray();
        _sampled.IntersectWith(pool);
        _standbyTotal = pool.Length;
        var batch = pool.Where(n => !_sampled.Contains(n)).OrderByDescending(n => n == _standby).Take(2).ToArray();
        var (winner, pause) = await SampleAsync(batch, _sampled, verify, ct).ConfigureAwait(false);
        _standby = winner;
        _sampleTime = DateTimeOffset.UtcNow;
        now = Environment.TickCount64;
        if (_standby != null)
        {
            _testedHosts = hosts;
            _standbyState = "ready";
            _refresh = now + 300_000;
            return;
        }
        if (_sampled.Count == pool.Length)
        {
            _standbyState = pool.Length == 0 ? "empty" : "exhausted";
            _refresh = _next = now + 60_000;
            return;
        }
        _standbyState = "seeking";
        _refresh = _next = _cooldown = now + (pause ? 60_000 : _sampled.Count < 8 ? 4000 : 15_000);
    }

    private void ResetSearch()
    {
        _searchHost = null;
        _tried.Clear();
        Total = 0;
        Failure = null;
        Unavailable = false;
        _unconfirmed = false;
        _retry = false;
        _retryReason = "retry";
    }

    private long _next, _cooldown, _holdUntil, _mainPassed;
    private string? _main;
    private string? _failedHost;
    private bool _initial = true;
    private bool _pendingHint;
    internal bool Unavailable { get; private set; }
    internal void Defer()
    {
        _retry = true;
        _cooldown = Environment.TickCount64 + 60_000;
        _next = _cooldown;
    }

    internal void Rejected(string host)
    {
        InvalidateStandby();
        _searchHost = host;
        _recheckCurrent = 0;
        if (Checked < Total) _next = _cooldown = Environment.TickCount64 + 4000;
        else Defer();
    }

    internal string? Due(IEnumerable<MihomoConnectionItem> sockets, string? backup, long now, bool hinted = false)
    {
        bool active = false;
        string? stalled = null;
        HashSet<string> waiting = [];
        Dictionary<string, (long Sent, long Received, bool Waiting)> voice = [];
        _stalled.Clear();
        foreach (var socket in sockets)
        {
            if (!socket.Chains.Contains(service.Gate) || socket.Chains.Any(MihomoConfigGenerator.IsProbeSelectGroup) ||
                socket.Metadata.DestinationPort != "443") continue;
            bool tcp = socket.Metadata.Network.Equals("tcp", StringComparison.OrdinalIgnoreCase);
            if (!tcp && !(service == GoogleService.Web && socket.Metadata.Network.Equals("udp", StringComparison.OrdinalIgnoreCase)))
                continue;
            var host = RouteQuery.From(socket.Metadata).Host.TrimEnd('.').ToLowerInvariant();
            if (!service.Targets.Contains(host)) continue;
            active = true;
            _neededUntil[host] = now + 120_000;
            // A new IDE feature can open a different Google API after startup.
            // Include it at the next permitted check even if this socket is gone.
            if (_standbyState == "ready" && !_testedHosts.Contains(host) && !Searching && !_retry)
                _refresh = _next = Math.Min(_next, _cooldown);
            // HTTP/3 sessions also need the periodic region check. Only TCP
            // handshakes can be confirmed as stalled by our paired TLS probes.
            if (!tcp || socket.Upload <= 0 || socket.Id.Length == 0) continue;
            if (service == GoogleService.Code && host == service.Companion && voice.Count < 128)
            {
                // A pooled HTTP/2 session can stall after its first reply. A
                // quiet stream alone is not evidence. Require a new upload
                // followed by another sample with no downstream progress.
                bool pending = false;
                if (_voice.TryGetValue(socket.Id, out var before) && socket.Download == before.Received)
                {
                    if (before.Waiting)
                    {
                        _stalled[socket.Id] = socket.Download;
                        stalled ??= host;
                    }
                    pending = socket.Upload > before.Sent || before.Waiting;
                }
                voice[socket.Id] = (socket.Upload, socket.Download, pending);
            }
            if (socket.Download != 0) continue;
            if (_waiting.Contains(socket.Id)) { _stalled[socket.Id] = 0; stalled ??= host; }
            if (waiting.Count < 128) waiting.Add(socket.Id);
        }
        _waiting = waiting;
        _voice = voice;
        // A hint can beat the next scheduled snapshot. Give a newly seen
        // socket one more sample so it gets the paired TLS check if still
        // unanswered. A failed dial or an already closed socket needs no wait.
        bool firstSample = hinted && !_pendingHint && stalled == null && waiting.Count > 0;
        _pendingHint |= hinted;
        if (!_initial)
        {
            if (now < _cooldown || firstSample) return null;
            if (!_pendingHint && stalled == null && (now < _next ||
                !active && backup == null && _searchHost == null && !_retry && now < _refresh)) return null;
        }
        _pendingHint = false;
        _initial = false;
        _cooldown = now + (stalled == null ? 4000 : 10_000);
        _next = now + 60_000;
        return _searchHost ?? stalled ?? _failedHost ?? service.Host;
    }

    internal bool Stalled(MihomoConnectionItem socket, string exit) =>
        socket.Chains.Contains(service.Gate) && socket.Chains.FirstOrDefault() == exit &&
        _stalled.TryGetValue(socket.Id, out long received) && socket.Upload > 0 && socket.Download == received;

    internal void Switched(string? backup, string host, long now, string? declined = null)
    {
        if (declined != null) _declined.Add(declined);
        ResetSearch();
        InvalidateStandby();
        _mainPassed = 0;
        _failedHost = backup == null ? null : host;
        _holdUntil = now + 120_000;
        _next = _cooldown = now + 4000;
        _waiting.Clear();
        _voice.Clear();
        _stalled.Clear();
    }

    // Two matching failures justify a switch. A single transient failure
    // does not, and neither order of an inconclusive pair proves access.
    private static GeminiProbeResult? CombineChecks(GeminiProbeResult? first, GeminiProbeResult? second)
    {
        if (first == null || second == null) return null;
        if (first.Verdict == second.Verdict || first.Verdict == GeminiProbeVerdict.Inconclusive) return first;
        if (second.Verdict == GeminiProbeVerdict.Inconclusive) return second;
        if (first.Verdict == GeminiProbeVerdict.Clean) return first;
        return second.Verdict == GeminiProbeVerdict.Clean ? second : null;
    }

    internal async Task<string?> ChooseAsync(string main, string? backup, string host, string[] allowedHosts,
        string[] candidates, Func<string, string, CancellationToken, Task<GeminiProbeResult?>> probe,
        CancellationToken ct, string? requestedStandby = null, bool regionRejected = false)
    {
        ct.ThrowIfCancellationRequested();
        if (!allowedHosts.Contains(host)) return backup;
        DecisionHost = host;
        if (_main != main) InvalidateStandby();
        if (_main != main || Unavailable || _searchHost != null && _searchHost != host)
        {
            ResetSearch();
            _main = main;
            _mainPassed = 0;
            _slowOffset = 0;
        }
        string current = backup ?? main;
        if (regionRejected && service == GoogleService.Web) _declined.Add(current);
        if (_declined.Count > 0) candidates = [.. candidates.Where(n => !_declined.Contains(n))];
        bool canReturn = !_declined.Contains(main);
        Task<GeminiProbeResult?> Check(string node, string target) => probe(node, target, ct);
        bool ServiceBusy(GeminiProbeResult? response)
        {
            if (response?.StatusCode is not (429 or >= 500)) return false;
            _mainPassed = 0;
            ResetSearch();
            if (response.StatusCode == 429) _retryReason = "limited";
            Defer();
            return true;
        }

        async Task<GeminiProbeResult?> Verify(string node, CancellationToken token)
        {
            var result = await probe(node, host, token).ConfigureAwait(false);
            if (result?.Verdict != GeminiProbeVerdict.Clean) return result;
            foreach (var other in allowedHosts)
            {
                if (other == host) continue;
                var extra = await probe(node, other, token).ConfigureAwait(false);
                if (extra?.Verdict != GeminiProbeVerdict.Clean) return extra;
                if (extra.ElapsedMs > result.ElapsedMs) result = extra;
            }
            return result;
        }

        if (requestedStandby != null)
        {
            ResetSearch();
            InvalidateStandby();
            var replacement = requestedStandby != current && candidates.Contains(requestedStandby)
                ? await Verify(requestedStandby, ct).ConfigureAwait(false) : null;
            ct.ThrowIfCancellationRequested();
            if (replacement?.Verdict == GeminiProbeVerdict.Clean) return requestedStandby;
            if (ServiceBusy(replacement)) return backup;
            if (!_declined.Contains(current))
            {
                _retryReason = "unchanged";
                Defer();
                return backup;
            }
            candidates = [.. candidates.Where(n => n != requestedStandby)];
        }

        // A signed-in 1060 is stronger evidence than any anonymous GET.
        // Keep searching in bounded batches even if no standby existed
        // when the user requested the change. Never replay a chat request.
        if (_declined.Contains(current))
        {
            _searchHost = host;
            Failure = "region";
            return await FindReplacement().ConfigureAwait(false);
        }

        // A late winner should not displace a route that already recovered.
        // Recheck the whole path before deciding, including voice and assets.
        string? verifiedExit = backup;
        if (_searchHost == host && Environment.TickCount64 < _recheckCurrent)
        {
            verifiedExit = await FindReplacement().ConfigureAwait(false);
            if (verifiedExit == backup) return backup;
        }

        async Task<string?> ConfirmedFailure(string target, GeminiProbeResult failure)
        {
            host = DecisionHost = target;
            _searchHost = target;
            _mainPassed = 0;
            Failure = failure.Verdict == GeminiProbeVerdict.GeoBlocked ? "region" : failure.Detail ?? "connect";
            _recheckCurrent = Environment.TickCount64 + 30_000;
            return verifiedExit != backup ? verifiedExit : await FindReplacement().ConfigureAwait(false);
        }

        // On an observed stall, confirm it over two independent connections
        // immediately, before the application's own handshake timer expires.
        bool stalled = _stalled.Count > 0 && _searchHost == null;
        GeminiProbeResult? paired = null;
        if (stalled)
        {
            var pair = await Task.WhenAll(Check(current, host), Check(current, host)).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (pair.Any(ServiceBusy)) return backup;
            paired = CombineChecks(pair[0], pair[1]);
            if (paired?.Verdict is GeminiProbeVerdict.GeoBlocked or GeminiProbeVerdict.NetworkError)
                return await ConfirmedFailure(host, paired).ConfigureAwait(false);
        }

        // Confirm failures independently. A recovered endpoint must not clear
        // a different failed or inconclusive result from the same observation.
        var samples = await Task.WhenAll(allowedHosts.Select(h =>
            stalled && h == host ? Task.FromResult(paired) : Check(current, h))).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        if (samples.Any(ServiceBusy)) return backup;
        for (int i = 0; i < samples.Length; i++)
        {
            var failure = samples[i];
            if (failure?.Verdict is not (GeminiProbeVerdict.GeoBlocked or GeminiProbeVerdict.NetworkError)) continue;
            var second = await Check(current, allowedHosts[i]).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (ServiceBusy(second)) return backup;
            var confirmed = CombineChecks(failure, second);
            if (confirmed?.Verdict is GeminiProbeVerdict.GeoBlocked or GeminiProbeVerdict.NetworkError)
                return await ConfirmedFailure(allowedHosts[i], confirmed).ConfigureAwait(false);
            samples[i] = confirmed;
        }

        int index = Array.FindIndex(samples, s => s?.Verdict != GeminiProbeVerdict.Clean);
        if (index < 0) index = Enumerable.Range(0, samples.Length).MaxBy(i => samples[i]?.ElapsedMs ?? 0);
        host = DecisionHost = allowedHosts[index];
        var first = samples[index];
        if (first?.Verdict != GeminiProbeVerdict.Clean)
        {
            _mainPassed = 0;
            ResetSearch();
            // An anonymous redirect or sign-in challenge says nothing about
            // other exits. Only an independently confirmed exit can be ready.
            if (first?.StatusCode is 301 or 302 or 303 or 307 or 308 or 401 or 403 ||
                service == GoogleService.Web && host == service.Host && first is { StatusCode: 200 })
            {
                _unconfirmed = true;
                await PrepareStandbyAsync(main, backup, allowedHosts, candidates, Verify, ct).ConfigureAwait(false);
                if (_standbyState != "seeking") return backup;
                _retryReason = "access";
            }
            Defer();
            return backup;
        }

        ResetSearch();
        if (first.ElapsedMs is null or < 1500)
        {
            if (backup == main) return null;
            await PrepareStandbyAsync(main, backup, allowedHosts, candidates, Verify, ct).ConfigureAwait(false);
            if (backup == null) return null;
            _next = Math.Min(_next, Environment.TickCount64 + 30_000);
            if (!canReturn || Environment.TickCount64 < _holdUntil) return backup;
            var restored = await Verify(main, ct).ConfigureAwait(false);
            if (restored is not { Verdict: GeminiProbeVerdict.Clean, ElapsedMs: < 1500 })
            {
                _mainPassed = 0;
                return backup;
            }
            if (_mainPassed == 0) _mainPassed = Environment.TickCount64;
            return Environment.TickCount64 - _mainPassed >= 30_000 ? null : backup;
        }

        _mainPassed = 0;
        // Slowness alone does not justify a catalog scan or a failure warning.
        // Require three consistent paired measurements against one alternative.
        var alternatives = candidates.Where(n => n != current && n != main).Distinct(StringComparer.Ordinal)
            .OrderByDescending(n => n == _standby).ToList();
        if (canReturn && backup != null && Environment.TickCount64 >= _holdUntil) alternatives.Add(main);
        if (alternatives.Count == 0)
        {
            await PrepareStandbyAsync(main, backup, allowedHosts, candidates, Verify, ct).ConfigureAwait(false);
            return backup;
        }
        string alternative = alternatives[_slowOffset++ % alternatives.Count];
        for (int pair = 0; pair < 3; ++pair)
        {
            var timings = await Task.WhenAll(pair == 0 ? Task.FromResult<GeminiProbeResult?>(first) : Check(current, host),
                pair == 2 ? Verify(alternative, ct) : Check(alternative, host)).ConfigureAwait(false);
            var a = timings[0];
            if (ServiceBusy(a) || ServiceBusy(timings[1])) return backup;
            if (a is not { Verdict: GeminiProbeVerdict.Clean, ElapsedMs: >= 1500 }) break;
            var b = timings[1];
            if (b is not { Verdict: GeminiProbeVerdict.Clean, ElapsedMs: int ms } ||
                ms * 2 > a.ElapsedMs || a.ElapsedMs - ms < 500) break;
            if (pair == 2) return alternative == main ? null : alternative;
        }
        await PrepareStandbyAsync(main, backup, allowedHosts, candidates, Verify, ct).ConfigureAwait(false);
        return backup;

        async Task<string?> FindReplacement()
        {
            // Reserve a slot for the main path when a previously selected
            // replacement stops working. Never count an unstarted probe.
            var choices = candidates.Where(n => n != main && n != current).Distinct(StringComparer.Ordinal)
                .OrderByDescending(n => n == _standby).AsEnumerable();
            if (canReturn && backup != null && current != main) choices = choices.Prepend(main);
            var pool = choices.ToHashSet(StringComparer.Ordinal);
            _tried.IntersectWith(pool);
            Total = pool.Count;
            var batch = choices.Where(n => !_tried.Contains(n)).Take(2).ToArray();
            if (batch.Contains(_standby)) InvalidateStandby();
            var (winner, pause) = await SampleAsync(batch, _tried, Verify, ct).ConfigureAwait(false);
            if (winner != null) return winner == main ? null : winner;

            Unavailable = Checked == Total;
            if (Unavailable || pause)
            {
                Defer();
                _recheckCurrent = 0;
            }
            else
            {
                // Short initial batches, then reduce load during broad outages.
                _next = _cooldown = Environment.TickCount64 + (Checked < 8 ? 2000 : 10_000);
            }
            return backup;
        }
    }
}
