using System.Text.Json.Serialization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record GameChange(string Action, string? Region = null, string[]? Servers = null, string? Token = null,
    string? Server = null, AppSpeedLimit? Priority = null, GameMatch? Match = null, bool Loaded = false);

public sealed record GameStatus(bool Cs2, bool Discord, bool Playing, bool Voice, bool Stalled,
    string? Route, string? Issue, string[] Eligible, string? Primary, bool Priority, bool PriorityFault,
    long GameBytes, long VoiceBytes, Dictionary<string, string>? Areas = null);

public sealed record GameScore(string Server, int Replies, int TypicalMs, int WorstMs, int JitterMs, int Spikes,
    bool Suggested = false)
{
    internal static GameScore Calculate(string server, int[] samples)
    {
        if (samples is not { Length: 8 } || samples.Any(s => s is < 0 or > 15000)) throw new InvalidDataException();
        int[] received = [.. samples.Where(ms => ms > 0)];
        if (received.Length == 0) return new(server, 0, 0, 0, 0, 0);
        int[] sorted = [.. received.Order()];
        int median = (sorted[(sorted.Length - 1) / 2] + sorted[sorted.Length / 2] + 1) / 2;
        int jitter = received.Length == 1 ? 0 : (int)Math.Round(received.Zip(received.Skip(1),
            (a, b) => Math.Abs(b - a)).Average(), MidpointRounding.AwayFromZero);
        return new(server, received.Length, median, sorted[^1], jitter, sorted.Count(ms => ms > median + 20));
    }

    internal static GameScore[] Rank(GameScore[] rows, string? current)
    {
        // Loss first. An 8-sample series is a shortlist, never a match result.
        var order = rows.OrderByDescending(r => r.Replies)
            .ThenBy(r => r.WorstMs + r.TypicalMs + 2 * r.JitterMs)
            .ThenByDescending(r => r.Server == current).ToArray();
        if (order.Length == 0 || order[0].Replies < 7) return order;
        var best = order[0];
        var baseline = order.FirstOrDefault(r => r.Server == current);
        if (baseline == null || baseline.Server == best.Server) return order;
        bool faster = best.TypicalMs + 5 < baseline.TypicalMs || best.WorstMs + 10 < baseline.WorstMs ||
            best.JitterMs + 5 < baseline.JitterMs || best.Replies > baseline.Replies;
        if (baseline.Replies < 5 || faster && best.TypicalMs <= baseline.TypicalMs + 3 &&
            best.WorstMs <= baseline.WorstMs + 5 && best.JitterMs <= baseline.JitterMs + 3)
            order[0] = best with { Suggested = true };
        return order;
    }
}

public sealed record GameResult(string State, GameStatus? Status = null, string? Token = null,
    GameScore[]? Scores = null, GameJournal? History = null);

internal static class GameRoutes
{
    internal static bool Region(string? region) => region is "eu-central-1" or "eu-west-1" or "eu-west-2" or
        "eu-west-3" or "us-east-1" or "us-west-2" or "ap-northeast-1" or "ap-southeast-1" or
        "ap-southeast-2" or "sa-east-1";

    // The region filters the VPN exit. The probe location only scores that shortlist.
    internal static string Area(string code) => code.ToUpperInvariant() switch
    {
        "AL" or "AD" or "AT" or "BY" or "BE" or "BA" or "BG" or "HR" or "CY" or "CZ" or "DK"
        or "EE" or "FI" or "FR" or "DE" or "GR" or "HU" or "IS" or "IE" or "IT" or "LV" or "LI"
        or "LT" or "LU" or "MT" or "MD" or "MC" or "ME" or "NL" or "MK" or "NO" or "PL" or "PT"
        or "RO" or "RU" or "RS" or "SK" or "SI" or "ES" or "SE" or "CH" or "UA" or "GB" or "UK"
        or "AX" or "FO" or "GI" or "IM" or "JE" or "GG" or "SM" or "VA" or "XK" => "eu",
        "US" or "CA" or "MX" or "CR" or "PA" or "DO" or "GT" or "PR" => "na",
        "BR" or "CL" or "AR" or "CO" or "PE" or "UY" or "BO" or "EC" or "PY" or "VE" => "sa",
        "AU" or "NZ" or "FJ" => "oc",
        "HK" or "JP" or "KR" or "SG" or "TW" or "ID" or "MY" or "TH" or "IN" or "TR" or "GE"
        or "KZ" or "IL" or "AE" or "VN" or "PH" or "CN" or "AZ" or "AM" or "UZ" or "KG" or "BD"
        or "PK" or "NP" or "SA" or "BH" or "QA" or "LK" or "MO" => "as",
        _ => "other"
    };

    internal static string Probe(string area) => area switch
    {
        "eu" => "eu-central-1", "na" => "us-east-1", "sa" => "sa-east-1",
        "oc" => "ap-southeast-2", "as" => "ap-southeast-1", _ => "eu-central-1"
    };

    internal static ServerNode[] Shortlist(IEnumerable<ServerNode> eligible, string area, string? current) =>
        [.. eligible.Where(n => Area(n.CountryCode) == area)
            .OrderByDescending(n => n.Name == current).ThenBy(n => n.PingMs is > 0 ? n.PingMs : int.MaxValue)
            .ThenByDescending(n => n.IsGaming).Take(4)];

    internal static bool IsCs2(string? process) => string.Equals(process, "cs2.exe", StringComparison.OrdinalIgnoreCase);
    internal static bool IsVoice(string? process) =>
        ZapretBundle.VoiceApps.Contains(process, StringComparer.OrdinalIgnoreCase);

    internal static bool HasOwnRule(AppConfig config) => config.Tunnels.Any(t => t.Enabled &&
        (t.Processes.Any(IsCs2) || t.ProcessPaths.Any(p => IsCs2(Path.GetFileName(p)))));

    internal static readonly string[] BackgroundApps =
        ["steam.exe", "EpicGamesLauncher.exe", "Battle.net.exe", "EADesktop.exe", "UbisoftConnect.exe",
         "qbittorrent.exe", "OneDrive.exe", "Dropbox.exe", "chrome.exe", "msedge.exe", "firefox.exe"];

    internal static bool ValidPriority(AppSpeedLimit? limit) => limit == null ||
        limit.IsValid && (limit.Download != 0 || limit.Upload != 0) &&
        BackgroundApps.Contains(limit.Process, StringComparer.OrdinalIgnoreCase);

    internal static bool ValidSettings(AppConfig config) =>
        (config.GameServer == null || UserChains.IsLeaf(config.GameServer)) &&
        (config.GameRegion == null || config.GameServer != null && config.GameRegion is "eu" or "na" or "sa" or "as" or "oc" or "other") &&
        ValidPriority(config.GamePriority);

    internal static ServerNode[] Eligible(AppConfig config, IReadOnlyList<ServerNode> nodes)
    {
        if (HasOwnRule(config) || UserChains.MainRequiresHop(config, nodes) || !RecoveryPolicy.Valid(config.MainRecovery)) return [];
        var policy = config.MainRecovery;
        var profile = PresetCatalog.ProviderHeuristics.EffectiveDefault;
        var scope = RecoveryRoute.Scope(policy, nodes, config.MainSelectionMode == "PinnedServer" ? config.MainPinnedServer : null);
        var allowed = nodes.Where(n => scope.Contains(n.ProviderId) && (config.HotspotLteMode || !n.IsLte || n.Name == config.MainPinnedServer) &&
            UserChains.Eligible(n) && (!policy.Enabled || policy.Allows(n.CountryCode)) &&
            !profile.MatchesGamingProtocolViolation(n) && UserChains.CarriesUdp(n, ProtocolCapabilities.Inspect(n)));
        return [.. allowed.GroupBy(n => n.CountryCode).SelectMany(g =>
            g.Where(n => n.IsLte == (config.HotspotLteMode ? g.Any(s => s.IsLte) : g.All(s => s.IsLte))))];
    }

    internal static string Target(AppConfig config, IReadOnlyList<ServerNode> nodes)
    {
        if (config.GameServer == null || !ValidSettings(config) || !config.MainVpnEnabled ||
            !Eligible(config, nodes).Any(n => n.Name == config.GameServer)) return "REJECT";
        return config.GameServer;
    }

    internal static AppSpeedLimit[] WithPriority(AppSpeedLimit[] current, AppSpeedLimit? limit)
    {
        if (limit == null) return current;
        if (!ValidPriority(limit)) throw new InvalidOperationException();
        var index = Array.FindIndex(current, s => s.Process.Equals(limit.Process, StringComparison.OrdinalIgnoreCase));
        if (index < 0) return current.Length < AppSpeedLimit.MaxRules ? [.. current, limit] : throw new InvalidOperationException();
        static int Strict(int a, int b) => a == 0 ? b : b == 0 ? a : Math.Min(a, b);
        var previous = current[index];
        AppSpeedLimit[] merged = [.. current];
        merged[index] = new(previous.Process, Strict(previous.Download, limit.Download), Strict(previous.Upload, limit.Upload));
        return merged;
    }
}
