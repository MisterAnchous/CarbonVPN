using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CarbonVPN.Core.Services;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record GameMatch(string Region, string Route, bool Loaded, int TypicalMs, int P95Ms,
    decimal Loss, int Spikes, int Minutes, int Disconnects, int Voice, DateTimeOffset SavedAt = default)
{
    internal bool Valid => (GameRoutes.Region(Region) || Region is "moscow" or "stockholm" or "warsaw") &&
        (Route is "baseline" or "exitlag" || UserChains.IsLeaf(Route)) && TypicalMs is > 0 and <= 10000 &&
        P95Ms >= TypicalMs && P95Ms <= 30000 && Loss is >= 0 and <= 100 &&
        Spikes is >= 0 and <= 100000 && Minutes is >= 1 and <= 240 &&
        Disconnects is >= 0 and <= 100 && Voice is >= 0 and <= 2;
}

public sealed record GameComparison(string Route, int Matches, double TypicalMs, double P95Ms, double Loss,
    double SpikesPerTen, int Disconnects, int VoiceIssues, int VoiceMatches, string Outcome);
public sealed record GameJournal(GameMatch[] Matches, GameComparison[] Comparisons);

/// <summary>Local opt-in observations. Never save a game log, player ID, host,
/// chat text, IP address or credentials. Baseline precedes the comparison.</summary>
internal sealed class GameHistory(string dataDir)
{
    private string PathName => Path.Combine(dataDir, "cs2-matches.dat");
    private const int MaxMatches = 150;
    private static double Median(IEnumerable<double> numbers)
    {
        var series = numbers.Order().ToArray();
        return (series[(series.Length - 1) / 2] + series[series.Length / 2]) / 2;
    }

    private static double Width(GameMatch[] baseline, Func<GameMatch, double> metric, double floor)
    {
        double center = Median(baseline.Select(metric));
        return Math.Max(floor, baseline.Max(m => Math.Abs(metric(m) - center)));
    }

    private static GameComparison Summary(string id, GameMatch[] matches) => new(id, matches.Length,
        Median(matches.Select(m => (double)m.TypicalMs)), Median(matches.Select(m => (double)m.P95Ms)),
        Median(matches.Select(m => (double)m.Loss)), Median(matches.Select(m => m.Spikes * 10d / m.Minutes)),
        matches.Sum(m => m.Disconnects), matches.Count(m => m.Voice == 2),
        matches.Count(m => m.Voice != 0), "moreMatches");

    internal static GameJournal Compare(GameMatch[] all, string region, bool loaded)
    {
        var matches = all.Where(m => m.Region == region && m.Loaded == loaded).ToArray();
        var baseline = matches.Where(m => m.Route == "baseline").Take(3).ToArray();
        List<GameComparison> rows = [];
        if (baseline.Length > 0) rows.Add(Summary("baseline", baseline) with { Outcome = "baseline" });
        foreach (var group in matches.Where(m => m.Route != "baseline").GroupBy(m => m.Route))
        {
            var valid = baseline.Length == 3 ? group.Where(m => m.SavedAt > baseline[^1].SavedAt).ToArray() : [];
            if (valid.Length < 3)
            {
                rows.Add(Summary(group.Key, [.. group]) with { Matches = valid.Length });
                continue;
            }

            var normal = rows[0];
            var measured = Summary(group.Key, valid);
            double p50 = Width(baseline, x => x.TypicalMs, 2);
            double p95 = Width(baseline, x => x.P95Ms, 3);
            double loss = Width(baseline, x => (double)x.Loss, 0.1);
            double spikes = Width(baseline, x => x.Spikes * 10d / x.Minutes, 0.5);
            bool Worse(GameComparison v) => v.TypicalMs > normal.TypicalMs + p50 ||
                v.P95Ms > normal.P95Ms + p95 || v.Loss > normal.Loss + loss ||
                v.SpikesPerTen > normal.SpikesPerTen + spikes ||
                v.Disconnects * normal.Matches > normal.Disconnects * v.Matches ||
                v.VoiceIssues * normal.VoiceMatches > normal.VoiceIssues * v.VoiceMatches;
            bool Improved(GameComparison v) => v.TypicalMs < normal.TypicalMs - p50 ||
                v.P95Ms < normal.P95Ms - p95 || v.Loss < normal.Loss - loss ||
                v.SpikesPerTen < normal.SpikesPerTen - spikes;
            int wins = valid.Count(m => Improved(Summary(group.Key, [m])));
            bool improved = Improved(measured) && wins * 3 >= 2 * valid.Length;
            bool voiceUnknown = normal.VoiceMatches > 0 && measured.VoiceMatches < 3;
            rows.Add(measured with { Outcome = Worse(measured) ? "worse" :
                voiceUnknown ? "voiceNeeded" : improved ? "better" : "same" });
        }
        return new([.. matches.Reverse()], [.. rows]);
    }

    internal GameJournal Update(string region, bool loaded, GameMatch? add, bool clear, bool undo)
    {
        if (!GameRoutes.Region(region) && region is not ("moscow" or "stockholm" or "warsaw"))
            throw new InvalidDataException();
        if (add != null && (!add.Valid || add.Region != region || add.Loaded != loaded)) throw new InvalidDataException();
        var info = new FileInfo(PathName);
        if (clear)
        {
            File.Delete(PathName);
            return new([], []);
        }
        GameMatch[] matches = [];
        if (info.Exists)
        {
            if (info.Length > 192 * 1024) throw new InvalidDataException();
            var data = ProtectedData.Unprotect(File.ReadAllBytes(PathName), null, DataProtectionScope.CurrentUser);
            try { matches = JsonSerializer.Deserialize<GameMatch[]>(data) ?? throw new InvalidDataException(); }
            finally { CryptographicOperations.ZeroMemory(data); }
            if (matches.Length > MaxMatches || matches.Any(m => m == null || !m.Valid)) throw new InvalidDataException();
        }
        if (add != null || undo)
        {
            if (add != null) matches = [.. matches.TakeLast(MaxMatches - 1), add with { SavedAt = DateTimeOffset.Now }];
            if (undo)
            {
                int index = Array.FindLastIndex(matches, m => m.Region == region && m.Loaded == loaded);
                if (index >= 0) matches = [.. matches.Take(index), .. matches.Skip(index + 1)];
            }
            PendingFile.Write(PathName, ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(matches), null,
                DataProtectionScope.CurrentUser));
        }
        return Compare(matches, region, loaded);
    }
}
