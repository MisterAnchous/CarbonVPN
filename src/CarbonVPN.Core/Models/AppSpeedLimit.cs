namespace CarbonVPN.Core.Models;

// Decimal Mbps. Zero leaves the direction unrestricted.
public sealed record AppSpeedLimit(string Process, int Download, int Upload)
{
    internal const int MaxRules = 128;

    internal static bool ValidRules(AppSpeedLimit[]? rules) =>
        rules is { Length: <= MaxRules } &&
        rules.All(rule => rule is { IsValid: true } && (rule.Download > 0 || rule.Upload > 0)) &&
        rules.DistinctBy(rule => rule.Process, StringComparer.OrdinalIgnoreCase).Count() == rules.Length;

    internal bool IsValid =>
        Process is { Length: > 4 and <= 255 } &&
        Process.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
        Process == Process.Trim() && !string.IsNullOrWhiteSpace(Process[..^4]) &&
        Process.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
        Download is >= 0 and <= 10_000 && Upload is >= 0 and <= 10_000;
}
