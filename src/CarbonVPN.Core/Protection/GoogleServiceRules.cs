namespace CarbonVPN.Protection;

// Shared between the client and Guard. Allow only the compound rules the
// client produces for a specific service, never arbitrary DOMAIN + process.
internal static class GoogleServiceRules
{
    internal const string WebGate = "GEMINI-ROUTE";
    internal const string CodeGate = "ANTIGRAVITY-ROUTE";
    internal const string Web = "gemini.google.com", Assets = "gemini.gstatic.com";
    internal const string Code = "daily-cloudcode-pa.googleapis.com", Assistant = "aicode.googleapis.com";
    internal const string Login = "www.googleapis.com";
    internal const string Application = "Antigravity.exe";
    internal const string Helper = @"Antigravity\resources\bin\language_server.exe";
    internal static readonly string[] SharedHosts =
        [Login, "oauth2.googleapis.com", "generativelanguage.googleapis.com", "jetski-webchannel.googleapis.com"];

    internal static bool IsHelperPath(string path) =>
        path.EndsWith(@"\" + Helper, StringComparison.OrdinalIgnoreCase) &&
        !path.Contains('(') && !path.Contains(')') && CoreConfigSchema.NormalizeProcessPath(path) == path;

    internal static bool Accepts(string expression, string target)
    {
        if (target is not (WebGate or CodeGate or "REJECT") || !expression.StartsWith("((DOMAIN,", StringComparison.Ordinal) ||
            !expression.EndsWith("))", StringComparison.Ordinal)) return false;
        var parts = expression[2..^2].Split("),(");
        if (parts.Length < 3 || parts[1] != "DST-PORT,443") return false;
        var host = parts[0]["DOMAIN,".Length..];
        if (parts is [_, _, "PROCESS-NAME,chrome.exe", "NETWORK,UDP"])
            return host switch
            {
                Web or Assets => target is WebGate or "REJECT",
                Code or Assistant => target is CodeGate or "REJECT",
                _ => false
            };
        const string prefix = "PROCESS-PATH,";
        return target is CodeGate or "REJECT" && parts.Length == 3 && SharedHosts.Contains(host) &&
            (parts[2] == "PROCESS-NAME," + Application ||
             parts[2].StartsWith(prefix, StringComparison.Ordinal) && IsHelperPath(parts[2][prefix.Length..]));
    }
}
