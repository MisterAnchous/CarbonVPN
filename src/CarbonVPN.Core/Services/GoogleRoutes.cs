using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

// A target names a private select group, never a general-purpose proxy or
// permission to use DIRECT. Web and Code have independent failure domains.
internal sealed record GoogleService(string Gate, string Reserve, string Host, string Companion)
{
    internal string[] Hosts { get; } = [Host, Companion];
    internal string[] Targets { get; } = Gate == GoogleServiceRules.CodeGate
        ? [Host, Companion, .. GoogleServiceRules.SharedHosts] : [Host, Companion];
    internal string Required => this == Code ? GoogleServiceRules.Login : Companion;
    internal static readonly string[] HelperPaths = new[]
    {
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", GoogleServiceRules.Helper),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), GoogleServiceRules.Helper)
    }.Where(GoogleServiceRules.IsHelperPath).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    internal static readonly GoogleService Web = new(GoogleServiceRules.WebGate, MihomoConfigGenerator.SmartGoogleAiGroupName,
        GoogleServiceRules.Web, GoogleServiceRules.Assets);
    internal static readonly GoogleService Code = new(GoogleServiceRules.CodeGate, "ANTIGRAVITY-RESERVE",
        GoogleServiceRules.Code, GoogleServiceRules.Assistant);
    internal static readonly GoogleService[] All = [Web, Code];
}

internal sealed record GoogleRoutes(string? Web = null, string? Code = null, string? Main = null, int Epoch = 0)
{
    internal string? Exit(GoogleService service) => service == GoogleService.Web ? Web : Code;

    internal GoogleRoutes Set(GoogleService service, string? node) =>
        service == GoogleService.Web ? this with { Web = node } : this with { Code = node };

    internal static bool Eligible(ServerNode node) =>
        node.Name is not ("" or "REJECT" or "DIRECT") && !UserChains.RequiresHop(node);
}
