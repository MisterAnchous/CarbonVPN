using System.Text.Json.Serialization;

namespace CarbonVPN.Core.Models;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum TunnelRouteMode
{
    PinnedServer,
    CountryAuto,
    MoscowAuto,
    MainVpn,
    Direct,
    Block
}

public sealed class TunnelRule
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Icon { get; set; } = "shield";
    public bool Enabled { get; set; } = true;
    public bool AlwaysOn { get; set; } = true;
    public bool KillSwitch { get; set; }
    public RecoveryPolicy Recovery { get; set; } = new();
    public TunnelRouteMode RouteMode { get; set; } = TunnelRouteMode.MainVpn;
    public string TargetKey { get; set; } = string.Empty;
    public List<string> Processes { get; set; } = [];
    public List<string> ProcessPaths { get; set; } = [];
    public List<string> Domains { get; set; } = [];
    public List<string> IpCidrs { get; set; } = [];
    public bool IsBuiltInPreset { get; set; }
    public bool IsFavorite { get; set; }
    public bool IsHidden { get; set; }

    public TunnelRule Clone() => new()
    {
        Id = Id,
        Name = Name,
        Icon = Icon,
        Enabled = Enabled,
        AlwaysOn = AlwaysOn,
        KillSwitch = KillSwitch,
        Recovery = Recovery.Copy(),
        RouteMode = RouteMode,
        TargetKey = TargetKey,
        Processes = [.. Processes],
        ProcessPaths = [.. ProcessPaths],
        Domains = [.. Domains],
        IpCidrs = [.. IpCidrs],
        IsBuiltInPreset = IsBuiltInPreset,
        IsFavorite = IsFavorite,
        IsHidden = IsHidden
    };
}
