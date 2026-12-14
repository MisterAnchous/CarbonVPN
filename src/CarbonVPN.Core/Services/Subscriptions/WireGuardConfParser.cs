using System.Net;
using System.Net.Sockets;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

// Only translate data for a single outbound. Never execute wg-quick hooks or apply OS settings.
internal sealed class WireGuardConfParser : ISubscriptionFormatParser
{
    public string FormatId => "wireguard-conf";
    public bool CanParse(DetectedSubscriptionFormat detected) => detected.Kind == SubscriptionFormatKind.WireGuardConf;

    private static string Content(string line) => line.Split('#', 2)[0].Trim();

    internal static bool HasInterfaceHeader(string text)
    {
        if (text.Length > 65536) return false;
        using var reader = new StringReader(text);
        while (reader.ReadLine() is { } line)
        {
            string value = Content(line);
            if (value.Length > 0) return value.Equals("[Interface]", StringComparison.OrdinalIgnoreCase);
        }
        return false;
    }

    public NormalizedSubscription Parse(DetectedSubscriptionFormat detected, SubscriptionImportLimits limits)
    {
        var report = new SubscriptionValidationReport { Format = FormatId };
        List<ServerNode> nodes = [];
        if (ConvertProfile(detected.EffectiveText) is { } raw)
            nodes = NodeCatalog.ParseNodes([raw], "WG", null, report, limits.MaxNodeCount);
        else
            report.RecordInvalidNode();
        report.ImportedNodes = nodes.Count;
        return new(nodes, null, new(), detected, report);
    }

    private static Dictionary<string, object?>? ConvertProfile(string text)
    {
        Dictionary<string, object?> raw = new() { ["type"] = "wireguard", ["name"] = "WireGuard" };
        HashSet<string> fields = [];
        int section = 0;
        using var reader = new StringReader(text);
        while (reader.ReadLine() is { } line)
        {
            string value = Content(line);
            if (value.Length == 0) continue;
            if (section == 0 && value.Equals("[Interface]", StringComparison.OrdinalIgnoreCase)) { section++; continue; }
            if (section == 1 && value.Equals("[Peer]", StringComparison.OrdinalIgnoreCase)) { section++; continue; }
            int split = value.IndexOf('=');
            if (split <= 0) return null;
            string field = value[..split].Trim().ToLowerInvariant();
            string data = value[(split + 1)..].Trim();
            if (data.Length == 0 || !fields.Add(field) && field != "address") return null;
            string[] parts = data.Split(',', StringSplitOptions.TrimEntries);
            switch (section, field)
            {
                case (1, "privatekey"): raw["private-key"] = data; break;
                case (1, "address"):
                    foreach (string part in parts)
                    {
                        string key = part.Contains(':') ? "ipv6" : "ip";
                        if (!raw.TryAdd(key, part)) return null;
                    }
                    break;
                case (1, "dns"):
                    if (parts.Any(p => !IPAddress.TryParse(p, out _))) return null;
                    raw["dns"] = parts.Cast<object?>().ToList();
                    raw["remote-dns-resolve"] = true;
                    break;
                case (1, "mtu") when int.TryParse(data, out int mtu) && mtu is >= 576 and <= 65535:
                    raw["mtu"] = mtu;
                    break;
                case (2, "publickey"): raw["public-key"] = data; break;
                case (2, "presharedkey"): raw["pre-shared-key"] = data; break;
                case (2, "endpoint"):
                    int colon = data.LastIndexOf(':');
                    if (colon < 1 || !ushort.TryParse(data[(colon + 1)..], out var port) || port == 0) return null;
                    string host = data[..colon];
                    if (host.StartsWith('[') && host.EndsWith(']') &&
                        IPAddress.TryParse(host[1..^1], out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6)
                        host = ip.ToString();
                    else if (host.Contains(':')) return null;
                    raw["server"] = host;
                    raw["port"] = (int)port;
                    break;
                case (2, "allowedips"):
                    raw["allowed-ips"] = parts.ToList();
                    break;
                case (2, "persistentkeepalive") when data == "off" || ushort.TryParse(data, out _):
                    raw["persistent-keepalive"] = data == "off" ? 0 : int.Parse(data);
                    break;
                case (1 or 2, "reserved"):
                    if (parts.Any(string.IsNullOrEmpty) ||
                        !UriListSubscriptionParser.TryParseWireGuardReserved(data, out var bytes)) return null;
                    raw["reserved"] = bytes;
                    break;
                default: return null;
            }
        }
        return fields.Contains("allowedips") ? raw : null;
    }
}
