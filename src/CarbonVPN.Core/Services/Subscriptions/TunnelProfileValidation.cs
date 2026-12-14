using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace CarbonVPN.Core.Services;

internal static class TunnelProfileValidation
{
    // Reject incompatible overrides before the general schema drops unknown metadata.
    internal static bool ValidTransport(string type, Dictionary<string, object?> fields) =>
        !fields.Keys.Any(k => k.Equals("transport", StringComparison.OrdinalIgnoreCase)) &&
        (type != "wireguard" || fields.All(kv => !kv.Key.Equals("network", StringComparison.OrdinalIgnoreCase) || kv.Value is "udp"));

    internal static bool ValidateAndNormalize(string type, Dictionary<string, object?> proxy)
    {
        if (type is not ("wireguard" or "masque")) return true;
        bool l4 = type == "masque" && proxy.GetValueOrDefault("network") is "h3-l4proxy";
        if (!l4 && !proxy.ContainsKey("ip") && !proxy.ContainsKey("ipv6") ||
            !Address(proxy, "ip", AddressFamily.InterNetwork) ||
            !Address(proxy, "ipv6", AddressFamily.InterNetworkV6) ||
            proxy.GetValueOrDefault("mtu") is int mtu && mtu is < 576 or > 65535 ||
            proxy.GetValueOrDefault("remote-dns-resolve") is true && !proxy.ContainsKey("dns"))
            return false;

        if (type == "masque")
            return Endpoint(proxy) && proxy.GetValueOrDefault("network") is null or "h2" or "h3" or "quic" or "h3-l4proxy" &&
                (!l4 || proxy.GetValueOrDefault("udp") is not true) &&
                (!proxy.TryGetValue("sni", out var sni) || Uri.CheckHostName(sni as string) != UriHostNameType.Unknown) &&
                (!proxy.TryGetValue("uri", out var uri) || Uri.TryCreate(uri as string, UriKind.Absolute, out var u) &&
                    u.Scheme == "https" && u.UserInfo.Length == 0) && MasqueKeys(proxy);

        if (!Key(proxy, "private-key") ||
            proxy.GetValueOrDefault("persistent-keepalive") is int keepAlive && keepAlive > ushort.MaxValue) return false;
        if (proxy.TryGetValue("peers", out var peers))
            return !proxy.ContainsKey("allowed-ips") && peers is List<object?> { Count: > 0 } list && list.All(item =>
                item is Dictionary<string, object?> peer && Peer(peer) &&
                peer.GetValueOrDefault("allowed-ips") is IEnumerable<object?> ranges &&
                ranges.Any() && ranges.All(r => IPNetwork.TryParse(r as string, out _)));
        if (!Peer(proxy)) return false;
        if (!proxy.Remove("allowed-ips", out var allowed)) return true;
        if (allowed is not IEnumerable<object?> values) return false;
        var cidrs = values.Select(x => x as string).ToArray();
        if (cidrs.Length == 0 || !cidrs.All(c => IPNetwork.TryParse(c, out _))) return false;

        // A flat mihomo peer always gets default routes. Preserve a restricted AllowedIPs
        // list via the explicit peers form, keeping the same endpoint for Guard and /carbon/main.
        if (proxy.ContainsKey("ip") && !cidrs.Contains("0.0.0.0/0") ||
            proxy.ContainsKey("ipv6") && !cidrs.Contains("::/0"))
        {
            var peer = new Dictionary<string, object?>
            {
                ["server"] = proxy["server"], ["port"] = proxy["port"], ["allowed-ips"] = allowed
            };
            foreach (string field in new[] { "public-key", "pre-shared-key", "reserved" })
                if (proxy.Remove(field, out var value)) peer[field] = value;
            proxy["peers"] = new List<object?> { peer };
        }
        return true;
    }

    private static bool Endpoint(Dictionary<string, object?> map) =>
        map.GetValueOrDefault("port") is int and > 0 and <= 65535 &&
        map.GetValueOrDefault("server") is string host && Uri.CheckHostName(host) != UriHostNameType.Unknown &&
        !host.Contains('%') && !host.StartsWith('[');

    private static bool Peer(Dictionary<string, object?> map) =>
        Endpoint(map) && Key(map, "public-key") && (!map.ContainsKey("pre-shared-key") || Key(map, "pre-shared-key")) &&
        map.GetValueOrDefault("reserved") is null or List<object?> { Count: 3 } or List<int> { Count: 3 };

    private static bool Address(Dictionary<string, object?> map, string field, AddressFamily family)
    {
        if (!map.TryGetValue(field, out var value)) return true;
        if (value is not string text || text.Contains('%')) return false;
        var parts = text.Split('/');
        return IPAddress.TryParse(parts[0], out var ip) && ip.AddressFamily == family &&
            !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any) && !ip.IsIPv6Multicast &&
            (family != AddressFamily.InterNetwork || ip.ToString() == parts[0] && ip.GetAddressBytes()[0] < 224) &&
            (parts.Length == 1 || parts.Length == 2 && byte.TryParse(parts[1], out var bits) &&
                bits <= (family == AddressFamily.InterNetwork ? 32 : 128));
    }

    private static bool Key(Dictionary<string, object?> map, string field)
    {
        Span<byte> bytes = stackalloc byte[32];
        return map.GetValueOrDefault(field) is string { Length: 44 } value &&
            Convert.TryFromBase64String(value, bytes, out int len) && len == 32 && bytes.ContainsAnyExcept((byte)0);
    }

    private static bool P256(ECDsa key) =>
        key.ExportParameters(false).Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value;

    private static bool MasqueKeys(Dictionary<string, object?> proxy)
    {
        if (proxy.GetValueOrDefault("private-key") is not string secret ||
            proxy.GetValueOrDefault("public-key") is not string endpoint) return false;
        try
        {
            using var key = ECDsa.Create();
            byte[] der = Convert.FromBase64String(secret);
            try
            {
                key.ImportECPrivateKey(der, out int read);
                if (read != der.Length || !P256(key)) return false;
            }
            finally { CryptographicOperations.ZeroMemory(der); }
            byte[] pub = Convert.FromBase64String(endpoint);
            key.ImportSubjectPublicKeyInfo(pub, out int consumed);
            return consumed == pub.Length && P256(key);
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }
}
