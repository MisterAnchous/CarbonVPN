using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Enumerates physical/uplink network adapters (Wi-Fi / Ethernet) for Hotspot LTE binding,
/// excluding Loopback, Tunnel, and virtual Wintun/TAP interfaces.
/// </summary>
public static class HotspotNetworkAdvisor
{
    private static readonly string[] ExcludedMarkers =
    [
        "CarbonVPN-TUN",
        "Meta Tunnel",
        "sing-tun",
        "Wintun",
        "TAP-Windows",
        "Loopback",
        "Pseudo-Interface"
    ];

    // An active TUN can keep GetIsNetworkAvailable() true with Wi-Fi off.
    // Only consult Windows here. Testing Internet access would itself send
    // direct traffic and would fail when Guard is enforcing the selected exit.
    internal static bool IsUplink(NetworkInterfaceType type, string name, string description, bool up,
        IEnumerable<IPAddress> gateways) =>
        up && type is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) &&
        !ExcludedMarkers.Any(m => name.Contains(m, StringComparison.OrdinalIgnoreCase) ||
                                  description.Contains(m, StringComparison.OrdinalIgnoreCase)) &&
        (type is NetworkInterfaceType.Ppp or NetworkInterfaceType.Wwanpp or NetworkInterfaceType.Wwanpp2 ||
         gateways.Any(ip => !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any)));

    internal static bool HasActiveUplink()
    {
        try
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up) continue;
                var gateways = adapter.GetIPProperties().GatewayAddresses.Select(g => g.Address);
                if (IsUplink(adapter.NetworkInterfaceType, adapter.Name, adapter.Description, true, gateways)) return true;
            }
            return false;
        }
        catch (NetworkInformationException) { return NetworkInterface.GetIsNetworkAvailable(); }
    }

    public static List<AdapterCandidate> GetAdapters() => GetAdapters(NetworkInterface.GetAllNetworkInterfaces);

    internal static List<AdapterCandidate> GetAdapters(Func<NetworkInterface[]> enumerate)
    {
        List<AdapterCandidate> result = [];

        try
        {
            foreach (NetworkInterface nic in enumerate())
            {
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                string name = nic.Name ?? string.Empty;
                string desc = nic.Description ?? string.Empty;
                if (ExcludedMarkers.Any(m =>
                        name.Contains(m, StringComparison.OrdinalIgnoreCase) ||
                        desc.Contains(m, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                string type = nic.NetworkInterfaceType switch
                {
                    NetworkInterfaceType.Wireless80211 => "Wi-Fi",
                    NetworkInterfaceType.Ethernet or
                    NetworkInterfaceType.Ethernet3Megabit or
                    NetworkInterfaceType.FastEthernetT or
                    NetworkInterfaceType.FastEthernetFx or
                    NetworkInterfaceType.GigabitEthernet => "Ethernet",
                    _ => "Other"
                };

                bool isUp = nic.OperationalStatus == OperationalStatus.Up;
                string? ipv4 = null;
                bool hasGateway = false;

                try
                {
                    IPInterfaceProperties ipProps = nic.GetIPProperties();
                    ipv4 = ipProps.UnicastAddresses
                        .Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork)
                        .Select(u => u.Address.ToString())
                        .FirstOrDefault();

                    hasGateway = ipProps.GatewayAddresses.Any(g =>
                        g.Address.AddressFamily == AddressFamily.InterNetwork &&
                        !System.Net.IPAddress.IsLoopback(g.Address) &&
                        g.Address.GetAddressBytes().Any(b => b != 0));
                }
                catch
                {
                    // Ignore adapter property read errors.
                }

                result.Add(new AdapterCandidate
                {
                    Name = name,
                    Description = desc,
                    Type = type,
                    IsUp = isUp,
                    HasDefaultGateway = hasGateway,
                    HasInternetAccess = isUp && hasGateway && !string.IsNullOrEmpty(ipv4),
                    IpAddress = ipv4
                });
            }
        }
        catch
        {
            // Never fail snapshot generation on network API errors.
        }

        return
        [
            .. result
                .OrderByDescending(a => a.HasInternetAccess)
                .ThenByDescending(a => a.IsUp)
                .ThenByDescending(a => a.Type == "Wi-Fi")
                .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
        ];
    }

    public static Task<List<AdapterCandidate>> ProbeAdaptersAsync(CancellationToken ct = default) =>
        ProbeAdaptersAsync(regionalDnsPreset: null, ct);

    public static async Task<List<AdapterCandidate>> ProbeAdaptersAsync(string? regionalDnsPreset, CancellationToken ct = default)
    {
        List<AdapterCandidate> adapters = GetAdapters();
        IReadOnlyList<string> probeIps = PresetCatalog.Dns.GetWanProbeIps(regionalDnsPreset);
        IEnumerable<Task> tasks = adapters.Select(async adapter =>
        {
            if (!adapter.IsUp || !adapter.HasDefaultGateway || string.IsNullOrWhiteSpace(adapter.IpAddress))
            {
                adapter.HasInternetAccess = false;
                return;
            }

            adapter.HasInternetAccess = await ProbeWanReachabilityAsync(adapter.IpAddress, probeIps, ct).ConfigureAwait(false);
        });

        await Task.WhenAll(tasks).ConfigureAwait(false);

        return
        [
            .. adapters
                .OrderByDescending(a => a.HasInternetAccess)
                .ThenByDescending(a => a.IsUp)
                .ThenByDescending(a => a.Type == "Wi-Fi")
                .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
        ];
    }

    private static async Task<bool> ProbeWanReachabilityAsync(string localIpv4, IReadOnlyList<string> probeIps, CancellationToken ct)
    {
        if (!IPAddress.TryParse(localIpv4, out IPAddress? localIp) || localIp.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        foreach (string targetIp in probeIps)
        {
            if (!IPAddress.TryParse(targetIp, out IPAddress? remoteIp))
            {
                continue;
            }

            try
            {
                using Socket socket = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                socket.Bind(new IPEndPoint(localIp, 0));
                using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(900);
                await socket.ConnectAsync(remoteIp, 443, cts.Token).ConfigureAwait(false);
                return true;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Try fallback probe IP
            }
        }

        return false;
    }
}
