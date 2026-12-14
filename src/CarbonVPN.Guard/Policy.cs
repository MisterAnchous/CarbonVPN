using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using CarbonVPN.Protection;

namespace CarbonVPN.Guard;

internal enum Lifetime { Boot, Persistent, Dynamic }
internal enum Scope { Block, Loopback, Dhcp, Neighbor, Tunnel, Core, Endpoint }

internal sealed record Rule(bool V6, bool Receive, Lifetime Lifetime, Scope Scope,
    byte Protocol = 0, ushort Local = 0, ushort Remote = 0, IPAddress? Address = null, ulong Interface = 0)
{
    internal string Title => $"CarbonVPN · {Lifetime} · {Scope} · {(Receive ? "In" : "Out")} · IPv{(V6 ? 6 : 4)}";
    // Fixed IDs allow selective removal without enumerating any other provider.
    // These are protocol keys and must remain stable across upgrades.
    internal Guid Key => new(SHA256.HashData(Encoding.ASCII.GetBytes(FormattableString.Invariant(
        $"CarbonVPN/v1/{Lifetime}/{Scope}/{V6}/{Receive}/{Protocol}/{Local}/{Remote}/{Address}/{Interface}"))).AsSpan(0, 16));
}

internal static class Policy
{
    internal static readonly Guid Provider = new("43E01F36-7D23-4CC3-9A2E-B6949BE135A1");
    internal static readonly Guid Layer = new("16640801-3C2A-4F85-8666-6E1C44DCDAB9");

    // Boot filters and BFE persistent filters have separate keys and flags.
    // Neither policy requires the service or the GUI to be alive.
    internal static IEnumerable<Rule> Baseline()
    {
        foreach (var lifetime in new[] { Lifetime.Persistent, Lifetime.Boot })
        foreach (bool receive in new[] { false, true })
        foreach (bool v6 in new[] { false, true })
        {
            yield return new(v6, receive, lifetime, Scope.Block);
            yield return new(v6, receive, lifetime, Scope.Loopback);
            yield return v6
                ? new(true, receive, lifetime, Scope.Dhcp, 17, 546, 547)
                : new(false, receive, lifetime, Scope.Dhcp, 17, 68, 67);
            if (!v6) continue;
            // Windows aliases ICMP_TYPE and ICMP_CODE to LOCAL_PORT and REMOTE_PORT.
            // Router solicitation / advertisement and neighbor discovery only.
            foreach (ushort type in new ushort[] { receive ? (ushort)134 : (ushort)133, 135, 136 })
                yield return new(true, receive, lifetime, Scope.Neighbor, 58, type);
        }
    }

    internal static Rule[] ForLease(GuardRequest request, ulong luid)
    {
        if (luid == 0 || !request.Valid || request.Mode is GuardMode.Lock or GuardMode.Validate) return [];
        if (request.Mode == GuardMode.Connected)
        {
            // Only the real TUN is available to ordinary processes. The active
            // core makes both encrypted and explicit DIRECT connections.
            return [new(false, false, Lifetime.Dynamic, Scope.Tunnel, Interface: luid),
                new(false, true, Lifetime.Dynamic, Scope.Tunnel, Interface: luid),
                new(true, false, Lifetime.Dynamic, Scope.Tunnel, Interface: luid),
                new(true, true, Lifetime.Dynamic, Scope.Tunnel, Interface: luid),
                new(false, false, Lifetime.Dynamic, Scope.Core),
                new(true, false, Lifetime.Dynamic, Scope.Core)];
        }
        List<Rule> result = [];
        if (request.Resolve)
        {
            // Bootstrap only the selected relay via HTTPS. No system DNS or
            // general port 53 exception while the tunnel is being verified.
            foreach (var address in GuardProtocol.Resolvers)
                result.Add(new(false, false, Lifetime.Dynamic, Scope.Endpoint,
                    6, Remote: 443, Address: IPAddress.Parse(address)));
        }
        if (request.Mode == GuardMode.Probe)
        {
            foreach (var address in request.Addresses)
            {
                bool v6 = address.AddressFamily == AddressFamily.InterNetworkV6;
                foreach (byte protocol in request.Protocol == 0 ? new byte[] { 6, 17 } : [request.Protocol])
                    result.Add(new(v6, false, Lifetime.Dynamic, Scope.Endpoint, protocol,
                        Remote: request.Port, Address: address));
            }
        }
        return [.. result.Distinct()];
    }
}
