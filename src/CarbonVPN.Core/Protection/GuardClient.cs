using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Security.Principal;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Microsoft.Win32;

namespace CarbonVPN.Protection;

internal static class GuardClient
{
    internal static bool Installed()
    {
        if (!GuardProtocol.MatchesPath(Environment.ProcessPath, GuardProtocol.Client)) return false;
        using var entry = Registry.LocalMachine.OpenSubKey(GuardProtocol.ServiceRegistrySubKey);
        if (entry == null) return false;
        using var parameters = Registry.LocalMachine.OpenSubKey(GuardProtocol.ParametersRegistrySubKey);
        object? flag = parameters?.GetValue(GuardProtocol.WfpGuardEnabledValue);
        // Legacy v1.2.0 service without Parameters\WfpGuardEnabled only existed when WFP Guard was enabled.
        return flag is int dword ? dword != 0 : true;
    }

    internal static async Task ConfigureAsync(bool enabled)
    {
        if (!GuardProtocol.MatchesPath(Environment.ProcessPath, GuardProtocol.Client) ||
            !File.Exists(GuardProtocol.Agent))
            throw new InvalidOperationException(AppLocalization.T("guard.installProgramFiles"));
        try
        {
            string verbArg = enabled ? "--enable" : "--disable-guard";
            using var process = Process.Start(new ProcessStartInfo(GuardProtocol.Agent, verbArg)
            {
                UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(GuardProtocol.Agent)!,
                WindowStyle = ProcessWindowStyle.Hidden
            }) ?? throw new InvalidOperationException();
            await process.WaitForExitAsync().ConfigureAwait(false);
            if (process.ExitCode != 0)
                throw new InvalidOperationException(AppLocalization.F("guard.changeFailedCode", process.ExitCode));
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            throw new InvalidOperationException(AppLocalization.T("guard.uacCancelled"));
        }
    }

    internal static async Task<long> SendAsync(GuardRequest request, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(2200);
        using var pipe = new NamedPipeClientStream(".", GuardProtocol.Pipe,
            PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
        await pipe.ConnectAsync(900, timeout.Token).ConfigureAwait(false);
        if (!CoreServiceClient.VerifySystemServicePipe(pipe)) throw new UnauthorizedAccessException();
        await pipe.WriteAsync(request.Encode(), timeout.Token).ConfigureAwait(false);
        var result = new byte[8];
        await pipe.ReadExactlyAsync(result, timeout.Token).ConfigureAwait(false);
        long token = BitConverter.ToInt64(result);
        if (token == 0 && request.Mode != GuardMode.Validate) throw new IOException();
        return token;
    }

    internal static GuardRequest Probe(int pid, ServerNode node, string[] addresses)
    {
        byte protocol = ResolveTransportProtocol(node);
        return new(GuardMode.Probe, pid, 0, !IPAddress.TryParse(node.Server, out _),
            protocol, checked((ushort)node.Port),
            [.. addresses.Select(IPAddress.Parse).Distinct().Take(GuardProtocol.MaxAddresses)]);
    }

    internal static byte ResolveTransportProtocol(ServerNode node)
    {
        string proto = node.Protocol.ToLowerInvariant();
        string? network = node.RawProxy.GetValueOrDefault("network")?.ToString()?.Trim().ToLowerInvariant();
        switch (proto)
        {
            case "hysteria":
            case "hysteria2":
            case "hy2":
            case "tuic":
            case "wireguard":
            case "shadowquic":
                return 17;
            case "masque":
                return network == "h2" ? (byte)6 : (byte)17;
            case "mieru":
                return node.RawProxy.GetValueOrDefault("transport")?.ToString()?.Trim().ToUpperInvariant() switch
                {
                    "TCP" => 6,
                    "UDP" => 17,
                    _ => 0
                };
            case "trusttunnel":
                return node.RawProxy.GetValueOrDefault("quic") is true or "true" ? (byte)17 : (byte)6;
            case "openvpn":
                return node.RawProxy.GetValueOrDefault("proto")?.ToString()?.Trim().StartsWith("tcp", StringComparison.OrdinalIgnoreCase) == true
                    ? (byte)6
                    : (byte)17;
            case "anytls":
            case "ssh":
            case "snell":
            case "gost-relay":
            case "ssr":
            case "sudoku":
                return 6;
            case "vless":
                if (network == "quic") return 0;
                if (network is "xhttp" or "splithttp" && HasAlpnH3(node.RawProxy)) return 0;
                return 6;
            case "vmess":
            case "trojan":
                return network == "quic" ? (byte)0 : (byte)6;
            default:
                return 0;
        }
    }

    private static bool HasAlpnH3(Dictionary<string, object?> rawProxy)
    {
        if (rawProxy.GetValueOrDefault("alpn") is not IEnumerable<object?> alpnList)
        {
            return false;
        }

        foreach (object? item in alpnList)
        {
            if (string.Equals(item?.ToString()?.Trim(), "h3", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

// One monitor per running main route. Every successful health check must
// begin and end on the same real, catalogued leaf. DIRECT is never a proof.
internal sealed class GuardMonitor(int pid, IReadOnlyDictionary<string, ServerNode> nodes,
    Func<bool, CancellationToken, Task<MihomoApiClient.MainRoute>> main,
    Func<string, CancellationToken, Task<bool>> probe,
    Func<GuardRequest, CancellationToken, Task<long>> send, string? requiredChain = null)
{
    private long _token;
    private (string Exit, string Endpoint)? _selected;

    internal async Task<bool> CheckAsync(CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(5200);
        var token = deadline.Token;
        try
        {
            var route = await main(false, token).ConfigureAwait(false);
            if (!nodes.TryGetValue(route.Id, out var exit) ||
                !nodes.TryGetValue(route.Endpoint, out var node) ||
                requiredChain != null && route.Id != requiredChain ||
                !Permitted(exit, node))
                throw new InvalidDataException();
            var selection = (route.Id, route.Endpoint);
            // The service may have revoked while the UI was asleep. Avoid
            // timing out a probe behind the lock before starting bootstrap.
            if (_selected == selection && _token != 0 &&
                await send(new(GuardMode.Validate, pid, _token, false, 0, 0, []), token).ConfigureAwait(false) == 0)
            {
                _selected = null;
                _token = 0;
            }
            if (_selected != selection || _token == 0)
            {
                if (_token != 0) await LockAsync().ConfigureAwait(false);
                bool host = !IPAddress.TryParse(node.Server, out var ip);
                if (host)
                {
                    await send(new(GuardMode.Resolve, pid, 0, true, 0, 0, []), token).ConfigureAwait(false);
                    route = await main(true, token).ConfigureAwait(false);
                    if ((route.Id, route.Endpoint) != selection) throw new InvalidDataException();
                }
                var request = GuardClient.Probe(pid, node, host ? route.Addresses : [ip!.ToString()]);
                _token = await send(request, token).ConfigureAwait(false);
                _selected = selection;
            }
            if (!await probe(route.Id, token).ConfigureAwait(false))
                throw new InvalidDataException();
            var verified = await main(false, token).ConfigureAwait(false);
            if ((verified.Id, verified.Endpoint) != selection)
                throw new InvalidDataException();
            token.ThrowIfCancellationRequested();
            _token = await send(new(GuardMode.Connected, pid, _token, false, 0, 0, []), token).ConfigureAwait(false);
            return true;
        }
        catch when (!ct.IsCancellationRequested)
        {
            await LockAsync().ConfigureAwait(false);
            return false;
        }
    }

    private bool Permitted(ServerNode exit, ServerNode first)
    {
        if (exit.Chain != null)
            return UserChains.Matches(exit, first, nodes);
        if (UserChains.IsChain(exit.Name) || first.Chain != null || first.ProviderId != exit.ProviderId)
            return false;
        return exit.RawProxy.ContainsKey("dialer-proxy")
            ? exit.Routing?.CanStartAt(exit, first) == true
            : first == exit;
    }

    internal async Task LockAsync()
    {
        _token = 0;
        _selected = null;
        await send(GuardRequest.Locked, CancellationToken.None).ConfigureAwait(false);
    }
}
