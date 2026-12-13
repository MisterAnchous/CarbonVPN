using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace CarbonVPN.Protection;

internal static class GuardClient
{
    internal static bool Installed()
    {
        if (!GuardProtocol.MatchesPath(Environment.ProcessPath, GuardProtocol.Client)) return false;
        using var entry = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + GuardProtocol.Service);
        return entry != null;
    }

    internal static async Task ConfigureAsync(bool enabled)
    {
        if (!GuardProtocol.MatchesPath(Environment.ProcessPath, GuardProtocol.Client) ||
            !File.Exists(GuardProtocol.Agent))
            throw new InvalidOperationException("Установите CarbonVPN в Program Files, чтобы использовать системную защиту.");
        try
        {
            using var process = Process.Start(new ProcessStartInfo(GuardProtocol.Agent, enabled ? "--enable" : "--unlock")
            {
                UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(GuardProtocol.Agent)!,
                WindowStyle = ProcessWindowStyle.Hidden
            }) ?? throw new InvalidOperationException();
            await process.WaitForExitAsync().ConfigureAwait(false);
            if (process.ExitCode != 0)
                throw new InvalidOperationException($"Windows не смогла изменить защиту (код {process.ExitCode:X8}).");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            throw new InvalidOperationException("Подтверждение администратора отменено.");
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags,
        [Out] char[] buffer, ref uint length);

    private static bool IsService(uint pid)
    {
        using var process = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (process.IsInvalid) return false;
        var buffer = new char[1024];
        uint length = (uint)buffer.Length;
        using var server = Process.GetProcessById(checked((int)pid));
        return server.SessionId == 0 && QueryFullProcessImageName(process, 0, buffer, ref length) &&
            GuardProtocol.MatchesPath(new string(buffer, 0, (int)length), GuardProtocol.Agent);
    }

    internal static async Task<long> SendAsync(GuardRequest request, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(2200);
        using var pipe = new NamedPipeClientStream(".", GuardProtocol.Pipe, PipeAccessRights.ReadWrite,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
        await pipe.ConnectAsync(900, timeout.Token).ConfigureAwait(false);
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid)) throw new IOException();
        if (!IsService(pid)) throw new UnauthorizedAccessException();
        await pipe.WriteAsync(request.Encode(), timeout.Token).ConfigureAwait(false);
        var result = new byte[8];
        await pipe.ReadExactlyAsync(result, timeout.Token).ConfigureAwait(false);
        long token = BitConverter.ToInt64(result);
        if (token == 0) throw new IOException();
        return token;
    }

    internal static GuardRequest Probe(int pid, ServerNode node, string[] addresses)
    {
        byte protocol = node.Protocol.ToLowerInvariant() switch
        {
            "hysteria" or "hysteria2" or "hy2" or "tuic" or "wireguard" => 17,
            "vless" or "vmess" or "trojan" when node.RawProxy.GetValueOrDefault("network") as string != "quic" => 6,
            _ => 0
        };
        return new(GuardMode.Probe, pid, 0, !IPAddress.TryParse(node.Server, out _),
            protocol, checked((ushort)node.Port),
            [.. addresses.Select(IPAddress.Parse).Distinct().Take(GuardProtocol.MaxAddresses)]);
    }
}

// One monitor per running main route. Every successful health check must
// begin and end on the same real, catalogued leaf. DIRECT is never a proof.
internal sealed class GuardMonitor(int pid, IReadOnlyDictionary<string, ServerNode> nodes,
    Func<bool, CancellationToken, Task<MihomoApiClient.MainRoute>> main,
    Func<string, CancellationToken, Task<bool>> probe,
    Func<GuardRequest, CancellationToken, Task<long>> send)
{
    private long _token;
    private string? _selected;

    internal async Task<bool> CheckAsync(CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(5200);
        var token = deadline.Token;
        try
        {
            var route = await main(false, token).ConfigureAwait(false);
            if (!nodes.TryGetValue(route.Id, out var node)) throw new InvalidDataException();
            if (_selected != route.Id || _token == 0)
            {
                if (_token != 0) await LockAsync().ConfigureAwait(false);
                bool host = !IPAddress.TryParse(node.Server, out var ip);
                if (host)
                {
                    await send(new(GuardMode.Resolve, pid, 0, true, 0, 0, []), token).ConfigureAwait(false);
                    route = await main(true, token).ConfigureAwait(false);
                    if (route.Id != node.Name) throw new InvalidDataException();
                }
                var request = GuardClient.Probe(pid, node, host ? route.Addresses : [ip!.ToString()]);
                _token = await send(request, token).ConfigureAwait(false);
                _selected = route.Id;
            }
            if (!await probe(route.Id, token).ConfigureAwait(false) ||
                (await main(false, token).ConfigureAwait(false)).Id != route.Id)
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

    internal async Task LockAsync()
    {
        _token = 0;
        _selected = null;
        await send(GuardRequest.Locked, CancellationToken.None).ConfigureAwait(false);
    }
}
