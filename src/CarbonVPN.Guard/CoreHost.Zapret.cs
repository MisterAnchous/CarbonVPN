using System.Diagnostics;
using System.Net.NetworkInformation;
using CarbonVPN.Protection;
using Windows.Win32;
using Windows.Win32.NetworkManagement.IpHelper;

namespace CarbonVPN.Guard;

internal sealed partial class CoreHost
{
    private Process? _zapret;
    private Process? _zapretOwner;
    private IntPtr _zapretJob;
    private int _zapretMode;

    private static string ComponentRoot => Path.Combine(GuardProtocol.CoreWorkRoot, "zapret-" + ZapretBundle.Version);
    private static string ComponentPath(int index) => Path.Combine(ComponentRoot, ZapretBundle.Files[index].Name);

    private static bool VerifyComponent() => ZapretStore.Verify(ComponentRoot);

    private bool CheckZapretLocked()
    {
        if (_zapret != null && (_zapretMode == 0 || SafeHasExited(_zapret) || _zapretOwner == null ||
            SafeHasExited(_zapretOwner) || _isWfpGuardEnabled())) return StopZapretLocked();
        return true;
    }

    private bool StopZapretLocked()
    {
        // Until Windows confirms exit, retain the handle, retry on the next
        // health tick and deny replacement and removal of the component.
        _zapretMode = 0;
        if (_zapretJob != IntPtr.Zero && CloseHandle(_zapretJob)) _zapretJob = IntPtr.Zero;
        if (_zapret != null)
        {
            try
            {
                if (!_zapret.HasExited && !_zapret.WaitForExit(800))
                {
                    if (!_zapret.HasExited) _zapret.Kill();
                    if (!_zapret.WaitForExit(800)) return false;
                }
            }
            catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                return false;
            }
        }
        if (_zapretJob != IntPtr.Zero) return false;
        _zapret?.Dispose();
        _zapret = null;
        _zapretOwner?.Dispose();
        _zapretOwner = null;
        return true;
    }

    private CoreIpcResponse HandleZapretLocked(CoreClientIdentity client, CoreIpcRequest request)
    {
        CoreIpcResponse Error(string reason) => new(false, reason);
        if (!_enforceProtectedAcl || _cleanupWorkDirOnDispose ||
            !GuardProtocol.MatchesPath(_coreExePath, GuardProtocol.Core) ||
            !GuardProtocol.MatchesPath(Environment.ProcessPath, GuardProtocol.Agent) ||
            !GuardProtocol.MatchesPath(client.ImagePath, GuardProtocol.Client) ||
            !ZapretBundle.ValidRequest(request)) return Error("COMPONENT_REQUEST");
        if (!CheckZapretLocked()) return Error("COMPONENT_STOP");
        if (_zapretOwner != null && _zapretOwner.Id != client.ProcessId) return Error("BUSY");
        try
        {
            if (request.Command == CoreCommand.ZapretStop)
            {
                return StopZapretLocked() ? new(true) : Error("COMPONENT_STOP");
            }
            if (_isWfpGuardEnabled() && request.Command is CoreCommand.ZapretStart or CoreCommand.ZapretInstall)
                return Error("COMPONENT_GUARD");
            if (request.Command == CoreCommand.ZapretStatus && _zapret != null)
                return new(true, ZapretInstalled: true, ZapretMode: _zapretMode, OwnedByCaller: true);

            if (request.Command == CoreCommand.ZapretInstall)
            {
                if (_zapret != null) return Error("BUSY");
                return ZapretStore.Install(ComponentRoot, request.FileBytes!, path => CorePipeSecurity.EnsureProtectedDirectory(path));
            }

            CorePipeSecurity.EnsureProtectedDirectory(ComponentRoot);
            switch (request.Command)
            {
                case CoreCommand.ZapretStatus:
                    return new(true, ZapretInstalled: VerifyComponent());
                case CoreCommand.ZapretRemove:
                    if (!StopZapretLocked()) return Error("COMPONENT_STOP");
                    return ZapretStore.Remove(ComponentRoot);
                case CoreCommand.ZapretStart:
                    if (_zapret != null) return _zapretMode == request.ZapretMode ?
                        new(true, ZapretInstalled: true, ZapretMode: _zapretMode, OwnedByCaller: true) : Error("BUSY");
                    if (!VerifyComponent()) return Error("COMPONENT_MISSING");
                    StartZapretLocked(client, request.ZapretMode);
                    return new(true, ZapretInstalled: true, ZapretMode: _zapretMode, OwnedByCaller: true);
                default:
                    return Error("COMPONENT_REQUEST");
            }
        }
        catch
        {
            if (request.Command == CoreCommand.ZapretStart) StopZapretLocked();
            return Error("COMPONENT_FAILED");
        }
    }

    private static unsafe (int Index, bool Hardware) Uplink(NetworkInterface adapter)
    {
        if (adapter.OperationalStatus != OperationalStatus.Up || adapter.NetworkInterfaceType is not
            (NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211 or
             NetworkInterfaceType.Wwanpp or NetworkInterfaceType.Wwanpp2) ||
            !Guid.TryParse(adapter.Id, out var guid)) return default;
        MIB_IF_ROW2 row = default;
        if (PInvoke.ConvertInterfaceGuidToLuid(&guid, &row.InterfaceLuid) != 0 ||
            PInvoke.GetIfEntry2(&row) != 0 || !row.InterfaceAndOperStatusFlags.HardwareInterface ||
            row.InterfaceAndOperStatusFlags.EndPointInterface || row.InterfaceAndOperStatusFlags.FilterInterface)
            return default;
        try
        {
            var properties = adapter.GetIPProperties();
            if (properties.GatewayAddresses.Count == 0 || !adapter.Supports(NetworkInterfaceComponent.IPv4))
                return default;
            int index = properties.GetIPv4Properties()?.Index ?? 0;
            return (index, index == row.InterfaceIndex);
        }
        catch (NetworkInformationException)
        {
            return default;
        }
        catch (PlatformNotSupportedException)
        {
            return default;
        }
    }

    internal static int[] UplinkIndexes(IEnumerable<(int Index, bool Hardware)> adapters) =>
        [.. adapters.Where(a => a.Hardware && a.Index > 0).Select(a => a.Index).Distinct().Take(32)];

    private void StartZapretLocked(CoreClientIdentity client, int mode)
    {
        int[] indexes = UplinkIndexes(NetworkInterface.GetAllNetworkInterfaces().Select(Uplink));
        var start = new ProcessStartInfo(ComponentPath(0))
        {
            WorkingDirectory = ComponentRoot, UseShellExecute = false, CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden
        };
        foreach (var argument in ZapretBundle.Arguments(mode, indexes)) start.ArgumentList.Add(argument);
        _zapretOwner = Process.GetProcessById(client.ProcessId);
        if (SafeHasExited(_zapretOwner) || _zapretOwner.SessionId != client.SessionId) throw new InvalidOperationException();
        _zapretJob = CreateKillOnCloseJob();
        _zapret = Process.Start(start) ?? throw new InvalidOperationException();
        if (!AssignProcessToJobObject(_zapretJob, _zapret.Handle))
        {
            _zapret.Kill();
            throw new InvalidOperationException();
        }
        if (_zapret.WaitForExit(450) || SafeHasExited(_zapretOwner) || _isWfpGuardEnabled())
            throw new InvalidOperationException();
        _zapretMode = mode;
    }
}
