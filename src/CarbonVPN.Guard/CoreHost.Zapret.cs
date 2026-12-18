using System.Diagnostics;
using System.Net.NetworkInformation;
using CarbonVPN.Protection;

namespace CarbonVPN.Guard;

internal sealed partial class CoreHost
{
    private Process? _zapret;
    private Process? _zapretOwner;
    private IntPtr _zapretJob;
    private int _zapretMode;

    private static string ComponentRoot => Path.Combine(GuardProtocol.CoreWorkRoot, "zapret-" + ZapretBundle.Version);
    private static string ComponentPath(int index) => Path.Combine(ComponentRoot, ZapretBundle.Files[index].Name);

    private static bool VerifyComponent()
    {
        for (int i = 0; i < ZapretBundle.Files.Length; ++i)
        {
            var path = ComponentPath(i);
            var file = new FileInfo(path);
            if (!file.Exists || file.Length is <= 0 or > ZapretBundle.MaxFile ||
                file.Attributes.HasFlag(FileAttributes.ReparsePoint) || !ZapretBundle.Matches(i, File.ReadAllBytes(path)))
                return false;
        }
        // Lua supports automatic .gz discovery. Do not permit side-loaded files,
        // DLLs or scripts, even if they have the same base name.
        return Directory.EnumerateFileSystemEntries(ComponentRoot).All(path =>
            ZapretBundle.Files.Any(f => f.Name.Equals(Path.GetFileName(path), StringComparison.OrdinalIgnoreCase)));
    }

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
            if (_isWfpGuardEnabled() && request.Command is CoreCommand.ZapretStart or CoreCommand.ZapretFile)
                return Error("COMPONENT_GUARD");
            if (request.Command == CoreCommand.ZapretStatus && _zapret != null)
                return new(true, ZapretInstalled: true, ZapretMode: _zapretMode, OwnedByCaller: true);

            CorePipeSecurity.EnsureProtectedDirectory(ComponentRoot);
            switch (request.Command)
            {
                case CoreCommand.ZapretStatus:
                    return new(true, ZapretInstalled: VerifyComponent());
                case CoreCommand.ZapretFile:
                    if (_zapret != null) return Error("BUSY");
                    var target = ComponentPath(request.Component);
                    string temp = Path.Combine(ComponentRoot, Guid.NewGuid().ToString("N") + ".part");
                    try
                    {
                        using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                            stream.Write(request.FileBytes!);
                        File.Move(temp, target, true);
                    }
                    finally { File.Delete(temp); }
                    return new(true);
                case CoreCommand.ZapretRemove:
                    if (!StopZapretLocked()) return Error("COMPONENT_STOP");
                    for (int i = 0; i < ZapretBundle.Files.Length; ++i) File.Delete(ComponentPath(i));
                    Directory.Delete(ComponentRoot, false);
                    return new(true);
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

    private void StartZapretLocked(CoreClientIdentity client, int mode)
    {
        // Only physical uplink classes with a gateway. Exclude tunnelling
        // interfaces and loopback so inner VPN traffic cannot be modified.
        int[] indexes = [.. NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType is
                NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211 or
                NetworkInterfaceType.Wwanpp or NetworkInterfaceType.Wwanpp2)
            .Where(n => !n.Name.Contains("tun", StringComparison.OrdinalIgnoreCase) &&
                        !n.Description.Contains("tunnel", StringComparison.OrdinalIgnoreCase))
            .Select(n => n.GetIPProperties())
            .Where(p => p.GatewayAddresses.Count > 0)
            .Select(p => p.GetIPv4Properties()?.Index ?? 0)
            .Where(id => id > 0).Distinct()];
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
