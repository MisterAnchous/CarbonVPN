using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using CarbonVPN.Core.Localization;
using CarbonVPN.Protection;

namespace CarbonVPN.Guard;

internal sealed record CoreClientIdentity(
    int ProcessId,
    int SessionId,
    string ImagePath,
    string? UserSid);

/// <summary>
/// Supervises the privileged mihomo.exe core process inside a Win32 Job Object
/// (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) with owner-process tracking and protected config storage.
/// </summary>
internal sealed partial class CoreHost : IDisposable
{
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;
    private const int JobObjectExtendedLimitInformationClass = 9;

    private readonly object _gate = new();
    // Serialize replacements through cleanup, including the config file.
    // Component I/O has independent ownership and must not stall core health.
    private readonly object _commands = new();
    private readonly object _components = new();
    private readonly List<string> _recentOutput = [];
    private readonly string _coreExePath;
    private readonly string _workDir;
    private readonly Func<bool> _isWfpGuardEnabled;
    private readonly Action? _onCoreStopped;
    private readonly bool _enforceProtectedAcl;
    private readonly bool _cleanupWorkDirOnDispose;

    private Process? _process;
    private IntPtr _jobHandle = IntPtr.Zero;
    private Process? _ownerProcess;
    private int _ownerPid;
    private string? _ownerUserSid;
    private string? _activeConfigPath;
    private int _activeApiPort;
    private string? _activeApiSecret;
    private bool _intentionalStop;
    private int _lastUnexpectedOwnerPid;
    private string? _lastUnexpectedOwnerSid;
    private long? _lastUnexpectedOwnerStart;

    private static long? Started(Process? process)
    {
        try { return process?.StartTime.ToUniversalTime().Ticks; }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) { return null; }
    }

    private bool CanReadExit(CoreClientIdentity client)
    {
        if (_lastUnexpectedOwnerPid != client.ProcessId || _lastUnexpectedOwnerSid != client.UserSid ||
            _lastUnexpectedOwnerStart == null) return false;
        try
        {
            using var caller = Process.GetProcessById(client.ProcessId);
            return Started(caller) == _lastUnexpectedOwnerStart;
        }
        catch (ArgumentException) { return false; }
    }
    private int? _lastUnexpectedExitCode;
    private string? _lastUnexpectedLogs;
    private volatile bool _disposed;

    internal CoreHost(
        string coreExePath,
        string workDir,
        Func<bool> isWfpGuardEnabled,
        Action? onCoreStopped = null,
        bool enforceProtectedAcl = true,
        bool cleanupWorkDirOnDispose = false)
    {
        _coreExePath = Path.GetFullPath(coreExePath);
        _workDir = Path.GetFullPath(workDir);
        _isWfpGuardEnabled = isWfpGuardEnabled;
        _onCoreStopped = onCoreStopped;
        _enforceProtectedAcl = enforceProtectedAcl;
        _cleanupWorkDirOnDispose = cleanupWorkDirOnDispose;
    }

    internal bool IsRunning
    {
        get
        {
            lock (_gate)
            {
                return _process is not null && !SafeHasExited(_process);
            }
        }
    }

    internal bool IsManagedCoreForOwner(int ownerPid, int corePid)
    {
        lock (_gate)
        {
            // Only CheckHealth or the command path may detach resources and run cleanup.
            return _process is not null &&
                   !SafeHasExited(_process) &&
                   _process.Id == corePid &&
                   _ownerProcess is not null &&
                   !SafeHasExited(_ownerProcess) &&
                   _ownerPid == ownerPid;
        }
    }

    private sealed record DetachedCoreResources(
        Process? Process,
        IntPtr JobHandle,
        Process? Owner,
        string? ConfigPath);

    internal void CheckHealth()
    {
        if (Monitor.TryEnter(_commands))
        {
            try { CheckCoreHealth(); }
            finally { Monitor.Exit(_commands); }
        }
        if (Monitor.TryEnter(_components))
        {
            try { if (!_disposed) CheckZapretLocked(); }
            finally { Monitor.Exit(_components); }
        }
    }

    private void CheckCoreHealth()
    {
        DetachedCoreResources? detached;
        lock (_gate) detached = _disposed ? null : CheckHealthLocked();
        if (detached != null) FinishDetach(detached);
    }

    private void FinishDetach(DetachedCoreResources detached)
    {
        // Revoke permits before waiting for a process to exit, outside _gate.
        try { _onCoreStopped?.Invoke(); }
        finally { CleanupDetachedResources(detached); }
    }

    internal CoreIpcResponse HandleRequest(CoreClientIdentity client, CoreIpcRequest request)
    {
        using IDisposable? langScope = !string.IsNullOrWhiteSpace(request.Language)
            ? AppLocalization.PushScope(request.Language)
            : null;
        if (request.Version != CoreProtocol.Version)
        {
            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "UNSUPPORTED_VERSION",
                ErrorMessage: AppLocalization.F("core.host.unsupportedVersion", request.Version));
        }

        static CoreIpcResponse Stopping() => new(false, "STOPPING", AppLocalization.T("core.host.stopping"));
        if (request.Command is CoreCommand.ZapretStatus or CoreCommand.ZapretInstall or
            CoreCommand.ZapretStart or CoreCommand.ZapretStop or CoreCommand.ZapretRemove)
        {
            lock (_components) return _disposed ? Stopping() : HandleZapretLocked(client, request);
        }

        if (request.FileBytes != null || request.Component != 0 || request.ZapretMode != 0)
            return new(false, "INVALID_COMMAND");
        lock (_commands)
        {
            if (_disposed) return Stopping();
            CheckCoreHealth();
            DetachedCoreResources? detached = null;
            if (request.Command == CoreCommand.StartCore)
            {
                if (ValidateStart(client, request) is { } error) return error;
                lock (_gate)
                    if (_process != null) detached = DetachCoreLocked(intentional: true);
                if (detached != null) FinishDetach(detached);
                detached = null;
            }

            CoreIpcResponse response;
            lock (_gate)
            {
                response = request.Command switch
                {
                    CoreCommand.Status => HandleStatusLocked(client),
                    CoreCommand.StartCore => HandleStartCoreLocked(client, request),
                    CoreCommand.WriteConfig => HandleWriteConfigLocked(client, request),
                    CoreCommand.StopCore => HandleStopCoreLocked(client, out detached),
                    _ => new CoreIpcResponse(false, "INVALID_COMMAND", AppLocalization.T("core.host.unknownCommand"))
                };
            }
            if (detached != null) FinishDetach(detached);
            return response;
        }
    }

    // _commands keeps the existing owner and session stable during validation.
    private CoreIpcResponse? ValidateStart(CoreClientIdentity client, CoreIpcRequest request)
    {
        if (!CoreYamlValidator.Validate(request.Yaml, request.ApiPort, request.ApiSecret, out string? yamlError))
        {
            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "INVALID_CONFIG",
                ErrorMessage: yamlError ?? AppLocalization.T("core.host.securityValidationFailed"));
        }

        bool currentlyRunning = _process is not null && !SafeHasExited(_process);
        bool liveOtherOwner = currentlyRunning &&
                              _ownerProcess is not null &&
                              !SafeHasExited(_ownerProcess) &&
                              _ownerPid != client.ProcessId;
        if (liveOtherOwner)
        {
            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "BUSY",
                ErrorMessage: AppLocalization.T("core.host.busyOtherInstance"),
                CoreRunning: true,
                OwnedByCaller: false,
                WfpGuardEnabled: _isWfpGuardEnabled());
        }

        if (!File.Exists(_coreExePath))
        {
            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "CORE_MISSING",
                ErrorMessage: AppLocalization.F("core.host.coreExeMissing", _coreExePath));
        }

        if (_enforceProtectedAcl && (File.GetAttributes(_coreExePath) & FileAttributes.ReparsePoint) != 0)
        {
            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "UNTRUSTED_CORE",
                ErrorMessage: AppLocalization.T("core.host.coreExeUntrusted"));
        }

        return null;
    }

    private CoreIpcResponse HandleStatusLocked(CoreClientIdentity client)
    {
        bool running = _process is not null && !SafeHasExited(_process);
        bool owned = running && _ownerPid == client.ProcessId && _ownerProcess is not null && !SafeHasExited(_ownerProcess);
        bool canRead = !running && CanReadExit(client);
        int? lastExit = canRead ? _lastUnexpectedExitCode : null;
        string? recentLogs = owned
            ? GetRecentLogs()
            : (canRead ? _lastUnexpectedLogs : null);

        return new CoreIpcResponse(
            Ok: true,
            ProtocolVersion: CoreProtocol.Version,
            CoreRunning: running,
            CorePid: owned ? _process!.Id : 0,
            ConfigPath: owned ? _activeConfigPath : null,
            OwnedByCaller: owned,
            WfpGuardEnabled: _isWfpGuardEnabled(),
            LastExitCode: lastExit,
            RecentLogs: recentLogs);
    }

    private CoreIpcResponse HandleStartCoreLocked(
        CoreClientIdentity client,
        CoreIpcRequest request)
    {
        Process? ownerProc = null;
        Process? proc = null;
        IntPtr job = IntPtr.Zero;
        string configPath = Path.Combine(_workDir, "config.yaml");

        try
        {
            ownerProc = Process.GetProcessById(client.ProcessId);
            if (SafeHasExited(ownerProc))
            {
                throw new InvalidOperationException(AppLocalization.T("core.host.clientExited"));
            }

            CorePipeSecurity.EnsureProtectedDirectory(_workDir, _enforceProtectedAcl);
            WriteConfigAtomic(configPath, request.Yaml!);

            job = CreateKillOnCloseJob();
            lock (_recentOutput)
            {
                _recentOutput.Clear();
            }

            ProcessStartInfo psi = new()
            {
                FileName = _coreExePath,
                WorkingDirectory = _workDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            psi.ArgumentList.Add("-d");
            psi.ArgumentList.Add(_workDir);
            psi.ArgumentList.Add("-f");
            psi.ArgumentList.Add(configPath);

            _intentionalStop = false;
            _lastUnexpectedOwnerPid = 0;
            _lastUnexpectedExitCode = null;
            _lastUnexpectedLogs = null;

            proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            proc.OutputDataReceived += (_, e) => CaptureLine(e.Data);
            proc.ErrorDataReceived += (_, e) => CaptureLine(e.Data);
            proc.Exited += (_, _) => OnCoreProcessExited(proc);

            if (!proc.Start())
            {
                throw new InvalidOperationException(AppLocalization.T("core.host.mihomoStartFailed"));
            }

            if (!AssignProcessToJobObject(job, proc.Handle))
            {
                int err = Marshal.GetLastWin32Error();
                throw new Win32Exception(err, AppLocalization.F("core.host.jobAttachFailed", proc.Id));
            }

            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            _jobHandle = job;
            _process = proc;
            _ownerProcess = ownerProc;
            _ownerPid = client.ProcessId;
            _ownerUserSid = client.UserSid;
            _activeConfigPath = configPath;
            _activeApiPort = request.ApiPort;
            _activeApiSecret = request.ApiSecret;

            return new CoreIpcResponse(
                Ok: true,
                ProtocolVersion: CoreProtocol.Version,
                CoreRunning: true,
                CorePid: proc.Id,
                ConfigPath: configPath,
                OwnedByCaller: true,
                WfpGuardEnabled: _isWfpGuardEnabled());
        }
        catch (Exception ex)
        {
            if (proc is not null)
            {
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
                proc.Dispose();
            }
            if (job != IntPtr.Zero)
            {
                CloseHandle(job);
            }
            ownerProc?.Dispose();
            TryDeleteFile(configPath);

            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "START_FAILED",
                ErrorMessage: CoreErrorSanitizer.SanitizeUiError(ex.Message),
                WfpGuardEnabled: _isWfpGuardEnabled());
        }
    }

    private CoreIpcResponse HandleWriteConfigLocked(CoreClientIdentity client, CoreIpcRequest request)
    {
        if (_process is null || SafeHasExited(_process))
        {
            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "NOT_RUNNING",
                ErrorMessage: AppLocalization.T("core.host.notRunning"),
                CoreRunning: false,
                WfpGuardEnabled: _isWfpGuardEnabled());
        }

        if (_ownerPid != client.ProcessId || _ownerProcess is null || SafeHasExited(_ownerProcess))
        {
            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "NOT_OWNER",
                ErrorMessage: AppLocalization.T("core.host.notOwnerUpdate"),
                CoreRunning: true,
                OwnedByCaller: false,
                WfpGuardEnabled: _isWfpGuardEnabled());
        }

        if (request.ApiPort != _activeApiPort ||
            !string.Equals(request.ApiSecret, _activeApiSecret, StringComparison.Ordinal))
        {
            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "SESSION_MISMATCH",
                ErrorMessage: AppLocalization.T("core.host.sessionMismatch"),
                CoreRunning: true,
                OwnedByCaller: true,
                WfpGuardEnabled: _isWfpGuardEnabled());
        }

        if (!CoreYamlValidator.Validate(request.Yaml, request.ApiPort, request.ApiSecret, out string? yamlError))
        {
            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "INVALID_CONFIG",
                ErrorMessage: yamlError ?? AppLocalization.T("core.host.securityValidationFailed"),
                CoreRunning: true,
                OwnedByCaller: true,
                WfpGuardEnabled: _isWfpGuardEnabled());
        }

        try
        {
            CorePipeSecurity.EnsureProtectedDirectory(_workDir, _enforceProtectedAcl);
            string configPath = _activeConfigPath ?? Path.Combine(_workDir, "config.yaml");
            WriteConfigAtomic(configPath, request.Yaml!);
            _activeConfigPath = configPath;

            return new CoreIpcResponse(
                Ok: true,
                ProtocolVersion: CoreProtocol.Version,
                CoreRunning: true,
                CorePid: _process.Id,
                ConfigPath: configPath,
                OwnedByCaller: true,
                WfpGuardEnabled: _isWfpGuardEnabled());
        }
        catch (Exception ex)
        {
            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "WRITE_FAILED",
                ErrorMessage: CoreErrorSanitizer.SanitizeUiError(ex.Message),
                CoreRunning: true,
                OwnedByCaller: true,
                WfpGuardEnabled: _isWfpGuardEnabled());
        }
    }

    private CoreIpcResponse HandleStopCoreLocked(
        CoreClientIdentity client,
        out DetachedCoreResources? detached)
    {
        detached = null;
        if (_process is null)
        {
            return new CoreIpcResponse(
                Ok: true,
                ProtocolVersion: CoreProtocol.Version,
                CoreRunning: false,
                OwnedByCaller: false,
                WfpGuardEnabled: _isWfpGuardEnabled());
        }

        bool liveOtherOwner = _ownerProcess is not null &&
                              !SafeHasExited(_ownerProcess) &&
                              _ownerPid != client.ProcessId;
        if (liveOtherOwner)
        {
            return new CoreIpcResponse(
                Ok: false,
                ErrorCode: "NOT_OWNER",
                ErrorMessage: AppLocalization.T("core.host.notOwnerStop"),
                CoreRunning: !SafeHasExited(_process),
                OwnedByCaller: false,
                WfpGuardEnabled: _isWfpGuardEnabled());
        }

        detached = DetachCoreLocked(intentional: true);
        return new CoreIpcResponse(
            Ok: true,
            ProtocolVersion: CoreProtocol.Version,
            CoreRunning: false,
            OwnedByCaller: false,
            WfpGuardEnabled: _isWfpGuardEnabled());
    }

    private DetachedCoreResources? CheckHealthLocked()
    {
        if (_process is null)
        {
            return null;
        }

        if (_ownerProcess is not null && SafeHasExited(_ownerProcess))
        {
            // Owning UI process exited or crashed: tear down TUN immediately.
            return DetachCoreLocked(intentional: true);
        }

        if (SafeHasExited(_process))
        {
            RecordUnexpectedExitLocked(_process);
            return DetachCoreLocked(intentional: false);
        }

        return null;
    }

    private void OnCoreProcessExited(Process exitedProc)
    {
        // Do not wait on Process.Dispose inside the Exited callback.
        _ = Task.Run(() =>
        {
            lock (_commands)
            {
                DetachedCoreResources detached;
                lock (_gate)
                {
                    if (_disposed || _intentionalStop || !ReferenceEquals(_process, exitedProc)) return;
                    RecordUnexpectedExitLocked(exitedProc);
                    detached = DetachCoreLocked(intentional: false);
                }
                FinishDetach(detached);
            }
        });
    }

    private void RecordUnexpectedExitLocked(Process exitedProc)
    {
        if (_intentionalStop)
        {
            return;
        }

        int exitCode = -1;
        try { exitCode = exitedProc.ExitCode; } catch { }
        _lastUnexpectedOwnerPid = _ownerPid;
        _lastUnexpectedOwnerSid = _ownerUserSid;
        _lastUnexpectedOwnerStart = Started(_ownerProcess);
        _lastUnexpectedExitCode = exitCode;
        _lastUnexpectedLogs = GetRecentLogs();
    }

    private DetachedCoreResources DetachCoreLocked(bool intentional)
    {
        _intentionalStop = intentional;

        DetachedCoreResources detached = new(_process, _jobHandle, _ownerProcess, _activeConfigPath);

        _process = null;
        _jobHandle = IntPtr.Zero;
        _ownerProcess = null;
        _ownerPid = 0;
        _ownerUserSid = null;
        _activeConfigPath = null;
        _activeApiPort = 0;
        _activeApiSecret = null;

        return detached;
    }

    private static void CleanupDetachedResources(DetachedCoreResources detached)
    {
        if (detached.Process is { } proc)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(5000);
                }
            }
            catch
            {
                // Best effort stop.
            }
            finally
            {
                proc.Dispose();
            }
        }

        if (detached.JobHandle != IntPtr.Zero)
        {
            CloseHandle(detached.JobHandle);
        }

        detached.Owner?.Dispose();

        if (!string.IsNullOrWhiteSpace(detached.ConfigPath))
        {
            TryDeleteFile(detached.ConfigPath);
            TryCleanupTempConfigs(Path.GetDirectoryName(detached.ConfigPath));
        }
    }

    private void CaptureLine(string? line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        lock (_recentOutput)
        {
            _recentOutput.Add(line);
            if (_recentOutput.Count > 50)
            {
                _recentOutput.RemoveAt(0);
            }
        }
    }

    private string GetRecentLogs()
    {
        lock (_recentOutput)
        {
            return CoreErrorSanitizer.SanitizeCoreDiagnostic(string.Join(Environment.NewLine, _recentOutput), maxLength: 512);
        }
    }

    private static bool SafeHasExited(Process process)
    {
        try
        {
            return process.HasExited;
        }
        catch
        {
            return true;
        }
    }

    private static void WriteConfigAtomic(string configPath, string yaml)
    {
        string dir = Path.GetDirectoryName(configPath)!;
        string tempPath = Path.Combine(dir, $"config.yaml.tmp.{Guid.NewGuid():N}");
        try
        {
            File.WriteAllText(tempPath, yaml, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tempPath, configPath, overwrite: true);
        }
        catch
        {
            TryDeleteFile(tempPath);
            throw;
        }
    }

    private static void TryCleanupTempConfigs(string? dir)
    {
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
        {
            return;
        }

        try
        {
            foreach (string tmp in Directory.GetFiles(dir, "config.yaml.tmp.*"))
            {
                TryDeleteFile(tmp);
            }
        }
        catch
        {
            // Best-effort temp config cleanup.
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Best-effort secret cleanup.
        }
    }

    public void Dispose()
    {
        lock (_commands)
        {
            if (_disposed) return;
            _disposed = true;
            DetachedCoreResources? detached;
            lock (_gate) detached = _process == null ? null : DetachCoreLocked(intentional: true);
            if (detached != null) FinishDetach(detached);
        }
        lock (_components) StopZapretLocked();

        if (_cleanupWorkDirOnDispose)
        {
            try
            {
                if (Directory.Exists(_workDir))
                {
                    Directory.Delete(_workDir, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup of temp portable helper dir.
            }
        }
    }

    private static IntPtr CreateKillOnCloseJob()
    {
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), AppLocalization.T("core.host.jobCreateFailed"));
        }

        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = new()
        {
            BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
            {
                LimitFlags = JobObjectLimitKillOnJobClose
            }
        };

        int size = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr ptr = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.StructureToPtr(info, ptr, fDeleteOld: false);
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformationClass, ptr, (uint)size))
            {
                int err = Marshal.GetLastWin32Error();
                CloseHandle(job);
                throw new Win32Exception(err, AppLocalization.T("core.host.jobConfigFailed"));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        return job;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(
        IntPtr hJob,
        int jobObjectInfoClass,
        IntPtr lpJobObjectInfo,
        uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public nuint MinimumWorkingSetSize;
        public nuint MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public nuint ProcessMemoryLimit;
        public nuint JobMemoryLimit;
        public nuint PeakProcessMemoryUsed;
        public nuint PeakJobMemoryUsed;
    }
}
