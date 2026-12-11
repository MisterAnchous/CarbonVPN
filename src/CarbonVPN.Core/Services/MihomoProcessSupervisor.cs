using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Supervises CarbonVPN's own mihomo.exe child process inside a Win32 Job Object
/// (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) so it automatically terminates if the host crashes.
/// </summary>
public sealed class MihomoProcessSupervisor : IDisposable
{
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;
    private const int JobObjectExtendedLimitInformationClass = 9;

    private readonly object _gate = new();
    private readonly List<string> _recentOutput = [];
    private Process? _process;
    private IntPtr _jobHandle = IntPtr.Zero;
    private MihomoApiClient? _apiClient;
    private string? _activeWorkDir;
    private string? _activeConfigPath;
    private volatile bool _intentionalStop;
    private volatile bool _startupCompleted;
    private bool _disposed;

    public event Action<int, string>? UnexpectedExit;

    public bool IsRunning
    {
        get
        {
            lock (_gate)
            {
                return _process is not null && !_process.HasExited;
            }
        }
    }

    public int? ProcessId
    {
        get
        {
            lock (_gate)
            {
                return _process is { HasExited: false } p ? p.Id : null;
            }
        }
    }

    public MihomoApiClient? ApiClient
    {
        get
        {
            lock (_gate)
            {
                return _apiClient;
            }
        }
    }

    public async Task StartAsync(
        string yaml,
        string workDir,
        string mihomoPath,
        int apiPort,
        string apiSecret,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (!File.Exists(mihomoPath))
        {
            throw new FileNotFoundException($"Mihomo executable not found at '{mihomoPath}'.", mihomoPath);
        }

        await StopAsync().ConfigureAwait(false);

        Directory.CreateDirectory(workDir);
        string configPath = Path.Combine(workDir, "config.yaml");
        WriteConfigAtomic(configPath, yaml);

        IntPtr job = CreateKillOnCloseJob();
        Process? proc = null;
        MihomoApiClient? api = null;
        bool resourcesPublished = false;

        try
        {
            lock (_recentOutput)
            {
                _recentOutput.Clear();
            }

            ProcessStartInfo psi = new()
            {
                FileName = mihomoPath,
                Arguments = $"-d \"{workDir}\" -f \"{configPath}\"",
                WorkingDirectory = workDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            _intentionalStop = false;
            _startupCompleted = false;

            proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            proc.OutputDataReceived += (_, e) => CaptureLine(e.Data);
            proc.ErrorDataReceived += (_, e) => CaptureLine(e.Data);
            proc.Exited += (_, _) => HandleProcessExited(proc);

            if (!proc.Start())
            {
                throw new InvalidOperationException("Failed to start mihomo.exe process.");
            }

            if (job != IntPtr.Zero && !AssignProcessToJobObject(job, proc.Handle))
            {
                int err = Marshal.GetLastWin32Error();
                throw new Win32Exception(err, $"Failed to assign mihomo.exe (PID {proc.Id}) to Job Object.");
            }

            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            api = new MihomoApiClient(apiPort, apiSecret);

            lock (_gate)
            {
                _jobHandle = job;
                _process = proc;
                _apiClient = api;
                _activeWorkDir = workDir;
                _activeConfigPath = configPath;
                resourcesPublished = true;
            }

            await WaitForApiReadyAsync(proc, api, ct).ConfigureAwait(false);
            _startupCompleted = true;
        }
        catch
        {
            if (resourcesPublished)
            {
                await StopAsync().ConfigureAwait(false);
            }
            else
            {
                if (proc is not null)
                {
                    try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
                    proc.Dispose();
                }
                api?.Dispose();
                CloseHandle(job);
            }

            throw;
        }
    }

    public async Task StopAsync()
    {
        Process? proc;
        MihomoApiClient? api;
        IntPtr job;

        lock (_gate)
        {
            _intentionalStop = true;
            _startupCompleted = false;
            proc = _process;
            api = _apiClient;
            job = _jobHandle;
            _process = null;
            _apiClient = null;
            _jobHandle = IntPtr.Zero;
            _activeWorkDir = null;
            _activeConfigPath = null;
        }

        api?.Dispose();

        if (proc is not null)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    using CancellationTokenSource cts = new(TimeSpan.FromSeconds(5));
                    await proc.WaitForExitAsync(cts.Token).ConfigureAwait(false);
                }
            }
            catch
            {
                // Best effort stop of our own child process.
            }
            finally
            {
                proc.Dispose();
            }
        }

        if (job != IntPtr.Zero)
        {
            CloseHandle(job);
        }
    }

    public async Task SwitchSelectorAsync(string group, string target, CancellationToken ct = default)
    {
        MihomoApiClient? api = ApiClient;
        if (api is null || !IsRunning)
        {
            throw new InvalidOperationException("Mihomo core is not running.");
        }

        await api.SelectProxyAsync(group, target, ct).ConfigureAwait(false);
    }

    public Task HotReloadAsync(string yaml, CancellationToken ct = default) =>
        HotReloadAsync(yaml, force: false, ct);

    public async Task HotReloadAsync(string yaml, bool force, CancellationToken ct = default)
    {
        MihomoApiClient? api;
        string? configPath;
        string? workDir;

        lock (_gate)
        {
            api = _apiClient;
            configPath = _activeConfigPath;
            workDir = _activeWorkDir;
        }

        if (api is null || string.IsNullOrWhiteSpace(configPath) || string.IsNullOrWhiteSpace(workDir) || !IsRunning)
        {
            throw new InvalidOperationException("Mihomo core is not running.");
        }

        WriteConfigAtomic(configPath, yaml);
        await api.PutConfigsAsync(configPath, force: force, ct).ConfigureAwait(false);
    }

    private async Task WaitForApiReadyAsync(Process proc, MihomoApiClient api, CancellationToken ct)
    {
        Stopwatch sw = Stopwatch.StartNew();
        TimeSpan timeout = TimeSpan.FromSeconds(12);

        while (sw.Elapsed < timeout)
        {
            ct.ThrowIfCancellationRequested();

            if (proc.HasExited)
            {
                string log = GetRecentLogs();
                throw new InvalidOperationException(
                    $"Mihomo exited prematurely with code {proc.ExitCode}. Output: {log}");
            }

            try
            {
                string? version = await api.GetVersionAsync(ct).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(version))
                {
                    return;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // API not ready yet; retry briefly.
            }

            await Task.Delay(150, ct).ConfigureAwait(false);
        }

        string recent = GetRecentLogs();
        throw new TimeoutException($"Timed out waiting for Mihomo API to become ready. Output: {recent}");
    }

    private void HandleProcessExited(Process exitedProc)
    {
        if (!_startupCompleted || _intentionalStop || _disposed)
        {
            return;
        }

        lock (_gate)
        {
            if (!ReferenceEquals(_process, exitedProc))
            {
                return;
            }
        }

        int exitCode = -1;
        try
        {
            exitCode = exitedProc.ExitCode;
        }
        catch
        {
            // Ignore exit code read race.
        }

        UnexpectedExit?.Invoke(exitCode, GetRecentLogs());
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
            return string.Join(Environment.NewLine, _recentOutput);
        }
    }

    private static void WriteConfigAtomic(string configPath, string yaml)
    {
        string dir = Path.GetDirectoryName(configPath)!;
        Directory.CreateDirectory(dir);
        string tempPath = Path.Combine(dir, $"config.yaml.tmp.{Guid.NewGuid():N}");
        File.WriteAllText(tempPath, yaml, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, configPath, overwrite: true);
    }

    private static IntPtr CreateKillOnCloseJob()
    {
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create Win32 Job Object.");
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
                throw new Win32Exception(err, "Failed to configure JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        return job;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            StopAsync().GetAwaiter().GetResult();
        }
        catch
        {
            // Ignore errors during Dispose.
        }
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
