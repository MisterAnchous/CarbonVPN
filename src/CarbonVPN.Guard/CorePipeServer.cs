using System.Buffers;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using CarbonVPN.Core.Localization;
using CarbonVPN.Protection;
using Microsoft.Win32.SafeHandles;

namespace CarbonVPN.Guard;

/// <summary>
/// Authenticated Named Pipe server exposing CoreHost operations to verified local CarbonVPN.exe clients.
/// </summary>
internal sealed class CorePipeServer : IDisposable
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;
    private const int TokenUserClass = 1;

    private readonly string _pipeName;
    private readonly PipeSecurity _pipeSecurity;
    private readonly CoreHost _host;
    private readonly Func<NamedPipeServerStream, CoreClientIdentity> _clientVerifier;
    private readonly Action<CoreCommand, CoreIpcResponse>? _onCommandHandled;
    private readonly CancellationTokenSource _cts = new();
    private readonly int _listeners;
    private Task? _loopTask;
    private bool _disposed;

    internal CorePipeServer(
        string pipeName,
        PipeSecurity pipeSecurity,
        CoreHost host,
        Func<NamedPipeServerStream, CoreClientIdentity> clientVerifier,
        Action<CoreCommand, CoreIpcResponse>? onCommandHandled = null,
        bool singleParent = false)
    {
        // The private portable pipe belongs to one pinned parent. It has
        // no need for CreateNewInstance access on a non-SYSTEM account.
        _listeners = singleParent ? 1 : 8;
        _pipeName = pipeName;
        _pipeSecurity = pipeSecurity;
        _host = host;
        _clientVerifier = clientVerifier;
        _onCommandHandled = onCommandHandled;
    }

    internal void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_loopTask != null) return;
        var pipes = new List<NamedPipeServerStream>(_listeners);
        try
        {
            // Reserve the name atomically, then create all listeners before
            // accepting clients. A stalled peer must not own the whole channel.
            for (int i = 0; i < _listeners; i++)
                pipes.Add(NamedPipeServerStreamAcl.Create(
                    _pipeName, PipeDirection.InOut, _listeners, PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | (i == 0 ? PipeOptions.FirstPipeInstance : PipeOptions.None),
                    65536, 65536, _pipeSecurity));
        }
        catch
        {
            foreach (var pipe in pipes) pipe.Dispose();
            throw;
        }
        _loopTask = Task.WhenAll(pipes.Select(pipe => ServeAsync(pipe, _cts.Token)));
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        using (pipe)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
                    using CancellationTokenSource reqTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    reqTimeout.CancelAfter(TimeSpan.FromSeconds(10));

                    CoreClientIdentity client;
                    try
                    {
                        client = _clientVerifier(pipe);
                    }
                    catch (UnauthorizedAccessException)
                    {
                        await CoreProtocol.WriteMessageAsync(
                            pipe,
                            new CoreIpcResponse(
                                Ok: false,
                                ErrorCode: "UNAUTHORIZED",
                                ErrorMessage: AppLocalization.T("core.pipe.authRejected")),
                            CoreProtocol.MaxResponseBytes,
                            reqTimeout.Token).ConfigureAwait(false);
                        await WaitForClientCloseAsync(pipe, reqTimeout.Token, rejected: true).ConfigureAwait(false);
                        continue;
                    }

                    CoreIpcRequest request = await CoreProtocol
                        .ReadRequestAsync(pipe, CoreProtocol.MaxRequestBytes, reqTimeout.Token)
                        .ConfigureAwait(false);

                    CoreIpcResponse response = _host.HandleRequest(client, request);
                    await CoreProtocol
                        .WriteMessageAsync(pipe, response, CoreProtocol.MaxResponseBytes, reqTimeout.Token)
                        .ConfigureAwait(false);
                    await WaitForClientCloseAsync(pipe, reqTimeout.Token).ConfigureAwait(false);

                    _onCommandHandled?.Invoke(request.Command, response);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch
                {
                    // Drop malformed or abruptly disconnected client and resume serving cleanly.
                }
                finally
                {
                    // Always reset the server pipe instance (even when State == Broken and IsConnected == false).
                    try { pipe.Disconnect(); }
                    catch (Exception ex) when (ex is IOException or InvalidOperationException) { }
                }
            }
        }
    }

    internal static async Task WaitForClientCloseAsync(NamedPipeServerStream pipe, CancellationToken ct, bool rejected = false)
    {
        // Wait briefly for the client to finish reading the response and close its handle
        // before DisconnectNamedPipe runs (which would otherwise discard unread bytes).
        using CancellationTokenSource drainCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        drainCts.CancelAfter(rejected ? 25 : 500);
        // A rejected peer may still be writing its first request. Discard at most
        // one bounded frame without parsing it, then read once more for EOF.
        int remaining = rejected ? sizeof(int) + CoreProtocol.MaxRequestBytes + 1 : 1;
        int chunk = rejected ? 16384 : 1;
        byte[] drain = ArrayPool<byte>.Shared.Rent(chunk);
        try
        {
            while (remaining > 0 && !drainCts.IsCancellationRequested)
            {
                int read = await pipe.ReadAsync(drain.AsMemory(0, Math.Min(remaining, chunk)), drainCts.Token)
                    .ConfigureAwait(false);
                if (read == 0) break;
                remaining -= read;
            }
        }
        catch (OperationCanceledException) when (drainCts.IsCancellationRequested) { }
        catch (IOException) { /* Peer closed the pipe. */ }
        finally
        {
            ArrayPool<byte>.Shared.Return(drain);
        }
    }

    internal static CoreClientIdentity VerifyServiceClient(
        NamedPipeServerStream pipe,
        string expectedClientPath,
        bool requireTrustedInstall,
        int? expectedPid = null,
        DateTime? expectedStartTimeUtc = null,
        bool requireNonZeroSession = true)
    {
        if (requireTrustedInstall && !Program.TrustedInstall())
        {
            throw new UnauthorizedAccessException("Installation path failed integrity check.");
        }

        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint rawPid) || rawPid == 0)
        {
            throw new UnauthorizedAccessException("Unable to identify pipe client process.");
        }

        int clientPid = checked((int)rawPid);
        if (expectedPid.HasValue && clientPid != expectedPid.Value)
        {
            throw new UnauthorizedAccessException("Unexpected client PID.");
        }

        return VerifyProcessIdentity(
            clientPid,
            expectedClientPath,
            expectedStartTimeUtc,
            requireNonZeroSession);
    }

    internal static CoreClientIdentity VerifyProcessIdentity(
        int pid,
        string expectedImagePath,
        DateTime? expectedStartTimeUtc = null,
        bool requireNonZeroSession = true)
    {
        if (pid <= 0)
        {
            throw new UnauthorizedAccessException("Invalid PID.");
        }

        if (!ProcessIdToSessionId((uint)pid, out uint sessionId))
        {
            throw new UnauthorizedAccessException("Unable to query process session.");
        }

        if (requireNonZeroSession && sessionId == 0)
        {
            throw new UnauthorizedAccessException("Session 0 clients are not permitted.");
        }

        using SafeProcessHandle processHandle = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
        if (processHandle.IsInvalid)
        {
            throw new UnauthorizedAccessException("Unable to open client process.");
        }

        string imagePath = QueryImagePath(processHandle);
        if (!GuardProtocol.MatchesPath(imagePath, expectedImagePath))
        {
            throw new UnauthorizedAccessException("Client executable path does not match trusted CarbonVPN.exe.");
        }

        if (expectedStartTimeUtc.HasValue)
        {
            if (!GetProcessTimes(processHandle, out long created, out _, out _, out _) ||
                DateTime.FromFileTimeUtc(created) != expectedStartTimeUtc.Value ||
                !GetExitCodeProcess(processHandle, out uint exitCode) || exitCode != 259 /* STILL_ACTIVE */)
            {
                throw new UnauthorizedAccessException("Client process start time mismatch.");
            }
        }

        string? userSid = TryGetProcessUserSid(processHandle);
        return new CoreClientIdentity(pid, checked((int)sessionId), imagePath, userSid);
    }

    internal static SecurityIdentifier? TryGetProcessUserSecurityIdentifier(int pid)
    {
        using SafeProcessHandle processHandle = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
        if (processHandle.IsInvalid)
        {
            return null;
        }

        string? sddl = TryGetProcessUserSid(processHandle);
        return string.IsNullOrEmpty(sddl) ? null : new SecurityIdentifier(sddl);
    }

    internal static string QueryImagePath(SafeProcessHandle processHandle)
    {
        char[] buffer = new char[1024];
        uint length = (uint)buffer.Length;
        if (!QueryFullProcessImageName(processHandle, 0, buffer, ref length) || length == 0)
        {
            throw new UnauthorizedAccessException("Unable to query process image name.");
        }

        return new string(buffer, 0, checked((int)length));
    }

    private static string? TryGetProcessUserSid(SafeProcessHandle processHandle)
    {
        if (!OpenProcessToken(processHandle, TokenQuery, out SafeAccessTokenHandle tokenHandle))
        {
            return null;
        }

        using (tokenHandle)
        {
            GetTokenInformation(tokenHandle, TokenUserClass, IntPtr.Zero, 0, out uint needed);
            if (needed == 0 || needed > 65536)
            {
                return null;
            }

            IntPtr buffer = Marshal.AllocHGlobal(checked((int)needed));
            try
            {
                if (!GetTokenInformation(tokenHandle, TokenUserClass, buffer, needed, out _))
                {
                    return null;
                }

                IntPtr sidPtr = Marshal.ReadIntPtr(buffer);
                if (sidPtr == IntPtr.Zero)
                {
                    return null;
                }

                return new SecurityIdentifier(sidPtr).Value;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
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
            _cts.Cancel();
            if (_loopTask?.Wait(1600) == false)
                System.Diagnostics.Trace.TraceWarning("Timed out stopping the core pipe server");
        }
        catch (AggregateException ex)
        {
            foreach (var error in ex.Flatten().InnerExceptions)
                if (error is not OperationCanceledException)
                    System.Diagnostics.Trace.TraceWarning("Core pipe shutdown failed ({0})", error.GetType().Name);
        }
        finally
        {
            _cts.Dispose();
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeProcess(SafeProcessHandle process, out uint code);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(SafeProcessHandle process, out long creation, out long exit,
        out long kernelTime, out long userTime);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(
        SafeProcessHandle hProcess,
        uint dwFlags,
        [Out] char[] lpExeName,
        ref uint lpdwSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(
        SafeProcessHandle processHandle,
        uint desiredAccess,
        out SafeAccessTokenHandle tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        SafeAccessTokenHandle tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);
}
