using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using CarbonVPN.Protection;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace CarbonVPN.Core.Services;

public sealed record RunningCopy(string Path, string Version);

public sealed record SingleInstanceMessage(string Action, string? Uri = null);

/// <summary>
/// Per-user ACL-protected Named Pipe channel for forwarding deep-link URIs and activation signals
/// from secondary launches to the running CarbonVPN desktop instance.
/// </summary>
public static class SingleInstanceChannel
{
    public const int MaxMessageBytes = 64 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public static string ResolveDefaultPipeName()
    {
        string identityKey = Environment.UserName;
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using WindowsIdentity identity = WindowsIdentity.GetCurrent();
                if (identity.User is { } sid)
                {
                    identityKey = sid.Value;
                }
            }
            catch
            {
                // Fall back to user name.
            }
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(identityKey));
        return "CarbonVPN.SingleInstance." + Convert.ToHexStringLower(hash.AsSpan(0, 8));
    }

    public static Task StartServerAsync(
        Action<SingleInstanceMessage> onMessage,
        CancellationToken ct,
        string? pipeNameOverride = null)
    {
        ArgumentNullException.ThrowIfNull(onMessage);
        string pipeName = string.IsNullOrWhiteSpace(pipeNameOverride)
            ? ResolveDefaultPipeName()
            : pipeNameOverride.Trim();

        return Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                NamedPipeServerStream? server = null;
                try
                {
                    server = CreateServerPipe(pipeName);
                    await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                    SingleInstanceMessage? msg = await ReadMessageAsync(server, ct).ConfigureAwait(false);
                    if (msg is not null && !string.IsNullOrWhiteSpace(msg.Action))
                    {
                        try
                        {
                            onMessage(msg);
                        }
                        catch
                        {
                            // Never let a consumer error tear down the single-instance listener.
                        }
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch
                {
                    try { await Task.Delay(50, ct).ConfigureAwait(false); }
                    catch (OperationCanceledException) { break; }
                }
                finally
                {
                    server?.Dispose();
                }
            }
        }, ct);
    }

    // A normal second launch can activate a different portable copy. Identify
    // the receiving process on the same user-verified pipe, without sending
    // the launcher's path or changing the existing IPC contract.
    public static bool TryActivate(out RunningCopy? other, string? pipeNameOverride = null)
    {
        other = null;
        uint pid = 0;
        bool sent = TrySend(new SingleInstanceMessage("activate"), null, pipeNameOverride, pipe =>
        {
            if (!OperatingSystem.IsWindows() || !VerifyCurrentUserPipeOwner(pipe)) return false;
            CoreServiceClient.TryGetPipeServerPid(pipe, out pid);
            return true;
        });
        if (!sent || pid == 0) return sent;
        try
        {
            using var running = Process.GetProcessById(checked((int)pid));
            other = DescribeRunningCopy(Environment.ProcessPath, running.MainModule?.FileName, AutostartService.OtherVersion);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Access to an elevated process can be restricted. Activation already succeeded.
        }
        return true;
    }

    internal static RunningCopy? DescribeRunningCopy(string? current, string? running, Func<string, string?> versionOf)
    {
        if (string.IsNullOrEmpty(current) || string.IsNullOrEmpty(running) ||
            !Path.IsPathFullyQualified(running) || running.StartsWith(@"\\", StringComparison.Ordinal) ||
            !Path.GetFileName(running).Equals("CarbonVPN.exe", StringComparison.OrdinalIgnoreCase) ||
            current.Equals(running, StringComparison.OrdinalIgnoreCase) || versionOf(running) is not { } version)
            return null;
        return new(running, version);
    }

    public static bool TrySend(
        SingleInstanceMessage message,
        TimeSpan? timeout = null,
        string? pipeNameOverride = null) =>
        TrySend(message, timeout, pipeNameOverride, verifyServerOwner: null);

    internal static bool TrySend(
        SingleInstanceMessage message,
        TimeSpan? timeout,
        string? pipeNameOverride,
        Func<NamedPipeClientStream, bool>? verifyServerOwner)
    {
        ArgumentNullException.ThrowIfNull(message);
        string pipeName = string.IsNullOrWhiteSpace(pipeNameOverride)
            ? ResolveDefaultPipeName()
            : pipeNameOverride.Trim();

        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(message, JsonOptions);
        if (payload.Length == 0 || payload.Length > MaxMessageBytes)
        {
            return false;
        }

        int timeoutMs = (int)Math.Clamp((timeout ?? TimeSpan.FromMilliseconds(1500)).TotalMilliseconds, 100, 10_000);
        try
        {
            // Explicitly drop impersonation (SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS)
            // and restrict connection + owner verification to the current Windows user.
            using NamedPipeClientStream client = OperatingSystem.IsWindows()
                ? new NamedPipeClientStream(
                    ".",
                    pipeName,
                    PipeAccessRights.WriteData | PipeAccessRights.ReadPermissions,
                    PipeOptions.None,
                    TokenImpersonationLevel.Anonymous,
                    HandleInheritability.None)
                : new NamedPipeClientStream(
                    ".",
                    pipeName,
                    PipeDirection.Out,
                    PipeOptions.CurrentUserOnly,
                    TokenImpersonationLevel.Anonymous,
                    HandleInheritability.None);
            client.Connect(timeoutMs);

            if (OperatingSystem.IsWindows())
            {
                bool ownerTrusted = verifyServerOwner is not null
                    ? verifyServerOwner(client)
                    : VerifyCurrentUserPipeOwner(client);
                if (!ownerTrusted)
                {
                    return false;
                }
            }
            else if (verifyServerOwner is not null && !verifyServerOwner(client))
            {
                return false;
            }

            byte[] header = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
            client.Write(header, 0, header.Length);
            client.Write(payload, 0, payload.Length);
            client.Flush();
            return true;
        }
        catch
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    internal static bool VerifyCurrentUserPipeOwner(NamedPipeClientStream pipe, SecurityIdentifier? expectedOwner = null)
    {
        try
        {
            SecurityIdentifier? expected = expectedOwner;
            if (expected is null)
            {
                using WindowsIdentity identity = WindowsIdentity.GetCurrent();
                expected = identity.User;
            }

            if (expected is null)
            {
                return false;
            }

            PipeSecurity security = pipe.GetAccessControl();
            SecurityIdentifier? actualOwner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            return actualOwner is not null && actualOwner.Equals(expected);
        }
        catch
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    internal static PipeSecurity CreateCurrentUserPipeSecurity(SecurityIdentifier userSid)
    {
        ArgumentNullException.ThrowIfNull(userSid);

        PipeSecurity security = new();
        security.SetOwner(userSid);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AnonymousSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(
            userSid,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        return security;
    }

    internal static NamedPipeServerStream CreateServerPipe(string pipeName)
    {
        if (OperatingSystem.IsWindows())
        {
            // Fail closed on Windows: never fall back to a default/unprotected pipe ACL.
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            SecurityIdentifier userSid = identity.User
                ?? throw new InvalidOperationException("Unable to resolve current Windows user SID for single-instance pipe ACL.");

            PipeSecurity security = CreateCurrentUserPipeSecurity(userSid);
            return NamedPipeServerStreamAcl.Create(
                pipeName,
                PipeDirection.In,
                maxNumberOfServerInstances: 4,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,
                inBufferSize: 0,
                outBufferSize: 0,
                security);
        }

        return new NamedPipeServerStream(
            pipeName,
            PipeDirection.In,
            maxNumberOfServerInstances: 4,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
    }

    private static async Task<SingleInstanceMessage?> ReadMessageAsync(Stream stream, CancellationToken ct)
    {
        using CancellationTokenSource readTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readTimeout.CancelAfter(TimeSpan.FromSeconds(2));

        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, readTimeout.Token).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaxMessageBytes)
        {
            return null;
        }

        byte[] payload = new byte[length];
        await stream.ReadExactlyAsync(payload, readTimeout.Token).ConfigureAwait(false);
        return JsonSerializer.Deserialize<SingleInstanceMessage>(payload, JsonOptions);
    }
}
