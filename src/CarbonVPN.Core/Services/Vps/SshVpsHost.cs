using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace CarbonVPN.Core.Services;

internal sealed record VpsEndpoint(string Address, int Port, string Country)
{
    internal static VpsEndpoint Parse(string? address, int port, string? country)
    {
        if (address?.Length is not (>= 7 and <= 15) || port is < 1 or > 65535 or 443 ||
            country is not { Length: 2 } || !country.All(char.IsAsciiLetterUpper) ||
            !IPAddress.TryParse(address, out var value) || value.AddressFamily != AddressFamily.InterNetwork ||
            address != value.ToString()) throw new VpsException("input");
        var b = value.GetAddressBytes();
        if (b[0] is 0 or 10 or 127 or >= 224 || b[0] == 169 && b[1] == 254 ||
            b[0] == 100 && b[1] is >= 64 and <= 127 || b[0] == 172 && b[1] is >= 16 and <= 31 ||
            b[0] == 192 && b[1] == 168 || b[0] == 198 && b[1] is 18 or 19) throw new VpsException("input");
        return new(address, port, country);
    }

    internal static bool Matches(string? expected, string actual) =>
        expected?.Length == 50 && expected.StartsWith("SHA256:", StringComparison.Ordinal) &&
        CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), Encoding.ASCII.GetBytes(actual));
}

internal sealed class VpsException(string code) : Exception
{
    internal string Code { get; } = code;
}

internal enum VpsOperation { Inspect, Deploy, Refresh, Commit, Rollback, Remove }
internal sealed record VpsInspection(bool Existing, int MemoryMb, int FreeMb);
internal interface IVpsHost : IDisposable
{
    Task<string> FingerprintAsync(VpsEndpoint endpoint, CancellationToken ct);
    Task<VpsInspection> InspectAsync(VpsEndpoint endpoint, string verified, byte[] password, CancellationToken ct);
    Task<int> DeployAsync(byte[]? config, CancellationToken ct);
    Task FinishAsync(VpsOperation operation, CancellationToken ct);
}

internal sealed class SshVpsHost(string dataDir) : IVpsHost
{
    private SshClient? _client;
    private AuthenticationMethod? _login;
    private string? _receipt;
    private string _owner = Guid.NewGuid().ToString("N");
    private readonly string _transaction = Guid.NewGuid().ToString("N");
    private static readonly Lazy<string> Script = new(() =>
    {
        using var stream = typeof(SshVpsHost).Assembly.GetManifestResourceStream("DeployServer.sh")
            ?? throw new InvalidDataException();
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Replace("\r\n", "\n").Replace("'", "'\\''");
    });

    private static SshClient Create(VpsEndpoint endpoint, AuthenticationMethod method)
    {
        var info = new ConnectionInfo(endpoint.Address, endpoint.Port, "root", method)
            { Timeout = TimeSpan.FromSeconds(12), RetryAttempts = 1 };
        return new SshClient(info) { KeepAliveInterval = TimeSpan.FromSeconds(25) };
    }

    public async Task<string> FingerprintAsync(VpsEndpoint endpoint, CancellationToken ct)
    {
        using var dummy = new NoneAuthenticationMethod("root");
        using var client = Create(endpoint, dummy);
        string? actual = null;
        client.HostKeyReceived += (_, args) =>
        {
            args.CanTrust = false; // Stop the handshake before attempting authentication.
            actual = "SHA256:" + args.FingerPrintSHA256;
        };
        try { await client.ConnectAsync(ct).ConfigureAwait(false); }
        catch (SshException) when (actual != null && !ct.IsCancellationRequested) { }
        return actual ?? throw new VpsException("ssh");
    }

    public async Task<VpsInspection> InspectAsync(VpsEndpoint endpoint, string verified, byte[] password, CancellationToken ct)
    {
        _login = new PasswordAuthenticationMethod("root", password);
        _client = Create(endpoint, _login);
        bool changed = false;
        _client.HostKeyReceived += (_, args) =>
        {
            args.CanTrust = VpsEndpoint.Matches(verified, "SHA256:" + args.FingerPrintSHA256);
            changed |= !args.CanTrust;
        };
        try { await _client.ConnectAsync(ct).ConfigureAwait(false); }
        catch (Exception) when (changed) { throw new VpsException("mismatch"); }
        catch (SshAuthenticationException) { throw new VpsException("auth"); }
        finally { CryptographicOperations.ZeroMemory(password); }
        var id = SHA256.HashData(Encoding.UTF8.GetBytes($"{endpoint.Address}:{endpoint.Port}/{verified}"));
        _receipt = Path.Combine(dataDir, "vps-" + Convert.ToHexStringLower(id) + ".receipt");
        if (File.Exists(_receipt))
        {
            if (new FileInfo(_receipt).Length > 4096) throw new VpsException("receipt");
            _owner = Encoding.ASCII.GetString(ProtectedData.Unprotect(File.ReadAllBytes(_receipt), null,
                DataProtectionScope.CurrentUser));
        }

        string[] fields = (await RunAsync(VpsOperation.Inspect, null, ct).ConfigureAwait(false)).Split(' ');
        if (fields.Length != 4 || fields[0] != "READY" || fields[1] is not ("0" or "1") ||
            !int.TryParse(fields[2], out var mem) || mem < 0 || !int.TryParse(fields[3], out var disk) || disk < 0)
            throw new VpsException("ssh");
        return new(fields[1] == "1", mem, disk);
    }

    public async Task<int> DeployAsync(byte[]? config, CancellationToken ct)
    {
        if (_receipt == null || config is { Length: 0 or > 32768 }) throw new VpsException("input");
        if (config != null)
        {
            // Keep a local ownership receipt even if SSH is lost during finalization.
            try
            {
                PendingFile.Write(_receipt, ProtectedData.Protect(Encoding.ASCII.GetBytes(_owner), null,
                    DataProtectionScope.CurrentUser));
            }
            catch { throw new VpsException("receipt"); }
        }
        var output = await RunAsync(config == null ? VpsOperation.Refresh : VpsOperation.Deploy, config, ct)
            .ConfigureAwait(false);
        if (!output.StartsWith("STAGED ", StringComparison.Ordinal) ||
            !long.TryParse(output.AsSpan(7), out var bytes) || bytes < 0) throw new VpsException("service");
        return (int)Math.Min(int.MaxValue, Math.Ceiling(bytes / 1048576d));
    }

    public async Task FinishAsync(VpsOperation operation, CancellationToken ct)
    {
        string expected = operation switch
        {
            VpsOperation.Commit => "SAVED",
            VpsOperation.Rollback => "ROLLED",
            VpsOperation.Remove => "REMOVED",
            _ => throw new InvalidOperationException()
        };
        if (await RunAsync(operation, null, ct).ConfigureAwait(false) != expected)
            throw new VpsException("ssh");
    }

    internal static string Command(VpsOperation operation, string owner, string transaction)
    {
        if (!Enum.IsDefined(operation) || !Guid.TryParseExact(owner, "N", out _) ||
            !Guid.TryParseExact(transaction, "N", out _) || owner.Length != 32 || transaction.Length != 32)
            throw new VpsException("receipt");
        return "/bin/bash --noprofile --norc -c '" + Script.Value + "' -- " +
            operation.ToString().ToLowerInvariant() + " " + owner + " " + transaction + " 2>/dev/null";
    }

    private async Task<string> RunAsync(VpsOperation operation, byte[]? config, CancellationToken ct)
    {
        if (_client?.IsConnected != true) throw new VpsException("ssh");
        using var cmd = _client.CreateCommand(Command(operation, _owner, _transaction));
        cmd.CommandTimeout = TimeSpan.FromSeconds(operation is VpsOperation.Deploy or VpsOperation.Refresh ? 135 : 30);
        var task = cmd.ExecuteAsync(ct);
        try
        {
            if (config != null)
            {
                using var input = cmd.CreateInputStream();
                await input.WriteAsync(config, ct).ConfigureAwait(false);
            }
            await task.ConfigureAwait(false);
        }
        catch
        {
            if (!task.IsCompleted)
            {
                cmd.CancelAsync();
                try { await task.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
            }
            throw;
        }
        var result = cmd.Result.Trim();
        if (result.Length > 120) throw new VpsException("ssh");
        if (cmd.ExitStatus != 0)
        {
            var code = result.Split('\n')[0].Trim();
            string reason = code.StartsWith("ERR ", StringComparison.Ordinal) ? code[4..] : "";
            throw new VpsException(reason is "rights" or "system" or "tools" or "conflict" or "changed" or
                "busy" or "tcpBusy" or "udpBusy" or "resources" or "curl" or "service" or "rollback" or "cleanup"
                ? reason : "deploy");
        }
        return result;
    }

    public void Dispose()
    {
        _client?.Dispose();
        _login?.Dispose();
    }
}
