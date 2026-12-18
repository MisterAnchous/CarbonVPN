using System.Security.Cryptography;
using System.Text;
using CarbonVPN.Core.Services;
using Renci.SshNet;
using Xunit;
using Xunit.Abstractions;

namespace CarbonVPN.Tests;

// Compiled only on request. The guest boots a disposable Debian image in an
// isolated user network. No production address or subscription is accepted.
public sealed class DebianLabTests(ITestOutputHelper output)
{
    [Fact]
    public async Task IsolatedSshServiceLifecycle()
    {
        string file = Environment.GetEnvironmentVariable("CARBONVPN_DEBIAN_LAB") ??
            throw new InvalidOperationException("The private loopback VM is not running.");
        string[] fields = Encoding.ASCII.GetString(ProtectedData.Unprotect(File.ReadAllBytes(file),
            null, DataProtectionScope.CurrentUser)).Split('\n');
        Assert.Equal(3, fields.Length);
        int port = int.Parse(fields[0]);
        Assert.InRange(port, 1024, 65535);
        string pin = fields[1];
        var endpoint = new VpsEndpoint("127.0.0.1", port, "DE");
        var folder = Directory.CreateTempSubdirectory("CarbonDebian-");
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(16));
        var ct = limit.Token;
        try
        {
            using var package = VpsPackage.Generate("192.0.2.21", "DE");
            using (var preflight = new SshVpsHost(folder.FullName))
            {
                var key = await preflight.FingerprintAsync(endpoint, ct);
                Assert.True(VpsEndpoint.Matches(pin, key));
                var mismatch = await Assert.ThrowsAsync<VpsException>(() =>
                    preflight.InspectAsync(endpoint, "SHA256:" + new string('A', 43), "rejected"u8.ToArray(), ct));
                Assert.Equal("mismatch", mismatch.Code);
            }
            output.WriteLine("SSH host key checked against the guest serial console.");
            // Fixture operations use a second connection pinned to the ephemeral
            // guest. They are never exposed via the production SSH command set.
            using var fixture = new SshClient("127.0.0.1", port, "root", fields[2]);
            fixture.HostKeyReceived += (_, e) => e.CanTrust = VpsEndpoint.Matches(pin, "SHA256:" + e.FingerPrintSHA256);
            await fixture.ConnectAsync(ct);
            async Task Guest(string line)
            {
                using var command = fixture.CreateCommand(
                    "set -eu; test -x /opt/lab-download; test -f /opt/lab.tgz; " + line);
                command.CommandTimeout = TimeSpan.FromSeconds(15);
                await command.ExecuteAsync(ct);
                Assert.Equal(0, command.ExitStatus);
            }
            async Task<SshVpsHost> Connect(bool existing)
            {
                var host = new SshVpsHost(folder.FullName);
                try
                {
                    Assert.True(VpsEndpoint.Matches(pin, await host.FingerprintAsync(endpoint, ct)));
                    byte[] password = Encoding.ASCII.GetBytes(fields[2]);
                    var read = await host.InspectAsync(endpoint, pin, password, ct);
                    Assert.True(password.All(b => b == 0));
                    Assert.Equal(existing, read.Existing);
                    Assert.True(read.FreeMb >= 256 && read.MemoryMb >= 128);
                    return host;
                }
                catch { host.Dispose(); throw; }
            }
            foreach (string protocol in new[] { "tcp", "udp" })
            {
                string kind = protocol == "tcp" ? "SOCK_STREAM" : "SOCK_DGRAM";
                string listen = protocol == "tcp" ? "s.listen();" : "";
                string unit = "carbon-lab-" + protocol;
                await Guest($"systemd-run --quiet --unit={unit} -p RuntimeMaxSec=45 /usr/bin/python3 -c " +
                    $"\"import socket,time;s=socket.socket(socket.AF_INET,socket.{kind});s.bind(('127.0.0.1',443));{listen}time.sleep(40)\"; " +
                    $"for attempt in $(seq 1 50); do if ss -H -l{protocol[0]}n 'sport = :443' | grep -q 443; then exit 0; fi; sleep .1; done; exit 1");
                var portError = await Assert.ThrowsAsync<VpsException>(() => Connect(false));
                Assert.Equal(protocol + "Busy", portError.Code);
                await Guest($"test ! -e /opt/carbonvpn-node; systemctl is-active --quiet {unit}; systemctl stop {unit}");
            }
            output.WriteLine("Existing TCP and UDP listeners left untouched.");
            using (var initial = await Connect(false))
            {
                int mb = await initial.DeployAsync(package.ServerConfig, ct);
                output.WriteLine("Initial service cgroup {0} MiB.", mb);
                Assert.True(mb > 0);
                await initial.FinishAsync(VpsOperation.Rollback, ct);
            }
            using (var setup = await Connect(false))
            {
                int mb = await setup.DeployAsync(package.ServerConfig, ct);
                output.WriteLine("Second service cgroup {0} MiB.", mb);
                await setup.FinishAsync(VpsOperation.Commit, ct);
            }
            using (var other = new SshVpsHost(Path.Combine(folder.FullName, "other")))
            {
                var denied = await Assert.ThrowsAsync<VpsException>(() =>
                    other.InspectAsync(endpoint, pin, Encoding.ASCII.GetBytes(fields[2]), ct));
                Assert.Equal("conflict", denied.Code);
            }
            const string healthy = "systemctl is-active --quiet carbonvpn-node; " +
                "cd /opt/carbonvpn-node/current; sha256sum --status -c /run/carbon-lab.sha256";
            await Guest("cd /opt/carbonvpn-node/current; sha256sum server.json sing-box transaction > /run/carbon-lab.sha256; " +
                "touch /run/carbon-lab-corrupt");
            using (var interruptedUpdate = await Connect(true))
            {
                var download = await Assert.ThrowsAsync<VpsException>(() => interruptedUpdate.DeployAsync(null, ct));
                Assert.Equal("deploy", download.Code);
                await interruptedUpdate.FinishAsync(VpsOperation.Rollback, ct);
            }
            await Guest(healthy + "; unlink /run/carbon-lab-corrupt");
            output.WriteLine("Corrupted download rejected, previous service and configuration preserved.");
            using (var guarded = await Connect(true))
            {
                await Guest("echo untouched >/opt/carbonvpn-node/foreign.txt");
                var changed = await Assert.ThrowsAsync<VpsException>(() => guarded.FinishAsync(VpsOperation.Remove, ct));
                Assert.Equal("changed", changed.Code);
                await Guest(healthy + "; grep -qx untouched ../foreign.txt; unlink ../foreign.txt");
            }
            await Guest("chmod 644 /opt/carbonvpn-node/current/server.json");
            var permissions = await Assert.ThrowsAsync<VpsException>(() => Connect(true));
            Assert.Equal("changed", permissions.Code);
            await Guest("chmod 600 /opt/carbonvpn-node/current/server.json; " + healthy);
            await Guest("mkdir /etc/systemd/system/carbonvpn-node.service.d");
            var dropIn = await Assert.ThrowsAsync<VpsException>(() => Connect(true));
            Assert.Equal("conflict", dropIn.Code);
            await Guest("rmdir /etc/systemd/system/carbonvpn-node.service.d; " + healthy);
            output.WriteLine("Changed permissions and unowned additions blocked modifications.");
            using (var revert = await Connect(true))
            {
                await revert.DeployAsync(null, ct);
                await revert.FinishAsync(VpsOperation.Rollback, ct);
            }
            using (var update = await Connect(true))
            {
                int mb = await update.DeployAsync(null, ct);
                output.WriteLine("Updated service cgroup {0} MiB.", mb);
                await update.FinishAsync(VpsOperation.Commit, ct);
            }
            using (var erase = await Connect(true))
                await erase.FinishAsync(VpsOperation.Remove, ct);
            using (var interrupted = await Connect(false))
            {
                output.WriteLine("Deployment, rollback, ownership, update and removal verified.");
                await interrupted.DeployAsync(package.ServerConfig, ct);
                // Simulate closing the client before confirmation. No explicit
                // rollback request. The actual eight-minute server timer must run.
            }
            var busy = await Assert.ThrowsAsync<VpsException>(() => Connect(false));
            Assert.Equal("busy", busy.Code);
            for (int i = 0; ; i++)
            {
                await Task.Delay(TimeSpan.FromSeconds(15), ct);
                try
                {
                    using var clean = await Connect(false);
                    break;
                }
                catch (VpsException e) when (e.Code == "busy" && i < 40) { }
            }
            output.WriteLine("The server rolled back an unconfirmed deployment after SSH disconnected.");
        }
        catch (VpsException e) { Assert.Fail("Deployment rejected, stage " + e.Code); }
        finally { folder.Delete(true); }
    }
}
