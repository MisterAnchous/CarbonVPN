extern alias guard;
using System.IO.Pipes;
using System.Security.Principal;
using System.ServiceProcess;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using guard::CarbonVPN.Guard;
using G = guard::CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

// Exercise the same session and pipe frames as the service. Neither the WFP
// engine nor the registry, network adapters, processes or clock are real.
public sealed class GuardTransitionTests
{
    private static readonly ServerNode Node = new()
    {
        Name = "test", Server = "node.invalid", Protocol = "hysteria2", Port = 10443
    };

    private static readonly GuardRequest Probe = GuardClient.Probe(51, Node, ["192.0.2.9"]);
    private static GuardRequest Confirm(long token) => new(GuardMode.Connected, 51, token, false, 0, 0, []);

    private sealed class Lab
    {
        internal long Now = 100;
        internal NetworkPath Path = NetworkPath.Create(11, ["wifi/A/192.0.2.1", "wifi/A/fe80::1"]);
        internal GuardHealth Health = new(true, true, true);
        internal bool ReadFailure, WriteFailure, AuthFailure;
        internal int Opens, Closes, Writes;
        internal Rule[] Rules = [];
        internal Action? DuringWrite;
        internal readonly GuardSession Session;
        internal Lab()
        {
            Session = new(() => Now, () => ReadFailure ? throw new IOException() : Path,
                () => Health, (_, _) => { if (AuthFailure) throw new UnauthorizedAccessException(); },
                () => { }, () => { Opens++; return new Grants(this); });
        }

        private sealed class Grants(Lab lab) : IPermitSession
        {
            public void ReplacePermits(Rule[] rules)
            {
                lab.Writes++;
                lab.DuringWrite?.Invoke();
                if (lab.WriteFailure) throw new IOException();
                lab.Rules = rules;
            }
            public void Dispose()
            {
                lab.Closes++;
                lab.Rules = [];
            }
        }

        internal long Send(GuardRequest request, int owner = 55) =>
            Session.Apply(owner, G.GuardRequest.Decode(request.Encode()));

        internal long Connect()
        {
            long pending = Send(Probe);
            Assert.NotEqual(0, pending);
            Assert.All(Rules, r => Assert.Equal(Scope.Endpoint, r.Scope));
            long token = Send(Confirm(pending));
            Assert.NotEqual(0, token);
            Assert.Equal(6, Rules.Length);
            return token;
        }

        internal void AssertLocked()
        {
            Assert.Empty(Rules);
            Assert.Equal(Opens, Closes);
        }
    }

    [Fact]
    public void NoUplinkOrUnprovenValidationCanGrantAccess()
    {
        var lab = new Lab();
        var online = lab.Path;
        lab.Path = NetworkPath.Create(11, []);
        Assert.Equal(0, lab.Send(Probe));
        lab.AssertLocked();
        lab.Path = online;
        long pending = lab.Send(Probe);
        var validate = Confirm(pending) with { Mode = GuardMode.Validate };
        Assert.Empty(Policy.ForLease(G.GuardRequest.Decode(validate.Encode()), 11));
        Assert.Equal(0, lab.Send(validate));
        Assert.Equal(0, lab.Send(Confirm(pending)));
        lab.AssertLocked();
        var active = lab.Connect();
        Assert.Equal(0, lab.Send(validate with { Token = active == 1 ? 2 : 1 }));
        lab.AssertLocked();
    }

    [Fact]
    public void DhcpAndIpv6NotificationsDoNotChurnGrantsOrPostponeExpiry()
    {
        var lab = new Lab();
        var token = lab.Connect();
        lab.Path = NetworkPath.Create(11, ["wifi/A/fe80::1", "wifi/A/192.0.2.1", "wifi/A/fe80::1"]);
        var validate = Confirm(token) with { Mode = GuardMode.Validate };
        for (int i = 0; i < 100; i++)
        {
            lab.Now += 60;
            lab.Session.Check(networkChanged: true);
            Assert.Equal(1, lab.Send(validate));
        }
        Assert.Equal((1, 0, 2), (lab.Opens, lab.Closes, lab.Writes));
        lab.Now = 100 + GuardProtocol.LeaseMs;
        lab.Session.Check(networkChanged: true);
        lab.AssertLocked();
        Assert.Equal(0, lab.Send(validate));
        Assert.Equal(0, lab.Send(Confirm(token)));
        lab.Connect();
    }

    [Theory]
    [InlineData(0, "wifi/A/192.0.2.1")]
    [InlineData(12, "wifi/A/192.0.2.1")]
    [InlineData(11, "wifi/B/192.0.2.1")]
    [InlineData(11, "wifi/A/192.0.2.2")]
    [InlineData(11, "")]
    public void NetworkLossAndHandoffInvalidateProofEvenBetweenWatchdogTicks(int luid, string uplink)
    {
        foreach (bool notify in new[] { true, false })
        {
            var lab = new Lab();
            var old = lab.Path;
            long token = lab.Connect();
            lab.Path = NetworkPath.Create((ulong)luid, uplink.Length == 0 ? [] : [uplink, "wifi/A/fe80::1"]);
            if (notify)
            {
                lab.Session.Check(networkChanged: true);
                lab.AssertLocked();
                lab.Path = old;
            }
            Assert.Equal(0, lab.Send(Confirm(token)));
            lab.AssertLocked();
            lab.Path = old;
            lab.Connect();
        }
    }

    [Fact]
    public void MissedNotificationReadErrorsDeadPeersAndClockRegressionFailClosed()
    {
        foreach (var fail in new Action<Lab>[]
        {
            x => x.ReadFailure = true, x => x.Now = 0,
            x => x.Health = new(false, true, true), x => x.Health = new(true, false, true),
            x => x.Health = new(true, true, false),
            x => x.Path = default, x => x.Now += GuardProtocol.LeaseMs
        })
        {
            var lab = new Lab();
            lab.Connect();
            lab.Now += 1000;
            fail(lab);
            lab.Session.Check();
            lab.Session.Check();
            lab.Session.Revoke();
            lab.AssertLocked();
        }
    }

    [Theory]
    [InlineData(PowerBroadcastStatus.ResumeAutomatic)]
    [InlineData(PowerBroadcastStatus.ResumeCritical)]
    [InlineData(PowerBroadcastStatus.ResumeSuspend)]
    [InlineData(PowerBroadcastStatus.QuerySuspendFailed)]
    public void SuspendFencesPipeAndWakeRequiresFreshProbe(PowerBroadcastStatus wake)
    {
        var lab = new Lab();
        var token = lab.Connect();
        lab.Session.Power(PowerBroadcastStatus.Suspend);
        lab.AssertLocked();
        Assert.Equal(0, lab.Send(Probe));
        Assert.Equal(0, lab.Send(Confirm(token)));
        lab.Session.Power(wake);
        Assert.Equal(0, lab.Send(Confirm(token)));
        lab.AssertLocked();
        lab.Connect();
    }

    [Fact]
    public void LateResultsAfterWakeShutdownOrProcessReplacementNeverReopen()
    {
        var lab = new Lab();
        var pending = lab.Send(Probe);
        lab.Session.Power(PowerBroadcastStatus.ResumeAutomatic);
        lab.Session.Power(PowerBroadcastStatus.ResumeSuspend);
        Assert.Equal(0, lab.Send(Confirm(pending)));
        Assert.Equal(0, lab.Send(Confirm(lab.Connect()), owner: 56));
        var active = lab.Connect();
        lab.Session.Stop();
        lab.Session.Power(PowerBroadcastStatus.ResumeAutomatic);
        Assert.Equal(0, lab.Send(Probe));
        Assert.Equal(0, lab.Send(Confirm(active)));
        lab.AssertLocked();

        var rebooted = new Lab();
        Assert.Equal(0, rebooted.Send(Confirm(active)));
        rebooted.AssertLocked();
        rebooted.Connect();
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void StartupReconcilesProviderAndOptInBeforePublishingState(bool installed, bool requested)
    {
        List<string> steps = [];
        bool enabled = GuardService.RestoreBaseline(installed, requested,
            () => steps.Add("baseline"), value => steps.Add(value.ToString()));
        Assert.Equal(installed || requested, enabled);
        Assert.Equal(enabled ? new[] { "baseline", "True" } : ["False"], steps);
        Assert.Throws<IOException>(() => GuardService.RestoreBaseline(true, false,
            () => throw new IOException(), _ => Assert.Fail("Published state after failed recovery")));
    }

    [Fact]
    public void FailedReplacementAndLostIdentityDisposeOldSessionImmediately()
    {
        var lab = new Lab();
        var active = lab.Connect();
        lab.WriteFailure = true;
        Assert.Throws<IOException>(() => lab.Send(Confirm(active)));
        lab.AssertLocked();
        lab.WriteFailure = false;
        active = lab.Connect();
        lab.AuthFailure = true;
        Assert.Throws<UnauthorizedAccessException>(() => lab.Send(Confirm(active)));
        lab.AssertLocked();
    }

    [Fact]
    public async Task SuspendCannotLeaveAnInFlightPermitTransactionOpen()
    {
        var lab = new Lab();
        long token = lab.Send(Probe);
        using var writing = new ManualResetEventSlim();
        using var resume = new ManualResetEventSlim();
        lab.DuringWrite = () => { writing.Set(); Assert.True(resume.Wait(TimeSpan.FromSeconds(5))); };
        var apply = Task.Run(() => lab.Send(Confirm(token)));
        Assert.True(writing.Wait(TimeSpan.FromSeconds(5)));
        var suspend = Task.Run(() => lab.Session.Power(PowerBroadcastStatus.Suspend));
        resume.Set();
        await Task.WhenAll(apply, suspend).WaitAsync(TimeSpan.FromSeconds(5));
        lab.AssertLocked();
        Assert.Equal(0, lab.Send(Probe));
    }

    [Fact]
    public async Task MonitorRebootstrapsInOnePassAfterSleepAndLocksOnFailedProof()
    {
        var lab = new Lab();
        var modes = new List<GuardMode>();
        bool online = true;
        var monitor = new GuardMonitor(51, new Dictionary<string, ServerNode> { [Node.Name] = Node },
            (resolve, _) => Task.FromResult(new MihomoApiClient.MainRoute(Node.Name, resolve ? ["192.0.2.9"] : [])),
            (_, _) => Task.FromResult(online && lab.Rules.Length > 0),
            (request, _) =>
            {
                modes.Add(request.Mode);
                long result = lab.Send(request);
                if (result == 0 && request.Mode != GuardMode.Validate) throw new IOException();
                return Task.FromResult(result);
            });

        Assert.True(await monitor.CheckAsync(default));
        modes.Clear();
        lab.Session.Power(PowerBroadcastStatus.Suspend);
        lab.Session.Power(PowerBroadcastStatus.ResumeAutomatic);
        Assert.True(await monitor.CheckAsync(default));
        Assert.Equal([GuardMode.Validate, GuardMode.Resolve, GuardMode.Probe, GuardMode.Connected], modes);
        modes.Clear();
        online = false;
        Assert.False(await monitor.CheckAsync(default));
        Assert.Equal([GuardMode.Validate, GuardMode.Lock], modes);
        lab.AssertLocked();
        online = true;
        Assert.True(await monitor.CheckAsync(default));
    }

    [Fact]
    public void AnotherClientCannotRevokeActiveLeaseOwnedByLiveOwner()
    {
        var lab = new Lab();
        long activeToken = lab.Connect();
        Assert.Equal(6, lab.Rules.Length);

        // Another client PID sending Lock, Probe, Confirm, or invalid requests cannot disrupt live owner 55.
        Assert.Equal(0, lab.Send(GuardRequest.Locked, owner: 99));
        Assert.Equal(0, lab.Send(Probe, owner: 99));
        Assert.Equal(0, lab.Send(Confirm(activeToken), owner: 99));
        Assert.Equal(0, lab.Send(Confirm(activeToken) with { Mode = GuardMode.Validate }, owner: 99));
        lab.Session.RevokeForOwner(99);
        Assert.Equal(6, lab.Rules.Length);

        // Legitimate owner 55 still validates cleanly with its original token.
        Assert.Equal(1, lab.Send(Confirm(activeToken) with { Mode = GuardMode.Validate }, owner: 55));

        // Only the actual owner's RevokeForOwner or Lock revokes the lease.
        lab.Session.RevokeForOwner(55);
        lab.AssertLocked();
    }

    [Fact]
    public async Task GuardPipeLoop_UnauthorizedDisconnectGarbageAndSecondClientNeverRevokeActiveLease()
    {
        var lab = new Lab();
        string pipeName = $"CarbonVPN.Guard.DoS.{Guid.NewGuid():N}";
        int currentCallerPid = 55;
        bool callerAuthorized = true;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverPipe = NamedPipeServerStreamAcl.Create(
            pipeName,
            PipeDirection.InOut,
            1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance,
            512,
            512,
            CorePipeSecurity.CreateServicePipeSecurity());

        Task loopTask = GuardService.ServePipeLoopAsync(
            serverPipe,
            _ => callerAuthorized ? currentCallerPid : throw new UnauthorizedAccessException("Untrusted caller"),
            lab.Session,
            cts.Token);

        async Task<long> SendOverPipeAsync(GuardRequest req)
        {
            using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await client.ConnectAsync(2000, cts.Token);
            await client.WriteAsync(req.Encode(), cts.Token);
            byte[] reply = new byte[8];
            await client.ReadExactlyAsync(reply, cts.Token);
            return BitConverter.ToInt64(reply);
        }

        try
        {
            // 1. Authorized owner 55 establishes an active Connected lease.
            long pending = await SendOverPipeAsync(Probe);
            Assert.NotEqual(0, pending);
            long activeToken = await SendOverPipeAsync(Confirm(pending));
            Assert.NotEqual(0, activeToken);
            Assert.Equal(6, lab.Rules.Length);

            // 2. Unauthorized process connects and abruptly disconnects (EOF) -> lease stays intact!
            callerAuthorized = false;
            using (var eofAttacker = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
            {
                await eofAttacker.ConnectAsync(2000, cts.Token);
            }
            await Task.Delay(50, cts.Token);
            Assert.Equal(6, lab.Rules.Length);

            // 3. Unauthorized process sends garbage bytes -> dropped before read, lease stays intact!
            using (var garbageAttacker = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
            {
                await garbageAttacker.ConnectAsync(2000, cts.Token);
                try { await garbageAttacker.WriteAsync(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }, cts.Token); } catch { }
            }
            await Task.Delay(50, cts.Token);
            Assert.Equal(6, lab.Rules.Length);

            // 4. Unauthorized process connects and stalls without writing -> rejected immediately without blocking!
            using (var stallAttacker = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
            {
                await stallAttacker.ConnectAsync(2000, cts.Token);
                await Task.Delay(50, cts.Token);
            }
            Assert.Equal(6, lab.Rules.Length);

            // 5. A second authorized client PID (99) tries to send Lock -> rejected without touching owner 55!
            callerAuthorized = true;
            currentCallerPid = 99;
            using (var secondClient = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
            {
                await secondClient.ConnectAsync(2000, cts.Token);
                try { await secondClient.WriteAsync(GuardRequest.Locked.Encode(), cts.Token); } catch { }
            }
            await Task.Delay(50, cts.Token);
            Assert.Equal(6, lab.Rules.Length);

            // 6. Owner 55 still validates cleanly!
            currentCallerPid = 55;
            long validated = await SendOverPipeAsync(Confirm(activeToken) with { Mode = GuardMode.Validate });
            Assert.Equal(1, validated);
        }
        finally
        {
            cts.Cancel();
            try { await loopTask.WaitAsync(TimeSpan.FromSeconds(3)); } catch { }
        }
    }
}
