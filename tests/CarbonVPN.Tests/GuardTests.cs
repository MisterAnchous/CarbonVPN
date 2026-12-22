extern alias guard;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using guard::CarbonVPN.Guard;
using guard::Windows.Win32.NetworkManagement.WindowsFilteringPlatform;
using G = guard::CarbonVPN.Protection;
using W = guard::Windows.Win32.PInvoke;
using Xunit;

namespace CarbonVPN.Tests;

// No service, live TUN, elevation, firewall engine or external traffic.
// The real native marshaler is exercised with a memory-only sink.
public sealed class GuardTests
{
    private static readonly ServerNode Node = new()
    {
        Name = "cvpn-test", Server = "node.invalid", Protocol = "hysteria2", Port = 10443
    };

    private static readonly GuardRequest Probe = GuardClient.Probe(51, Node, ["192.0.2.9", "2001:db8::8"]);
    private static G.GuardRequest ServiceFrame(GuardRequest req) => G.GuardRequest.Decode(req.Encode());

    [Fact]
    public unsafe void BootAndPersistentPolicyCoverBothDirectionsAndAddressFamilies()
    {
        var policy = Policy.Baseline().ToArray();
        Assert.Equal(policy.Length, policy.Select(r => r.Key).Distinct().Count());
        foreach (var lifetime in new[] { Lifetime.Boot, Lifetime.Persistent })
        foreach (bool receive in new[] { true, false })
        foreach (bool v6 in new[] { true, false })
        {
            var set = policy.Where(p => p.Lifetime == lifetime && p.Receive == receive && p.V6 == v6).ToList();
            Assert.Single(set, p => p.Scope == Scope.Block);
            Assert.Single(set, p => p.Scope == Scope.Loopback);
            var dhcp = Assert.Single(set, p => p.Scope == Scope.Dhcp);
            Assert.Equal(17, dhcp.Protocol);
            Assert.Equal(v6 ? 546 : 68, dhcp.Local);
            Assert.Equal(v6 ? 547 : 67, dhcp.Remote);
            Assert.All(set, r => FilteringEngine.Compile(r, null, f =>
            {
                Assert.Equal(Policy.Provider, *f->providerKey);
                Assert.Equal(Policy.Layer, f->subLayerKey);
                Assert.Equal(lifetime == Lifetime.Boot ? FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_BOOTTIME :
                    FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT, f->flags);
                Assert.Equal((v6, receive) switch
                {
                    (false, false) => W.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    (true, false) => W.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    (false, true) => W.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    _ => W.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
                }, f->layerKey);
                if (r.Scope == Scope.Block)
                {
                    Assert.Equal(FWP_ACTION_TYPE.FWP_ACTION_BLOCK, f->action.type);
                    Assert.Equal(0u, f->numFilterConditions);
                    Assert.Equal(0, f->weight.uint8);
                }
                else
                {
                    Assert.True(r.Scope is Scope.Dhcp or Scope.Loopback or Scope.Neighbor);
                    Assert.Equal(FWP_ACTION_TYPE.FWP_ACTION_PERMIT, f->action.type);
                    Assert.True(f->numFilterConditions > 0);
                    Assert.True(f->weight.uint8 > 0);
                    if (r.Scope == Scope.Neighbor)
                    {
                        Assert.True(r.V6 && r.Protocol == 58 && r.Local is >= 133 and <= 136);
                        Assert.Equal(6u, f->numFilterConditions);
                        Assert.Equal(W.FWPM_CONDITION_IP_REMOTE_PORT, f->filterCondition[2].fieldKey);
                        Assert.Equal(0, f->filterCondition[2].conditionValue.uint16);
                    }
                    if (r.Scope == Scope.Dhcp)
                    {
                        if (r.Lifetime == Lifetime.Persistent)
                        {
                            Assert.Equal(W.FWPM_CONDITION_ALE_USER_ID, f->filterCondition[0].fieldKey);
                            var descriptor = f->filterCondition[0].conditionValue.sd;
                            var acl = new RawSecurityDescriptor(new ReadOnlySpan<byte>(descriptor->data,
                                (int)descriptor->size).ToArray(), 0).DiscretionaryAcl!;
                            Assert.Equal(["S-1-5-18", "S-1-5-19"],
                                acl.Cast<CommonAce>().Select(ace => ace.SecurityIdentifier.Value).Order().ToArray());
                        }
                        else
                        {
                            // Boot-time filters must not attach ALE_USER_ID (FWP_E_INCOMPATIBLE_LAYER / no user token at boot).
                            for (int i = 0; i < f->numFilterConditions; i++)
                                Assert.NotEqual(W.FWPM_CONDITION_ALE_USER_ID, f->filterCondition[i].fieldKey);
                        }
                    }
                    if (r.V6 && r.Scope is Scope.Neighbor or Scope.Dhcp)
                    {
                        var c0 = f->filterCondition[f->numFilterConditions - 3];
                        var c1 = f->filterCondition[f->numFilterConditions - 2];
                        var c2 = f->filterCondition[f->numFilterConditions - 1];
                        Assert.Equal(W.FWPM_CONDITION_IP_REMOTE_ADDRESS, c0.fieldKey);
                        Assert.Equal(W.FWPM_CONDITION_IP_REMOTE_ADDRESS, c1.fieldKey);
                        Assert.Equal(W.FWPM_CONDITION_IP_REMOTE_ADDRESS, c2.fieldKey);
                        Assert.Equal(FWP_DATA_TYPE.FWP_V6_ADDR_MASK, c0.conditionValue.type);
                        Assert.Equal(IPAddress.Parse("fe80::"),
                            new IPAddress(c0.conditionValue.v6AddrMask->addr.AsSpan()));
                        Assert.Equal(10, c0.conditionValue.v6AddrMask->prefixLength);
                        if (r.Scope == Scope.Dhcp)
                        {
                            Assert.Equal(FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE, c1.conditionValue.type);
                            Assert.Equal(IPAddress.Parse("ff02::1:2"),
                                new IPAddress(new ReadOnlySpan<byte>(c1.conditionValue.byteArray16, 16)));
                            Assert.Equal(FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE, c2.conditionValue.type);
                            Assert.Equal(IPAddress.Parse("ff05::1:3"),
                                new IPAddress(new ReadOnlySpan<byte>(c2.conditionValue.byteArray16, 16)));
                        }
                        else
                        {
                            Assert.Equal(FWP_DATA_TYPE.FWP_V6_ADDR_MASK, c1.conditionValue.type);
                            Assert.Equal(IPAddress.Parse("ff02::"),
                                new IPAddress(c1.conditionValue.v6AddrMask->addr.AsSpan()));
                            Assert.Equal(16, c1.conditionValue.v6AddrMask->prefixLength);
                            Assert.Equal(FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE, c2.conditionValue.type);
                            Assert.Equal(IPAddress.IPv6None,
                                new IPAddress(new ReadOnlySpan<byte>(c2.conditionValue.byteArray16, 16)));
                        }
                    }
                }
            }));
        }
        Assert.Empty(Policy.ForLease(ServiceFrame(GuardRequest.Locked), 123));
        Assert.Empty(Policy.ForLease(ServiceFrame(Probe), 0));
    }

    [Fact]
    public unsafe void BootstrapIsRestrictedToTheCoreAndTheExactResolverAndServerEndpoints()
    {
        var decoded = ServiceFrame(Probe);
        var rules = Policy.ForLease(decoded, 123);
        Assert.Equal(4, rules.Length);
        Assert.Equal(2, rules.Count(r => r.Protocol == 6 && r.Remote == 443));
        Assert.Equal(2, rules.Count(r => r.Protocol == 17 && r.Remote == 10443));
        FWP_BYTE_BLOB blob = new() { size = 8 };
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        foreach (var rule in rules)
        {
            Assert.True(rule.Scope == Scope.Endpoint && !rule.Receive && rule.Lifetime == Lifetime.Dynamic);
            FilteringEngine.Compile(rule, &blob, f =>
            {
                Assert.Equal(5u, f->numFilterConditions);
                Assert.Equal(W.FWPM_CONDITION_ALE_APP_ID, f->filterCondition[0].fieldKey);
                Assert.Equal(W.FWPM_CONDITION_ALE_USER_ID, f->filterCondition[1].fieldKey);
                Assert.Equal(FWP_DATA_TYPE.FWP_SECURITY_DESCRIPTOR_TYPE, f->filterCondition[1].conditionValue.type);
                AssertSystemOnlySecurityDescriptor(f->filterCondition[1].conditionValue.Anonymous.sd, systemSid);
                Assert.Equal(W.FWPM_CONDITION_IP_REMOTE_ADDRESS, f->filterCondition[4].fieldKey);
                var value = f->filterCondition[4].conditionValue;
                if (rule.V6)
                    Assert.Equal(rule.Address!.GetAddressBytes(), new ReadOnlySpan<byte>(value.byteArray16, 16).ToArray());
                else if (rule.Remote == 10443)
                    Assert.Equal(0xc0000209u, value.uint32);
            });
        }
        var active = Policy.ForLease(new(G.GuardMode.Connected, 51, 42, false, 0, 0, []), 987);
        Assert.Equal(6, active.Length);
        foreach (var rule in active)
        {
            FilteringEngine.Compile(rule, &blob, f =>
            {
                if (rule.Scope == Scope.Tunnel)
                {
                    Assert.Equal(1u, f->numFilterConditions);
                    Assert.Equal(W.FWPM_CONDITION_IP_LOCAL_INTERFACE, f->filterCondition->fieldKey);
                    Assert.Equal(987UL, *f->filterCondition->conditionValue.uint64);
                }
                else
                {
                    Assert.True(rule.Scope == Scope.Core && !rule.Receive);
                    Assert.Equal(2u, f->numFilterConditions);
                    Assert.Equal(W.FWPM_CONDITION_ALE_APP_ID, f->filterCondition[0].fieldKey);
                    Assert.Equal(W.FWPM_CONDITION_ALE_USER_ID, f->filterCondition[1].fieldKey);
                    Assert.Equal(FWP_DATA_TYPE.FWP_SECURITY_DESCRIPTOR_TYPE, f->filterCondition[1].conditionValue.type);
                    AssertSystemOnlySecurityDescriptor(f->filterCondition[1].conditionValue.Anonymous.sd, systemSid);
                }
            });
        }
        var ipOnly = GuardClient.Probe(51, new() { Server = "192.0.2.1", Port = 443, Protocol = "vless" }, ["192.0.2.1"]);
        Assert.False(ipOnly.Resolve);
        Assert.Equal(6, Assert.Single(Policy.ForLease(ServiceFrame(ipOnly), 421)).Protocol);
    }

    [Fact]
    public void LeaseRejectsStaleProbeProcessLossInterfaceChangeOrReplay()
    {
        const long now = 123456;
        var pending = Lease.Next(null, ServiceFrame(Probe), 55, 11, now)!;
        var activate = new G.GuardRequest(G.GuardMode.Connected, 51, pending.Token, false, 0, 0, []);
        Assert.Null(Lease.Next(null, activate, 55, 11, now));
        Assert.Null(Lease.Next(pending, activate, 70, 11, now));
        Assert.Null(Lease.Next(pending, activate, 55, 9, now));
        Assert.Null(Lease.Next(pending, activate with { ProcessId = 53 }, 55, 11, now));
        Assert.Null(Lease.Next(pending, activate, 55, 11, now + GuardProtocol.LeaseMs));
        var live = Lease.Next(pending, activate, 55, 11, now + 50)!;
        Assert.True(live.IsAlive(now + 100, true, true, 11));
        Assert.False(live.IsAlive(now + 100, false, true, 11));
        Assert.False(live.IsAlive(now + 100, true, false, 11));
        Assert.False(live.IsAlive(now + 100, true, true, 0));
        Assert.False(live.IsAlive(now + 100, true, true, 15));
        Assert.Null(Lease.Next(live, activate, 55, 11, now + 100));
        Assert.Null(Lease.Next(live, G.GuardRequest.Locked, 55, 11, now + 100));
    }

    [Fact]
    public void FrameRejectsMalformedRequests()
    {
        Assert.Throws<InvalidDataException>(() => ServiceFrame(Probe with { Port = 0 }));
        Assert.Throws<InvalidDataException>(() => ServiceFrame(Probe with { Addresses = [IPAddress.Loopback] }));
        Assert.Throws<InvalidDataException>(() => ServiceFrame(Probe with { Protocol = 1 }));
        Assert.Throws<InvalidDataException>(() => ServiceFrame(Probe with { Mode = (GuardMode)222 }));
        Assert.Throws<InvalidDataException>(() => G.GuardRequest.Decode(new byte[5]));
        Assert.Throws<InvalidDataException>(() => ServiceFrame(Probe with { Addresses = [IPAddress.Parse("169.254.1.1")] }));
        foreach (var index in new[] { 17, 18, GuardProtocol.FrameSize - 1 })
        {
            var bad = GuardRequest.Locked.Encode();
            bad[index] = 2;
            Assert.Throws<InvalidDataException>(() => G.GuardRequest.Decode(bad));
        }
        var packet = Probe.Encode();
        packet[21] = 200;
        Assert.Throws<InvalidDataException>(() => G.GuardRequest.Decode(packet));
    }

    [Fact]
    public void RenewalFitsTheLeaseAndTransportNormalizationMatchesImports()
    {
        Assert.True(GuardMonitor.RenewDelayMs + GuardMonitor.CheckBudgetMs <= GuardProtocol.LeaseMs - 500);
        foreach (var value in new object[] { "TRUE", true, System.Text.Json.JsonSerializer.SerializeToElement(true) })
            Assert.Equal(17, GuardClient.ResolveTransportProtocol(new ServerNode
                { Protocol = "trusttunnel", RawProxy = new() { ["quic"] = value } }));
        foreach (var value in new object[] { "h3", "h2,H3", new[] { "h3" },
            System.Text.Json.JsonSerializer.SerializeToElement(new[] { "h3" }) })
            Assert.Equal(0, GuardClient.ResolveTransportProtocol(new ServerNode
                { Protocol = "vless", RawProxy = new() { ["network"] = "xhttp", ["alpn"] = value } }));
        Assert.Equal(6, GuardClient.ResolveTransportProtocol(new ServerNode
            { Protocol = "vless", RawProxy = new() { ["network"] = "xhttp", ["alpn"] = "h2" } }));
    }

    [Fact]
    public async Task SilentFailureAndMidCheckSelectionChangeRevokePermissions()
    {
        bool healthy = true;
        string selected = Node.Name;
        bool switchMidCheck = false;
        List<GuardMode> calls = [];
        var monitor = new GuardMonitor(51, new Dictionary<string, ServerNode> { [Node.Name] = Node },
            (resolve, _) => Task.FromResult(new MihomoApiClient.MainRoute(selected, resolve ? ["192.0.2.9"] : [])),
            (_, _) => { if (switchMidCheck) selected = "DIRECT"; return Task.FromResult(healthy); },
            (req, _) => { Assert.True(req.Valid); calls.Add(req.Mode); return Task.FromResult(97L); });
        Assert.True(await monitor.CheckAsync(default));
        Assert.Equal([GuardMode.Resolve, GuardMode.Probe, GuardMode.Connected], calls);
        calls.Clear();
        healthy = false;
        Assert.False(await monitor.CheckAsync(default));
        Assert.Equal([GuardMode.Validate, GuardMode.Lock], calls);
        calls.Clear();
        healthy = switchMidCheck = true;
        Assert.False(await monitor.CheckAsync(default));
        Assert.Equal([GuardMode.Resolve, GuardMode.Probe, GuardMode.Lock], calls);
        calls.Clear();
        Assert.False(await monitor.CheckAsync(default));
        Assert.Equal([GuardMode.Lock], calls);
    }

    [Fact]
    public async Task SelfTestAndPreviewCannotInstallOrChangeGuard()
    {
        foreach (var preview in new[] { false, true })
        {
            using var app = new VpnController(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"))) { IsPreviewMode = preview, IsSelfTestMode = !preview };
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.SetGuardAsync(true));
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.SetGuardAsync(false));
        }
    }

    private static unsafe void AssertSystemOnlySecurityDescriptor(FWP_BYTE_BLOB* sdBlob, SecurityIdentifier systemSid)
    {
        Assert.True(sdBlob != null && sdBlob->data != null && sdBlob->size > 0);
        byte[] bytes = new ReadOnlySpan<byte>(sdBlob->data, checked((int)sdBlob->size)).ToArray();
        RawSecurityDescriptor sd = new(bytes, 0);
        Assert.Equal(systemSid, sd.Owner);
        Assert.Equal(systemSid, sd.Group);
        Assert.NotNull(sd.DiscretionaryAcl);
        Assert.Equal(1, sd.DiscretionaryAcl!.Count);
        CommonAce ace = Assert.IsType<CommonAce>(sd.DiscretionaryAcl[0]);
        Assert.Equal(AceQualifier.AccessAllowed, ace.AceQualifier);
        Assert.Equal(systemSid, ace.SecurityIdentifier);
        Assert.Equal(1, ace.AccessMask); // FWP_ACTRL_MATCH_FILTER
    }
}
