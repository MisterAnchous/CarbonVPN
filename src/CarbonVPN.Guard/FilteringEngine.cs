using System.Buffers.Binary;
using System.ComponentModel;
using System.Security.AccessControl;
using System.Security.Principal;
using CarbonVPN.Protection;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;
using static Windows.Win32.PInvoke;
using static Windows.Win32.NetworkManagement.WindowsFilteringPlatform.FWP_DATA_TYPE;
using static Windows.Win32.NetworkManagement.WindowsFilteringPlatform.FWP_MATCH_TYPE;

namespace CarbonVPN.Guard;

// Never use or reset another provider's sublayer. All base filters are
// independent of service lifetime. Only the service can own temporary permits.
internal sealed unsafe class FilteringEngine : IPermitSession
{
    // FWP_ACTRL_MATCH_FILTER = 0x00000001; self-relative SD granting match only to NT AUTHORITY\SYSTEM (S-1-5-18).
    private static readonly byte[] SystemUserSecurityDescriptor = PermitAccounts(WellKnownSidType.LocalSystemSid);
    private static readonly byte[] DhcpSecurityDescriptor = PermitAccounts(WellKnownSidType.LocalServiceSid,
        WellKnownSidType.LocalSystemSid);

    private FWPM_ENGINE_HANDLE _handle;
    private Rule[] _active = [];
    private readonly bool _dynamic;

    private static byte[] PermitAccounts(params WellKnownSidType[] accounts)
    {
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var dacl = new RawAcl(revision: 2, capacity: accounts.Length);
        foreach (var account in accounts)
            dacl.InsertAce(dacl.Count, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed,
                1, new SecurityIdentifier(account, null), isCallback: false, opaque: null));
        var sd = new RawSecurityDescriptor(
            ControlFlags.DiscretionaryAclPresent | ControlFlags.SelfRelative,
            owner: systemSid,
            group: systemSid,
            systemAcl: null,
            discretionaryAcl: dacl);
        byte[] binary = new byte[sd.BinaryLength];
        sd.GetBinaryForm(binary, 0);
        return binary;
    }

    internal static byte[] GetSystemUserSecurityDescriptorCopy() => [.. SystemUserSecurityDescriptor];

    internal FilteringEngine(bool temporary)
    {
        _dynamic = temporary;
        FWPM_SESSION0 session = new()
        {
            flags = temporary ? FWPM_SESSION_FLAG_DYNAMIC : 0,
            txnWaitTimeoutInMSec = 1200
        };
        FWPM_ENGINE_HANDLE handle = default;
        Check(FwpmEngineOpen0(default, RPC_C_AUTHN_WINNT, null, &session, &handle));
        _handle = handle;
    }

    private static void Check(uint code, HRESULT? ignore = null)
    {
        if (code != 0 && (ignore == null || unchecked((int)code) != ignore.Value.Value))
            throw new Win32Exception(unchecked((int)code));
    }

    private void Transaction(Action edit)
    {
        Check(FwpmTransactionBegin0(_handle, 0));
        try
        {
            edit();
            Check(FwpmTransactionCommit0(_handle));
        }
        catch
        {
            // Preserve the original transaction error if the abort also fails.
            uint abortError = FwpmTransactionAbort0(_handle);
            if (abortError != 0)
                System.Diagnostics.Trace.TraceWarning("WFP transaction abort failed ({0})", abortError);
            throw;
        }
    }

    internal bool Installed()
    {
        Guid provider = Policy.Provider;
        FWPM_PROVIDER0* data = null;
        uint result = FwpmProviderGetByKey0(_handle, &provider, &data);
        if (unchecked((int)result) == HRESULT.FWP_E_PROVIDER_NOT_FOUND.Value) return false;
        Check(result);
        FwpmFreeMemory0((void**)&data);
        return true;
    }

    private bool HasSublayer()
    {
        Guid layer = Policy.Layer;
        FWPM_SUBLAYER0* data = null;
        uint result = FwpmSubLayerGetByKey0(_handle, &layer, &data);
        if (unchecked((int)result) == HRESULT.FWP_E_SUBLAYER_NOT_FOUND.Value) return false;
        Check(result);
        try
        {
            if (data->providerKey == null || *data->providerKey != Policy.Provider)
                throw new InvalidOperationException("Unexpected Guard sublayer owner.");
            return true;
        }
        finally { FwpmFreeMemory0((void**)&data); }
    }

    internal void SetBaseline(bool enabled)
    {
        if (_dynamic) throw new InvalidOperationException();
        Transaction(() =>
        {
            Guid provider = Policy.Provider, layer = Policy.Layer;
            bool exists = Installed();
            if (exists)
            {
                foreach (var rule in Policy.Baseline()) Delete(rule);
                if (!enabled)
                {
                    Check(FwpmSubLayerDeleteByKey0(_handle, &layer), HRESULT.FWP_E_SUBLAYER_NOT_FOUND);
                    Check(FwpmProviderDeleteByKey0(_handle, &provider), HRESULT.FWP_E_PROVIDER_NOT_FOUND);
                }
            }
            if (!enabled) return;
            fixed (char* title = "CarbonVPN Guard")
            {
                if (!exists)
                {
                    FWPM_PROVIDER0 owner = new()
                    {
                        providerKey = provider, flags = FWPM_PROVIDER_FLAG_PERSISTENT,
                        displayData = new() { name = title }
                    };
                    // No serviceName: the baseline must stay enforced even if
                    // the SCM service cannot be started after a system update.
                    Check(FwpmProviderAdd0(_handle, &owner, default));
                }
                if (!exists || !HasSublayer())
                {
                    FWPM_SUBLAYER0 sub = new()
                    {
                        subLayerKey = layer, providerKey = &provider, weight = 0xfffe,
                        flags = FWPM_SUBLAYER_FLAG_PERSISTENT, displayData = new() { name = title }
                    };
                    Check(FwpmSubLayerAdd0(_handle, &sub, default));
                }
            }
            foreach (var rule in Policy.Baseline()) Add(rule, null);
        });
    }

    private void Delete(Rule rule)
    {
        Guid key = rule.Key;
        Check(FwpmFilterDeleteByKey0(_handle, &key), HRESULT.FWP_E_FILTER_NOT_FOUND);
    }

    public void ReplacePermits(Rule[] rules)
    {
        if (!_dynamic || rules.Any(r => r.Lifetime != Lifetime.Dynamic))
            throw new InvalidOperationException();
        if (_active.SequenceEqual(rules)) return;
        FWP_BYTE_BLOB* appId = null;
        try
        {
            if (rules.Length > 0)
            {
                fixed (char* file = GuardProtocol.Core)
                    Check(FwpmGetAppIdFromFileName0(file, &appId));
            }
            var blob = (nint)appId;
            Transaction(() =>
            {
                foreach (var old in _active) Delete(old);
                foreach (var rule in rules) Add(rule, (FWP_BYTE_BLOB*)blob);
            });
            _active = rules;
        }
        catch
        {
            // An aborted update would retain previous grants. Drop the whole
            // dynamic session immediately, leaving persistent blocks in force.
            Dispose();
            throw;
        }
        finally
        {
            if (appId != null) FwpmFreeMemory0((void**)&appId);
        }
    }

    private void Add(Rule rule, FWP_BYTE_BLOB* appId) =>
        Compile(rule, appId, filter => Check(FwpmFilterAdd0(_handle, filter, default, null)));

    // Keep every pointer valid for exactly one synchronous native call.
    internal delegate void Sink(FWPM_FILTER0* filter);

    internal static void Compile(Rule rule, FWP_BYTE_BLOB* appId, Sink consume)
    {
        FWPM_FILTER_CONDITION0* conditions = stackalloc FWPM_FILTER_CONDITION0[8];
        int n = 0;
        Guid provider = Policy.Provider;
        ulong luid = rule.Interface;
        FWP_BYTE_ARRAY16 v6 = default;
        var layer = (rule.V6, rule.Receive) switch
        {
            (false, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            (true, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            (false, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            (true, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
        };
        FWP_V6_ADDR_AND_MASK linkLocalV6 = default, multicastV6 = default;
        FWP_BYTE_ARRAY16 extraV6A = default, extraV6B = default;
        var descriptor = rule.Scope == Scope.Dhcp ? DhcpSecurityDescriptor : SystemUserSecurityDescriptor;
        fixed (byte* systemSdPtr = descriptor)
        {
            FWP_BYTE_BLOB systemSdBlob = new()
            {
                size = (uint)descriptor.Length,
                data = systemSdPtr
            };
            if (rule.Scope == Scope.Loopback)
            {
                conditions[n++] = new()
                {
                    fieldKey = FWPM_CONDITION_FLAGS, matchType = FWP_MATCH_FLAGS_ALL_SET,
                    conditionValue = new() { type = FWP_UINT32, Anonymous = new() { uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK } }
                };
            }
            if (rule.Scope == Scope.Tunnel)
            {
                if (luid == 0) throw new InvalidOperationException();
                conditions[n++] = new()
                {
                    fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE, matchType = FWP_MATCH_EQUAL,
                    conditionValue = new() { type = FWP_UINT64, Anonymous = new() { uint64 = &luid } }
                };
            }
            if (rule.Scope is Scope.Core or Scope.Endpoint)
            {
                if (appId == null || appId->size == 0) throw new InvalidOperationException();
                conditions[n++] = new()
                {
                    fieldKey = FWPM_CONDITION_ALE_APP_ID, matchType = FWP_MATCH_EQUAL,
                    conditionValue = new() { type = FWP_BYTE_BLOB_TYPE, Anonymous = new() { byteBlob = appId } }
                };
            }
            if (rule.Scope is Scope.Core or Scope.Endpoint || rule.Scope == Scope.Dhcp && rule.Lifetime != Lifetime.Boot)
            {
                // Relays require SYSTEM. Runtime persistent DHCP allows only the
                // Windows DHCP client / SYSTEM (never a user process reusing 67/68).
                // Boot-time filters run before user-mode token context exists.
                conditions[n++] = new()
                {
                    fieldKey = FWPM_CONDITION_ALE_USER_ID, matchType = FWP_MATCH_EQUAL,
                    conditionValue = new() { type = FWP_SECURITY_DESCRIPTOR_TYPE, Anonymous = new() { sd = &systemSdBlob } }
                };
            }
            if (rule.Protocol > 0)
            {
                conditions[n++] = new()
                {
                    fieldKey = FWPM_CONDITION_IP_PROTOCOL, matchType = FWP_MATCH_EQUAL,
                    conditionValue = new() { type = FWP_UINT8, Anonymous = new() { uint8 = rule.Protocol } }
                };
            }
            if (rule.Local > 0) conditions[n++] = Port(FWPM_CONDITION_IP_LOCAL_PORT, rule.Local);
            if (rule.Remote > 0 || rule.Scope == Scope.Neighbor)
                conditions[n++] = Port(FWPM_CONDITION_IP_REMOTE_PORT, rule.Remote);
            if (rule.V6 && rule.Scope is Scope.Neighbor or Scope.Dhcp)
            {
                // Same-fieldKey conditions in one FWPM_FILTER0 are OR-ed by WFP.
                // Keeping one filter per direction preserves legacy rollback filter IDs
                // without admitting fec0::/10, ff00::/16, ff01::/16 or blocking DAD (::).
                linkLocalV6.addr[0] = 0xfe;
                linkLocalV6.addr[1] = 0x80;
                linkLocalV6.prefixLength = 10;
                conditions[n++] = new()
                {
                    fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType = FWP_MATCH_EQUAL,
                    conditionValue = new() { type = FWP_V6_ADDR_MASK, Anonymous = new() { v6AddrMask = &linkLocalV6 } }
                };
                if (rule.Scope == Scope.Dhcp)
                {
                    // All_DHCP_Relay_Agents_and_Servers (ff02::1:2) and All_DHCP_Servers (ff05::1:3).
                    var relaySpan = new Span<byte>(&extraV6A, 16);
                    relaySpan[0] = 0xff; relaySpan[1] = 0x02; relaySpan[13] = 0x01; relaySpan[15] = 0x02;
                    var serversSpan = new Span<byte>(&extraV6B, 16);
                    serversSpan[0] = 0xff; serversSpan[1] = 0x05; serversSpan[13] = 0x01; serversSpan[15] = 0x03;
                    conditions[n++] = new()
                    {
                        fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType = FWP_MATCH_EQUAL,
                        conditionValue = new() { type = FWP_BYTE_ARRAY16_TYPE, Anonymous = new() { byteArray16 = &extraV6A } }
                    };
                    conditions[n++] = new()
                    {
                        fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType = FWP_MATCH_EQUAL,
                        conditionValue = new() { type = FWP_BYTE_ARRAY16_TYPE, Anonymous = new() { byteArray16 = &extraV6B } }
                    };
                }
                else
                {
                    // Link-local multicast (ff02::/16) and unspecified :: for RFC 4862 DAD NS.
                    multicastV6.addr[0] = 0xff;
                    multicastV6.addr[1] = 0x02;
                    multicastV6.prefixLength = 16;
                    conditions[n++] = new()
                    {
                        fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType = FWP_MATCH_EQUAL,
                        conditionValue = new() { type = FWP_V6_ADDR_MASK, Anonymous = new() { v6AddrMask = &multicastV6 } }
                    };
                    conditions[n++] = new()
                    {
                        fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType = FWP_MATCH_EQUAL,
                        conditionValue = new() { type = FWP_BYTE_ARRAY16_TYPE, Anonymous = new() { byteArray16 = &extraV6A } }
                    };
                }
            }
            if (rule.Address != null)
            {
                var bytes = rule.Address.GetAddressBytes();
                FWP_CONDITION_VALUE0 value = default;
                if (rule.V6)
                {
                    bytes.CopyTo(new Span<byte>(&v6, 16));
                    value.type = FWP_BYTE_ARRAY16_TYPE;
                    value.byteArray16 = &v6;
                }
                else
                {
                    value.type = FWP_UINT32;
                    value.uint32 = BinaryPrimitives.ReadUInt32BigEndian(bytes);
                }
                conditions[n++] = new()
                {
                    fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType = FWP_MATCH_EQUAL, conditionValue = value
                };
            }
            bool block = rule.Scope == Scope.Block;
            if (!block && n == 0) throw new InvalidOperationException("Empty permit");
            fixed (char* title = rule.Title)
            {
                FWPM_FILTER0 filter = new()
                {
                    filterKey = rule.Key, layerKey = layer, subLayerKey = Policy.Layer, providerKey = &provider,
                    displayData = new() { name = title },
                    flags = rule.Lifetime switch
                    {
                        Lifetime.Boot => FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_BOOTTIME,
                        Lifetime.Persistent => FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT,
                        _ => 0
                    },
                    weight = new() { type = FWP_UINT8, Anonymous = new() { uint8 = block ? (byte)0 : (byte)14 } },
                    action = new() { type = block ? FWP_ACTION_TYPE.FWP_ACTION_BLOCK : FWP_ACTION_TYPE.FWP_ACTION_PERMIT },
                    filterCondition = n == 0 ? null : conditions, numFilterConditions = (uint)n
                };
                consume(&filter);
            }
        }
    }

    private static FWPM_FILTER_CONDITION0 Port(Guid key, ushort port) => new()
    {
        fieldKey = key, matchType = FWP_MATCH_EQUAL,
        conditionValue = new() { type = FWP_UINT16, Anonymous = new() { uint16 = port } }
    };

    public void Dispose()
    {
        if (_handle.IsNull) return;
        uint result = FwpmEngineClose0(_handle);
        // Never forget a potentially live grant. Process exit forces WFP
        // session rundown and lets SCM restart this service locked.
        if (result != 0 && _dynamic && _active.Length != 0)
            Environment.FailFast($"Cannot close dynamic WFP session (0x{result:X8}).");
        _handle = default;
        _active = [];
    }
}
