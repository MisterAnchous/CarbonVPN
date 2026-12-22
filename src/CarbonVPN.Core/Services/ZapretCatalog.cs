using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

// A separately signed, data-only update. The service understands only two built-in
// strategies and a subset of its original host list, even for a valid signature.
public sealed record ZapretCatalog(string? Current, string? Previous, int HighestRevision, bool CanRollback)
{
    internal static readonly ZapretCatalog BuiltIn = new(null, null, 0, false);
    internal int Revision => Current == null ? 0 : Verify(Current).Revision;

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    private sealed record Envelope(string KeyId, string Payload, string Signature);
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    internal sealed record Preset(string Product, int Revision, string Component, string[] Exclude, bool AlternateFirst)
    {
        internal int Select(int choice, bool automatic)
        {
            int mask = choice;
            int index = 0;
            foreach (var host in ZapretBundle.VideoHosts.Concat(ZapretBundle.VoiceHosts))
            {
                if (Exclude.Contains(host, StringComparer.Ordinal)) mask |= 8 << index;
                index++;
            }
            if (automatic && AlternateFirst) mask |= ZapretBundle.Alternate;
            return mask;
        }
    }

    internal static Preset Verify(string source, ReleaseTrustStore? trust = null)
    {
        if (source.Length is 0 or > 8192 || System.Text.Encoding.UTF8.GetByteCount(source) > 8192)
            throw new InvalidDataException();
        if (source[0] == '\uFEFF') source = source[1..];
        var envelope = JsonSerializer.Deserialize<Envelope>(source) ?? throw new InvalidDataException();
        trust ??= ReleaseTrustStore.Default;
        if (string.IsNullOrEmpty(envelope.KeyId) || trust.IsRevoked(envelope.KeyId) ||
            !trust.TryGetKey(envelope.KeyId, out _, out var key)) throw new InvalidDataException();
        byte[] bytes = Convert.FromBase64String(envelope.Payload);
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportSubjectPublicKeyInfo(key, out _);
        if (!ecdsa.VerifyData(bytes, Convert.FromBase64String(envelope.Signature), HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) throw new InvalidDataException();
        var data = JsonSerializer.Deserialize<Preset>(bytes) ?? throw new InvalidDataException();
        if (data.Product != "CarbonVPN-zapret/1" || data.Revision <= 0 ||
            data.Component != ZapretBundle.Version || data.Exclude is not { Length: <= 10 } ||
            data.Exclude.Except(ZapretBundle.Hosts(3), StringComparer.Ordinal).Any() ||
            !ZapretBundle.ValidMode(data.Select(3, false))) throw new InvalidDataException();
        return data;
    }

    internal bool TryReadCurrent(out Preset? preset, ReleaseTrustStore? trust = null)
    {
        try
        {
            preset = Current == null ? null : Verify(Current, trust);
            return true;
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException or JsonException or
            FormatException or ArgumentException)
        {
            preset = null;
            return false;
        }
    }

    internal ZapretCatalog Import(string source, ReleaseTrustStore? trust = null)
    {
        var incoming = Verify(source, trust);
        if (incoming.Revision <= HighestRevision) throw new InvalidDataException();
        // A component upgrade or key revocation can invalidate the saved list.
        // Keep the revision floor. Only the built-in list is a safe rollback.
        if (!TryReadCurrent(out var previous, trust)) return new(source, null, incoming.Revision, true);
        if (previous != null && incoming.Revision <= previous.Revision) throw new InvalidDataException();
        return new(source, Current, incoming.Revision, true);
    }

    internal ZapretCatalog Rollback(ReleaseTrustStore? trust = null)
    {
        if (!CanRollback) throw new InvalidOperationException();
        if (Previous != null) Verify(Previous, trust);
        return new(Previous, null, HighestRevision, false);
    }
}
