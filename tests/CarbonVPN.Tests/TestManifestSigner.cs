using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Services;

namespace CarbonVPN.Tests;

internal static class TestManifestSigner
{
    internal static byte[] Sign(
        ReadOnlySpan<byte> manifestBytes,
        ECDsa privateKey,
        string keyId)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        if (!ReleaseManifestVerifier.IsValidKeyId(keyId))
        {
            throw new ArgumentException("Invalid keyId.", nameof(keyId));
        }

        byte[] derSig = privateKey.SignData(
            manifestBytes,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);

        string json = JsonSerializer.Serialize(
            new
            {
                schemaVersion = ReleaseManifestVerifier.ExpectedSchemaVersion,
                algorithm = ReleaseManifestVerifier.ExpectedAlgorithm,
                keyId,
                signature = Convert.ToBase64String(derSig)
            },
            new JsonSerializerOptions { WriteIndented = true });

        return Encoding.UTF8.GetBytes(json.Replace("\r\n", "\n", StringComparison.Ordinal) + "\n");
    }
}
