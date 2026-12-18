using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using YamlDotNet.Serialization;

namespace CarbonVPN.Core.Services;

// A server configuration exists only in memory and on the confirmed owner's VPS.
// The two local outbound entries contain only the credentials a client needs.
internal sealed class VpsPackage : IDisposable
{
    internal const string Version = "1.14.9";
    internal const string DefaultHandshake = "www.microsoft.com";
    internal required byte[] ServerConfig { get; init; }
    private readonly Dictionary<string, object?> _tcp = [], _quic = [];
    private static string UrlBase64(byte[] input) => Convert.ToBase64String(input)
        .Replace('+', '-').Replace('/', '_').TrimEnd('=');

    internal static VpsPackage Generate(string address, string country, int port = 443,
        string? localBind = null, int handshakePort = 443)
    {
        if (country.Length != 2 || !country.All(char.IsAsciiLetterUpper)) throw new ArgumentException();
        string flag = string.Concat(country.Select(c => char.ConvertFromUtf32(0x1F1E6 + c - 'A')));
        string uuid = Guid.NewGuid().ToString();
        string shortId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        string password = UrlBase64(RandomNumberGenerator.GetBytes(32));
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        var key = new X25519PrivateKeyParameters(secret);
        CryptographicOperations.ZeroMemory(secret);
        string publicKey = UrlBase64(key.GeneratePublicKey().GetEncoded());
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=CarbonVPN", ecdsa, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Parse(address));
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-15), DateTimeOffset.UtcNow.AddYears(2));
        string listen = localBind ?? "0.0.0.0";
        var config = new
        {
            log = new { disabled = true },
            dns = new { servers = new[] { new { type = "local", tag = "resolver" } } },
            inbounds = new object[]
            {
                new
                {
                    type = "vless", tag = "tcp", listen, listen_port = port,
                    users = new[] { new { uuid, flow = "xtls-rprx-vision" } },
                    tls = new
                    {
                        enabled = true, server_name = DefaultHandshake,
                        reality = new
                        {
                            enabled = true, private_key = UrlBase64(key.GetEncoded()), short_id = new[] { shortId },
                            handshake = new { server = localBind ?? DefaultHandshake, server_port = handshakePort }
                        }
                    }
                },
                new
                {
                    type = "hysteria2", tag = "quic", listen, listen_port = port, users = new[] { new { password } },
                    tls = new { enabled = true, certificate = cert.ExportCertificatePem(), key = ecdsa.ExportPkcs8PrivateKeyPem() }
                }
            },
            outbounds = new[] { new { type = "direct", tag = "out" } },
            route = new
            {
                default_domain_resolver = "resolver",
                rules = localBind == null ? new object[]
                {
                    new { action = "resolve" },
                    new { ip_is_private = true, action = "reject" },
                    new { ip_cidr = new[] { "0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4", "fe80::/10", "ff00::/8" },
                        action = "reject" }
                } : [],
                final = "out"
            }
        };
        var pack = new VpsPackage { ServerConfig = JsonSerializer.SerializeToUtf8Bytes(config) };
        pack._tcp["name"] = $"{flag} CarbonVPN VPS · VLESS";
        pack._tcp["type"] = "vless";
        pack._tcp["server"] = address;
        pack._tcp["port"] = port;
        pack._tcp["uuid"] = uuid;
        pack._tcp["network"] = "tcp";
        pack._tcp["tls"] = true;
        pack._tcp["flow"] = "xtls-rprx-vision";
        pack._tcp["servername"] = DefaultHandshake;
        pack._tcp["client-fingerprint"] = "chrome";
        pack._tcp["packet-encoding"] = "xudp";
        pack._tcp["reality-opts"] = new Dictionary<string, string> { ["public-key"] = publicKey, ["short-id"] = shortId };
        pack._quic["name"] = $"{flag} CarbonVPN VPS · Hysteria 2";
        pack._quic["type"] = "hysteria2";
        pack._quic["server"] = address;
        pack._quic["port"] = port;
        pack._quic["password"] = password;
        pack._quic["fingerprint"] = cert.GetCertHashString(HashAlgorithmName.SHA256);
        return pack;
    }

    internal string ClientYaml(bool tcp, bool quic, bool tcpUdp = true)
    {
        if (!tcp && !quic) throw new InvalidOperationException();
        List<Dictionary<string, object?>> choices = [];
        if (quic) choices.Add(new(_quic) { ["udp"] = true });
        if (tcp) choices.Add(new(_tcp) { ["udp"] = tcpUdp });
        return new SerializerBuilder().WithQuotingNecessaryStrings().Build()
            .Serialize(new Dictionary<string, object?> { ["proxies"] = choices });
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(ServerConfig);
}
