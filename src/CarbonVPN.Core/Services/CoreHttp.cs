using System.Net;

namespace CarbonVPN.Core.Services;

// A component fetched while the core is running must follow its active rules.
// Never reuse a connection created before the route or the mixed port changed.
internal static class CoreHttp
{
    internal static SocketsHttpHandler CreateHandler(int? mixedPort, bool useSystemProxy = true)
    {
        if (mixedPort is < 1 or > 65535) throw new InvalidDataException();
        return new SocketsHttpHandler
        {
            UseCookies = false,
            AllowAutoRedirect = false,
            UseProxy = mixedPort.HasValue || useSystemProxy,
            Proxy = mixedPort.HasValue ? new WebProxy($"http://127.0.0.1:{mixedPort}") : null
        };
    }
}
