using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

internal interface IZapretBackend
{
    Task<(bool Installed, int Mode)> CommandAsync(CoreCommand command, int mode, CancellationToken ct);
    Task InstallAsync(int? mixedPort, CancellationToken ct);
    Task<(bool? Video, bool? Voice)> TestAsync(int mode, int? mixedPort, CancellationToken ct);
}

internal sealed class ZapretBackend : IZapretBackend
{
    public async Task<(bool, int)> CommandAsync(CoreCommand command, int mode, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(5));
        var result = await ZapretAccess.SendAsync(command, mode, 0, null, limit.Token).ConfigureAwait(false);
        return (result.ZapretInstalled, result.ZapretMode);
    }

    public Task InstallAsync(int? mixedPort, CancellationToken ct) => ZapretAccess.InstallAsync(mixedPort, ct);

    public Task<(bool?, bool?)> TestAsync(int mode, int? mixedPort, CancellationToken ct) => ZapretAccess.TestAsync(mode, mixedPort, ct);
}
