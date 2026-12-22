namespace CarbonVPN.App;

// One short-lived timer per incident. A retry status and a failed check share
// one episode, so cycling through the catalog cannot produce a notification storm.
internal sealed class TrayOutage
{
    private bool _ongoing;
    private long _since;
    private bool _shown;

    internal (string? MessageKey, int RemainingMs) Update(string? issue, long now)
    {
        string? key = issue switch
        {
            "empty" => "recovery.checkRoute",
            "access" => "recovery.checkSubscription",
            "offline" => "app.tray.status.offline",
            "retrying" => "recovery.retrying",
            "failed" => "recovery.unconfirmed",
            "tunnel" => "recovery.tunnel",
            "core" => "recovery.checkCore",
            _ => null
        };
        if (key == null)
        {
            _ongoing = _shown = false;
            return default;
        }
        if (_shown) return default;
        if (!_ongoing || now < _since)
        {
            _ongoing = true;
            _since = now;
        }
        long remaining = issue is "empty" or "access" ? 0 : 60000 - (now - _since);
        if (remaining > 0) return (null, (int)remaining);
        _shown = true;
        return (key, 0);
    }
}
