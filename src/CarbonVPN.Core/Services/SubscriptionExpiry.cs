using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed record ExpiryNotice(int Count, DateTime FirstExpiry, DateTime OldestConfirmation)
{
    internal static ExpiryNotice? Collect(IEnumerable<CatalogEntry> entries, DateTimeOffset now, TimeZoneInfo zone)
    {
        DateTime Local(DateTimeOffset value) => TimeZoneInfo.ConvertTime(value, zone).DateTime;
        DateTime today = Local(now).Date;
        int count = 0;
        DateTime earliest = DateTime.MaxValue, oldest = DateTime.MaxValue;
        foreach (var e in entries)
        {
            var meta = e.Profile.Meta;
            if (!e.CanRoute || e.Source?.Url.Length is not > 0 || e.StorageStatus is not (null or "recovered") ||
                meta.DeviceLimitReached || meta.HwidConsentNeeded ||
                meta.AccessIssue is not (null or nameof(SubscriptionIssue.SUBSCRIPTION_TIMEOUT) or nameof(SubscriptionIssue.SUBSCRIPTION_NETWORK)
                    or nameof(SubscriptionIssue.SUBSCRIPTION_RATE_LIMIT) or nameof(SubscriptionIssue.SUBSCRIPTION_PROVIDER_ERROR)
                    or nameof(SubscriptionIssue.SUBSCRIPTION_INCOMPLETE)) ||
                meta.ExpiryConfirmedAt is not { } at || meta.ExpireUnix is <= 0 or > 253402300799L) continue;
            var expiry = Local(DateTimeOffset.FromUnixTimeSeconds(meta.ExpireUnix));
            if ((expiry.Date - today).Days > 3) continue;
            count++;
            if (expiry < earliest) earliest = expiry;
            if (Local(at) < oldest) oldest = Local(at);
        }
        return count == 0 ? null : new(count, earliest, oldest);
    }

    // Idempotent across concurrent app processes and repeated sign-ins. Store no profile data.
    internal static bool Claim(string directory, long boot)
    {
        if (boot <= 0) return false;
        string path = Path.Combine(directory, "expiry-reminder.boot");
        try
        {
            using var lease = DataFileLock.Acquire(path, maxWaitMs: 150);
            if (File.Exists(path) && new FileInfo(path).Length == sizeof(long) &&
                BitConverter.ToInt64(File.ReadAllBytes(path)) == boot) return false;
            PendingFile.Write(path, BitConverter.GetBytes(boot));
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }
}

public sealed partial class VpnController
{
    public async Task<AppStateSnapshot> SetExpiryRemindersAsync(bool enabled, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            SaveSetting(c => c.ExpiryReminders = enabled);
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    public string? GetExpiryReminder(long boot)
    {
        ExpiryNotice? notice;
        lock (_snapshotLock)
        {
            if (_disposed || IsPreviewMode || IsSelfTestMode || !_config.AutostartEnabled || !_config.ExpiryReminders) return null;
            notice = ExpiryNotice.Collect(_subscriptions.Profiles, DateTimeOffset.UtcNow, TimeZoneInfo.Local);
        }
        // The first sign-in owns this boot, even when no date is due yet.
        // A later restart or sign-in after midnight must not invent a new boot.
        if (!ExpiryNotice.Claim(_baseDataDir, boot) || notice is null) return null;
        return AppLocalization.F("sub.expiryNotice", notice.Count, notice.FirstExpiry, notice.OldestConfirmation);
    }
}
