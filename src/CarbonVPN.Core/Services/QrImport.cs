using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using ZXing;
using ZXing.Common;

namespace CarbonVPN.Core.Services;

public sealed class QrImport
{
    public const int MaxLocalConfigBytes = 8 * 1024 * 1024;
    private sealed record Pending(string Token, string Value, DateTimeOffset Expires);
    private Pending? _pending;

    public ImportPreview? Decode(byte[] pixels, int width, int height)
    {
        if (width <= 0 || height <= 0 || (long)width * height > 24_000_000 ||
            (long)width * height * 4 != pixels.Length) throw new InvalidDataException(AppLocalization.T("qr.invalidImageSize"));
        var reader = new BarcodeReaderGeneric
        {
            AutoRotate = true,
            Options = new DecodingOptions { TryHarder = true, TryInverted = true, PossibleFormats = [BarcodeFormat.QR_CODE] }
        };
        var code = reader.Decode(pixels, width, height, RGBLuminanceSource.BitmapFormat.BGRA32);
        if (code == null) return null;
        if (DeepLinkParser.IsDeepLink(code.Text))
        {
            ParsedDeepLink link = DeepLinkParser.Parse(code.Text);
            return Stage(link.Source, link.IsLocal, link.Description, link.SuggestedTitle, link.Scheme);
        }

        var source = SubscriptionCatalog.Inspect(code.Text);
        return Stage(source.Source, source.Local, source.Description);
    }

    public ImportPreview Stage(
        string source,
        bool isLocal,
        string description,
        string? suggestedTitle = null,
        string? scheme = null)
    {
        var pending = new Pending(Guid.NewGuid().ToString("N"), source, DateTimeOffset.UtcNow.AddMinutes(3));
        Interlocked.Exchange(ref _pending, pending);
        return new(pending.Token, description, isLocal, suggestedTitle, scheme);
    }

    public ImportPreview StageSource(string source)
    {
        if (DeepLinkParser.IsDeepLink(source)) return StageDeepLink(source);
        var item = SubscriptionCatalog.Inspect(source);
        return Stage(item.Source, item.Local, item.Description, scheme: item.Local ? "file" : new Uri(item.Source).Scheme);
    }

    public ImportPreview StageDeepLink(string rawDeepLink)
    {
        ParsedDeepLink link = DeepLinkParser.Parse(rawDeepLink);
        return Stage(link.Source, link.IsLocal, link.Description, link.SuggestedTitle, link.Scheme);
    }

    public ImportPreview StageLocalConfig(string rawContent, string? suggestedTitle = null)
    {
        var inspected = SubscriptionCatalog.Inspect(rawContent);
        string? safeTitle = null;
        if (!string.IsNullOrWhiteSpace(suggestedTitle))
        {
            string trimmed = suggestedTitle.Trim();
            if (trimmed.Length <= 80 && !trimmed.Any(char.IsControl) && !trimmed.Contains("://", StringComparison.Ordinal))
            {
                safeTitle = trimmed;
            }
        }
        return Stage(inspected.Source, inspected.Local, inspected.Description, safeTitle, scheme: "file");
    }

    public string Resolve(string token)
    {
        var pending = Volatile.Read(ref _pending);
        if (pending == null || token != pending.Token || pending.Expires <= DateTimeOffset.UtcNow)
            throw new InvalidOperationException(AppLocalization.T("qr.tokenExpired"));
        return pending.Value;
    }

    public bool Forget(string? token = null)
    {
        var current = Volatile.Read(ref _pending);
        if (token != null && current?.Token != token) return false;
        return Interlocked.CompareExchange(ref _pending, null, current) == current;
    }
}
