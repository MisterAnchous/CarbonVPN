using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using ZXing;
using ZXing.Common;

namespace CarbonVPN.Core.Services;

public sealed class QrImport
{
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

    public ImportPreview StageDeepLink(string rawDeepLink)
    {
        ParsedDeepLink link = DeepLinkParser.Parse(rawDeepLink);
        return Stage(link.Source, link.IsLocal, link.Description, link.SuggestedTitle, link.Scheme);
    }

    public string Resolve(string token)
    {
        var pending = Volatile.Read(ref _pending);
        if (pending == null || token != pending.Token || pending.Expires <= DateTimeOffset.UtcNow)
            throw new InvalidOperationException(AppLocalization.T("qr.tokenExpired"));
        return pending.Value;
    }

    public void Forget() => Interlocked.Exchange(ref _pending, null);
}
