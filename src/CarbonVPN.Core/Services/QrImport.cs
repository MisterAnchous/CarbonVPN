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
            (long)width * height * 4 != pixels.Length) throw new InvalidDataException("Проверьте размер изображения.");
        var reader = new BarcodeReaderGeneric
        {
            AutoRotate = true,
            Options = new DecodingOptions { TryHarder = true, TryInverted = true, PossibleFormats = [BarcodeFormat.QR_CODE] }
        };
        var code = reader.Decode(pixels, width, height, RGBLuminanceSource.BitmapFormat.BGRA32);
        if (code == null) return null;
        var source = SubscriptionCatalog.Inspect(code.Text);
        var pending = new Pending(Guid.NewGuid().ToString("N"), source.Source, DateTimeOffset.UtcNow.AddMinutes(3));
        Interlocked.Exchange(ref _pending, pending);
        return new(pending.Token, source.Description, source.Local);
    }

    public string Resolve(string token)
    {
        var pending = Volatile.Read(ref _pending);
        if (pending == null || token != pending.Token || pending.Expires <= DateTimeOffset.UtcNow)
            throw new InvalidOperationException("Срок подтверждения истёк. Считайте QR-код ещё раз.");
        return pending.Value;
    }

    public void Forget() => Interlocked.Exchange(ref _pending, null);
}
