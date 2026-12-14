using System.Globalization;

namespace CarbonVPN.Core.Localization;

public static class AppLanguages
{
    public const string Ru = "ru";
    public const string En = "en";
    public const string ZhCn = "zh-CN";

    public static readonly IReadOnlyList<string> All = [Ru, En, ZhCn];

    public static bool IsSupported(string? value) => TryNormalize(value, out _);

    public static bool TryNormalize(string? value, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = En;
            return false;
        }

        string trimmed = value.Trim().Replace('_', '-');
        if (trimmed.Equals(Ru, StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("ru-", StringComparison.OrdinalIgnoreCase))
        {
            normalized = Ru;
            return true;
        }

        if (trimmed.Equals(En, StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("en-", StringComparison.OrdinalIgnoreCase))
        {
            normalized = En;
            return true;
        }

        if (trimmed.Equals("zh", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("zh-", StringComparison.OrdinalIgnoreCase))
        {
            normalized = ZhCn;
            return true;
        }

        normalized = En;
        return false;
    }

    public static string Normalize(string? value, string fallback = En) =>
        TryNormalize(value, out string normalized) ? normalized : fallback;

    public static string NormalizeStrict(string? value)
    {
        if (TryNormalize(value, out string normalized))
        {
            return normalized;
        }

        throw new ArgumentException(AppLocalization.T("controller.unknownLanguage"), nameof(value));
    }

    public static string DetectSystemLanguage(
        CultureInfo? uiCulture = null,
        CultureInfo? installedUiCulture = null)
    {
        CultureInfo? effective = uiCulture ?? CultureInfo.CurrentUICulture;
        if (effective is null || string.IsNullOrWhiteSpace(effective.Name))
        {
            effective = installedUiCulture ?? CultureInfo.InstalledUICulture;
        }

        if (effective is null || string.IsNullOrWhiteSpace(effective.Name))
        {
            return En;
        }

        return TryNormalize(effective.Name, out string normalized)
            ? normalized
            : TryNormalize(effective.TwoLetterISOLanguageName, out normalized)
                ? normalized
                : En;
    }

    public static CultureInfo GetCulture(string? language) => Normalize(language) switch
    {
        Ru => CultureInfo.GetCultureInfo("ru-RU"),
        ZhCn => CultureInfo.GetCultureInfo("zh-CN"),
        _ => CultureInfo.GetCultureInfo("en-US")
    };
}
