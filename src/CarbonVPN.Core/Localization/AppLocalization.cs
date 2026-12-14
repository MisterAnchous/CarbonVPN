using System.Globalization;

namespace CarbonVPN.Core.Localization;

public static partial class AppLocalization
{
    private sealed class MutableLanguageBox(string value)
    {
        public volatile string Value = value;
    }

    private static volatile string _defaultLanguage = AppLanguages.Ru;
    private static readonly AsyncLocal<string?> ScopedLanguage = new();
    private static readonly AsyncLocal<MutableLanguageBox?> IsolatedDefaultLanguage = new();

    public static string CurrentLanguage =>
        ScopedLanguage.Value ?? IsolatedDefaultLanguage.Value?.Value ?? _defaultLanguage;

    public static void SetDefaultLanguage(string? language)
    {
        if (AppLanguages.TryNormalize(language, out string normalized))
        {
            if (IsolatedDefaultLanguage.Value is { } isolated)
            {
                isolated.Value = normalized;
                return;
            }

            _defaultLanguage = normalized;
        }
    }

    public static IDisposable PushScope(string language)
    {
        string normalized = AppLanguages.Normalize(language);
        string? previous = ScopedLanguage.Value;
        ScopedLanguage.Value = normalized;
        return new LanguageScope(previous);
    }

    /// <summary>
    /// Isolates <see cref="SetDefaultLanguage"/> mutations to the current async execution flow
    /// so parallel tests cannot observe or overwrite the process-wide default language.
    /// </summary>
    internal static IDisposable BeginIsolatedDefaultScope(string? initialLanguage = null)
    {
        string resolved = AppLanguages.Normalize(initialLanguage, fallback: CurrentLanguage);
        MutableLanguageBox? previous = IsolatedDefaultLanguage.Value;
        IsolatedDefaultLanguage.Value = new MutableLanguageBox(resolved);
        return new IsolatedDefaultLanguageScope(previous);
    }

    private static readonly Lazy<IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>>> LazyDictionaries =
        new(BuildAllDictionaries);

    private static IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> BuildAllDictionaries() =>
        new Dictionary<string, IReadOnlyDictionary<string, string>>(StringComparer.Ordinal)
        {
            [AppLanguages.Ru] = RuStrings,
            [AppLanguages.En] = EnStrings,
            [AppLanguages.ZhCn] = ZhCnStrings
        };

    public static IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> AllDictionaries => LazyDictionaries.Value;

    public static IReadOnlyDictionary<string, string> GetDictionary(string? language = null)
    {
        string resolved = string.IsNullOrWhiteSpace(language)
            ? CurrentLanguage
            : AppLanguages.Normalize(language, fallback: AppLanguages.En);
        return AllDictionaries.TryGetValue(resolved, out IReadOnlyDictionary<string, string>? dict)
            ? dict
            : EnStrings;
    }

    public static string T(string key, string? language = null)
    {
        IReadOnlyDictionary<string, string> dict = GetDictionary(language);
        if (dict.TryGetValue(key, out string? value))
        {
            return value;
        }

        if (EnStrings.TryGetValue(key, out value))
        {
            return value;
        }

        if (RuStrings.TryGetValue(key, out value))
        {
            return value;
        }

        return key;
    }

    public static string F(string key, params object?[] args) =>
        FL(null, key, args);

    public static string FL(string? language, string key, params object?[] args)
    {
        string resolved = string.IsNullOrWhiteSpace(language)
            ? CurrentLanguage
            : AppLanguages.Normalize(language, fallback: AppLanguages.En);
        string template = T(key, resolved);
        CultureInfo culture = AppLanguages.GetCulture(resolved);
        return string.Format(culture, template, args);
    }

    public static bool IsDefaultSubscriptionSlotName(string? name, int oneBasedIndex)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        foreach (string lang in AppLanguages.All)
        {
            if (string.Equals(name, FL(lang, "backup.defaultProfileSlot", oneBasedIndex), StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public static string CountryName(string? countryCode, string? fallback = null, string? language = null)
    {
        string resolved = AppLanguages.Normalize(language ?? CurrentLanguage, fallback: AppLanguages.En);
        string code = (countryCode ?? string.Empty).Trim().ToUpperInvariant();
        if (string.IsNullOrEmpty(code))
        {
            return !string.IsNullOrWhiteSpace(fallback) ? fallback : T("country.OTHER", resolved);
        }

        string key = "country." + code;
        IReadOnlyDictionary<string, string> dict = GetDictionary(resolved);
        if (dict.TryGetValue(key, out string? localized))
        {
            return localized;
        }

        return !string.IsNullOrWhiteSpace(fallback) ? fallback : code;
    }

    private sealed class LanguageScope(string? previous) : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            ScopedLanguage.Value = previous;
        }
    }

    private sealed class IsolatedDefaultLanguageScope(MutableLanguageBox? previous) : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            IsolatedDefaultLanguage.Value = previous;
        }
    }
}
