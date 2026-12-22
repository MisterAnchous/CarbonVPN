using System.Text.Json;
using System.Text.Json.Serialization;

namespace CarbonVPN.Core.Services;

public sealed record WindowPlacementPreferences(
    double Left,
    double Top,
    double Width,
    double Height,
    bool Maximized = false)
{
    public bool IsValid() =>
        double.IsFinite(Left) &&
        double.IsFinite(Top) &&
        double.IsFinite(Width) &&
        double.IsFinite(Height) &&
        Width is >= 400 and <= 16384 &&
        Height is >= 300 and <= 16384 &&
        Left is >= -32768 and <= 32768 &&
        Top is >= -32768 and <= 32768;
}

public sealed record UiPreferences(
    string Accent = "carbon",
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    WindowPlacementPreferences? Window = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string[]? TunnelOrder = null)
{
    public static string? ColorOf(string? accent) => accent switch
    {
        "carbon" => "#46DFAB",
        "glacier" => "#73C7FF",
        "amethyst" => "#B49AFF",
        "titanium" => "#D3DAE3",
        "arctic" => "#50DDD9",
        "sakura" => "#F8A8D0",
        "sunset" => "#FF927E",
        "honey" => "#F4CC7A",
        _ => null
    };
}

/// <summary>Presentation only. Changing accents or window placement must never save a VPN profile.</summary>
public sealed class UiPreferencesStore(string directory)
{
    private readonly string _path = Path.Combine(directory, "ui-preferences.json");
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    public UiPreferences Read()
    {
        try { return ReadForUpdate(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // The UI can display defaults. Never use them for a partial write.
            return new();
        }
    }

    private UiPreferences ReadForUpdate()
    {
        try
        {
            var prefs = JsonSerializer.Deserialize<UiPreferences>(File.ReadAllText(_path), Options)
                ?? throw new JsonException();
            return new(UiPreferences.ColorOf(prefs.Accent) != null ? prefs.Accent : "carbon",
                prefs.Window is { } w && w.IsValid() ? w : null, prefs.TunnelOrder);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return new(); }
    }

    public UiPreferences Update(Func<UiPreferences, UiPreferences> change)
    {
        using var lease = DataFileLock.Acquire(_path);
        return Write(change(ReadForUpdate()));
    }

    public void Save(UiPreferences preferences)
    {
        using var lease = DataFileLock.Acquire(_path);
        Write(preferences);
    }

    private UiPreferences Write(UiPreferences preferences)
    {
        var normalized = new UiPreferences(
            UiPreferences.ColorOf(preferences.Accent) != null ? preferences.Accent : "carbon",
            preferences.Window is { } w && w.IsValid() ? w : null, preferences.TunnelOrder);
        var temp = $"{_path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(stream, normalized, Options);
                stream.Flush(true);
            }
            File.Move(temp, _path, overwrite: true);
            return normalized;
        }
        finally
        {
            try
            {
                if (File.Exists(temp)) File.Delete(temp);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Preserve the original write/move failure if antivirus holds the temp file.
            }
        }
    }
}
