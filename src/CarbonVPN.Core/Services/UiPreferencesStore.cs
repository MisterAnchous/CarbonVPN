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
        try
        {
            var prefs = JsonSerializer.Deserialize<UiPreferences>(File.ReadAllText(_path), Options);
            if (prefs is null)
            {
                return new();
            }

            string accent = UiPreferences.ColorOf(prefs.Accent) != null ? prefs.Accent : "carbon";
            WindowPlacementPreferences? window = prefs.Window is { } w && w.IsValid() ? w : null;
            return new UiPreferences(accent, window, prefs.TunnelOrder);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new();
        }
    }

    private static readonly object WriteGate = new();

    public UiPreferences Update(Func<UiPreferences, UiPreferences> change)
    {
        lock (WriteGate)
        {
            var next = change(Read());
            Save(next);
            return next;
        }
    }

    public void Save(UiPreferences preferences)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var normalized = new UiPreferences(
            UiPreferences.ColorOf(preferences.Accent) != null ? preferences.Accent : "carbon",
            preferences.Window is { } w && w.IsValid() ? w : null, preferences.TunnelOrder);
        var temp = $"{_path}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(temp, JsonSerializer.Serialize(normalized, Options));
            File.Move(temp, _path, overwrite: true);
        }
        finally
        {
            File.Delete(temp);
        }
    }
}
