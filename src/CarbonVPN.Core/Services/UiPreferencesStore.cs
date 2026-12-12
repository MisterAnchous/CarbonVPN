using System.Text.Json;

namespace CarbonVPN.Core.Services;

public sealed record UiPreferences(string Accent = "carbon")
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

/// <summary>Presentation only. Changing accents must never save a VPN profile.</summary>
public sealed class UiPreferencesStore(string directory)
{
    private readonly string _path = Path.Combine(directory, "ui-preferences.json");
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    public UiPreferences Read()
    {
        try
        {
            var prefs = JsonSerializer.Deserialize<UiPreferences>(File.ReadAllText(_path), Options);
            return prefs is not null && UiPreferences.ColorOf(prefs.Accent) != null ? prefs : new();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new();
        }
    }

    public void Save(UiPreferences preferences)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var temp = $"{_path}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(temp, JsonSerializer.Serialize(preferences, Options));
            File.Move(temp, _path, overwrite: true);
        }
        finally
        {
            File.Delete(temp);
        }
    }
}
