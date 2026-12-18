using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CarbonVPN.App;

// Consent is separate from portable settings. DPAPI binds it to this Windows
// user, recipient and schema. A fresh opt-in cannot inherit an old outbox.
internal sealed class ReportStore(string root)
{
    internal const string Endpoint = "https://carbonvpn-reports.cloud-app-2026.workers.dev/v1/events";
    internal const string Alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    internal const int Limit = 2048;
    private readonly string _directory = Path.Combine(root, "reports");
    private string Choice => Path.Combine(_directory, "consent.bin");
    internal string Marker => Path.Combine(_directory, "active");
    private static byte[] Entropy(string scope) => Encoding.UTF8.GetBytes(Endpoint + "|" + scope);

    internal string? ReadChoice()
    {
        try
        {
            string value = Encoding.ASCII.GetString(Read(Choice, "consent"));
            return value == "off" || (value.Length == 12 && value.All(Alphabet.Contains)) ? value : null;
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    internal void SaveChoice(string value)
    {
        Directory.CreateDirectory(_directory);
        try { Write(Choice, Encoding.ASCII.GetBytes(value), "consent"); }
        catch when (value == "off")
        {
            // Even a full disk or unavailable DPAPI must not restore a previous opt-in.
            File.Delete(Choice);
            throw;
        }
    }

    private static void Write(string path, byte[] payload, string scope)
    {
        byte[] cipher = ProtectedData.Protect(payload, Entropy(scope), DataProtectionScope.CurrentUser);
        string temp = path + ".tmp";
        try
        {
            using (var file = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                file.Write(cipher);
                file.Flush(true);
            }
            File.Move(temp, path, overwrite: true);
        }
        finally { File.Delete(temp); }
    }

    private static byte[] Read(string path, string scope)
    {
        using var file = File.OpenRead(path);
        if (file.Length > 4096) throw new CryptographicException();
        byte[] buffer = new byte[file.Length];
        file.ReadExactly(buffer);
        return ProtectedData.Unprotect(buffer, Entropy(scope), DataProtectionScope.CurrentUser);
    }

    internal void Clear()
    {
        if (!Directory.Exists(_directory)) return;
        File.Delete(Marker);
        foreach (var pattern in new[] { "*.evt", "*.evt.tmp" })
            foreach (var path in Directory.EnumerateFiles(_directory, pattern)) File.Delete(path);
    }

    internal void Append(string client, object report)
    {
        var path = Path.Combine(_directory, $"{DateTime.UtcNow.Ticks:D19}-{Guid.NewGuid():N}.evt");
        Write(path, JsonSerializer.SerializeToUtf8Bytes(report), client);
    }

    internal string[] Pending()
    {
        var files = new DirectoryInfo(_directory).GetFiles("*.evt").OrderBy(f => f.Name, StringComparer.Ordinal).ToArray();
        DateTime cutoff = DateTime.UtcNow.AddDays(-7);
        var kept = new List<string>();
        for (int i = 0; i < files.Length; i++)
        {
            if (i < files.Length - Limit || files[i].LastWriteTimeUtc < cutoff) files[i].Delete();
            else kept.Add(files[i].FullName);
        }
        return kept.ToArray();
    }

    internal List<(string Path, JsonElement Event)> Batch(string client)
    {
        var rows = new List<(string, JsonElement)>();
        foreach (string path in Pending().Take(20))
        {
            try { rows.Add((path, JsonSerializer.Deserialize<JsonElement>(Read(path, client)))); }
            catch (Exception ex) when (ex is CryptographicException or JsonException)
            {
                // A corrupt record must not block healthy ones.
                File.Delete(path);
            }
        }
        return rows;
    }
}
