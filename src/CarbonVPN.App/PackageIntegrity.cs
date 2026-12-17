using System.IO;
using System.Security.Cryptography;

namespace CarbonVPN.App;

internal static class PackageIntegrity
{
    // The updater authenticates the archive. This catches torn or incomplete copies
    // on disk, including those installed by clients predating the new updater.
    internal static void Verify(string root, CancellationToken token)
    {
        const string inventory = "CarbonVPN.sha256";
        const string list = "CarbonVPN.files";
        var path = Path.Combine(root, inventory);
        if (!File.Exists(path) && !File.Exists(Path.Combine(root, list)))
            return; // Local dotnet builds have no package metadata.

        var expected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string row in File.ReadLines(CheckedPath(root, inventory)))
        {
            token.ThrowIfCancellationRequested();
            if (row.Length <= 66 || row[64] != ' ' || row[65] != ' ' || row.Contains('\\'))
                throw new InvalidDataException("Invalid package inventory.");

            string name = row[66..].Replace('/', '\\');
            if (!expected.Add(name))
                throw new InvalidDataException("Duplicate package file.");

            using var stream = File.OpenRead(CheckedPath(root, name));
            if (!row.AsSpan(0, 64).SequenceEqual(Convert.ToHexStringLower(SHA256.HashData(stream))))
                throw new InvalidDataException($"Package checksum mismatch: {name}");
        }

        if (!expected.Remove(list) || !expected.Add(inventory) ||
            !expected.Contains("CarbonVPN.dll") || !expected.Contains(@"runtime\mihomo.exe") ||
            !expected.Contains(@"wwwroot\index.html") ||
            !expected.SetEquals(File.ReadLines(CheckedPath(root, list))))
            throw new InvalidDataException("Package file lists disagree.");
    }

    private static string CheckedPath(string root, string name)
    {
        foreach (string part in name.Split('\\'))
        {
            if (part.Length == 0 || part[^1] is '.' or ' ' ||
                part.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or ' ' or '-' or '_')))
                throw new InvalidDataException("Invalid package path.");

            root = Path.Combine(root, part);
            if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Unexpected package link.");
        }
        return root;
    }
}
