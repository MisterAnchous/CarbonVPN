using CarbonVPN.Protection;

namespace CarbonVPN.Guard;

internal static class ZapretStore
{
    internal static bool Verify(string root)
    {
        if (!Directory.Exists(root) || File.GetAttributes(root).HasFlag(FileAttributes.ReparsePoint)) return false;
        for (int i = 0; i < ZapretBundle.Files.Length; i++)
        {
            var file = new FileInfo(Path.Combine(root, ZapretBundle.Files[i].Name));
            if (!file.Exists || file.Length != ZapretBundle.Files[i].Size ||
                file.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                !ZapretBundle.Matches(i, File.ReadAllBytes(file.FullName))) return false;
        }
        // Lua can discover side-loaded .gz files. Never start from a mixed directory.
        return Directory.EnumerateFileSystemEntries(root).All(path =>
            ZapretBundle.Files.Any(f => f.Name.Equals(Path.GetFileName(path), StringComparison.OrdinalIgnoreCase)));
    }

    // Called with the host lock held. Paths are service-owned siblings on the same volume.
    internal static CoreIpcResponse Install(string root, byte[] payload, Action<string> ensureProtected)
    {
        if (!ZapretBundle.ValidPayload(payload)) return new(false, "COMPONENT_REQUEST");
        string stage = root + "." + Guid.NewGuid().ToString("N") + ".new";
        bool staged = false;
        try
        {
            ensureProtected(root);
            if (Verify(root))
            {
                CollectOldDirectories(root);
                return new(true, ZapretInstalled: true);
            }
            CheckContents(root);
            ensureProtected(stage);
            staged = true;
            int offset = 0;
            foreach (var file in ZapretBundle.Files)
            {
                using var output = new FileStream(Path.Combine(stage, file.Name), FileMode.CreateNew,
                    FileAccess.Write, FileShare.None);
                output.Write(payload.AsSpan(offset, file.Size));
                output.Flush(flushToDisk: true);
                offset += file.Size;
            }
            if (!Verify(stage)) return new(false, "COMPONENT_CHANGED");
            return Replace(root, stage, Verify);
        }
        catch (Exception ex) when (IsFileError(ex))
        {
            return Failure(ex);
        }
        finally
        {
            if (staged && Directory.Exists(stage))
            {
                try { Cleanup(stage); }
                catch (Exception ex) when (IsFileError(ex))
                {
                    System.Diagnostics.Trace.TraceWarning("Component staging cleanup pending.");
                }
            }
        }
    }

    // Only switch the active name after verification. Never delete the previous
    // installation until the final path is verified, including after a rename.
    internal static CoreIpcResponse Replace(string root, string stage, Func<string, bool> verify)
    {
        string backup = root + "." + Guid.NewGuid().ToString("N") + ".old";
        bool movedOld = false, movedNew = false;
        try
        {
            Directory.Move(root, backup);
            movedOld = true;
            Directory.Move(stage, root);
            movedNew = true;
            if (!verify(root)) throw new InvalidDataException();
        }
        catch (Exception ex) when (IsFileError(ex))
        {
            if (movedOld)
            {
                try
                {
                    if (movedNew) Directory.Move(root, stage);
                    Directory.Move(backup, root);
                }
                catch (Exception rollback) when (IsFileError(rollback))
                {
                    return new(false, "COMPONENT_RESTORE");
                }
            }
            return Failure(ex, moving: true);
        }
        try
        {
            CollectOldDirectories(root);
            return new(true, ZapretInstalled: true);
        }
        catch (Exception ex) when (IsFileError(ex)) { return Failure(ex); }
    }

    internal static CoreIpcResponse Remove(string root)
    {
        try
        {
            if (Directory.Exists(root))
            {
                // Refuse unknown contents before touching a single live file.
                CheckContents(root);
                Directory.Move(root, root + "." + Guid.NewGuid().ToString("N") + ".old");
            }
            CollectOldDirectories(root);
            return new(true);
        }
        catch (Exception ex) when (IsFileError(ex)) { return Failure(ex, moving: true); }
    }

    private static bool IsFileError(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or InvalidDataException;

    internal static CoreIpcResponse Failure(Exception ex, bool moving = false) => new(false, ex switch
    {
        UnauthorizedAccessException => "COMPONENT_DENIED",
        _ when moving && (ex.HResult & 0xffff) == 5 => "BUSY",
        InvalidDataException or FileNotFoundException => "COMPONENT_CHANGED",
        _ when (ex.HResult & 0xffff) is 32 or 33 => "BUSY",
        _ when (ex.HResult & 0xffff) is 225 or 226 => "COMPONENT_DENIED",
        _ => "COMPONENT_WRITE"
    });

    private static void CollectOldDirectories(string root)
    {
        var current = new DirectoryInfo(root);
        // Only service-owned sibling names. Never follow a link, remove a foreign
        // directory or touch a different installed version on a routine retry.
        string prefix = current.Name + ".";
        foreach (var dir in current.Parent!.EnumerateDirectories())
        {
            if (!dir.Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
            string suffix = dir.Name[prefix.Length..];
            if (suffix.Length == 36 && suffix[32..] is ".new" or ".old" &&
                Guid.TryParseExact(suffix[..32], "N", out _))
                Cleanup(dir.FullName);
        }
    }

    private static FileInfo[] CheckContents(string directory)
    {
        var dir = new DirectoryInfo(directory);
        if (dir.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException();
        var files = new List<FileInfo>();
        foreach (var entry in dir.EnumerateFileSystemInfos())
        {
            if (entry is not FileInfo file || entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new InvalidDataException();
            var name = file.Name;
            bool known = ZapretBundle.Files.Any(f => f.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (!known && !(name.Length == 37 && name.EndsWith(".part", StringComparison.Ordinal) &&
                Guid.TryParseExact(name[..32], "N", out _))) throw new InvalidDataException();
            files.Add(file);
        }
        return [.. files];
    }

    private static void Cleanup(string directory)
    {
        foreach (var file in CheckContents(directory)) file.Delete();
        Directory.Delete(directory, false);
    }
}
