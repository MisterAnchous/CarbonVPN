using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Services;

// Keep the previous file until the operation that owns this change has committed.
// Each rename is on the same volume. A failed rollback keeps the original for recovery.
internal sealed class PendingFile : IDisposable
{
    private readonly string _path;
    private readonly string? _original;
    private bool _committed;

    internal PendingFile(string path, byte[]? content)
    {
        _path = path;
        if (File.Exists(path)) _original = path + ".tmp." + Guid.NewGuid().ToString("N");
        if (content is null)
        {
            if (_original != null) File.Move(path, _original);
            return;
        }

        Write(path, content, _original);
    }

    internal static void Write(string path, byte[] content, string? original = null)
    {
        string temp = path + ".tmp." + Guid.NewGuid().ToString("N");
        try
        {
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(content);
                file.Flush(flushToDisk: true);
            }
            if (!File.ReadAllBytes(temp).AsSpan().SequenceEqual(content))
                throw new IOException(AppLocalization.T("config.writeFailed"));
            if (original != null) File.Replace(temp, path, original);
            else File.Move(temp, path, overwrite: true);
        }
        finally { CleanUp(temp); }
    }

    internal void Commit() => _committed = true;

    public void Dispose()
    {
        if (_committed)
        {
            if (_original != null) CleanUp(_original);
            return;
        }

        try
        {
            if (_original != null) File.Move(_original, _path, overwrite: true);
            else File.Delete(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new SettingsRollbackException(ex);
        }
    }

    private static void CleanUp(string path)
    {
        try { File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}

internal sealed class SettingsRollbackException(Exception cause)
    : IOException(AppLocalization.T("config.rollbackFailed"), cause);
