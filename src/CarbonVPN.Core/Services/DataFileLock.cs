using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Services;

// A file handle also excludes writers in other Windows sessions. The OS
// releases it on process exit. Do not remove the lock file between writers.
internal static class DataFileLock
{
    internal static FileStream Acquire(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                return new FileStream(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException ex) when ((ex.HResult & 0xffff) is 32 or 33)
            {
                if (attempt == 4) throw new IOException(AppLocalization.T("config.busy"), ex);
                Thread.Sleep(10 << attempt);
            }
        }
    }
}
