using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Services;

// A file handle also excludes writers in other Windows sessions. The OS
// releases it on process exit. Do not remove the lock file between writers.
internal static class DataFileLock
{
    internal static FileStream Acquire(string path, int maxWaitMs = 1500)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        long deadline = Environment.TickCount64 + maxWaitMs;
        for (int delay = 10; ; delay = Math.Min(100, 2 * delay))
        {
            try
            {
                return new FileStream(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException ex) when ((ex.HResult & 0xffff) is 32 or 33)
            {
                long remaining = deadline - Environment.TickCount64;
                if (remaining <= 0) throw new IOException(AppLocalization.T("config.busy"), ex);
                Thread.Sleep((int)Math.Min(delay, remaining));
            }
        }
    }
}
