namespace CarbonVPN.Tests;

internal static class TestPaths
{
    public static string ResolveRuntimeDir()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        for (int i = 0; i < 8 && dir is not null; i++)
        {
            string candidate = Path.Combine(dir.FullName, "runtime");
            if (File.Exists(Path.Combine(candidate, "mihomo.exe")))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        string cwdCandidate = Path.Combine(Directory.GetCurrentDirectory(), "runtime");
        if (File.Exists(Path.Combine(cwdCandidate, "mihomo.exe")))
        {
            return cwdCandidate;
        }

        return Path.Combine(AppContext.BaseDirectory, "runtime");
    }

    public static string ResolveMihomoExe() => Path.Combine(ResolveRuntimeDir(), "mihomo.exe");
}
