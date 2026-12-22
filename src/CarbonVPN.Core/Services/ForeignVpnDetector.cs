using System.Diagnostics;
using System.Management;
using System.Net.NetworkInformation;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Read-only detector for concurrent third-party VPN adapters and processes
/// (Clash Verge, Throne, third-party Wintun/TAP adapters, etc.) without touching or stopping them.
/// </summary>
public static class ForeignVpnDetector
{
    private static readonly string[] ForeignAdapterMarkers =
    [
        "Meta Tunnel",
        "sing-tun",
        "wintun"
    ];

    private static readonly HashSet<string> UnambiguousForeignProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "verge-mihomo",
        "ThroneCore"
    };

    private static readonly string[] ForeignTunOwnerMarkers =
    [
        "Throne",
        "FlClash",
        "sing-tun"
    ];

    public static ForeignVpnWarning Detect(int? ownMihomoPid = null, string? ownRuntimeDir = null)
        => Detect(NetworkInterface.GetAllNetworkInterfaces, DetectProcesses(ownMihomoPid, ownRuntimeDir));

    internal static ForeignVpnWarning Detect(Func<NetworkInterface[]> enumerate, List<string> processes)
    {
        List<string> adapters = DetectAdapters(enumerate);
        bool hasConflict = adapters.Count > 0 || processes.Count > 0;
        return new ForeignVpnWarning
        {
            HasConflict = hasConflict,
            Summary = BuildSummary(adapters, processes),
            ActiveAdapters = adapters,
            ActiveProcesses = processes
        };
    }

    public static ForeignVpnWarning RebuildSummary(ForeignVpnWarning warning)
    {
        ArgumentNullException.ThrowIfNull(warning);
        List<string> adapters = [.. warning.ActiveAdapters];
        List<string> processes = [.. warning.ActiveProcesses];
        bool hasConflict = warning.HasConflict || adapters.Count > 0 || processes.Count > 0;
        return new ForeignVpnWarning
        {
            HasConflict = hasConflict,
            Summary = hasConflict ? BuildSummary(adapters, processes) : string.Empty,
            ActiveAdapters = adapters,
            ActiveProcesses = processes
        };
    }

    private static string BuildSummary(IReadOnlyList<string> adapters, IReadOnlyList<string> processes)
    {
        if (adapters.Count == 0 && processes.Count == 0)
        {
            return string.Empty;
        }

        List<string> parts = [];
        if (adapters.Count > 0)
        {
            parts.Add(AppLocalization.F("foreign.adapters", string.Join(", ", adapters)));
        }

        if (processes.Count > 0)
        {
            parts.Add(AppLocalization.F("foreign.processes", string.Join(", ", processes)));
        }

        return AppLocalization.F("foreign.summary", string.Join("; ", parts));
    }

    internal static bool IsBlockingForeignProcess(
        string processName,
        string? executablePath,
        string? commandLine,
        string? ownRuntimeDir)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return false;
        }

        string pname = processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? processName[..^4]
            : processName;

        if (UnambiguousForeignProcesses.Contains(pname))
        {
            return true;
        }

        string combined = $"{executablePath} {commandLine}".Trim();

        if (string.Equals(pname, "mihomo", StringComparison.OrdinalIgnoreCase))
        {
            return string.IsNullOrWhiteSpace(ownRuntimeDir) ||
                !string.Equals(executablePath, Path.Combine(ownRuntimeDir, "mihomo.exe"), StringComparison.OrdinalIgnoreCase);
        }

        if (string.Equals(pname, "sing-box", StringComparison.OrdinalIgnoreCase))
        {
            return ForeignTunOwnerMarkers.Any(m => combined.Contains(m, StringComparison.OrdinalIgnoreCase));
        }

        return false;
    }

    private static List<string> DetectAdapters(Func<NetworkInterface[]> enumerate)
    {
        List<string> found = [];
        try
        {
            foreach (NetworkInterface nic in enumerate())
            {
                string name = nic.Name ?? string.Empty;
                string desc = nic.Description ?? string.Empty;

                if (name.Contains("CarbonVPN-TUN", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("CarbonVPN-TUN", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (nic.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                bool matchesMarker = ForeignAdapterMarkers.Any(m =>
                    name.Contains(m, StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains(m, StringComparison.OrdinalIgnoreCase));

                if (matchesMarker)
                {
                    found.Add($"{name} ({nic.OperationalStatus})");
                }
            }
        }
        catch
        {
            // Never crash on network enumeration.
        }

        return [.. found.Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    private static List<string> DetectProcesses(int? ownMihomoPid, string? ownRuntimeDir)
    {
        List<string> found = [];
        int currentPid = Environment.ProcessId;
        Dictionary<int, (string? Path, string? Cmd)>? cmdCache = null;

        try
        {
            foreach (Process proc in Process.GetProcesses())
            {
                try
                {
                    if (proc.Id == currentPid || (ownMihomoPid.HasValue && proc.Id == ownMihomoPid.Value))
                    {
                        continue;
                    }

                    string pname = proc.ProcessName;
                    if (UnambiguousForeignProcesses.Contains(pname))
                    {
                        found.Add($"{pname}.exe");
                        continue;
                    }

                    if (string.Equals(pname, "sing-box", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(pname, "mihomo", StringComparison.OrdinalIgnoreCase))
                    {
                        cmdCache ??= QueryProcessPathsAndCommandLines();
                        cmdCache.TryGetValue(proc.Id, out (string? Path, string? Cmd) info);
                        if (IsBlockingForeignProcess(pname, info.Path, info.Cmd, ownRuntimeDir))
                        {
                            found.Add($"{pname}.exe");
                        }
                    }
                }
                catch
                {
                    // Access denied or process exited during enumeration.
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }
        catch
        {
            // Ignore enumeration errors.
        }

        return [.. found.Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    private static Dictionary<int, (string? Path, string? Cmd)> QueryProcessPathsAndCommandLines()
    {
        Dictionary<int, (string? Path, string? Cmd)> map = [];
        try
        {
            using ManagementObjectSearcher searcher = new(
                "SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process WHERE Name = 'sing-box.exe' OR Name = 'mihomo.exe'");
            using ManagementObjectCollection results = searcher.Get();
            foreach (ManagementBaseObject obj in results)
            {
                using (obj)
                {
                    if (obj["ProcessId"] is uint pid)
                    {
                        map[(int)pid] = (obj["ExecutablePath"]?.ToString(), obj["CommandLine"]?.ToString());
                    }
                }
            }
        }
        catch
        {
            // WMI may be unavailable in restricted environments; caller handles empty map gracefully.
        }

        return map;
    }
}
