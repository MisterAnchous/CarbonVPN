using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Scans running desktop applications and extracts 32x32 PNG base64 icons with bounded LRU caching.
/// </summary>
public static class RunningAppsScanner
{
    internal const int MaxIconCacheEntries = 64;

    private static readonly HashSet<string> SystemNoiseProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost", "conhost", "csrss", "smss", "wininit", "winlogon", "services", "lsass",
        "dwm", "fontdrvhost", "sihost", "ctfmon", "taskhostw", "RuntimeBroker",
        "SearchIndexer", "SearchHost", "StartMenuExperienceHost", "ShellExperienceHost",
        "TextInputHost", "System", "Idle", "Registry", "Memory Compression", "spoolsv",
        "audiodg", "WmiPrvSE", "dllhost", "backgroundTaskHost", "ApplicationFrameHost",
        "LockApp", "SystemSettings", "SecurityHealthSystray", "SecurityHealthService",
        "msedgewebview2", "smartscreen", "MoUsoCoreWorker", "TiWorker", "TrustedInstaller",
        "dasHost", "AggregatorHost", "LsaIso", "vmmem", "wslservice", "gamingservices",
        "WidgetService", "Widgets", "PhoneExperienceHost", "UserOOBEBroker", "sihost"
    };

    private static readonly HashSet<string> KnownPriorityProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "firefox", "opera", "brave", "yandex",
        "Discord", "Telegram", "Steam", "steamwebhelper",
        "obs64", "Code", "spotify", "vlc", "qbittorrent"
    };

    private static readonly object IconCacheGate = new();
    private static readonly Dictionary<string, LinkedListNode<(string Key, string? Value)>> IconCacheMap = new(StringComparer.OrdinalIgnoreCase);
    private static readonly LinkedList<(string Key, string? Value)> IconCacheOrder = new();

    internal static int IconCacheCount
    {
        get
        {
            lock (IconCacheGate)
            {
                return IconCacheMap.Count;
            }
        }
    }

    internal static void ClearIconCacheForTests()
    {
        lock (IconCacheGate)
        {
            IconCacheMap.Clear();
            IconCacheOrder.Clear();
        }
    }

    internal static void PutIconCacheEntryForTests(string key, string? value) =>
        StoreIconCacheEntry(key, value);

    public static List<RunningAppInfo> Scan()
    {
        Dictionary<string, (RunningAppInfo Info, int Priority)> byExe = new(StringComparer.OrdinalIgnoreCase);
        int currentPid = Environment.ProcessId;

        foreach (Process proc in Process.GetProcesses())
        {
            try
            {
                if (proc.Id == currentPid)
                {
                    continue;
                }

                string rawName = proc.ProcessName;
                if (string.IsNullOrWhiteSpace(rawName) || SystemNoiseProcesses.Contains(rawName))
                {
                    continue;
                }

                bool hasWindow = proc.MainWindowHandle != IntPtr.Zero && !string.IsNullOrWhiteSpace(proc.MainWindowTitle);
                bool isKnown = KnownPriorityProcesses.Contains(rawName);
                if (!hasWindow && !isKnown)
                {
                    continue;
                }

                string? exePath = TryGetExecutablePath(proc);
                string exeName = rawName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                    ? rawName
                    : $"{rawName}.exe";

                int priority = (isKnown ? 2 : 0) + (hasWindow ? 1 : 0);
                string title = hasWindow ? proc.MainWindowTitle.Trim() : rawName;

                string identity = string.IsNullOrEmpty(exePath) ? exeName : exePath;
                if (byExe.TryGetValue(identity, out var existing) && existing.Priority >= priority)
                {
                    continue;
                }

                byExe[identity] = (new RunningAppInfo
                {
                    ProcessName = exeName,
                    DisplayTitle = title,
                    ExecutablePath = exePath,
                    IconBase64 = TryGetIconBase64(exePath)
                }, priority);
            }
            catch
            {
                // Access denied or process exited.
            }
            finally
            {
                proc.Dispose();
            }
        }

        return
        [
            .. byExe.Values
                .OrderByDescending(v => v.Priority)
                .ThenBy(v => v.Info.DisplayTitle, StringComparer.OrdinalIgnoreCase)
                .Select(v => v.Info)
        ];
    }

    public static string? TryGetIconBase64(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        string normalized = executablePath.Trim();
        lock (IconCacheGate)
        {
            if (IconCacheMap.TryGetValue(normalized, out var node))
            {
                if (!ReferenceEquals(node, IconCacheOrder.First))
                {
                    IconCacheOrder.Remove(node);
                    IconCacheOrder.AddFirst(node);
                }

                return node.Value.Value;
            }
        }

        if (!File.Exists(normalized))
        {
            return null;
        }

        string? extracted = ExtractIconBase64(normalized);
        StoreIconCacheEntry(normalized, extracted);
        return extracted;
    }

    private static void StoreIconCacheEntry(string key, string? value)
    {
        lock (IconCacheGate)
        {
            if (IconCacheMap.TryGetValue(key, out var existing))
            {
                existing.Value = (key, value);
                if (!ReferenceEquals(existing, IconCacheOrder.First))
                {
                    IconCacheOrder.Remove(existing);
                    IconCacheOrder.AddFirst(existing);
                }
                return;
            }

            while (IconCacheOrder.Count >= MaxIconCacheEntries && IconCacheOrder.Last is { } lru)
            {
                IconCacheOrder.RemoveLast();
                IconCacheMap.Remove(lru.Value.Key);
            }

            var inserted = IconCacheOrder.AddFirst((key, value));
            IconCacheMap[key] = inserted;
        }
    }

    private static string? ExtractIconBase64(string path)
    {
        try
        {
            using Icon? icon = Icon.ExtractAssociatedIcon(path);
            if (icon is null)
            {
                return null;
            }

            using Bitmap src = icon.ToBitmap();
            using Bitmap resized = new(32, 32, PixelFormat.Format32bppArgb);
            using (Graphics g = Graphics.FromImage(resized))
            {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.Clear(Color.Transparent);
                g.DrawImage(src, 0, 0, 32, 32);
            }

            using MemoryStream ms = new();
            resized.Save(ms, ImageFormat.Png);
            return Convert.ToBase64String(ms.ToArray());
        }
        catch
        {
            return null;
        }
    }

    private static string? TryGetExecutablePath(Process proc)
    {
        try
        {
            return proc.MainModule?.FileName;
        }
        catch
        {
            return null;
        }
    }
}
