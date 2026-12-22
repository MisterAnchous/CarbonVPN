using System.Diagnostics;
using System.IO;
using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Net.NetworkInformation;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace CarbonVPN.App;

internal static class WindowsStart
{
    // Check once during the original startup, before creating the window,
    // tray or connection. Never infer consent from idle bytes or a quiet game.
    internal static long QuietBoot()
    {
        long boot = LastBoot();
        var age = DateTime.UtcNow.Ticks - boot;
        if (boot <= 0 || age < 0 || age > TimeSpan.FromMinutes(2).Ticks || !Environment.UserInteractive)
            return 0;
        using var self = Process.GetCurrentProcess();
        var processes = Process.GetProcesses();
        try
        {
            return IsQuiet(self.Id, self.SessionId, processes.Select(p =>
                new Owner(p.Id, p.SessionId, p.ProcessName)), VisibleWindows(), TcpOwners()) ? boot : 0;
        }
        finally { foreach (var process in processes) process.Dispose(); }
    }

    internal readonly record struct Owner(int Id, int Session, string Name);
    internal readonly record struct Window(int OwnerId, string Class);
    internal static bool IsQuiet(int self, int session, IEnumerable<Owner> processes, IEnumerable<Window> windows,
        IEnumerable<int> external)
    {
        if (session <= 0) return false;
        var owners = processes.ToDictionary(p => p.Id);
        foreach (var p in owners.Values)
        {
            if (p.Id == self || p.Session == 0) continue;
            if (p.Session != session || Busy(p.Name, false)) return false;
        }
        foreach (var window in windows)
        {
            if (!owners.TryGetValue(window.OwnerId, out var p)) return false;
            if (p.Id == self || p.Session == 0) continue;
            // Do not ignore Explorer itself. A folder or copy dialog is user activity.
            if (p.Name.Equals("explorer", StringComparison.OrdinalIgnoreCase) &&
                window.Class is "Progman" or "WorkerW" or "Shell_TrayWnd" or "Shell_SecondaryTrayWnd") continue;
            if (p.Name.ToLowerInvariant() is "textinputhost" or "shellexperiencehost" or "startmenuexperiencehost" or "searchhost") continue;
            return false;
        }
        return external.All(id => id == self || owners.TryGetValue(id, out var p) && p.Session == 0);
    }

    private delegate bool EnumCallback(nint hwnd, nint state);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumCallback callback, nint state);
    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(nint hwnd);
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(nint hwnd, out int processId);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(nint hwnd, StringBuilder name, int capacity);
    [DllImport("dwmapi.dll")]
    private static extern int DwmGetWindowAttribute(nint hwnd, uint attribute, out int value, uint size);

    private static List<Window> VisibleWindows()
    {
        List<Window> visible = [];
        var name = new StringBuilder(256);
        if (!EnumWindows((hwnd, _) =>
        {
            if (!IsWindowVisible(hwnd) || (DwmGetWindowAttribute(hwnd, 14 /* DWMWA_CLOAKED */, out int cloaked, 4) == 0
                && cloaked != 0)) return true;
            if (GetWindowThreadProcessId(hwnd, out int id) == 0 || GetClassName(hwnd, name, name.Capacity) == 0)
                return false;
            visible.Add(new Window(id, name.ToString()));
            return true;
        }, 0)) throw new InvalidOperationException("Could not inspect startup windows.");
        return visible;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable([Out] byte[]? table, ref int size, bool sort, int family,
        int tableClass, uint reserved);

    internal static bool IsOptionalTcpFamilyUnavailable(int family, uint errorCode) =>
        family == 23 && errorCode is 50 or 232 or 1168;

    private static IEnumerable<int> TcpOwners()
    {
        foreach (int family in new[] { 2, 23 }) // AF_INET, AF_INET6
        {
            int size = 0;
            byte[]? table = null;
            for (int attempt = 0; ; attempt++)
            {
                var rc = GetExtendedTcpTable(table, ref size, false, family, 4 /* TCP_TABLE_OWNER_PID_CONNECTIONS */, 0);
                if (rc == 0 && table != null)
                {
                    foreach (int id in ExternalOwners(table, family == 23)) yield return id;
                    break;
                }
                if (IsOptionalTcpFamilyUnavailable(family, rc))
                {
                    break;
                }
                if (rc != 122 || attempt >= 3 || size is < 4 or > 16 * 1024 * 1024)
                    throw new InvalidOperationException("Could not inspect startup connections.");
                table = new byte[size];
            }
        }
    }

    // MIB_TCP[6]ROW_OWNER_PID has different address and state offsets for the two families.
    internal static List<int> ExternalOwners(ReadOnlySpan<byte> table, bool v6)
    {
        var count = BinaryPrimitives.ReadUInt32LittleEndian(table);
        int stride = v6 ? 56 : 24;
        if (count > (table.Length - 4) / stride) throw new InvalidDataException("Incomplete TCP table.");
        List<int> owners = [];
        for (int i = 0; i < count; i++)
        {
            var row = table.Slice(4 + i * stride, stride);
            var state = (TcpState)BinaryPrimitives.ReadInt32LittleEndian(row[(v6 ? 48 : 0)..]);
            if (state is not (TcpState.Established or TcpState.SynSent or TcpState.SynReceived)) continue;
            var remote = new IPAddress(v6 ? row.Slice(24, 16) : row.Slice(12, 4));
            if (!IPAddress.IsLoopback(remote)) owners.Add(BinaryPrimitives.ReadInt32LittleEndian(row[^4..]));
        }
        return owners;
    }

    internal static bool Busy(string process, bool visible) => visible || process.ToLowerInvariant() is
        "carbonvpn" or "cs2" or "steam" or "gameoverlayui" or "discord" or "discordptb" or "discordcanary" or
        "teams" or "ms-teams" or "zoom" or "telegram" or "whatsapp" or "skype" or "signal" or "obs64" or
        "qbittorrent" or "utorrent" or "epicgameslauncher" or "battle.net";

    // Full and hybrid starts, excluding resume from ordinary hibernation.
    // Reopening the window or logging in again does not create another boot.
    internal static long LastBoot()
    {
        const string query = "*[System[Provider[@Name='Microsoft-Windows-Kernel-Boot'] and EventID=27] " +
                             "and EventData[Data[@Name='BootType']=0 or Data[@Name='BootType']=1]]";
        using var reader = new EventLogReader(new EventLogQuery("System", PathType.LogName, query)
        {
            ReverseDirection = true
        });
        using var record = reader.ReadEvent(TimeSpan.FromSeconds(2));
        return record?.TimeCreated?.ToUniversalTime().Ticks ?? 0;
    }
}
