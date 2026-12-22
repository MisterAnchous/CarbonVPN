using System.Runtime.InteropServices;

namespace CarbonVPN.Core.Services;

internal static class WindowsNetworkCost
{
    // INetworkCostManager.GetCost(NULL) reads the preferred connection locally.
    // Unknown, roaming, over-limit, fixed and variable costs all defer the job.
    [ComImport, Guid("DCB00008-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface ICost
    {
        [PreserveSig] int GetCost(out uint cost, IntPtr destination);
    }

    internal static bool IsUnrestricted() => IsUnrestricted(ReadCost);

    internal static bool IsUnrestricted(Func<uint?> readCost)
    {
        try { return readCost() == 1; }
        catch (Exception ex) when (ex is COMException or InvalidCastException or UnauthorizedAccessException or
            InvalidComObjectException or NotSupportedException or System.Reflection.TargetInvocationException or
            TypeLoadException) { return false; }
    }

    private static uint? ReadCost()
    {
        var type = Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"));
        if (type == null) return null;
        var manager = Activator.CreateInstance(type);
        try
        {
            return manager is ICost cost && cost.GetCost(out uint value, IntPtr.Zero) == 0 ? value : null;
        }
        finally { if (manager != null && Marshal.IsComObject(manager)) Marshal.ReleaseComObject(manager); }
    }
}
