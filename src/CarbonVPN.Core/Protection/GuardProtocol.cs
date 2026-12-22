using System.Net;
using System.Net.Sockets;

namespace CarbonVPN.Protection;

// Shared source only. The LocalSystem service has no dependency on UI,
// subscription or YAML code. No filenames, proxy URLs or secrets cross the pipe.
internal enum GuardMode : byte { Lock, Resolve, Probe, Connected, Validate }

internal static class GuardProtocol
{
    internal const string Service = "CarbonVPNGuard";
    internal const string Pipe = "CarbonVPN.Guard.v1";
    internal const string CorePipe = "CarbonVPN.Core.v1";
    internal const string HelperPipePrefix = "CarbonVPN.Core.Helper.";
    internal const string ServiceRegistrySubKey = @"SYSTEM\CurrentControlSet\Services\" + Service;
    internal const string ParametersRegistrySubKey = ServiceRegistrySubKey + @"\Parameters";
    internal const string WfpGuardEnabledValue = "WfpGuardEnabled";
    internal const int LeaseMs = 6500;
    internal const int MaxAddresses = 16;
    internal const int FrameSize = 32 + 16 * MaxAddresses;
    internal const string Adapter = "CarbonVPN-TUN";
    internal static readonly string[] Resolvers = ["1.1.1.1", "8.8.8.8"];
    internal static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "CarbonVPN");
    internal static readonly string Agent = Path.Combine(Root, "guard", "CarbonVPN.Guard.exe");
    internal static readonly string Client = Path.Combine(Root, "CarbonVPN.exe");
    internal static readonly string Core = Path.Combine(Root, "runtime", "mihomo.exe");
    internal static readonly string ServiceImagePath = "\"" + Agent + "\" --service";
    internal static readonly string CoreWorkRoot = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CarbonVPN", "core");
    internal static readonly string PortableWorkRoot = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CarbonVPN", "core-portable");

    internal static bool MatchesPath(string? path, string expected) =>
        path is not null && Path.GetFullPath(path).Equals(expected, StringComparison.OrdinalIgnoreCase);
}

internal sealed record GuardRequest(GuardMode Mode, int ProcessId, long Token, bool Resolve,
    byte Protocol, ushort Port, IPAddress[] Addresses)
{
    internal static readonly GuardRequest Locked = new(GuardMode.Lock, 0, 0, false, 0, 0, []);
    internal bool Valid =>
        Addresses.Length <= GuardProtocol.MaxAddresses && (Mode == GuardMode.Probe || Protocol == 0) &&
        (Mode switch
        {
            GuardMode.Lock => ProcessId == 0 && Token == 0 && Port == 0 && !Resolve && Addresses.Length == 0,
            GuardMode.Resolve => ProcessId > 0 && Token == 0 && Resolve && Port == 0 && Addresses.Length == 0,
            GuardMode.Probe => ProcessId > 0 && Token == 0 && Port > 0 && Protocol is 0 or 6 or 17 &&
                Addresses.Length > 0 && Addresses.All(a => !IPAddress.IsLoopback(a) && !a.IsIPv6Multicast &&
                    !a.IsIPv6LinkLocal && !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any) &&
                    !a.Equals(IPAddress.Broadcast) && !a.IsIPv4MappedToIPv6 &&
                    (a.AddressFamily != AddressFamily.InterNetwork || a.GetAddressBytes() is [> 0 and < 224, ..] and not [169, 254, ..])),
            GuardMode.Connected or GuardMode.Validate => ProcessId > 0 && Token != 0 && !Resolve && Port == 0 && Addresses.Length == 0,
            _ => false
        });

    internal byte[] Encode()
    {
        if (!Valid) throw new InvalidDataException();
        var frame = new byte[GuardProtocol.FrameSize];
        using var w = new BinaryWriter(new MemoryStream(frame));
        w.Write(0x31475643); // CVG1
        w.Write((byte)Mode);
        w.Write(ProcessId);
        w.Write(Token);
        w.Write(Resolve);
        w.Write(Protocol);
        w.Write(Port);
        w.Write((byte)Addresses.Length);
        foreach (var address in Addresses) w.Write(address.MapToIPv6().GetAddressBytes());
        return frame;
    }

    internal static GuardRequest Decode(byte[] frame)
    {
        if (frame.Length != GuardProtocol.FrameSize) throw new InvalidDataException();
        using var r = new BinaryReader(new MemoryStream(frame, false));
        if (r.ReadInt32() != 0x31475643) throw new InvalidDataException();
        var mode = (GuardMode)r.ReadByte();
        int pid = r.ReadInt32();
        long token = r.ReadInt64();
        bool resolve = r.ReadByte() switch { 0 => false, 1 => true, _ => throw new InvalidDataException() };
        byte protocol = r.ReadByte();
        ushort port = r.ReadUInt16();
        int count = r.ReadByte();
        if (count > GuardProtocol.MaxAddresses) throw new InvalidDataException();
        var addresses = new IPAddress[count];
        for (int i = 0; i < count; i++)
        {
            var ip = new IPAddress(r.ReadBytes(16));
            addresses[i] = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
        }
        var result = new GuardRequest(mode, pid, token, resolve, protocol, port, addresses);
        if (frame.AsSpan((int)r.BaseStream.Position).ContainsAnyExcept((byte)0)) throw new InvalidDataException();
        return result.Valid ? result : throw new InvalidDataException();
    }
}
