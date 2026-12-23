using System.Security.Cryptography;

namespace CarbonVPN.Protection;

// Shared by the unprivileged downloader and the installed service. The wire
// protocol carries only pinned contents, never user paths or command lines.
internal static class ZapretBundle
{
    internal const string Version = "1.0.9";
    internal const string Archive = "https://github.com/bol-van/zapret2/releases/download/v1.0.9/zapret2-v1.0.9.zip";
    internal const string Digest = "E0C9BCC6044E285717BAB15A2D32F9CB2EA1C266F51BCEA03277D6509E47789F";
    internal const int ArchiveSize = 9988318;
    internal const int MaxFile = 6_000_000;
    internal const int Video = 1, Voice = 2, Alternate = 4;
    // Bits 3..14 are the signed host exclusions. These two flags select only
    // fixed YouTube strategies and never grant consent for another service.
    internal const int VideoProfileShift = 15;
    internal const int VideoOverlap = 1 << VideoProfileShift, VideoCombined = 2 << VideoProfileShift;
    internal const int VideoProfileMask = VideoOverlap | VideoCombined;
    internal static bool ValidChoice(int mode) => mode is 1 or 2 or 3 or 5 or 6 or 7;
    // Bits above the strategy are exclusions, never arbitrary host names.
    // Keep youtube.com and discord.com for the two reachability checks.
    internal static bool ValidMode(int mode)
    {
        int profile = mode & VideoProfileMask;
        int excluded = (mode & ~VideoProfileMask) >> 3;
        return ValidChoice(mode & 7) && profile != VideoProfileMask &&
            (profile == 0 || (mode & Video) != 0) &&
            (uint)excluded < 1u << (VideoHosts.Length + VoiceHosts.Length) &&
            (excluded & (1 | (1 << VideoHosts.Length))) == 0;
    }
    internal static readonly string[] VideoHosts = ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtubei.googleapis.com", "youtube-nocookie.com"];
    internal static readonly string[] VoiceHosts = ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"];
    internal static readonly string[] VoiceApps = ["Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe"];
    internal static IEnumerable<string> Hosts(int mode) => VideoHosts.Concat(VoiceHosts)
        .Where((_, i) => (mode & (i < VideoHosts.Length ? Video : Voice)) != 0 && (mode & (8 << i)) == 0);
    // Binary digests from the upstream SHA-256 manifest. Script digests are for
    // the two unmodified files in the same tag, with repository line endings.
    internal static readonly (string Name, int Size, string Sha256)[] Files =
    [
        ("winws2.exe", 667136, "9F03A077DDF22CC5704176BD5C2BCBF54246F83BF3F04D001301F91E2408ED2D"),
        ("WinDivert.dll", 47616, "16ABD6A029E65557C6A309BEA7B13BF81FFF4E193567582E1CDDBF6719F323E0"),
        ("WinDivert64.sys", 94144, "8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2"),
        ("cygwin1.dll", 2954293, "103104A52E5293CE418944725DF19E2BF81AD9269B9A120D71D39028E821499B"),
        ("zapret-antidpi.lua", 55907, "89F7185D50F9313FD0678EE71EDFEE96B1D5A88925226067824EE0396F2D9BEE"),
        ("zapret-lib.lua", 96738, "E5A0E83CA363F8DF8FF8E7460FA1DC5E3B4A930932BE1048593A9465FFFBD944")
    ];

    internal static readonly int PayloadLength = Files.Sum(f => f.Size);

    internal static bool ValidPayload(ReadOnlySpan<byte> payload)
    {
        if (payload.Length != PayloadLength) return false;
        for (int i = 0; i < Files.Length; i++)
        {
            int length = Files[i].Size;
            if (!Matches(i, payload[..length])) return false;
            payload = payload[length..];
        }
        return true;
    }

    internal static bool Matches(int index, ReadOnlySpan<byte> content) =>
        (uint)index < Files.Length && content.Length == Files[index].Size && content.Length <= MaxFile &&
        Convert.ToHexString(SHA256.HashData(content)) == Files[index].Sha256;

    internal static bool ValidRequest(CoreIpcRequest request)
    {
        if (request.Yaml != null || request.ApiPort != 0 || request.ApiSecret != null) return false;
        if (request.Command == CoreCommand.ZapretInstall)
            return request.Component == 0 && request.ZapretMode == 0 && ValidPayload(request.FileBytes);
        if (request.FileBytes != null || request.Component != 0) return false;
        if (request.Command == CoreCommand.ZapretStart) return ValidMode(request.ZapretMode);
        return request.ZapretMode == 0 && request.Command is CoreCommand.ZapretStatus or
            CoreCommand.ZapretStop or CoreCommand.ZapretRemove;
    }

    internal static List<string> Arguments(int mode, int[] interfaces)
    {
        if (!ValidMode(mode) || interfaces.Length is 0 or > 32 || interfaces.Any(i => i <= 0))
            throw new ArgumentOutOfRangeException();
        bool voice = (mode & Voice) != 0;
        var hosts = string.Join(',', Hosts(mode));
        List<string> args =
        [
            "--wf-tcp-out=443", voice ? "--wf-udp-out=443,50000-65535" : "--wf-udp-out=443",
            "--wf-raw-filter=(" + string.Join(" or ", interfaces.Select(i => $"ifIdx == {i}")) + ")",
            "--lua-init=@zapret-lib.lua", "--lua-init=@zapret-antidpi.lua"
        ];
        if (voice) args.Add("--applist=voice:" + string.Join(',', VoiceApps));
        const string split = "multisplit:pos=1,midsld";
        // Pinned 1.0.9 includes a 680-byte TLS record.
        const string overlap = "multisplit:pos=1:seqovl=680:seqovl_pattern=fake_default_tls";
        void AddTls(string domains, string strategy, bool combined = false)
        {
            args.AddRange(["--filter-tcp=443", "--hostlist-domains=" + domains, "--payload=tls_client_hello"]);
            if (combined) args.Add("--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=3");
            args.AddRange(["--lua-desync=" + strategy, "--new"]);
        }
        bool alternate = (mode & Alternate) != 0;
        int videoProfile = mode & VideoProfileMask;
        if (!alternate && videoProfile == 0)
            AddTls(hosts, split);
        else
        {
            if ((mode & Video) != 0)
                AddTls(string.Join(',', Hosts(mode & ~Voice)), videoProfile switch
                {
                    VideoOverlap => overlap,
                    VideoCombined => split,
                    _ => "multidisorder:pos=2"
                }, videoProfile == VideoCombined);
            if (voice)
                AddTls(string.Join(',', Hosts(mode & ~Video)), alternate ? overlap : split);
        }
        args.AddRange([
            "--filter-udp=443", "--hostlist-domains=" + hosts, "--payload=quic_initial",
            "--lua-desync=fake:blob=fake_default_quic:repeats=3"
        ]);
        if (voice)
            args.AddRange(["--new", "--filter-udp=50000-65535", "--filter-applist=voice",
                "--filter-l7=discord,stun", "--payload=discord_ip_discovery,stun",
                "--lua-desync=fake:blob=fake_default_quic:repeats=2"]);
        return args;
    }
}
