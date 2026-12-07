using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class SubscriptionAndCatalogTests
{
    private const string SampleYaml = """
        profile-title: "base64:U2FtcGxlIFZQTg=="
        announce: "Test announce"
        proxies:
          - name: "⬇️ Быстрые | до 10 Гбит/с ⬇️"
            type: vless
            server: 198.51.100.1
            port: 443
            uuid: "00000000-0000-0000-0000-000000000001"
          - name: "💎 Авто | Самый быстрый 💎"
            type: vless
            server: 198.51.100.2
            port: 443
            uuid: "00000000-0000-0000-0000-000000000002"
          - name: "🇪🇺 Авто | Самый быстрый"
            type: vless
            server: 198.51.100.3
            port: 443
            uuid: "00000000-0000-0000-0000-000000000003"
          - name: "🇩🇪 🎮 ⚡️ ⭐️ Германия"
            type: vless
            server: 198.51.100.10
            port: 443
            uuid: "00000000-0000-0000-0000-000000000010"
            flow: xtls-rprx-vision
            reality-opts:
              public-key: test-pub-key
              short-id: 0123456789abcdef
          - name: "🇩🇪 🎮 ⚡️ ⭐️ LTE Авто - Германия"
            type: vless
            server: 198.51.100.11
            port: 443
            uuid: "00000000-0000-0000-0000-000000000011"
          - name: "🇩🇪 Германия (Мост)"
            type: trojan
            server: 198.51.100.12
            port: 443
            password: test-password
          - name: "🇳🇱 ⚡️ ⭐️ Нидерланды | Torrent ✅"
            type: hysteria2
            server: 198.51.100.20
            port: 30443
            password: test-hy2-password
          - name: "🇷🇺 🎮 ⚡️ Россия, Москва | Hysteria2"
            type: hysteria2
            server: 198.51.100.30
            port: 30443
            password: test-moscow-hy2
          - name: "🇷🇺 ⚡️ Россия, Москва #2"
            type: vless
            server: 198.51.100.31
            port: 443
            uuid: "00000000-0000-0000-0000-000000000031"
          - name: "🇷🇺 Россия, Санкт-Петербург"
            type: vless
            server: 198.51.100.32
            port: 443
            uuid: "00000000-0000-0000-0000-000000000032"
          - name: "🇷🇺 ⚡ Россия, Хабаровск"
            type: vless
            server: 198.51.100.33
            port: 443
            uuid: "00000000-0000-0000-0000-000000000033"
          - name: "🇷🇺 0.1X - LTE №48 - Москва"
            type: vless
            server: 198.51.100.34
            port: 443
            uuid: "00000000-0000-0000-0000-000000000034"
          - name: "🇯🇵 ⚡️ ⭐️ Хабаровск - Япония"
            type: vless
            server: 198.51.100.40
            port: 443
            uuid: "00000000-0000-0000-0000-000000000040"
          - name: "🇰🇷 Хабаровск - Южная Корея #7"
            type: vless
            server: 198.51.100.41
            port: 443
            uuid: "00000000-0000-0000-0000-000000000041"
          - name: "Dead Loopback"
            type: vless
            server: 127.0.0.1
            port: 443
            uuid: "00000000-0000-0000-0000-000000000099"
        """;

    [Fact]
    public void ParseSubscriptionYaml_PreservesTypesAndFiltersPlaceholders()
    {
        (List<ServerNode> nodes, string? title, string? announce) = SubscriptionService.ParseSubscriptionYaml(SampleYaml);

        Assert.Equal("Sample VPN", title);
        Assert.Equal("Test announce", announce);
        Assert.DoesNotContain(nodes, n => n.Name.Contains("до 10 Гбит", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(nodes, n => n.Name.Contains("Самый быстрый 💎", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(nodes, n => n.Name == "Dead Loopback");
        Assert.Equal(12, nodes.Count);

        ServerNode deNode = Assert.Single(nodes, n => n.Name == "🇩🇪 🎮 ⚡️ ⭐️ Германия");
        Assert.Equal("DE", deNode.CountryCode);
        Assert.Equal("Германия", deNode.CountryNameRu);
        Assert.True(deNode.IsGaming);
        Assert.True(deNode.IsAiReady);
        Assert.True(deNode.IsAdFreeYt);
        Assert.False(deNode.IsLte);
        Assert.False(deNode.IsBridge);
        Assert.IsType<int>(deNode.RawProxy["port"]);
        Assert.Equal(443, deNode.RawProxy["port"]);
        Assert.IsType<bool>(deNode.RawProxy["udp"]);
        Assert.True((bool)deNode.RawProxy["udp"]!);

        var realityOpts = Assert.IsType<Dictionary<string, object?>>(deNode.RawProxy["reality-opts"]);
        Assert.IsType<string>(realityOpts["short-id"]);
        Assert.Equal("0123456789abcdef", realityOpts["short-id"]);
    }

    [Fact]
    public void DetectCountryAndBadges_HandlesEdgeCases()
    {
        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(SampleYaml);

        Assert.Equal("EU", nodes.Single(n => n.Name == "🇪🇺 Авто | Самый быстрый").CountryCode);
        Assert.True(nodes.Single(n => n.Name == "🇪🇺 Авто | Самый быстрый").IsAuto);

        Assert.Equal("JP", nodes.Single(n => n.Name == "🇯🇵 ⚡️ ⭐️ Хабаровск - Япония").CountryCode);
        Assert.Equal("KR", nodes.Single(n => n.Name == "🇰🇷 Хабаровск - Южная Корея #7").CountryCode);
        Assert.Equal("RU", nodes.Single(n => n.Name == "🇷🇺 ⚡ Россия, Хабаровск").CountryCode);

        ServerNode deBridge = nodes.Single(n => n.Name == "🇩🇪 Германия (Мост)");
        Assert.True(deBridge.IsBridge);

        ServerNode nlTorrent = nodes.Single(n => n.Name.Contains("Нидерланды", StringComparison.Ordinal));
        Assert.Equal("NL", nlTorrent.CountryCode);
        Assert.True(nlTorrent.IsTorrentFriendly);

        ServerNode lteMoscow = nodes.Single(n => n.Name == "🇷🇺 0.1X - LTE №48 - Москва");
        Assert.True(lteMoscow.IsLte);
        Assert.Equal("0.1X", lteMoscow.LteMultiplier);
    }

    [Fact]
    public void BuildCountries_OrdersProperlyAndSeparatesLteRecommendations()
    {
        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(SampleYaml);
        List<CountrySummary> countries = NodeCatalog.BuildCountries(nodes);

        Assert.Equal("DE", countries[0].CountryCode);
        Assert.Equal("NL", countries[1].CountryCode);

        CountrySummary de = countries[0];
        Assert.Equal(3, de.NodeCount);
        Assert.Equal(1, de.LteNodeCount);
        Assert.Equal("🇩🇪 🎮 ⚡️ ⭐️ Германия", de.RecommendedServer);
        Assert.Equal("🇩🇪 🎮 ⚡️ ⭐️ LTE Авто - Германия", de.RecommendedLteServer);
        Assert.True(de.HasAiReady);
        Assert.True(de.HasGaming);
        Assert.True(de.HasAdFreeYt);
    }

    [Fact]
    public void GetCleanMoscowNodes_FiltersByLteAndExcludesOtherRussianCities()
    {
        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(SampleYaml);

        List<ServerNode> normalMoscow = NodeCatalog.GetCleanMoscowNodes(nodes, lteMode: false);
        Assert.Equal(2, normalMoscow.Count);
        Assert.Equal("🇷🇺 🎮 ⚡️ Россия, Москва | Hysteria2", normalMoscow[0].Name);
        Assert.DoesNotContain(normalMoscow, n => n.Name.Contains("Санкт-Петербург", StringComparison.Ordinal));
        Assert.DoesNotContain(normalMoscow, n => n.Name.Contains("Хабаровск", StringComparison.Ordinal));
        Assert.DoesNotContain(normalMoscow, n => n.IsLte);

        List<ServerNode> lteMoscow = NodeCatalog.GetCleanMoscowNodes(nodes, lteMode: true);
        Assert.Single(lteMoscow);
        Assert.Equal("🇷🇺 0.1X - LTE №48 - Москва", lteMoscow[0].Name);

        // Fallback to non-LTE when no LTE Moscow nodes exist
        List<ServerNode> onlyNormal = nodes.Where(n => !n.IsLte).ToList();
        List<ServerNode> fallback = NodeCatalog.GetCleanMoscowNodes(onlyNormal, lteMode: true);
        Assert.Equal(2, fallback.Count);
    }

    [Fact]
    public void ParseSubscriptionYaml_PreservesExactOrderAndSectionDividers()
    {
        const string orderedYaml = """
            profile-title: "base64:U2FtcGxlIFZQTg=="
            proxies:
              - name: "🇪🇺 Авто | Самый быстрый"
                type: vless
                server: 198.51.100.1
                port: 443
                uuid: "00000000-0000-0000-0000-000000000001"
              - name: "⬇️ Быстрые | до 10 Гбит/с ⬇️"
                type: vless
                server: 127.0.0.1
                port: 443
                uuid: "00000000-0000-0000-0000-000000000002"
              - name: "🇧🇪 Бельгия"
                type: vless
                server: 198.51.100.2
                port: 443
                uuid: "00000000-0000-0000-0000-000000000003"
              - name: "⬇️ Для моб. операторов ⬇️"
                type: vless
                server: 127.0.0.1
                port: 443
                uuid: "00000000-0000-0000-0000-000000000004"
              - name: "⚠️ Если другие не работают ⚠️"
                type: vless
                server: 127.0.0.1
                port: 443
                uuid: "00000000-0000-0000-0000-000000000005"
              - name: "🇩🇪 LTE №12 - Германия"
                type: vless
                server: 198.51.100.3
                port: 443
                uuid: "00000000-0000-0000-0000-000000000006"
              - name: "⬇️ Остальные по алфавиту ⬇️"
                type: vless
                server: 127.0.0.1
                port: 443
                uuid: "00000000-0000-0000-0000-000000000007"
              - name: "🇷🇺 🎮 ⚡️ Россия, Москва | Hysteria2"
                type: hysteria2
                server: 198.51.100.4
                port: 30443
                password: test-hy2-password
            """;

        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(orderedYaml);

        Assert.Equal(4, nodes.Count);
        for (int i = 0; i < nodes.Count; i++)
        {
            Assert.Equal(i, nodes[i].SubscriptionIndex);
        }

        Assert.Equal("Автовыбор", nodes[0].Section);
        Assert.Equal("Быстрые · до 10 Гбит/с", nodes[1].Section);
        Assert.Equal("Для мобильных операторов (LTE)", nodes[2].Section);
        Assert.Equal("Остальные по алфавиту", nodes[3].Section);
    }

    [Fact]
    public void ParseUserInfoHeader_ExtractsTrafficAndExpire()
    {
        SubscriptionMeta meta = new();
        SubscriptionService.ParseUserInfoHeader("upload=1024; download=2048; total=1048576; expire=1893456000", meta);

        Assert.Equal(1024, meta.UploadBytes);
        Assert.Equal(2048, meta.DownloadBytes);
        Assert.Equal(1048576, meta.TotalBytes);
        Assert.Equal(1893456000, meta.ExpireUnix);
    }
}
