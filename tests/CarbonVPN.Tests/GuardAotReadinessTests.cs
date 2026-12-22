extern alias guard;

using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using CarbonVPN.Protection;
using Xunit;
using G = guard::CarbonVPN.Protection;

namespace CarbonVPN.Tests;

public sealed class GuardAotReadinessTests
{
    [Fact]
    public void CoreProtocol_UsesSourceGeneratedJsonContextInBothCoreAndGuard()
    {
        Assert.Same(CoreIpcJsonContext.Default, CoreProtocol.JsonOptions.TypeInfoResolver);
        Assert.Same(G.CoreIpcJsonContext.Default, G.CoreProtocol.JsonOptions.TypeInfoResolver);
        Assert.NotNull(CoreIpcJsonContext.Default.CoreIpcRequest);
        Assert.NotNull(CoreIpcJsonContext.Default.CoreIpcResponse);
        Assert.NotNull(G.CoreIpcJsonContext.Default.CoreIpcRequest);
        Assert.NotNull(G.CoreIpcJsonContext.Default.CoreIpcResponse);
    }

    [Fact]
    public async Task CoreProtocol_WireFormat_PreservesCamelCaseAndCrossAssemblyRoundtrip()
    {
        CoreIpcRequest clientRequest = new(
            Version: CoreProtocol.Version,
            Command: CoreCommand.StartCore,
            Yaml: "mode: rule\n",
            ApiPort: 28756,
            ApiSecret: "0123456789abcdef0123456789abcdef",
            Language: "ru");

        using MemoryStream reqPipe = new();
        await CoreProtocol.WriteMessageAsync(reqPipe, clientRequest, CoreProtocol.MaxRequestBytes, CancellationToken.None);

        byte[] framedReq = reqPipe.ToArray();
        int reqLen = BinaryPrimitives.ReadInt32LittleEndian(framedReq.AsSpan(0, 4));
        string reqJson = Encoding.UTF8.GetString(framedReq, 4, reqLen);

        Assert.Contains("\"version\":2", reqJson, StringComparison.Ordinal);
        Assert.Contains("\"command\":2", reqJson, StringComparison.Ordinal);
        Assert.Contains("\"yaml\":\"mode: rule\\n\"", reqJson, StringComparison.Ordinal);
        Assert.Contains("\"apiPort\":28756", reqJson, StringComparison.Ordinal);
        Assert.Contains("\"apiSecret\":\"0123456789abcdef0123456789abcdef\"", reqJson, StringComparison.Ordinal);
        Assert.Contains("\"language\":\"ru\"", reqJson, StringComparison.Ordinal);

        reqPipe.Position = 0;
        G.CoreIpcRequest guardParsed = await G.CoreProtocol.ReadRequestAsync(reqPipe, G.CoreProtocol.MaxRequestBytes, CancellationToken.None);
        Assert.Equal(G.CoreProtocol.Version, guardParsed.Version);
        Assert.Equal(G.CoreCommand.StartCore, guardParsed.Command);
        Assert.Equal(clientRequest.Yaml, guardParsed.Yaml);
        Assert.Equal(clientRequest.ApiPort, guardParsed.ApiPort);
        Assert.Equal(clientRequest.ApiSecret, guardParsed.ApiSecret);
        Assert.Equal(clientRequest.Language, guardParsed.Language);

        G.CoreIpcResponse guardResponse = new(
            Ok: true,
            ErrorCode: null,
            ErrorMessage: null,
            ProtocolVersion: G.CoreProtocol.Version,
            CoreRunning: true,
            CorePid: 4242,
            ConfigPath: @"C:\ProgramData\CarbonVPN\core\config.yaml",
            OwnedByCaller: true,
            WfpGuardEnabled: true,
            LastExitCode: 0,
            RecentLogs: "ready");

        using MemoryStream respPipe = new();
        await G.CoreProtocol.WriteMessageAsync(respPipe, guardResponse, G.CoreProtocol.MaxResponseBytes, CancellationToken.None);

        byte[] framedResp = respPipe.ToArray();
        int respLen = BinaryPrimitives.ReadInt32LittleEndian(framedResp.AsSpan(0, 4));
        string respJson = Encoding.UTF8.GetString(framedResp, 4, respLen);

        Assert.Contains("\"ok\":true", respJson, StringComparison.Ordinal);
        Assert.Contains("\"protocolVersion\":2", respJson, StringComparison.Ordinal);
        Assert.Contains("\"coreRunning\":true", respJson, StringComparison.Ordinal);
        Assert.Contains("\"corePid\":4242", respJson, StringComparison.Ordinal);
        Assert.Contains("\"ownedByCaller\":true", respJson, StringComparison.Ordinal);
        Assert.Contains("\"wfpGuardEnabled\":true", respJson, StringComparison.Ordinal);

        respPipe.Position = 0;
        CoreIpcResponse clientParsed = await CoreProtocol.ReadResponseAsync(respPipe, CoreProtocol.MaxResponseBytes, CancellationToken.None);
        Assert.True(clientParsed.Ok);
        Assert.Equal(CoreProtocol.Version, clientParsed.ProtocolVersion);
        Assert.True(clientParsed.CoreRunning);
        Assert.Equal(4242, clientParsed.CorePid);
        Assert.Equal(guardResponse.ConfigPath, clientParsed.ConfigPath);
        Assert.True(clientParsed.OwnedByCaller);
        Assert.True(clientParsed.WfpGuardEnabled);
        Assert.Equal(0, clientParsed.LastExitCode);
        Assert.Equal("ready", clientParsed.RecentLogs);
    }

    [Fact]
    public async Task CoreProtocol_Deserialization_RemainsCaseInsensitiveAndFailsClosedOnUnknownTypes()
    {
        const string pascalCasePayload =
            """{"Version":1,"Command":3,"Yaml":"mode: rule","ApiPort":28756,"ApiSecret":"0123456789abcdef0123456789abcdef","Language":"zh-CN"}""";
        byte[] jsonBytes = Encoding.UTF8.GetBytes(pascalCasePayload);
        byte[] frame = new byte[4 + jsonBytes.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(0, 4), jsonBytes.Length);
        jsonBytes.CopyTo(frame, 4);

        using MemoryStream ms = new(frame);
        G.CoreIpcRequest parsed = await G.CoreProtocol.ReadMessageAsync<G.CoreIpcRequest>(ms, G.CoreProtocol.MaxRequestBytes, CancellationToken.None);
        Assert.Equal(G.CoreCommand.WriteConfig, parsed.Command);
        Assert.Equal("zh-CN", parsed.Language);
        Assert.Equal(28756, parsed.ApiPort);

        ms.Position = 0;
        await Assert.ThrowsAsync<NotSupportedException>(
            () => CoreProtocol.ReadMessageAsync<string>(ms, CoreProtocol.MaxRequestBytes, CancellationToken.None));
        ms.Position = 0;
        await Assert.ThrowsAsync<NotSupportedException>(
            () => G.CoreProtocol.ReadMessageAsync<string>(ms, G.CoreProtocol.MaxRequestBytes, CancellationToken.None));
    }

    [Fact]
    public async Task GuardProject_EnforcesAotAndTrimAnalyzersWithoutSuppressionsAndStaysManaged()
    {
        string repoRoot = ResolveRepoRoot();
        using var build = new System.Diagnostics.Process
        {
            StartInfo = new("dotnet")
            {
                WorkingDirectory = repoRoot, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
                ArgumentList =
                {
                    "msbuild", "src/CarbonVPN.Guard/CarbonVPN.Guard.csproj", "-nologo", "-p:Configuration=Release", "-p:Platform=x64",
                    "-getProperty:NoWarn,WarningsNotAsErrors,EnableTrimAnalyzer,EnableAotAnalyzer,EnableSingleFileAnalyzer,PublishAot,SuppressTrimAnalysisWarnings,RunAnalyzers,RunAnalyzersDuringBuild",
                    "-getItem:Compile"
                }
            }
        };
        Assert.True(build.Start());
        var output = build.StandardOutput.ReadToEndAsync();
        var error = build.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        try { await build.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException) { if (!build.HasExited) build.Kill(); throw; }
        Assert.True(build.ExitCode == 0, await error);
        using var json = JsonDocument.Parse(await output);
        var properties = json.RootElement.GetProperty("Properties");
        string Value(string key) => properties.GetProperty(key).GetString()!.ToLowerInvariant();
        foreach (string key in new[] { "EnableAotAnalyzer", "EnableTrimAnalyzer", "EnableSingleFileAnalyzer" })
            Assert.Equal("true", Value(key));
        foreach (string key in new[] { "RunAnalyzers", "RunAnalyzersDuringBuild" })
            Assert.NotEqual("false", Value(key));
        Assert.NotEqual("true", Value("PublishAot"));
        Assert.NotEqual("true", Value("SuppressTrimAnalysisWarnings"));
        foreach (string key in new[] { "NoWarn", "WarningsNotAsErrors" })
            Assert.DoesNotContain("il", Value(key), StringComparison.Ordinal);

        var files = json.RootElement.GetProperty("Items").GetProperty("Compile").EnumerateArray()
            .Select(item => item.GetProperty("FullPath").GetString()!).ToArray();
        Assert.Contains(files, p => Path.GetFileName(p) == "CoreProtocol.cs");
        Assert.Contains(files, p => Path.GetFileName(p) == "Program.cs");
        foreach (string file in files)
            Assert.False(SuppressesAnalyzer(File.ReadAllText(file)), file);
    }

    private static bool SuppressesAnalyzer(string code) =>
        System.Text.RegularExpressions.Regex.IsMatch(code,
            @"(?im)^\s*#\s*pragma\s+warning\s+disable(?:[ \t]*$|[^\r\n]*\bIL\d+)|\b(?:Unconditional)?SuppressMessage(?:Attribute)?\s*\(");

    [Theory]
    [InlineData("#pragma warning disable IL2026", true)]
    [InlineData("#pragma warning disable CS4000,IL3050", true)]
    [InlineData("#pragma warning disable", true)]
    [InlineData("[UnconditionalSuppressMessage(\"Trim\", \"IL2026\")]", true)]
    [InlineData("#pragma warning disable CS4000", false)]
    public void DetectsSuppressionInAnyCompiledSource(string code, bool expected) =>
        Assert.Equal(expected, SuppressesAnalyzer(code));

    private static string ResolveRepoRoot()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        for (int i = 0; i < 10 && dir is not null; i++)
        {
            if (File.Exists(Path.Combine(dir.FullName, "CarbonVPN.sln")))
            {
                return dir.FullName;
            }
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate CarbonVPN.sln.");
    }
}
