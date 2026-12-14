[CarbonVPN](../README.md) / Building on Windows

# Build from source

Use a clean Windows x64 checkout of the exact revision you want to inspect. For a published build, use its tag. Keep the revision and tool versions with your test results.

| Component | Toolchain |
| --- | --- |
| [Patched mihomo](../core/BUILD.md) | Git, Go 1.26.11, Windows tar, PowerShell 7 |
| [React UI](../ui/) | [Node.js 24.15.0](https://nodejs.org/) and npm with the checked-in lockfile |
| [WPF app](../src/CarbonVPN.App/), [routing](../src/CarbonVPN.Core/) and [Windows service](../src/CarbonVPN.Guard/) | [.NET SDK 10.0.405](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) and [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) |
| Optional installer | [Inno Setup 6.7.3](https://jrsoftware.org/isinfo.php) |

## Compile

Run in PowerShell 7 at the repository root. Stop if any command fails.

```powershell
.\scripts\Build-CarbonCore.ps1 -SourcePackage
npm --prefix ui ci
npm --prefix ui run build
dotnet build CarbonVPN.sln -c Release -p:Platform=x64
```

The desktop output is in `src/CarbonVPN.App/bin/x64/Release/net10.0-windows/`. The core script checks the upstream revision, applies the patch and overlay, verifies Go modules and vendors dependencies. No geo databases are required. The development fallback at `runtime/mihomo.exe` lacks the CarbonVPN extensions. Use the patched core for tests and packaging.

## Test without TUN

The core test needs Python 3. The UI tests also need Python Playwright and its Chromium browser. Run the tests separately. The [Windows CI workflow](../.github/workflows/ci.yml) covers the core, .NET tests, output layout and updater isolation. The browser checks below add local UI coverage.

```powershell
$env:CARBONVPN_TEST_RUNTIME_DIR = (Resolve-Path .\src\CarbonVPN.App\bin\x64\Release\net10.0-windows\runtime).Path
dotnet test tests/CarbonVPN.Tests -c Release -p:Platform=x64 --no-build --filter "FullyQualifiedName!~LiveIsolated"
python scripts/Test-CarbonCore.py
.\scripts\Test-UpdateIsolation.ps1
python -m pip install playwright
python -m playwright install chromium
python scripts/Test-UiFeatures.py
python scripts/Test-UiMotion.py
```

Run `CarbonVPN.exe --preview` for the desktop preview or `--self-test` for the WebView2 bridge check. Neither starts TUN. Normal startup and `--start-on-launch` can affect networking. `--minimized` starts in the tray. Reserve [system-level Guard testing](guard-validation.md) for a disposable Windows VM.

### Refresh the screenshots

After building the UI, run `python scripts/Capture-Readme.py`. The [capture script](../scripts/Capture-Readme.py) serves only built assets in new browser contexts. A synthetic WebView2 host supplies the same fictional routes, reserved addresses and traffic samples in all three languages. It never opens the desktop app. Review all twelve PNGs in [screenshots](screenshots/) before committing.

## Package and compare

Read the [release workflow](../.github/workflows/release.yml) and [package checklist](../packaging/README.md). To build locally without installing or publishing, use the version from the project or set it to the target release number without the leading `v`.

```powershell
[xml]$project = Get-Content src/CarbonVPN.App/CarbonVPN.App.csproj -Raw
$version = $project.Project.PropertyGroup.Version
.\scripts\Build-Installer.ps1 -Version $version -OutputDir "$PWD\out\$version" -SkipUiBuild
.\scripts\New-PackageManifests.ps1 -Version $version
```

The packaging scripts sort both ZIP archives by path and use fixed timestamps for ZIP entries and the Setup payload. For comparisons, use the same runner image, SDK, PowerShell and Inno Setup versions. Compare downloaded files with the sums from **their own release**. A local rebuild is useful for checking the build process and does not guarantee byte-for-byte identical artifacts. SHA-256 checks file integrity. Authenticode signing is a separate step.
