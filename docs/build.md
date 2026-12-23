[CarbonVPN](../README.md) / Building on Windows

# Build from source

Use a clean Windows x64 checkout of the exact revision you want to inspect. For a published build, use its tag. Keep the revision and tool versions with your test results.

| Component | Toolchain |
| --- | --- |
| [Patched mihomo](../core/BUILD.md) | Git, Go 1.26.11, Windows tar, PowerShell 7 |
| [React UI](../ui/) | [Node.js 24.15.0](https://nodejs.org/) and npm with the checked-in lockfile |
| [WPF app](../src/CarbonVPN.App/), [routing](../src/CarbonVPN.Core/) and [Windows service](../src/CarbonVPN.Guard/) | [.NET SDK 10.0.405](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) and [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) |
| Optional installer | [Inno Setup 6.7.3](https://jrsoftware.org/isinfo.php) (exact pinned version enforced in CI and `Build-Installer.ps1`) |

## Compile

Run in PowerShell 7 at the repository root. Stop if any command fails.

```powershell
.\scripts\Build-CarbonCore.ps1 -SourcePackage
npm --prefix ui ci
npm --prefix ui run build
dotnet build CarbonVPN.sln -c Release -p:Platform=x64
```

The desktop output is in `src/CarbonVPN.App/bin/x64/Release/net10.0-windows/`. The core script checks the upstream revision, applies the patch and overlay, verifies Go modules and vendors dependencies. No geo databases are required. The client checks the version reported by the running core against the embedded [build manifest](../core/upstream.json). Build the patched core first. The unmodified development fallback at `runtime/mihomo.exe` cannot start a supported session. Keep the service and client from the same build.

## Test without TUN

The core test needs Python 3. The UI tests also need Python Playwright and its Chromium browser. Run the tests separately. The [Windows CI workflow](../.github/workflows/ci.yml) covers the core, .NET tests, output layout and updater isolation. The browser checks below add local UI coverage.

```powershell
$env:CARBONVPN_TEST_RUNTIME_DIR = (Resolve-Path .\src\CarbonVPN.App\bin\x64\Release\net10.0-windows\runtime).Path
$env:CARBONVPN_TEST_SING_BOX = .\scripts\Get-LoopbackServer.ps1
dotnet test tests/CarbonVPN.Tests -c Release -p:Platform=x64 --no-build --filter "FullyQualifiedName!~LiveIsolated"
.\scripts\Test-CarbonForkUpdate.ps1
.\scripts\Test-UpdateIsolation.ps1
.\scripts\Test-UpdatePayload.ps1
.\scripts\Test-ReleaseSigningIsolation.ps1
python -m pip install playwright
python -m playwright install chromium
python scripts/Test-UiStartup.py
python scripts/Test-UiFeatures.py
python scripts/Test-RoadmapUi.py
python scripts/Capture-Readme.py --test-only
python scripts/Test-UiMotion.py
```

[Get-LoopbackServer.ps1](../scripts/Get-LoopbackServer.ps1) downloads a separate test-only sing-box release into `artifacts` if missing and checks the archive and extracted Windows binary. The tests use generated credentials and loopback addresses. The optional [Debian SSH lifecycle test](../tests/VpsLoopbackLab/README.md) runs separately.

Run `CarbonVPN.exe --preview` for the desktop preview or `--self-test` for the WebView2 bridge check. Neither starts TUN. Normal startup and `--start-on-launch` can affect networking. `--minimized` starts in the tray. Reserve [system-level Guard testing](guard-validation.md) for a disposable Windows VM.

### Refresh the screenshots

After building the UI, run `python scripts/Capture-Readme.py`. The [capture script](../scripts/Capture-Readme.py) serves only built assets in new browser contexts. A synthetic WebView2 host supplies the same fictional routes, reserved addresses and traffic samples in all three languages. It never opens the desktop app. For a read-only check of the public images, use `--test-only` to redirect captures to artifacts. See the [first connection acceptance check](first-run-validation.md). The script exercises link, file and QR onboarding, including failed verification and retry, and saves both 1180×828 and 800×600 views in `artifacts/stage16/`. Review the localized PNGs in [screenshots](screenshots/) before committing.

## Package, sign and compare

Read the [release workflow](../.github/workflows/release.yml), [release signing guide](release-signing.md) and [package checklist](../packaging/README.md). To build locally without installing or publishing, use the version from the project or set it to the target release number without the leading `v`.

```powershell
[xml]$project = Get-Content src/CarbonVPN.App/CarbonVPN.App.csproj -Raw
$version = $project.Project.PropertyGroup.Version
.\scripts\Build-Installer.ps1 -Version $version -OutputDir "$PWD\out\$version" -SkipUiBuild
```

`Build-Installer.ps1` enforces the exact pinned **Inno Setup `6.7.3`** compiler version (matching Windows CI and Release workflows; pass `-AllowAnyInnoSetupVersion` only for local non-release experiments) and outputs `CarbonVPN-Setup-X.Y.Z-win-x64.exe`, `CarbonVPN-vX.Y.Z-win-x64.zip`, `mihomo-carbon-source.zip`, `SHA256SUMS.txt`, and an unsigned `release.json` manifest.

Test the portable package with `./scripts/Test-PackageUpgrade.ps1 -ReleaseDir "$PWD\out\$version"`. Install Pillow with `python -m pip install Pillow==12.2.0` to validate the screenshots. The script verifies baseline hashes and exercises the older copy modes, including the 2.1.3 inventory, on disposable folders. For a full offline run, pass `-Baselines` with a directory containing the original ZIPs under `210-public` through `214-public`, plus `216-public` and `220-public`. The online run reports two explicit skips for the withdrawn 2.1.2 archive and the mixed 2.1.1/2.1.2 case. Reserve `-TestSetup` for a disposable Windows CI runner. It executes real installers and changes the system.

Run `./scripts/New-PackageManifests.ps1 -Version $version` only after offline signing and verification. For unsigned development builds use the isolated [package rehearsal](../packaging/README.md#2-render-and-validate-locally).

The packaging scripts sort both ZIP archives by path and use fixed timestamps for ZIP entries and the Setup payload. Public Release workflow runs also generate [GitHub Artifact Attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations) verifiable with `gh attestation verify`. Before publication, the maintainer signs `release.json` offline outside the repository with `scripts/Release-Sign.ps1` to produce `release.json.sig`. See [release-signing.md](release-signing.md) for offline key setup, rotation, and manual verification of the first signed release when upgrading from `v2.0.0`. SHA-256 and ECDSA P-256 protect update integrity and authenticity; Windows Authenticode signing is a separate step.
