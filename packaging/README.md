[CarbonVPN](../README.md) / Distribution

# Prepare WinGet and Scoop manifests

Use these templates to prepare manifests for a tagged release. The generated manifests stay outside the source tree. The [generator](../scripts/New-PackageManifests.ps1) reads local files, verifies hashes and writes review copies. It never installs software, contacts a registry or publishes a release.

| Channel | Template | Payload | Installation |
| --- | --- | --- | --- |
| WinGet | [Version](winget/MisterAnchous.CarbonVPN.yaml.in) · [Installer](winget/MisterAnchous.CarbonVPN.installer.yaml.in) · [English metadata](winget/MisterAnchous.CarbonVPN.locale.en-US.yaml.in) | `CarbonVPN-Setup-X.Y.Z-win-x64.exe` | Machine-wide Inno Setup. Installs the TUN service in the default Program Files location. Leaves the optional Clash association unchecked. |
| Scoop | [carbonvpn.json](scoop/carbonvpn.json.in) | `CarbonVPN-vX.Y.Z-win-x64.zip` | Portable x64, Start menu shortcut to the root executable. Requires .NET 10 Desktop Runtime x64. System Proxy works without elevation. |

Both need the Microsoft Edge WebView2 Runtime. Scoop users should update this copy through Scoop. The Windows client is [MIT](../LICENSE). The separate [modified mihomo core](../core/BUILD.md) is GPLv3.

## 1. Assemble a single release

Start from a reviewed, clean public revision. Compare its history and file list against the public main branch. Review bundled assets and screenshots for private data. Follow the [build guide](../docs/build.md) and [release workflow](../.github/workflows/release.yml). Running the local build is enough for rehearsal. A tag push triggers release publication.

Collect these four files from the **same build** in `out/X.Y.Z/` or supply their directory via `-ReleaseDir`.

- `CarbonVPN-Setup-X.Y.Z-win-x64.exe`
- `CarbonVPN-vX.Y.Z-win-x64.zip`
- `mihomo-carbon-source.zip` with the matching patched sources, vendored dependencies, license and build instructions
- `SHA256SUMS.txt` with one SHA-256 digest, two spaces and the exact filename on each of three lines

Verify the embedded `runtime/mihomo-LICENSE.txt` in both packages. The [packaging script](../scripts/Build-Installer.ps1) checks both staging trees. Keep the matching source archive beside the downloads. GitHub's automatic source archives only contain the project checkout.

**Signing.** The current workflow does not sign the installer. If Authenticode signing is introduced, sign application binaries before packaging, sign and timestamp the final installer, then verify signatures with `Get-AuthenticodeSignature`. Keep signing credentials outside the repository. Regenerate the checksums and manifests after any byte change. Never reuse a previous release's digests.

## 2. Render and validate locally

From the repository root in PowerShell 7, enter the numeric version without the tag prefix.

```powershell
$version = Read-Host 'Release version (X.Y.Z)'
.\scripts\New-PackageManifests.ps1 -Version $version
$root = "artifacts/packages/$version"
$winget = "$root/winget/manifests/m/MisterAnchous/CarbonVPN/$version"
$scoop = "$root/scoop/bucket/carbonvpn.json"
winget validate --manifest $winget
if ($LASTEXITCODE) { throw 'WinGet validation failed' }
if (!(Get-Content $scoop -Raw | Test-Json)) { throw 'Invalid Scoop JSON' }
```

The generator requires all three checksums, rejects duplicates and unexpected names, rehashes the files and checks ZIP layout. It compares the core license in the portable ZIP with the one in the source archive. It substitutes the **Setup** digest for WinGet and the **portable** digest for Scoop. Stop on any failure. A previous successful run may still be on disk.

Check the three YAML files against the [WinGet manifest format](https://learn.microsoft.com/en-us/windows/package-manager/package/manifest). Check the JSON against the [Scoop schema](https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json) and [manifest reference](https://github.com/ScoopInstaller/Scoop/wiki/App-Manifests). `checkver` detects new versions. Regeneration is deliberately manual so the published checksums can be reviewed. Revisit the Inno product code, minimum OS, switches and archive layout if [the installer](../installer/CarbonVPN.iss) changes.

## 3. Check published assets before submitting

After publication, download the four assets again from the exact `vX.Y.Z` release into an empty directory. Compare them with the reviewed build, then rerun the generator with `-ReleaseDir` pointing to those downloads. Verify the tag, URLs, case, sizes, hashes and license links. Confirm that the tag contains the README with both license notices. Never submit the hashes from a local rehearsal.

Test installation, upgrade and removal for each channel in clean Windows x64 VMs. Check the service and standard-user UI for Setup, the shortcut and System Proxy for Scoop, and the behavior of an existing protocol association. Keep these tests off machines with an active VPN.

To submit a release, copy only the generated version directory under the same path in [winget-pkgs](https://github.com/microsoft/winget-pkgs) and the generated `bucket/carbonvpn.json` into the intended Scoop bucket. Review each diff separately. Repeat all three steps for each new version. Add installation commands to the public README only after the relevant catalog entry is live.
