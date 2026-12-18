# Security and recovery

## Report a problem privately

Use [Report a vulnerability](https://github.com/MisterAnchous/CarbonVPN/security/advisories/new) if GitHub offers it for this repository. If private reporting is unavailable, [request a private contact](https://github.com/MisterAnchous/CarbonVPN/issues/new) without posting sensitive details. Include the affected version, Windows build, package, mode, impact and minimal steps using a synthetic profile in the private report. Review any diagnostic export first. Never send live links, QR codes, keys, configuration files, dumps or traffic history.

## What you trust

CarbonVPN routes Windows traffic through servers **you choose**. A malicious network, a compromised subscription, a tampered download, a local unprivileged process and a failed VPN connection pose different risks.

* Use HTTPS for subscriptions and applications. A provider can change endpoints on refresh, see source addresses and traffic metadata, and inspect unencrypted traffic. A tunnel cannot make a compromised endpoint safe, hide app logins, stop tracking or guarantee anonymity. Check unexpected redirects and partial imports. Imported routing is optional and can expose your regular IP.
* The app parses and validates supported settings locally. Server credentials must be available to the core. A running process under your Windows account, an administrator or malware can read sensitive data. Keep the computer, WebView2, providers and core trusted. See [local storage and network traffic](PRIVACY.md).
* System Proxy changes the current user's proxy. Apps can ignore it, including games, UDP clients and independent DNS resolvers. TUN has wider coverage, subject to your rules, adapter selection, IPv6 and other networking software. A successful first check confirms a response through the client at that moment. It does not test every application, route, DNS query or future connection.
* The loopback mixed proxy is distinct from the authenticated core API. Local apps can use the proxy. Enabling LAN access can expose the proxy to other devices. Leave it off on untrusted networks.

## Windows privileges

Setup needs elevation for Program Files and the CarbonVPNGuard service. The installed GUI normally runs as the interactive user. Installed TUN uses the service even with enhanced protection **off**. Portable System Proxy needs no administrator. Portable TUN requires elevation.

The service and its installed TUN child run as [LocalSystem](https://learn.microsoft.com/en-us/windows/win32/services/localsystem-account), a highly privileged account. The service manages the TUN adapter, routing, core process and Windows Filtering Platform (WFP) policy. Wintun and Windows network configuration need elevated access and current WFP exceptions rely on the SYSTEM identity. There is no low-privilege sandbox around that child. A compromise of this boundary could compromise the computer.

The [service](src/CarbonVPN.Guard/) checks trusted paths, peer identity and [configuration constraints](src/CarbonVPN.Core/Protection/CoreProtocol.cs) before accepting a core session via local named pipes. A job object ties child lifetime to its host. These controls limit exposure but cannot protect against a hostile administrator or a vulnerability in privileged code. Keep the client, guard and core together in the protected installation tree.

### Optional components in the development branch

* Keep the client, the service and the core from one build. The new health and game endpoints require the local controller secret. Recovery checks the effective route and the exit again after selection. A short probe cannot prove that a live call or match will survive a change. Check the countries allowed for each route.
* The installed service can run the optional [zapret 2 component](src/CarbonVPN.Core/Protection/ZapretBundle.cs) with elevated privileges. It accepts a fixed list of files with pinned hashes, fixed presets and explicit start, stop and removal commands. The client cannot supply an executable path or an arbitrary script. WinDivert runs in the kernel. A hash verifies the expected bytes and does not guarantee their safety. Keep Windows security protections enabled. If a security product blocks the component, leave it off. Guard prevents activating it. Exempted destinations can see the regular IP address.
* Only use the [server wizard](src/CarbonVPN.Core/Services/Vps/) with a dedicated VPS you administer. Verify the SHA-256 SSH host key through an independent channel such as your hosting control panel **before** entering the root password. The wizard needs administrative access to the remote host. Review the proposed changes, ports and service. Keep a working management console and backup. A dropped connection during confirmation can leave the outcome unknown. Check the host before retrying. Keep the local ownership receipt to manage the installation. Protect profile data and the server configuration like passwords.

## Guard and restoring access

**Read this before enabling Guard in Settings → General.** It is an optional, machine-wide block for installed TUN. It can interrupt other users, LAN access, calls, remote administration and downloads. Keep local administrator access and the recovery instructions available offline.

[Boot and persistent WFP rules](src/CarbonVPN.Guard/Policy.cs) remain after exit, crashes and reboot. Without a confirmed main VPN, ordinary traffic is blocked even in tunnels-only mode. Exceptions include loopback, DHCP, IPv6 neighbor/router discovery and limited core traffic to resolve and test the selected relay. During a valid lease, ordinary apps can use the tunnel and the core can make direct connections. Explicit direct tunnels can still expose your IP. Guard suspends the regional direct list and restricts imported rules. Detection can take seconds. A lease is a health signal, never proof against all leaks or a malicious server. Guard depends on Windows filtering and cannot counter local administrators, kernel compromise or every third-party driver.

1. Reopen CarbonVPN locally. Reconnect the main VPN using a known working server. Check the Guard status.
2. To restore ordinary networking, turn off enhanced protection in **Settings → General** and approve elevation if prompted. Normal traffic can now bypass the VPN.
3. If the UI fails, run `C:\Program Files\CarbonVPN\Unlock-CarbonVPN.bat` from the trusted installation, choose **Y** and approve UAC. This removes CarbonVPN's filters and service. Starting installed TUN again can require service repair. If files are missing, repair the installation from a verified package. Avoid deleting the folder while locked.
4. After a System Proxy crash, restart and close the client normally. If needed, check **Windows Settings → Network & Internet → Proxy**. Restore your previous settings if a stale CarbonVPN loopback proxy remains. Preserve managed proxy settings. For unresolved failures use local support and the [diagnostic preview](PRIVACY.md#diagnostics).

## Verify a download before opening it

**v2.0.0 predates detached signatures.** Its checksums alone do not authenticate a publisher. Starting with v2.1.0, the client ships with primary and backup public keys and requires a valid signature for updates. A detached signature is separate from Windows Authenticode. SmartScreen may show an unknown publisher.

For a signed release, start with an independently trusted checkout of the verification script and [public keys](src/CarbonVPN.Core/Services/ReleaseTrustKeys.cs). Compare key fingerprints with previously trusted material. Do not take new keys from the download being checked. Collect the exact tag's Setup, portable ZIP, core source ZIP, `SHA256SUMS.txt`, `release.json` and `release.json.sig` in one directory. In PowerShell 7 from that checkout run

```powershell
$version = Read-Host 'Expected version without v'
$dir = Read-Host 'Directory containing all six files'
./scripts/Release-Sign.ps1 -Action Verify -ReleaseDir $dir -ExpectedVersion $version -RequireConfiguredRepoKeys
```

Require **VERIFIED** for the intended version. Stop on failure, expiry or missing files. The verifier checks ECDSA P-256/SHA-256 over the exact manifest bytes, trusted key ID, validity, tag, project, architecture, sizes and digests. Check that you are upgrading. For public builds with attestations, also run `gh attestation verify <downloaded-file> --repo MisterAnchous/CarbonVPN` on each attested artifact. Provenance identifies a build and repository. It cannot certify code safety. See [signing and rotation](docs/release-signing.md).

## Where binaries come from

* [App](src/CarbonVPN.App/CarbonVPN.App.csproj), [core library](src/CarbonVPN.Core/CarbonVPN.Core.csproj) and [service](src/CarbonVPN.Guard/CarbonVPN.Guard.csproj) are built from this tree. NuGet supplies WebView2 SDK/loader, ZXing.Net, YamlDotNet, Microsoft.Data.Sqlite.Core and SQLitePCLRaw (Windows SQLite), CsWin32, ServiceController, Drawing, Management and ProtectedData. Setup bundles the .NET runtime. Portable uses the installed .NET 10 Desktop runtime. WebView2 Runtime comes from Microsoft.
* [Locked npm dependencies](ui/package-lock.json) include React, Motion, Lucide, Vite, Tailwind and TypeScript. The compiled UI loads locally.
* The separate GPLv3 [mihomo build](core/BUILD.md) uses [pinned upstream and toolchain](core/upstream.json), patches and overlay. Compare with the matching vendored `mihomo-carbon-source.zip`. GitHub's automatic source archive alone is insufficient.
* [Build instructions](docs/build.md) and [workflow](.github/workflows/release.yml) describe the x64 layout, pinned Inno Setup 6.7.3 and ZIP generation. There is no executable packer or code obfuscation step. Installer compression and tool versions can affect byte comparisons.

If security software flags a file, keep it quarantined while checking its origin. Report a suspected false positive with the exact public artifact hash and detection name. The maintainer can request [Microsoft review](https://www.microsoft.com/en-us/wdsi/filesubmission) or use the detecting vendor's official channel. Never submit personal profiles or local data.
