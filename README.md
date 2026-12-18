<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="README.ru.md">Русский</a> &nbsp;·&nbsp; <a href="README.zh-CN.md">简体中文</a>
</p>

<h1 align="center"><img src="docs/carbonvpn.svg" width="36" height="36" alt=""> CarbonVPN</h1>

<p align="center">
  <strong>Visual split tunneling for Windows</strong><br>
  Route your editor through Helsinki and reach office devices directly. See both routes in Flow Monitor.
</p>

<p align="center">
  <a href="https://github.com/MisterAnchous/CarbonVPN/releases/latest"><img alt="GitHub release" src="https://img.shields.io/github/v/release/MisterAnchous/CarbonVPN?label=release&amp;color=46dfab"></a>
  <a href="https://github.com/MisterAnchous/CarbonVPN/actions/workflows/ci.yml"><img alt="Windows CI" src="https://github.com/MisterAnchous/CarbonVPN/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <img alt="Windows 10 / 11 x64" src="https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-73c7ff">
  <a href="LICENSE"><img alt="Client · MIT" src="https://img.shields.io/badge/client-MIT-46dfab"></a>
  <a href="core/BUILD.md"><img alt="mihomo · GPLv3" src="https://img.shields.io/badge/core-GPLv3-b49aff"></a>
</p>

<p align="center">
  <strong><a href="https://github.com/MisterAnchous/CarbonVPN/releases/latest">Download for Windows</a></strong> &nbsp;·&nbsp;
  <a href="docs/build.md">Build from source</a> &nbsp;·&nbsp;
  <a href="https://github.com/MisterAnchous/CarbonVPN/issues">Report an issue</a>
</p>

| Feature | How it works |
| :--- | :--- |
| **Flow Monitor** | See which rule matched a connection and move the app or site to another tunnel. |
| **Smart Rules** | Block known ad domains or route listed Russian sites directly with one click. |
| **Windows service** | Approve Setup once. Connect to system-wide TUN without repeated UAC prompts. |
| **System Proxy** | No admin rights needed for apps that follow Windows proxy settings. |
| **Custom core** | Our mihomo build adds TLS fragmentation to help bypass DPI. |
| **WebDAV** | Encrypt settings on your PC before uploading a backup. |
| **Open builds** | [Reproduce the build](.github/workflows/release.yml) from source and verify downloads with SHA-256. |

![Flow Monitor showing the matching rule, exit server and route menu for a live connection](docs/screenshots/en/monitor.png)

*Screenshots use fictional data. Bring your own subscription or profile.*

[Threat model and recovery](SECURITY.md) · [Data and network requests](PRIVACY.md)

**New in 2.1.6.** The app adds opt-in failover for the main route and individual tunnels, reactive Gemini checks, a simpler home screen, on-demand zapret integration in the installed app, a Debian 12 VPS wizard and pre-match CS2 route comparisons. See the [walkthrough and test limits (Russian)](docs/roadmap-214.md) before trying them. [Diagnostic reports](PRIVACY.md#diagnostics) are optional and off until you agree.

## First connection

1. **Install.** Choose Setup on Windows 10 or 11 x64. Keep TUN for system-wide routing. Without admin access, extract the portable ZIP and choose System Proxy. Only apps that follow the Windows proxy use it.
2. **Check the source.** CarbonVPN starts in your Windows language when supported. Paste a link, scan a QR code or choose a file. Check the provider address, then review the number of usable and skipped servers before saving.
3. **Connect.** Keep the suggested server or choose another. CarbonVPN checks the exit through the running client. If the check fails, retry with another server. Guard stays off until you choose it separately.

![First launch with language, link, file and QR options](docs/screenshots/en/welcome.png)

![Suggested server and mode](docs/screenshots/en/connect.png)

## Inspect a connection

**Make an exception.** Open **Monitor → Connections** and hold <kbd>Ctrl</kbd> to freeze the list. Use the two arrows on a row to create a rule or add it to a tunnel. Matching connections may reconnect.

![Home with Amsterdam selected, live traffic graphs and latency for five servers](docs/screenshots/en/home.png)

## Give each app its own route

In **My Tunnels → Add tunnel**, match an executable, domain, IP or CIDR range. Here, `Atelier.exe` uses a specific server in Helsinki, team chat can use any server in Germany, and the office network stays direct. A tunnel’s kill switch can block traffic if its chosen server disappears.

![My Tunnels with a pinned server, automatic country selection and a direct route](docs/screenshots/en/tunnels.png)

In **Settings → Routes → App speed limits**, choose `chrome.exe` and set download to 60 Mbps. Leave upload blank for unlimited speed. All processes with that name share the cap, including ongoing downloads. Only traffic identified and handled by CarbonVPN counts, including direct routes. Leaving bandwidth available can help with latency, but cannot guarantee stable ping.

In **Settings → Routes**, you can block ads. **Additional scenarios** groups direct access to listed Russian sites, regional DNS, Gemini and FACEIT. Direct connections expose your regular IP. Existing settings are preserved.

Import [Xray and sing-box JSON](docs/json-import-compatibility.md), [WireGuard or ready-made WARP profiles](docs/wireguard-and-chains.md). Link two servers in My Tunnels, reorder rules and inspect conflicts in Monitor. [Compatibility checks](docs/core-and-compatibility.md) can help explain why a server fails.

![Additional scenarios](docs/screenshots/en/scenarios.png)

## Choose how Windows connects

[Download Setup or the portable ZIP](https://github.com/MisterAnchous/CarbonVPN/releases/latest) for Windows 10 or 11 x64. Both need the [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/).

| Package | Best for | Requirements |
| :--- | :--- | :--- |
| **Setup** | System VPN (TUN) | Approve installation in the default Program Files folder. Setup includes .NET and installs the background service. The UI runs as a standard user. |
| **Portable ZIP** | A PC without admin rights | Extract the archive, open `CarbonVPN.exe` and select **System Proxy** in **Settings → General**. Both packages include the .NET 10 Desktop Runtime. Portable TUN requires elevation. |

![General settings with the connection mode selector, Enhanced VPN Guard and Backup & Restore](docs/screenshots/en/settings.png)

- **Enhanced VPN Guard** is optional in installed TUN mode. If it cannot confirm the main VPN connection, it blocks internet access across the PC, even after you quit or reboot. Reconnect or turn Guard off to restore access. See the [recovery guide](docs/guide.md#guard).
- **Backup & Restore** encrypts WebDAV uploads on your PC with AES-256-GCM and a separate password. Subscription links and credentials stay out of the backup. Reconnect your sources after moving to another PC.
- **Advanced** groups DNS, Fake-IP, IPv6 and Anti-DPI controls. Start with the defaults. Support for TLS fragmentation, ECH and smux depends on the protocol and server.

In **Settings → Updates → Export diagnostics**, review the exact JSON before saving locally. It excludes credentials, URLs, paths, identifiers and logs.

![Data and network requests](docs/screenshots/en/diagnostics.png)

## Keep your subscriptions when updating

For an installed copy, run Setup in the existing folder. You can delete the downloaded installer after a successful update. For Portable 2.1.3 or later, use the built-in updater. Extracting a ZIP to another folder creates a second copy. If you installed through a package manager, keep using that manager.

Use the same Windows account. If an older copy opens at sign-in, check startup in **Settings → General**. If servers disappear, [check the saved files](docs/guide.md#subscription-recovery) before adding your link again.

## Build and verify

The VPS wizard uses [SSH.NET and Bouncy Castle](licenses/VPS-dependencies.txt). The Windows packages exclude sing-box, zapret and WinDivert. The [isolated test suite](docs/roadmap-214.md#проверки) uses a separate, hash-checked sing-box executable.

v2.0.0 has checksums only. For signed builds, [verify the detached signature](SECURITY.md#verify-a-download-before-opening-it) before running Setup. From v2.1.0, the client verifies updates with embedded public keys. See [build instructions](docs/build.md) and [release signing](docs/release-signing.md).

The Windows client uses the [MIT license](LICENSE). The separate [mihomo process and CarbonVPN modifications](core/BUILD.md) use [GNU GPL v3](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/LICENSE). Each new package includes `runtime/mihomo-LICENSE.txt`. The corresponding source ships separately as `mihomo-carbon-source.zip` in the same release.

[Routing, privacy and recovery](docs/guide.md) · [Provider & bot integration](docs/providers/README.md) · [WinGet and Scoop templates](packaging/README.md) · [Recreate the screenshots](scripts/Capture-Readme.py)
