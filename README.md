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

*Screenshots show CarbonVPN 2.0.0 with sample data. Bring your own subscription or server configuration.*

## From a connection to a rule

1. **Import.** In **Settings → Subscriptions**, add a link or scan a QR code. Check the source before confirming. You can keep several subscriptions side by side.
2. **Connect.** On **Home**, measure latency and pick your default server. In the example, traffic goes through Amsterdam unless a rule matches.
3. **Make an exception.** Open **Monitor → Connections** and hold <kbd>Ctrl</kbd> to freeze the list. Use the two arrows on a row to create a rule or add it to a tunnel. Matching connections may reconnect.

![Home with Amsterdam selected, live traffic graphs and latency for five servers](docs/screenshots/en/home.png)

## Give each app its own route

In **My Tunnels → Add tunnel**, match an executable, domain, IP or CIDR range. Here, `Atelier.exe` uses a specific server in Helsinki, team chat can use any server in Germany, and the office network stays direct. A tunnel’s kill switch can block traffic if its chosen server disappears.

![My Tunnels with a pinned server, automatic country selection and a direct route](docs/screenshots/en/tunnels.png)

**Smart Rules** live in **Settings → Routes**. Toggle the ad blocker or let listed Russian sites connect directly. Direct connections expose your regular IP. Your own tunnels take priority over smart rules and imported subscription rules.

## Choose how Windows connects

[Download Setup or the portable ZIP](https://github.com/MisterAnchous/CarbonVPN/releases/latest) for Windows 10 or 11 x64. Both need the [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/).

| Package | Best for | Requirements |
| :--- | :--- | :--- |
| **Setup** | System VPN (TUN) | Approve installation in the default Program Files folder. Setup includes .NET and installs the background service. The UI runs as a standard user. |
| **Portable ZIP** | A PC without admin rights | Extract the archive, open `CarbonVPN.exe` and select **System Proxy** in **Settings → General**. Requires [.NET 10 Desktop Runtime x64](https://dotnet.microsoft.com/en-us/download/dotnet/10.0). Portable TUN requires elevation. |

![General settings with the connection mode selector, Enhanced VPN Guard and Backup & Restore](docs/screenshots/en/settings.png)

- **Enhanced VPN Guard** is optional in installed TUN mode. If it cannot confirm the main VPN connection, it blocks internet access across the PC, even after you quit or reboot. Reconnect or turn Guard off to restore access. See the [recovery guide](docs/guide.md#guard).
- **Backup & Restore** encrypts WebDAV uploads on your PC with AES-256-GCM and a separate password. Subscription links and credentials stay out of the backup. Reconnect your sources after moving to another PC.
- **Advanced** groups DNS, Fake-IP, IPv6 and Anti-DPI controls. Start with the defaults. Support for TLS fragmentation, ECH and smux depends on the protocol and server.

## Build and verify

The [build guide](docs/build.md) follows the same steps as [Windows CI](.github/workflows/ci.yml). The [release workflow](.github/workflows/release.yml) generates Setup, the portable ZIP, the matching core source archive and `SHA256SUMS.txt`. Compare the SHA-256 of your download with the entry for that exact file and version. You can repeat the build from source, though installer bytes can vary.

The Windows client uses the [MIT license](LICENSE). The separate [mihomo process and CarbonVPN modifications](core/BUILD.md) use [GNU GPL v3](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/LICENSE). Each new package includes `runtime/mihomo-LICENSE.txt`. The corresponding source ships separately as `mihomo-carbon-source.zip` in the same release.

[Routing, privacy and recovery](docs/guide.md) · [WinGet and Scoop templates](packaging/README.md) · [Recreate the screenshots](scripts/Capture-Readme.py)
