<p align="center">
  <a href="README.md">English</a> &nbsp;·&nbsp; <a href="README.ru.md">Русский</a> &nbsp;·&nbsp; <strong>简体中文</strong>
</p>

<h1 align="center"><img src="docs/carbonvpn.svg" width="36" height="36" alt=""> CarbonVPN</h1>

<p align="center">
  <strong>为 Windows 打造的可视化分流工具</strong><br>
  编辑器走赫尔辛基节点，办公网络保持直连。打开「流量监控」，每条连接的去向一目了然。
</p>

<p align="center">
  <a href="https://github.com/MisterAnchous/CarbonVPN/releases/latest"><img alt="GitHub release" src="https://img.shields.io/github/v/release/MisterAnchous/CarbonVPN?label=release&amp;color=46dfab"></a>
  <a href="https://github.com/MisterAnchous/CarbonVPN/actions/workflows/ci.yml"><img alt="Windows CI" src="https://github.com/MisterAnchous/CarbonVPN/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <img alt="Windows 10 / 11 x64" src="https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-73c7ff">
  <a href="LICENSE"><img alt="Client · MIT" src="https://img.shields.io/badge/client-MIT-46dfab"></a>
  <a href="core/BUILD.md"><img alt="mihomo · GPLv3" src="https://img.shields.io/badge/core-GPLv3-b49aff"></a>
</p>

<p align="center">
  <strong><a href="https://github.com/MisterAnchous/CarbonVPN/releases/latest">下载 Windows 版</a></strong> &nbsp;·&nbsp;
  <a href="docs/build.md">从源码构建</a> &nbsp;·&nbsp;
  <a href="https://github.com/MisterAnchous/CarbonVPN/issues">反馈问题</a>
</p>

| 功能 | 使用方式 |
| :--- | :--- |
| **流量监控** | 查看连接命中的规则，直接把应用或网站加入其他分流。 |
| **智能规则** | 可拦截广告域名，或让列表中的俄罗斯网站直连。扩大直连范围或解除拦截前需确认。 |
| **后台服务** | 安装时授权一次，日常连接系统 VPN（TUN）无需反复确认 UAC。 |
| **系统代理** | 无需管理员权限，适用于遵循 Windows 代理设置的应用。 |
| **定制内核** | 在 mihomo 基础上加入 TLS 分片，帮助绕过 DPI 检测。 |
| **WebDAV** | 备份在本机加密后再上传到云端。 |
| **公开构建** | 按[公开流程](.github/workflows/release.yml)从源码复现构建，用 SHA-256 校验下载文件。 |

![流量监控显示活动连接的应用、目标和出口](docs/screenshots/zh-CN/monitor.png)

*截图使用虚构数据。请自备订阅或配置文件。*

[威胁模型与网络恢复](SECURITY.md) · [本地数据与网络请求](PRIVACY.md)

## 首次连接

**[CarbonVPN 2.2.2](https://github.com/MisterAnchous/CarbonVPN/releases/tag/v2.2.2)** 在首次请求前显示服务商地址，登录 Windows 时会等待网络就绪，启动时自动检测延迟，且仅在允许的订阅和国家或地区中选择备用服务器。

1. **安装 CarbonVPN。** 在 Windows 10 或 11 x64 上，运行安装程序即可使用系统 VPN。没有管理员权限时，请解压便携版并使用系统代理。游戏和通话可能直连。
2. **从服务商的机器人复制链接**，点击 **「粘贴链接」**。核对服务商地址，点击 **「检查订阅」**。如需使用二维码或文件，请选择「其他导入方式」。在检查前取消，客户端不会联系服务商。
3. **点击「开启 VPN」。** 可先调整登录时自动连接、自动更新订阅和故障切换选项。默认情况下，如果首个节点无响应，客户端会尝试此订阅中其他符合条件的节点。等待测试网站响应，再打开要使用的应用。关闭窗口后，VPN 仍在托盘中运行。

![粘贴链接或在连接前打开设置](docs/screenshots/zh-CN/welcome.png)

![订阅检查结果和首次连接选项](docs/screenshots/zh-CN/connect.png)

如需管理节点、分流规则和流量监控，请在 **「设置」** 中开启 **「高级模式」**。此开关只改变界面。增强保护和诊断报告需要分别授权。

## 查看连接路线

**添加例外。** 打开「流量监控 → 实时连接」，按住 <kbd>Ctrl</kbd> 暂停列表刷新。点击连接右侧的双箭头，选择规则的适用范围，核对修改前后的路由。直连时，网站可以看到您的真实 IP。相关连接可能会断开重连。

![首页显示当前的阿姆斯特丹节点、实时上下行速率和五个节点的延迟](docs/screenshots/zh-CN/home.png)

## 为不同应用选择出口

打开「我的分流 → 添加分流」，按进程名、域名、IP 地址或 CIDR 网段匹配流量。图中，`Atelier.exe` 固定走赫尔辛基节点，团队聊天自动选择德国节点，办公网络则保持直连。还可以为单条分流开启 Kill-Switch，在指定节点不可用时阻断相应流量。

![我的分流中分别设置了固定节点、按国家自动选择和直连](docs/screenshots/zh-CN/tunnels.png)

在**「设置 → 路由 → 应用限速」**中选择 `chrome.exe`，将下载速度设为 60 Mbps。上传留空即不限速。同名进程共享限速，正在进行的下载也会生效。仅限 CarbonVPN 处理且能识别应用的流量，包括直连。预留带宽有助于缓解延迟，但不能保证延迟稳定。

**「设置 → 路由」**提供广告拦截、VPN 提供商规则、应用限速、俄罗斯网站直连、Gemini 和 FACEIT。区域 DNS 位于「高级」。直连时网站可见你的真实 IP。

支持导入 [Xray 和 sing-box JSON](docs/json-import-compatibility.md)、[WireGuard 和现成的 WARP 配置](docs/wireguard-and-chains.md)。在「我的分流」中可以设置双跳代理链并调整规则顺序。流量监控可查看冲突，[兼容性检查](docs/core-and-compatibility.md)可帮助定位连接故障。

![路由](docs/screenshots/zh-CN/scenarios.png)

## 安装版与便携版

[下载安装包或便携版 ZIP](https://github.com/MisterAnchous/CarbonVPN/releases/latest)。两者均适用于 Windows 10 或 11 x64，界面需要 [WebView2 运行时](https://developer.microsoft.com/microsoft-edge/webview2/)。

| 版本 | 适用场景 | 使用条件 |
| :--- | :--- | :--- |
| **安装版（Setup）** | 系统 VPN（TUN） | 授权安装到默认的 Program Files 目录。安装包自带 .NET 并配置后台服务，界面以普通用户身份运行。 |
| **便携版 ZIP** | 没有管理员权限的电脑 | 解压后运行 `CarbonVPN.exe`，在「设置 → 常规」中选择「系统代理」。两个版本均已内置 .NET 10 桌面运行时。便携版使用 TUN 仍需管理员权限。 |

![常规设置中的连接模式、增强 VPN 防泄漏保护和备份与恢复](docs/screenshots/zh-CN/settings.png)

- **增强 VPN 防泄漏保护** 需在安装版的 TUN 模式下手动开启。一旦无法确认主 VPN 连接正常，整台电脑的互联网访问都会被阻断，退出应用或重启后仍然生效。重新连接 VPN 或关闭保护即可恢复访问。详见[应急恢复说明](docs/guide.zh-CN.md#guard)。
- **备份与恢复** 使用独立密码和 AES-256-GCM 在本机加密备份，再上传到 WebDAV。备份不包含订阅链接或登录凭据。换电脑后，请重新关联订阅源。
- **高级设置** 集中了 DNS、Fake-IP、IPv6 和抗 DPI 选项。建议先使用默认设置。TLS 分片、ECH 和 smux 是否可用取决于协议和服务器。

在「设置 → 更新」中创建支持文件，文件资源管理器会自动选中该报告。文件仅保存在本机，不包含凭据、密钥、链接、个人路径、设备标识符或日志。

![支持报告](docs/screenshots/zh-CN/diagnostics.png)

## 更新时保留订阅

使用安装版时，请运行 Setup 并选择原安装目录。更新成功后可以删除下载的安装程序。便携版 2.1.3 及以上版本请使用应用内更新。将 ZIP 解压到其他目录会生成另一份程序。通过包管理器安装的用户请继续用原包管理器更新。

请使用原来的 Windows 账户。如果登录后打开了旧版本，请在 **设置 → 常规** 中检查自启动设置。若节点消失，请先[检查本地数据](docs/guide.zh-CN.md#subscription-recovery)，再决定是否重新添加链接。

## 构建与校验

v2.0.0 仅提供校验和。对于已签名的版本，请在运行安装程序前[验证分离式签名](SECURITY.md#verify-a-download-before-opening-it)。从 v2.1.0 开始，客户端使用内置公钥验证更新签名。参阅[构建指南](docs/build.md)和[签名指南](docs/release-signing.md)。

Windows 客户端采用 [MIT 许可证](LICENSE)。独立运行的 [mihomo 内核及 CarbonVPN 对它的修改](core/BUILD.md)采用 [GNU GPL v3](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/LICENSE)。新版软件包内含 `runtime/mihomo-LICENSE.txt`，对应的内核源码以 `mihomo-carbon-source.zip` 单独附在同一版本的发布页。

[分流、隐私与恢复](docs/guide.zh-CN.md) · [服务商与机器人接入说明](docs/providers/README.md) · [WinGet 和 Scoop 模板](packaging/README.md) · [重新截取界面](scripts/Capture-Readme.py)
