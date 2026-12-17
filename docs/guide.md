[CarbonVPN](../README.md) · **English** · [Русский](guide.ru.md) · [简体中文](guide.zh-CN.md)

# Routing, privacy and recovery

## Import and inspect

In **Settings → Subscriptions**, import a subscription URL, a server URI or a QR code from a file, clipboard, screen region or camera. QR decoding runs locally. Check the destination of a `carbonvpn://` or `clash://` link before confirming. A failed refresh keeps the last working server list. Filter by subscription on Home, pin favorites or test latency across the list.

**Monitor → Connections** groups flows by process and destination. Hold Ctrl and scroll to inspect a busy list. Changing the route edits saved rules. For recognized browsers with a host, the rule targets that destination. For other apps it can include the process too. Check the result in **My Tunnels** before relying on it.

**Statistics** counts proxied TCP and UDP traffic by app or service, excluding direct connections and internal probes. **DNS Queries** shows lookups handled by the core. Apps with their own encrypted DNS may bypass this view. The in-memory log holds up to 2,000 entries and clears when you leave the tab or minimize the window.

<a id="subscription-recovery"></a>

## If a subscription disappears at sign-in or after an update

1. Open **Settings → Subscriptions**. Enable the profile if it was disabled. If a file was busy, release the lock and choose **Reopen saved copy**. This reads local data without contacting the provider.
2. If the backup list contains missing entries, choose **Restore as disabled**. Review and enable the profiles you want. Restored entries start with device sharing and automatic refresh off.
3. Check your Windows account and data folder. Both packages default to `%LOCALAPPDATA%\CarbonVPN`. The `CARBONVPN_DATA_DIR` environment variable overrides it. Use a full path so shortcuts and startup open the same folder. Windows may be unable to decrypt files copied from a different PC or account. If both copies are gone, you will need your original link or file.
4. If the provider requests an ID, check the address before granting permission. Replacing a lost ID can use another device slot. If the provider confirms the limit, check its device list. Withholding device information can prevent refresh.
5. If Windows starts a different copy, open the desired version when you can interrupt the connection. In **Settings → General**, check both paths before selecting **Move startup here**. Review conflicting entries in Windows. For support, preview **Settings → Updates → Export diagnostics**. Keep the link, ID and profile files private.

## WireGuard, WARP and two servers

In **Settings → Subscriptions**, use **From file** to import a WireGuard `.conf` with one `[Peer]` or a ready-to-use WARP profile in mihomo YAML (`wireguard` or `masque`). Select it on Home as a standalone exit. CarbonVPN does not register WARP devices. Keep the original file safe. It may contain a private key.

Open **My Tunnels → Chains**, choose the server your PC contacts first, then the internet exit. Save and select the chain on Home or pin it to an app tunnel. An app tunnel pinned to a chain stays protected even with the main route off. Monitor shows the exit on the right. If a server disappears, restore its profile or select a different route.

## Which route wins?

With the main VPN connected, the first matching rule wins. Protection and your tunnels come first, then smart rules, then enabled subscription rules in list order. Everything else uses the main VPN. If a pinned main server disappears from its source, that route stays blocked until it returns or you select another server.

- **Settings → Routes** contains ad blocking. **Additional scenarios** contains direct access to listed Russian sites and regional DNS. Both start off. Ad blocking wins if both match. Ads served from a site's own domain can still appear. Direct access reveals your regular IP.
- Enabled lists come from [MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat) and refresh daily. If a refresh fails, the last verified list remains active. Without a cached list, ordinary routing applies until the next successful download.
- Enable **Subscription routing rules** only for trusted sources. They can select a direct connection. They are skipped when the main route is off or blocked. Enhanced Guard suspends the direct smart list and skips imported routes that can go direct.
- Clash `dialer-proxy` chains work automatically within a subscription. Cycles and missing dependencies disqualify the affected node. Static `select`, `url-test`, `fallback` and `load-balance` groups can nest. Supported rules include `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `PROCESS-NAME`, `IP-CIDR` and `IP-CIDR6`. Subnet rules use known IPs. Remote rule sets, geodatabases, scripts, regexes and catch-all subscription rules are ignored.

## Everyday settings

- **Home** offers an LTE hotspot mode for compatible nodes. Under **Settings → Routes → Additional scenarios**, automatic Google Gemini selection can use a separate server while keeping the main route intact.
- **Advanced** includes custom DNS (DoH or DoT), Chrome compatibility and a switch to withhold device information such as `x-hwid` when refreshing subscriptions. Device limits may require that header.
- **Updates** checks GitHub releases and verifies the signed release manifest and SHA-256 digest before applying it. Download first, then install and restart when you can interrupt the connection. You can postpone installation and reopen the app without downloading the verified package again. If you installed via a package manager, keep using that channel for updates.

- If the interface fails to load, choose **Reopen window**. This keeps the VPN connection running. If the button is missing or the problem persists, reinstall the latest Setup over the existing installation or extract the entire portable ZIP into a new empty folder. Keep your profile data.

## Local data and backups

New backups include per-app speed limits. Restoring a version 1 backup keeps your current limits.

Under `%LOCALAPPDATA%\CarbonVPN`, Windows DPAPI protects subscription links and responses in `profiles` and WebDAV settings in `webdav.dat` for the current Windows user. The `rules` folder caches lists. The `traffic.sqlite` database holds dates, source identifiers, app or service names and byte counts. Clear it from Statistics.

In **Settings → General → Backup & Restore**, export a local `.carbonbackup` file or upload to an HTTPS WebDAV server. Local exports contain readable settings, including tunnel names and match rules. Keep them private. Cloud backups use AES-256-GCM with a key derived via PBKDF2-HMAC-SHA256. Keep the encryption password separate from the server password. The encryption password stays on your PC.

Preview the restore and reconnect or map sources on the destination PC. You can undo the last restore. Backups exclude subscription URLs, access keys, WebDAV credentials, autostart, Guard state, logs and traffic history.

## Guard

Setup installs a service in the default Program Files location to run the TUN core. **Enhanced VPN Guard** is a separate, optional setting. Installing or repairing the service and changing protection may require elevation. System Proxy works without the service and cannot use Guard.

Once enabled, Guard blocks normal internet and LAN access without a confirmed main VPN, including direct routes and Tunnels-only mode. It persists across exit and reboot. Local and recovery traffic has limited exceptions. Failure detection can take several seconds. Explicit direct tunnels still expose your ordinary IP while the VPN is connected.

Reconnect or disable Guard in **Settings → General**. If the UI is unavailable, run `Unlock-CarbonVPN.bat` from the installation directory and approve elevation. This removes CarbonVPN's filters and service. Starting installed TUN again can prompt to restore the service. See the [isolated Windows VM test plan](guard-validation.md) for system-level verification.

## Card order and rule priority

Dragging a star or using the card menu changes local presentation only. Favorites stay
together. A v2.0.0 profile keeps its saved tunnel order as network priority, including
disabled entries. Backups preserve this priority. Card positions stay on this PC.

Open **My Tunnels → Rule priority** to move a tunnel with the arrow buttons. The
preview shows old and proposed positions, the actual rule numbers, destination and
explicit DNS policy. The first matching rule wins. System exceptions and enabled
presets stay ahead of tunnels. LAN and client rules, Smart Rules, permitted subscription
rules and the main fallback follow. Guard still excludes direct subscription routes.
**Apply** checks the draft with the bundled core even while offline.

A live edit reloads the core and verifies rule order and selectors before replacing the profile.
If the write fails, CarbonVPN reapplies the previous configuration. If recovery
also fails, the client reports the error and stops the unconfirmed session. Check
the connection and Guard status before reconnecting.

## Inspect a route

In **Monitor → Connections**, use the arrow button for quick reassignment.
Expand a row for **Why this route?** to compare the current exit with the local
prediction. **Technical details** separates the chain and matching rule reported
by the core from the predicted priority, DNS policy and fallback. An existing
connection can still use an older rule. A DNS policy does not prove which resolver
answered a particular lookup.

Use **Test route** to try an app, domain or IP locally. The simulator makes no DNS
requests and leaves the connection alone. If a rule depends on missing information,
enter the full path or open **More options** to supply the IP, transport or port.
Open **Rule conflicts** to see which rule wins and which one it overrides.

**Change route** previews the new exit and the connections that would reconnect.
A site includes its subdomains. For two apps with the same filename, select **Full
EXE path** to match just one copy. Use an absolute path on a local drive. Check
exported profiles for personal folder names before sharing them.

The preview is a snapshot. On Apply, CarbonVPN checks open connections again
before reloading and only requests closure of affected connection IDs after a
successful save. **Test route → Undo last route change** previews and reverses the
latest change. Undo lives in memory for the current profile and clears when the
catalog is replaced or the app exits.
