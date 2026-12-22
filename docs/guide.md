[CarbonVPN](../README.md) · **English** · [Русский](guide.ru.md) · [简体中文](guide.zh-CN.md)

# Routing, privacy and recovery

## Connect and recover

Choose **Paste link**, check the provider domain and select **Check subscription**. A link from a bot leads to the same review. Cancelling before the check avoids a request to the provider. Cancelling after the check leaves the saved profiles alone. QR decoding runs locally. Files and pasted configurations have no URL to refresh.

Before choosing **Turn on VPN**, review coverage, connection at sign-in, link refresh and failover. System Proxy covers apps that use the Windows proxy. Games and calls may connect directly. A successful check means the test site replied over the selected route. Try your app too. Closing the window keeps the client in the tray.

At sign-in the client waits for a physical network. The next automatic retry is scheduled two seconds after each failed attempt finishes. A check takes additional time. Retry manually for an immediate check. If there are no eligible servers, check allowed sources and countries. Stopping cancels the current attempt. To change the next sign-in, adjust startup in Settings.

**Advanced mode** in general settings is available before import. The switch changes only the view. Switching back preserves exceptions and the tunnels-only setting.

In tunnels-only mode, expand the list of active rules. A direct route can expose your normal IP to the service. Select **Enable main VPN** to route other apps through the VPN. **Stop tunnels** also switches off individual rules.

## Subscriptions and devices

New links have automatic refresh selected. Clear the checkbox when adding a link if you prefer manual refresh. The usual interval is 12 hours. The provider can suggest an interval of 1–168 hours during import. Replacing a URL preserves your choice of automatic or manual refresh.

Use **Settings → Subscriptions** to add and refresh a URL, a server link or a local file. Review skipped servers and any missing provider rules. Network errors preserve the last working list. A confirmed withdrawal blocks that provider’s exits. A missing date or a failed check alone does not mean payment is due.

- Check the provider domain before consenting to share a device ID. If you hit the device limit, check registered devices. Open only account and support destinations you recognize. Personal links can contain secrets.
- With startup enabled, a confirmed expiry date can trigger one combined reminder per Windows boot, beginning three calendar days before expiry. Turn it off under Subscriptions. After renewal choose **I renewed · check now** on the existing profile. If you stopped the VPN yourself, start it again when ready.
- A subscription refresh can expose your regular IP to the provider. If you previously blocked direct requests, requests stay paused until you choose **Allow requests**. Local files still work.

## Inspect a connection

Choose **A site won’t open** in the simple view. Local prediction ignores the page path. Start with one exact host. Add subdomains only if needed. Sign-in, video and voice may use different destinations.

**Monitor → Connections** in the advanced view groups flows by process and destination. Hold Ctrl and scroll to inspect a busy list. Expand a row to compare the live route with a prediction for a new connection. Check the scope before saving an exception. A direct route reveals your regular IP.

**Statistics** counts proxied TCP and UDP traffic by app or service, excluding direct connections and internal probes. **DNS Queries** shows lookups handled by the core. Apps with their own encrypted DNS may bypass this view. The in-memory log holds up to 2,000 entries and clears when you leave the tab or minimize the window.

<a id="subscription-recovery"></a>

## If a subscription disappears at sign-in or after an update

1. Open **Settings → Subscriptions**. Enable the profile if it was disabled. If a file was busy, release the lock and choose **Reopen saved copy**. This reads local data without contacting the provider.
2. If the backup list contains missing entries, choose **Restore as disabled**. Review and enable the profiles you want. Restored entries start with device sharing and automatic refresh off.
3. Check your Windows account and data folder. Both packages default to `%LOCALAPPDATA%\CarbonVPN`. The `CARBONVPN_DATA_DIR` environment variable overrides it. Use a full path so shortcuts and startup open the same folder. Windows may be unable to decrypt files copied from a different PC or account. If both copies are gone, you will need your original link or file.
4. If the provider requests an ID, check the address before granting permission. Replacing a lost ID can use another device slot. If the provider confirms the limit, check its device list. Withholding device information can prevent refresh.
5. If Windows starts a different copy, open the desired version when you can interrupt the connection. In **Settings → General**, check both paths before selecting **Move startup here**. Review conflicting entries in Windows. For support, choose **Settings → Updates → Create file**. Keep the link, ID and profile files private.

## WireGuard, WARP and two servers

In **Settings → Subscriptions**, use **From file** to import a WireGuard `.conf` with one `[Peer]` or a ready-to-use WARP profile in mihomo YAML (`wireguard` or `masque`). Select it on Home as a standalone exit. CarbonVPN does not register WARP devices. Keep the original file safe. It may contain a private key.

Open **My Tunnels → Chains**, choose the server your PC contacts first, then the internet exit. Save and select the chain on Home or pin it to an app tunnel. An app tunnel pinned to a chain stays protected even with the main route off. Monitor shows the exit on the right. If a server disappears, restore its profile or select a different route.

## Which route wins?

The first matching rule wins. Check **My Tunnels → Rule priority**. System exceptions, local rules and optional presets can affect the result. Smart lists and permitted subscription rules follow. The main VPN covers remaining traffic.

Review allowed subscriptions for the main route and each independent tunnel. Automatic replacements stay within permitted sources and any strict country list. Country labels come from provider metadata. A temporary replacement preserves the saved preference. With failover off a pinned server stays pinned. If a binding disappears or becomes ambiguous, check the profile and select an exit explicitly. A mandatory chain cannot lose a hop.

Kill-Switch protects an individual tunnel while its rule is active. Check whether it stays active with the main VPN off. Exiting the client without [Guard](#guard) may restore ordinary network access for all apps.

- **Settings → Routes** contains ad blocking. The Russian site list is on the same page. Regional DNS is under **Advanced → DNS**. Both start off. Ad blocking wins if both match. Ads served from a site's own domain can still appear. Direct access reveals your regular IP.
- Enabled lists from [MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat) refresh daily. Review changes that expand direct access or reduce blocking. Filtering affects the display only. Approval covers the full list. The previous copy stays active until approval. Without a verified copy that list is inactive. Review changed provider rules separately.
- Enable **Rules from your VPN provider** only for trusted sources. They can select a direct connection. They are skipped when the main route is off or blocked. Enhanced Guard suspends the direct smart list and skips imported routes that can go direct.
- Clash `dialer-proxy` chains work automatically within a subscription. Cycles and missing dependencies disqualify the affected node. Static `select`, `url-test`, `fallback` and `load-balance` groups can nest. Supported rules include `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `PROCESS-NAME`, `IP-CIDR` and `IP-CIDR6`. Subnet rules use known IPs. Remote rule sets, geodatabases, scripts, regexes and catch-all subscription rules are ignored.

## Everyday settings

- **Games**. Pick a region for CS2 or choose a server manually. Manual selection starts pinging eligible VPN servers immediately. The route stays locked during play.
- **VPS**. Paste details for a dedicated Debian 12 x64 server. The first login needs IPv4, the root password and the SSH fingerprint from the hosting panel. Select the country in connection settings if missing. Only tested connections are saved.
- LTE hotspot mode under **Advanced → Network and compatibility** allows automatic use of LTE routes. Your provider may charge separately. Initial setup prefers ordinary routes. If only LTE is available, you can approve one fixed route without enabling hotspot mode. CarbonVPN considers known billing labels on exits and intermediate servers. Confirm the rates with your provider.
- **Settings → Routes → Google Gemini**. With the main VPN on, CarbonVPN checks the region without signing in and prepares a backup. If sending a message still gives you error 1060, select **Switch server** and send it again. The button appears once a backup passes the check. The switch affects all open Gemini tabs. The main VPN and Antigravity keep their routes.
- **Advanced** includes custom DNS (DoH or DoT), Chrome compatibility and a switch to withhold device information such as `x-hwid` when refreshing subscriptions. Device limits may require that header.
- **Updates** offers manual updates, automatic downloads with confirmation before installation, or automatic installation at Windows startup. The last option requires autostart. Preparation is on after a new setup. Existing manual choices stay manual. If you have not chosen a mode before, you can open Update settings from Home or select **Keep manual**. The notice itself does not run a check. Background checks need a verified VPN and an unmetered network and wait during CS2. A manual check may connect directly.
- Confirm a manual installation before restarting. Automatic installation uses a verified package on a quiet Windows startup. Withdrawn releases disappear after the next successful check. Finish calls and transfers first. Postpone installation or authorize one attempt for that specific verified package at a quiet Windows startup. You can cancel the schedule. Windows may ask for permission to replace files and the service. If installed via a package manager, keep using that channel.

- If the interface fails to load, choose **Reopen window**. This keeps the VPN connection running. If the button is missing or the problem persists, reinstall the latest Setup over the existing installation or extract the entire portable ZIP into a new empty folder. Keep your profile data.

## Local data and backups

New backups include per-app speed limits. Restoring a version 1 backup keeps your current limits.

Restore and undo preserve stricter device ID choices and paused subscription requests.

CarbonVPN tracks server renames within each subscription on this PC. A unique match keeps the binding. If a server changed, a required hop disappeared or more than one server matches, restoring an old backup will not approve a substitute. Check the preview and choose a new server in the affected rule when needed. A backup alone cannot establish changes made before this version first read the subscription.

Under `%LOCALAPPDATA%\CarbonVPN`, Windows DPAPI protects subscription links and responses in `profiles` and WebDAV settings in `webdav.dat` for the current Windows user. The `rules` folder caches lists. The `traffic.sqlite` database holds dates, source identifiers, app or service names and byte counts. Clear it from Statistics.

In **Settings → General → Backup & Restore**, export a local `.carbonbackup` file or upload to an HTTPS WebDAV server. Local exports contain readable settings, including tunnel names and match rules. Keep them private. Cloud backups use AES-256-GCM with a key derived via PBKDF2-HMAC-SHA256. Keep the encryption password separate from the server password. The encryption password stays on your PC.

Preview the restore and reconnect or map sources on the destination PC. If the original profile is unavailable, select the pinned servers and the hops in each chain again, even if their names match. You can undo the last restore. Backups exclude subscription URLs, access keys, WebDAV credentials, autostart, Guard state, logs and traffic history.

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
explicit DNS policy. Explicit blocks and protected tunnels take precedence over
service presets. Earlier user rules retain their order. Inspect the predicted winner
before saving. Guard still excludes direct subscription routes.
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
A site can match the exact host or include subdomains. An IP may cover several sites.
For two apps with the same filename, select **Full
EXE path** to match just one copy. Use an absolute path on a local drive. Check
exported profiles for personal folder names before sharing them.

The preview is a snapshot. On Apply, CarbonVPN checks open connections again
before reloading and only requests closure of affected connection IDs after a
successful save. **Test route → Undo last route change** previews and reverses the
latest change. Undo lives in memory for the current profile and clears when the
catalog is replaced or the app exits.
