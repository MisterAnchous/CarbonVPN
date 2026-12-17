# Privacy and network activity

CarbonVPN has no built-in analytics, advertising SDK, account service or automatic diagnostic uploader. Your subscription provider, DNS operator, VPN servers and other services below have their own policies. They can observe the connecting IP, timing and request metadata. A direct request exposes your network address even if the app also has a VPN connection.

## On this computer

The default user directory is `%LOCALAPPDATA%\CarbonVPN`. Portable builds also keep state outside the executable folder.

| Data | Contents and limits |
| --- | --- |
| `config.json`, its recovery copy `config.json.bak`, `ui-preferences.json` | Readable settings, profile metadata, masked origins, possible provider links and announcements, server references, rules including app paths, UI state and preferences. These files can identify you. `config.json.sha256` holds the checksum used to match the recovery copy to the saved settings. |
| `profiles/*.dat`, `hwid_seed.dat`, `webdav.dat` | Subscription URLs, original responses and keys, pseudonym seed and WebDAV secrets protected with [Windows DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) for the current user. This does not isolate data from other software running as you. Legacy `subscription.dat` and plaintext `subscription_cache.yaml` may remain after incomplete migration. |
| Recovery files | A local config.json.bak contains readable settings. Each profiles/*.dat.bak uses the same Windows account protection as its primary file. Verified update packages are kept in updates/ready. After a failed update the staging folder can retain a copy of the previous application and a log. |
| Runtime and validation files | The core needs decrypted configuration. Generated YAML in user work or validation directories and protected service work directories under `%ProgramData%\CarbonVPN` can contain secrets. Cleanup is best effort. Crashes, backups and memory dumps can leave copies. |
| `traffic.sqlite` | Local daily proxied byte counts by app/service, provider and session. The rolling history covers up to 12 months and is pruned on writes. Clear it in Statistics. It omits destination history and executable paths. Live Monitor can still display processes, paths, domains and IPs. |
| DNS view, rules and UI | The DNS view holds up to 2,000 entries in memory and clears when hidden. Core/OS DNS caches are separate. Downloaded lists are cached in `rules`. WebView2 maintains local browser data. |
| Backups | Local `.carbonbackup` exports are readable and may contain paths, labels, routes and per-app speed limits. WebDAV backups are encrypted locally with AES-256-GCM and a PBKDF2-HMAC-SHA256 derived key. Backups exclude subscription secrets, WebDAV credentials, Guard state and traffic history. Protect the original files and backup password. |

Removing a profile retires its cached revision. Deleting the app alone may leave user data, cloud copies and exports. Before manual cleanup, follow [network recovery](SECURITY.md#guard-and-restoring-access), close CarbonVPN and retain any needed originals. Deleting the seed changes future pseudonyms and may consume another provider device slot. Deletion is not secure erasure.

## Subscription identity

New profiles start without device headers. If a provider requires a device, the client can ask permission for that origin (scheme, host and port). Approval sends a stable 32-hex-character `x-hwid` derived via HMAC-SHA256 from a local random seed and origin, plus generic Windows/x64/CarbonVPN Desktop headers. Profiles on the same origin can be linked. Changing the source resets approval. Background refresh never opens a consent dialog.

Older profiles can retain **legacy** identity for compatibility. This sends a truncated SHA-256 digest of MachineGuid (fallback uses machine and user names), Windows version and product/model information, possibly the computer name. It can correlate providers. Revoke consent per profile or withhold device information globally in Advanced. This may prevent refresh. It cannot recall data already sent. [Implementation](src/CarbonVPN.Core/Services/Subscriptions/HwidPrivacyStore.cs)

## When the client connects

| Trigger | Destination and data |
| --- | --- |
| Startup, environment recheck and connection | Adapter reachability checks make TCP connections on port 443 to Cloudflare and Google IPs (`1.1.1.1`, `8.8.8.8`), optionally Yandex (`77.88.8.8`). These probes can occur before a VPN exists. |
| Paste, QR, file, external links | Parsing and QR decoding run locally. Screen selection, clipboard, camera and file access follow your choice. A QR code or file can itself contain a remote URL. First-run review of a remote source fetches it **before** you save it. A new review after consent can fetch it again. No online converter or central link relay is required. |
| Import and manual or scheduled refresh | [Fetcher](src/CarbonVPN.Core/Services/Subscriptions/SubscriptionFetcher.cs) requests the supplied URL, including its access token. It may retry addresses, user agents, direct paths or the local proxy. The user agent identifies CarbonVPN, mihomo and Windows/x64 or a compatibility client. HTTP is readable in transit. HTTPS downgrade redirects are rejected. Cross-origin redirects drop device headers but the provider controls the redirect URL. |
| Connection, latency, compatibility and health | The core connects to configured peers, relay chains and requested destinations. Automatic latency checks, groups and manual tests may contact multiple servers, including direct DNS, TCP or TLS probes. First connection and Guard use HTTPS `/generate_204` at `www.gstatic.com` and/or `cp.cloudflare.com`. Compatibility tests can also use HTTP on gstatic. The first-run check verifies the selected route and a 204 reply through the running proxy. It does not measure anonymity. |
| DNS | The [presets](src/CarbonVPN.Core/Presets/dns-presets.json) default to Cloudflare and Google DoH for VPN DNS. Direct destinations, bootstrap, subscription and peer resolution may use Windows DNS or plain DNS outside the VPN. Other choices include Cloudflare DoT, Quad9, AdGuard, custom resolvers and regional Yandex DNS. Guard uses restricted direct DoH to Cloudflare/Google for recovery. Fake-IP changes local mapping. Apps with their own resolvers can bypass the DNS view. |
| Optional routing features | Enabled ad and regional lists refresh from `raw.githubusercontent.com/MetaCubeX/meta-rules-dat` (category-ads-all and category-ru) roughly daily. Gemini calibration tests `www.google.com` and `gemini.google.com` through candidate nodes. FACEIT routing matches application traffic. It does not require logging in to FACEIT through CarbonVPN. |
| Updates | User-initiated checks and downloads use `api.github.com` and `github.com/MisterAnchous/CarbonVPN/releases` for metadata, manifests, signatures and downloads. Redirects can reach `objects.githubusercontent.com`, `release-assets.githubusercontent.com` and `github-releases.githubusercontent.com`. See [verification](SECURITY.md#verify-a-download-before-opening-it). |
| Optional WebDAV | Testing, upload and restore contact your chosen HTTPS host with credentials. It can see account, file names, sizes and timing. The backup encryption password stays local. |
| Local integrations and external pages | WebView2 serves bundled assets via a virtual local host. The UI uses IPC, local pipes and the loopback core API. LAN sharing can expose the mixed proxy. Opening support, renewal, release or runtime links launches external pages. Windows, certificate checks, WebView2 and browsers can make independent requests. |

## Diagnostics

Open **Settings → Updates → Export diagnostics**. Inspect the JSON and choose Save or Cancel. The native app saves the previewed text locally. No report is sent. The [allowlist](src/CarbonVPN.Core/Services/SafeDiagnostics.cs) includes numeric version/build, counts, fixed mode and Guard labels and boolean status flags. It excludes logs, exception text, configurations, URLs, credentials, device IDs, addresses, labels, paths, timestamps and traffic history. Counts and software versions still reveal information about your setup. Review before sharing. A backup or screenshot is much more sensitive.
