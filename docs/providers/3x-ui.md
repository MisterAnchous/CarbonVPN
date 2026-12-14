<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="3x-ui.ru.md">Русский</a>
</p>

# 3x-ui Integration Guide

CarbonVPN imports both **3x-ui Clash subscriptions** (`subClashPath` / `subClashURI`) and standard **3x-ui Base64 URI subscriptions** (`subPath` / `subURI`) with zero external converters.

## 1. Preferred setup: Clash YAML endpoint (`subClashPath`)

In **3x-ui Panel Settings → Subscription**:

1. Enable **Subscription Service** (`subEnable`) and **Clash Subscription** (`subClashEnable`, where available in your 3x-ui build).
2. Configure HTTPS with a valid TLS certificate (`subDomain`, `subCertFile`, `subKeyFile`).
3. Set `subClashPath` (for example `/clash/`) or expose `subClashURI`:
   ```text
   https://sub.provider.example:2096/clash/<subId>
   ```
4. Pass this URL directly in your CarbonVPN deep-link:
   ```text
   carbonvpn://import?url=https%3A%2F%2Fsub.provider.example%3A2096%2Fclash%2Fdemo-sub-id&name=My%20VPN
   ```

Synthetic Clash output example: [`examples/3x-ui-clash.yaml`](examples/3x-ui-clash.yaml).

## 2. Standard fallback: regular 3x-ui Base64 URI endpoint

If your 3x-ui build does not expose Clash YAML (or only exposes `subPath`, e.g. `/sub/<subId>`):
- Point CarbonVPN directly to `https://sub.provider.example:2096/sub/<subId>`.
- CarbonVPN decodes the Base64 URI list (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `wireguard://`) locally and preserves `Subscription-Userinfo`, `Profile-Title`, and `Profile-Update-Interval` headers.

Synthetic Base64 URI example: [`examples/uri-base64.txt`](examples/uri-base64.txt).

## 3. Verification with `curl`

```bash
# Clash YAML endpoint
curl -i -A "CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64" \
  "https://sub.provider.example:2096/clash/demo-sub-id"

# Standard Base64 URI endpoint
curl -i -A "CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64" \
  "https://sub.provider.example:2096/sub/demo-sub-id"
```
