<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="marzban.ru.md">Русский</a>
</p>

# Marzban Integration Guide

CarbonVPN automatically negotiates **Clash Meta (`clash-meta`)** YAML with **Marzban** and also supports Marzban's default Base64 URI subscriptions.

## 1. Automatic format selection

Because CarbonVPN's official User-Agent includes **`mihomo/1.19.34`**:

```text
CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64
```

Modern Marzban instances (`clash-meta` User-Agent matcher checks for `mihomo` / `clash.meta` / `clash-verge`) serve `clash-meta` YAML on the very first request without extra templates.

### Optional explicit URL or reverse-proxy routing

If your Marzban deployment uses a custom subscription proxy or older User-Agent matcher:
- Serve `clash-meta` whenever `User-Agent` contains `CarbonVPN` or `mihomo`, **or**
- Point CarbonVPN deep-links directly to Marzban's explicit format endpoint:
  ```text
  https://sub.provider.example/sub/<token>/clash-meta
  ```

Synthetic example: [`examples/marzban-clash-meta.yaml`](examples/marzban-clash-meta.yaml).  
URI / Base64 fallback example: [`examples/uri-base64.txt`](examples/uri-base64.txt).

## 2. Recommended Marzban response headers

Marzban sends `Subscription-Userinfo`, `Profile-Title`, and `Profile-Update-Interval` out of the box. You can optionally add in your reverse proxy or subscription template:

- `Profile-Web-Page-Url: https://portal.provider.example/billing` (adds a **Renew** button on the card)
- `Support-Url: https://t.me/provider_support_example` (adds **Support** in the profile menu)
- `Announce: base64:<utf8-message>` (adds a collapsible provider notice)

## 3. Verification with `curl`

```bash
curl -i -A "CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64" \
  "https://sub.provider.example/sub/demo-token"
```

Confirm the response starts with `proxies:` (Clash Meta YAML) or valid Base64 URI lines, and that `Subscription-Userinfo` is present.
