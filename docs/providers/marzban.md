<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="marzban.ru.md">Русский</a>
</p>

# Marzban Integration Guide

## 1. Format selection

CarbonVPN reads Clash Meta YAML and Base64 URI lists. Response selection depends on the panel version and configuration. Compare your deployment with [Marzban’s subscription router](https://github.com/Gozargah/Marzban/blob/master/app/routers/subscription.py). Match `CarbonVPN/` in the User-Agent without fixing a client or core version.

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
