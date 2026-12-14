<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="remnawave.ru.md">Русский</a>
</p>

# Remnawave Integration Guide

CarbonVPN works natively with **Remnawave** (`remnawave/subscription-page`) via Response Rules, supports Remnawave's HWID device limit signals, and offers safe opt-in import of the `routing` header.

## 1. Add a Remnawave Response Rule

In your Remnawave Subscription Settings (`responseRules`), add a rule targeting `CarbonVPN` before catch-all rules and set `responseType` to **`MIHOMO`**:

```json
{
  "name": "CarbonVPN Mihomo",
  "description": "Serve native Mihomo YAML to CarbonVPN desktop clients",
  "enabled": true,
  "operator": "AND",
  "conditions": [
    {
      "headerName": "user-agent",
      "operator": "CONTAINS",
      "value": "CarbonVPN",
      "caseSensitive": false
    }
  ],
  "responseType": "MIHOMO",
  "responseModifications": {
    "headers": [
      {
        "key": "profile-update-interval",
        "value": "12"
      }
    ]
  }
}
```

Full synthetic rule file: [`examples/remnawave-response-rule.json`](examples/remnawave-response-rule.json).  
Expected Mihomo output example: [`examples/remnawave-mihomo.yaml`](examples/remnawave-mihomo.yaml).

### Fallback behavior

If you haven't added a `MIHOMO` Response Rule yet:
- `XRAY_BASE64` (Base64 URI list) is imported natively by CarbonVPN on the first request.
- If your panel serves an HTML landing page to unknown clients, CarbonVPN automatically falls back to `clash-verge` / `FlClashX` / `v2rayN` and notes it in the collapsible **Import report**.

## 2. Remnawave HWID device limits

CarbonVPN sends **no HWID headers** on the first request to a new subscription.

When HWID device limiting is enabled on Remnawave:
1. Remnawave responds with `x-hwid-not-supported: true` (HTTP `403` or empty `200`).
2. CarbonVPN asks the user **once** whether to share a local per-provider pseudonym with that exact origin.
3. On approval, CarbonVPN retries with:
   - `x-hwid`: 32 lowercase hex characters (unique per origin, deterministic on that Windows user profile, satisfies Remnawave's 10–64 ASCII rule)
   - `x-device-os: Windows`
   - `x-ver-os: x64`
   - `x-device-model: CarbonVPN Desktop`
4. Remnawave headers handled natively:
   - `x-hwid-active: true`
   - `x-hwid-not-supported: true` → triggers one-time user consent (interactive add/refresh only; silent in background auto-updates)
   - `x-hwid-max-devices-reached: true` → displays a clear device-limit message without confusing it with a missing HWID
   - `x-hwid-limit: <N>` → displays the plan's numeric device quota (never misclassified as an error on unrelated 403/404 responses)

## 3. Optional `routing` header (Happ routing profile)

If your Remnawave subscription response includes a `routing` header (e.g. `routing: happ://routing/add/<base64-json>`):
- CarbonVPN parses only the safe domain/IP subset (`DirectSites`, `DirectIp`, `ProxySites`, `ProxyIp`, `BlockSites`, `BlockIp`).
- DNS overrides, FakeDNS, `Geoipurl`/`Geositeurl`, `UseChunkFiles`, `geosite:`, `geoip:`, `regexp:`, and `happ://routing/off` are **strictly ignored**.
- Rules are **never applied automatically** — the user sees a **Review** button on the subscription card, inspects rule counts and samples, and explicitly approves or disables them.
- CarbonVPN user tunnels, Smart Rules, and Guard (which blocks `DIRECT` rules) always keep higher priority.

Synthetic JSON example: [`examples/happ-routing-profile.json`](examples/happ-routing-profile.json).

## 4. Quick verification with `curl`

```bash
# 1. Verify Mihomo YAML response without HWID
curl -i -A "CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64" \
  "https://sub.provider.example/token-demo"

# 2. Verify HWID-enabled endpoint with a 32-char hex pseudonym
curl -i -A "CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64" \
  -H "x-hwid: 0123456789abcdef0123456789abcdef" \
  -H "x-device-os: Windows" \
  -H "x-ver-os: x64" \
  -H "x-device-model: CarbonVPN Desktop" \
  "https://sub.provider.example/token-demo"
```
