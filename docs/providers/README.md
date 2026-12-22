<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="README.ru.md">Русский</a>
</p>

# CarbonVPN Provider & Bot Integration Kit

Start with the [synthetic examples](examples/) and the [pilot checklist in Russian](pilot.ru.md). CarbonVPN reads common Remnawave, Marzban and 3x-ui responses. Compatibility depends on panel version, settings and response contents.

## Quick links

- [Remnawave integration (Response Rules, HWID, routing)](remnawave.md)
- [Marzban integration (`clash-meta` & URI fallback)](marzban.md)
- [3x-ui integration (`subClashPath` & standard fallback)](3x-ui.md)
- [Telegram bots, web buttons & QR codes](telegram-and-web.md)
- [Synthetic subscription examples](examples/)
- Official icon: [`docs/carbonvpn.svg`](../carbonvpn.svg)
- Latest Windows release: https://github.com/MisterAnchous/CarbonVPN/releases/latest

---

## 1. Official User-Agent

CarbonVPN identifies itself on the first request with:

```text
CarbonVPN/<app-version> mihomo/<core-version> Windows/x64
```

Example for CarbonVPN `2.0.0`:

```text
CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64
```

### Recommended matching rule

Match **case-insensitive substring `CarbonVPN`** in `User-Agent` and return **Clash Meta / Mihomo YAML** (preferred) or a **URI list / Base64 URI list** (fallback).

### Controlled legacy fallback

An access refusal ends the request. For 406 or 415, the explicit message `unsupported client` with 400 or 403, HTML, or an empty response with no refusal, CarbonVPN can try the following formats in order.

1. `clash-verge/v2.2.3`
2. `FlClashX/v0.5.10 core/1.19.34 Platform/windows`
3. `v2rayN/7.12`

When fallback is triggered, CarbonVPN records it in the subscription card's collapsible **Import report**.

---

## 2. Supported subscription formats

| Format | Support | Recommended |
| :--- | :--- | :--- |
| Clash Meta / Mihomo YAML (`proxies:`, optional `proxy-groups:` & `rules:`) | Native | **Yes (best fidelity)** |
| Base64-encoded Clash Meta / Mihomo YAML | Native | Yes |
| Plaintext URI list (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`, `anytls://`, `wireguard://`, `mierus://`) | Native | Fallback |
| Base64-encoded URI list | Native | Fallback |
| Single node URI | Native | Yes |

### Safety & parser invariants

- **Broken nodes stay isolated:** one malformed or unsupported node never breaks the remaining nodes in a subscription.
- **No silent downgrade to `DIRECT`:** if a `dialer-proxy` chain hop or referenced proxy-group member is missing or cyclic, the affected exit node is skipped cleanly instead of leaking traffic via `DIRECT`.
- **Bounds enforced locally:** bounded download size, decompression size, nesting depth, and node count prevent resource exhaustion.
- **Safe redirect handling:** `HTTPS → HTTP` downgrade is blocked; identity headers (`x-hwid`, `x-device-*`) are stripped on cross-origin redirects and never re-attached.

---

## 3. Supported HTTP headers

| Header | Purpose |
| :--- | :--- |
| `Subscription-Userinfo` | `upload=...; download=...; total=...; expire=...` traffic and expiry quota |
| `Profile-Title` | Subscription name (plain UTF-8 or `base64:<utf8>`) |
| `Profile-Update-Interval` | Suggested refresh interval in hours |
| `Profile-Web-Page-Url` | Account portal. Prefer HTTPS. HTTP and HTTPS are accepted. The feed address is excluded. |
| `Support-Url` | HTTPS, HTTP or `tg://` support link. The client asks the user to confirm the destination before opening. |
| `Announce` | Provider notice shown in a collapsible disclosure (`plain` or `base64:<utf8>`) |
| `Refill-Date` | Optional traffic reset timestamp |
| `x-hwid-active` | Indicates HWID device tracking is enabled on the panel (`true`) |
| `x-hwid-not-supported` | Signals that the panel requires `x-hwid` before serving nodes (`true`) |
| `x-hwid-max-devices-reached` | Signals the user hit the maximum device quota (`true`) |
| `x-hwid-limit` | Numeric device quota (e.g. `5`) or legacy limit-reached flag (`true`) |
| `routing` | Optional open Happ routing profile (`happ://routing/add/<b64>`, `happ://routing/onadd/<b64>`, or JSON); **applied only after user preview and explicit approval** |

In 2.1.4 a numeric quota, including `1`, is informational. When `x-hwid-not-supported: true` arrives with the legacy `x-hwid-limit: true`, the client requests permission if the ID has yet to be sent. Use `x-hwid-max-devices-reached: true` alone to report an exhausted quota. Combining it with a missing ID signal produces a conflict. An explicit refusal takes precedence even over a parseable node in an HTTP 200 response.

Compatible `flclashx-*` metadata aliases (e.g. `flclashx-device-limit`, `flclashx-devices-used`, `flclashx-renew-url`) remain supported.

---

## 4. Private-by-default HWID

For all newly added subscriptions, CarbonVPN operates in **private mode by default**:

1. The first request **does not send** `x-hwid`, `x-device-os`, `x-ver-os`, or `x-device-model`.
2. If your panel explicitly requires HWID (for example, Remnawave returning `x-hwid-not-supported: true` with `403` or an empty `200` response), CarbonVPN prompts the user **once** for that exact origin (`scheme://host[:port]`).
3. After approval, CarbonVPN sends a deterministic **per-provider local pseudonym** (`HMAC-SHA256` derived from a DPAPI-protected local seed, 32 lowercase hex characters matching Remnawave's `10..64` ASCII constraint) with generic metadata (`x-device-os: Windows`, `x-ver-os: x64`, `x-device-model: CarbonVPN Desktop`).
4. Profiles on the same origin share a pseudonym. Older profiles may retain the legacy device identity for compatibility. [Details](../../PRIVACY.md).
5. Users can revoke HWID sharing at any time in the subscription menu, or block HWID globally in **Settings → Advanced**. Background auto-updates never pop consent dialogs.

---

## 5. Deep-links & one-click import

Canonical CarbonVPN deep-link format:

```text
carbonvpn://import?url=<URL-encoded-subscription-url>&name=<optional-encoded-name>
```

Also accepted in paste, QR codes, and deep-link handling:

- `carbonvpn://add/<url>` and `carbonvpn://import?url=<encoded-url>`
- `clash://install-config?url=<encoded-url>&name=<name>` (plus `clashmeta://`, `flclash://`, `flclashx://`, `incy://`)
- Open `happ://add/<url>` (for plain HTTPS subscription URLs or single server URIs)

> **Encrypted `happ://crypt*` links:** Proprietary encrypted `happ://crypt*` links cannot be decrypted locally without Happ's private key. Provide an ordinary HTTPS subscription URL (or `carbonvpn://import?url=...`) for CarbonVPN users.

> **No central redirector:** CarbonVPN intentionally does **not** operate a central web redirector for subscription links. Subscription tokens belong strictly between you and your users. See [Telegram bots, web buttons & QR codes](telegram-and-web.md) for a zero-backend static HTML page you can host on your own domain.

---

## 6. Troubleshooting import issues

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Import report shows compatibility fallback UA (`clash-verge` / `flclashx` / `v2rayn`) | Panel only serves Mihomo/Clash YAML for legacy User-Agents | Add a rule matching `User-Agent` contains `CarbonVPN` → Mihomo/Clash YAML |
| User gets an HTML page error | Subscription endpoint returns a web page unless UA is recognized | Ensure your panel/reverse proxy routes `CarbonVPN` UA to subscription YAML/URI |
| Panel returns 403 / empty body with HWID enabled | Panel requires `x-hwid` | Return `x-hwid-not-supported: true` (Remnawave default) so CarbonVPN asks the user once for per-provider pseudonym consent |
| Wrong error when user hits device quota | Panel uses `x-hwid-limit: 5` on unrelated 403 | Return `x-hwid-max-devices-reached: true` (or `x-hwid-limit: true`) when quota is actually exceeded |
| Provider `routing` header does not apply automatically | By design, routing headers require explicit user preview & approval | Users click **Review → Apply rules** on the subscription card; DNS/FakeDNS/geosite/geoip/regexp fields are intentionally ignored |
| `happ://crypt4/...` link fails to import | Link is encrypted specifically for Happ | Issue a standard HTTPS subscription URL or `carbonvpn://import?url=...` link |
