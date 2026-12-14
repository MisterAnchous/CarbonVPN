<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="telegram-and-web.ru.md">Русский</a>
</p>

# Telegram Bots, Web Buttons & QR Codes

## 1. Deep-link format

Always URL-encode the subscription URL inside the `url` parameter:

```text
carbonvpn://import?url=<encodeURIComponent(subscriptionUrl)>&name=<encodeURIComponent(profileName)>
```

Example (synthetic):

```text
carbonvpn://import?url=https%3A%2F%2Fsub.provider.example%2Fdemo-token&name=Provider%20VPN
```

- **Official icon:** [`docs/carbonvpn.svg`](../carbonvpn.svg)
- **Download link:** `https://github.com/MisterAnchous/CarbonVPN/releases/latest`

---

## 2. Website button & QR code

On your own account portal (HTTPS), you can link directly to `carbonvpn://import?url=...` and encode the same link (or raw HTTPS subscription URL) into a QR code so desktop users can scan it with CarbonVPN's built-in QR scanner (Screen / Clipboard / File / Camera):

```html
<a href="carbonvpn://import?url=https%3A%2F%2Fsub.provider.example%2Fdemo-token&amp;name=Provider%20VPN">
  Open in CarbonVPN
</a>
```

CarbonVPN also accepts `clash://install-config?url=...` and open `happ://add/<url>` links in paste and QR scan.

---

## 3. Telegram bots (self-hosted HTTPS page — no central redirector)

Telegram `InlineKeyboardButton` URLs only accept `https://` or `tg://` links — custom schemes like `carbonvpn://` are rejected by the Telegram Bot API.

> **Security principle:** Do **not** route user subscription URLs through any third-party redirector. Host a tiny static HTML page on **your own domain** (`https://sub.provider.example/open-carbonvpn.html`) and pass the subscription link in the **URL fragment (`#...`)** so the token is never even written to web server access logs!

Ready-to-deploy single-file template: [`examples/bot-import-page.html`](examples/bot-import-page.html).

### How it works

1. Your Telegram bot builds an inline button pointing to your own static page with the subscription URL in the `#` fragment:
   ```python
   from urllib.parse import urlencode

   sub_url = "https://sub.provider.example/demo-token"
   params = urlencode({"url": sub_url, "name": "Provider VPN"})
   button_url = f"https://sub.provider.example/open-carbonvpn.html#{params}"
   ```
2. When the user clicks the button in Telegram:
   - Your static HTML page reads `window.location.hash` purely in the browser (zero backend needed, token never sent in HTTP logs).
   - It shows the HTTPS origin. **Open in CarbonVPN** invokes `carbonvpn://import?url=...&name=...` only on click.
   - If CarbonVPN is not installed yet, the page offers a direct download link to `https://github.com/MisterAnchous/CarbonVPN/releases/latest` and a **Copy subscription link** button as a fallback.

### Example `InlineKeyboardMarkup` payload (Telegram Bot API)

```json
{
  "inline_keyboard": [
    [
      {
        "text": "Open in CarbonVPN (Windows)",
        "url": "https://sub.provider.example/open-carbonvpn.html#url=https%3A%2F%2Fsub.provider.example%2Fdemo-token&name=Provider%20VPN"
      }
    ],
    [
      {
        "text": "Download CarbonVPN",
        "url": "https://github.com/MisterAnchous/CarbonVPN/releases/latest"
      }
    ]
  ]
}
```

## Check before rollout

Host the template without third-party scripts or analytics. Fragments can still be read by scripts, extensions, chat clients and browser history. Replace the sample host with your own trusted domain. Use a short-lived test subscription and keep credentials out of screenshots.

Ask someone unfamiliar with the panel to start with a clean Windows profile. Check that the download works without a handler, the copy fallback preserves special characters and the button opens the intended provider. Cancel at the source preview and confirm nothing was added. Retry, compare the proposed count with the test account and verify the exit. Record the Windows version, mode and elapsed time from first launch, omitting the link. The automated template test cannot replace this independent check.
