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

## 3. One button in Telegram

Point the [InlineKeyboardButton](https://core.telegram.org/bots/api#inlinekeyboardbutton) at your HTTPS page. The custom scheme lives on the page. A customer without a registered Windows handler can still copy the link.

1. Host the [page](examples/bot-import-page.html) as `open-carbonvpn.html` and [the local QR library](examples/qrcode.js) together in an isolated folder on your HTTPS origin. Serve UTF-8, using `text/javascript` for the library. Avoid analytics, redirects, third-party scripts, caching personal links and automatic file rewriting. Send `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and `Content-Security-Policy: frame-ancestors 'none'`.
2. Only feeds from the same HTTPS origin, including port, work by default. If needed, put the exact feed origin such as `https://sub.provider.example:2096` in the `content` attribute of `<meta name="subscription-origin" content="">`. Omit paths and trailing slashes. Never take this setting from a button parameter.
3. Build the button in the bot’s test menu. This example uses a synthetic address.

```python
from urllib.parse import urlencode

params = urlencode({"url": "https://sub.provider.example/demo-token", "name": "Provider VPN"})
url = "https://sub.provider.example/open-carbonvpn.html#" + params
reply_markup = {"inline_keyboard": [[{"text": "CarbonVPN · Windows", "url": url}]]}
```

4. The fragment after `#` is omitted from the page request. The bot, browser, scripts and extensions may read it. Clearing the address bar does not erase messages, clipboard contents or browser history. The provider receives the actual feed request on import. QR generation runs locally on click. The code hides after one minute or on leaving the page. Keep it private.
5. If the handler does not open, copy the link and paste it into CarbonVPN. If clipboard access is blocked, copy the selected text manually. For a phone, display the QR code and select Camera on the PC. Provide ordinary HTTPS feeds for `happ://crypt*`. Never request secrets in chat or use external converters.

### Before enabling the button

The main download is Windows 10/11 x64 Setup from the [2.2.0 release](https://github.com/MisterAnchous/CarbonVPN/releases/tag/v2.2.0). When adopting another release, verify its origin, update the URL and all three labels and recalculate the inline script digest. Update existing Portable copies in the same distribution mode. If Windows blocks installation, stop, verify the source and consult the administrator. Keep protection enabled. [SmartScreen](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation) can warn even for signed software. Update signatures are separate from Windows publisher signatures.

Use the [pilot checklist and offline worksheet in Russian](pilot.ru.md). The QR generator is [qrcode-generator 2.0.4](https://github.com/kazuhikoarase/qrcode-generator), MIT license included. If the browser rejects a modified QR script, copying still works.
