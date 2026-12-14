<p align="center">
  <a href="telegram-and-web.md">English</a> &nbsp;·&nbsp; <strong>Русский</strong>
</p>

# Telegram-боты, HTML-кнопки и QR-коды

## 1. Формат ссылки (deep-link)

Всегда кодируйте URL подписки (`encodeURIComponent` / `urlencode`) внутри параметра `url`:

```text
carbonvpn://import?url=<URL-encoded-ссылка-подписки>&name=<URL-encoded-название>
```

Синтетический пример:

```text
carbonvpn://import?url=https%3A%2F%2Fsub.provider.example%2Fdemo-token&name=Provider%20VPN
```

- **Официальная иконка:** [`docs/carbonvpn.svg`](../carbonvpn.svg)
- **Ссылка на загрузку:** `https://github.com/MisterAnchous/CarbonVPN/releases/latest`

---

## 2. HTML-кнопка и QR-код в личном кабинете

На вашем сайте (HTTPS) можно дать прямую кнопку `carbonvpn://import?url=...`, а в QR-код зашить эту же ссылку или обычный HTTPS-адрес подписки — пользователь сможет считать её встроенным сканером CarbonVPN (Экран / Буфер / Файл / Камера):

```html
<a href="carbonvpn://import?url=https%3A%2F%2Fsub.provider.example%2Fdemo-token&amp;name=Provider%20VPN">
  Открыть в CarbonVPN
</a>
```

CarbonVPN также принимает `clash://install-config?url=...` и открытые ссылки `happ://add/<url>` при вставке и сканировании QR.

---

## 3. Telegram-боты (своя HTTPS-страница без центрального редиректора)

Кнопки `InlineKeyboardButton` в Telegram Bot API принимают только `https://` и `tg://` — схемы вида `carbonvpn://` Telegram отклоняет.

> **Принцип приватности:** не пропускайте ссылки подписок пользователей через чужие редиректоры. Разместите простую статическую HTML-страницу на **собственном домене** (`https://sub.provider.example/open-carbonvpn.html`) и передавайте ссылку подписки в **якоре (`#...`)** — браузер не отправляет фрагмент после `#` на сервер, поэтому токен не попадёт даже в access-логи веб-сервера.

Готовый самодостаточный шаблон: [`examples/bot-import-page.html`](examples/bot-import-page.html).

### Как это работает

1. Ваш Telegram-бот формирует кнопку на вашу статическую страницу, помещая подписку в `#`-фрагмент:
   ```python
   from urllib.parse import urlencode

   sub_url = "https://sub.provider.example/demo-token"
   params = urlencode({"url": sub_url, "name": "Provider VPN"})
   button_url = f"https://sub.provider.example/open-carbonvpn.html#{params}"
   ```
2. Пользователь нажимает кнопку в Telegram:
   - Страница на вашем домене читает `window.location.hash` локально в браузере (бэкенд не нужен).
   - Показывает адрес HTTPS. Только нажатие **Open in CarbonVPN** открывает `carbonvpn://import?url=...&name=...`.
   - Если CarbonVPN ещё не установлен, на странице сразу доступны кнопка скачивания с `https://github.com/MisterAnchous/CarbonVPN/releases/latest` и кнопка **Скопировать ссылку подписки**.

### Пример `InlineKeyboardMarkup` (Telegram Bot API)

```json
{
  "inline_keyboard": [
    [
      {
        "text": "Открыть в CarbonVPN (Windows)",
        "url": "https://sub.provider.example/open-carbonvpn.html#url=https%3A%2F%2Fsub.provider.example%2Fdemo-token&name=Provider%20VPN"
      }
    ],
    [
      {
        "text": "Скачать CarbonVPN",
        "url": "https://github.com/MisterAnchous/CarbonVPN/releases/latest"
      }
    ]
  ]
}
```

## Проверка перед запуском

Разместите шаблон на своём домене без сторонних скриптов и аналитики. Фрагмент ссылки может остаться в истории браузера и доступен скриптам, расширениям и мессенджеру. Замените пример своим доменом. Для проверки используйте краткосрочную тестовую подписку. Не делайте снимки с данными доступа.

Попросите человека, незнакомого с панелью, пройти сценарий на чистой Windows. Проверьте скачивание без обработчика ссылок, сохранность спецсимволов при копировании и адрес провайдера при открытии приложения. Отмените импорт на экране источника и убедитесь, что профиль не добавлен. Повторите импорт, сверьте число серверов и проверьте подключение. Запишите версию Windows, режим и время от первого запуска без ссылки подписки. Для независимой приёмки нужен отдельный участник.
