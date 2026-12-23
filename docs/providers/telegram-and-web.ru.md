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

## 3. Одна кнопка в Telegram

Для [InlineKeyboardButton](https://core.telegram.org/bots/api#inlinekeyboardbutton) используйте HTTPS-страницу провайдера. Схема CarbonVPN находится на этой странице. Кнопка бота ведёт только на ваш домен. Так посетитель сможет скопировать ссылку, даже если Windows ещё не знает, как открыть приложение.

1. Поместите [страницу](examples/bot-import-page.html) под именем `open-carbonvpn.html` и [локальный генератор QR](examples/qrcode.js) **рядом** в отдельную папку на своём HTTPS-домене. Отдавайте файлы как UTF-8, второй с типом `text/javascript`. Не добавляйте аналитику, скрипты, перенаправления, кэширование персональных ссылок и автооптимизацию файлов. Рекомендуются заголовки `Cache-Control: no-store`, `Referrer-Policy: no-referrer` и `Content-Security-Policy: frame-ancestors 'none'`.
2. По умолчанию принимаются только ссылки подписки с того же HTTPS-адреса, включая порт. Если он другой, заполните `content` у `<meta name="subscription-origin" content="">` значением вида `https://sub.provider.example:2096` без пути и завершающего слеша. Не берите этот адрес из параметров кнопки. Имя подписки необязательно.
3. В тестовой ветке бота сформируйте кнопку на сервере. Пример использует вымышленную ссылку.

```python
from urllib.parse import urlencode

params = urlencode({"url": "https://sub.provider.example/demo-token", "name": "Provider VPN"})
url = "https://sub.provider.example/open-carbonvpn.html#" + params
reply_markup = {"inline_keyboard": [[{"text": "CarbonVPN · Windows", "url": url}]]}
```

4. Ссылка после `#` не входит в HTTP-запрос загрузки страницы. Бот, браузер, расширения и скрипты могут прочесть её. Очистка адресной строки не стирает историю, сообщения и буфер обмена. При импорте сам провайдер получит запрос подписки. Код строится только по нажатию и скрывается при сворачивании или через минуту. Его нельзя пересылать.
5. Если приложение не открылось, выберите «Скопировать ссылку» и вставьте её в CarbonVPN. При запрете браузера выделенную ссылку можно скопировать вручную. Для передачи с телефона откройте QR и выберите в клиенте камеру. Для `happ://crypt*` выдайте отдельную обычную HTTPS-ссылку. Не используйте конвертеры и не запрашивайте ссылку в переписке.

### Перед включением

На странице одна основная загрузка — Setup для Windows 10 и 11 x64 из [выпуска 2.2.1](https://github.com/MisterAnchous/CarbonVPN/releases/tag/v2.2.1). При смене выпуска проверьте происхождение пакета, обновите ссылку и три подписи кнопки, затем пересчитайте контрольную сумму встроенного скрипта. Не меняйте Portable на Setup в ходе обновления. При предупреждении Windows остановитесь, сверьте источник и обратитесь к администратору. Не отключайте защиту. [SmartScreen](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation) может показать предупреждение даже для подписанного файла. Подпись пакета обновления и подпись издателя Windows проверяются отдельно.

Используйте [чек-лист проверки и форму пилота](pilot.ru.md). Встроенный генератор — [qrcode-generator 2.0.4](https://github.com/kazuhikoarase/qrcode-generator), лицензия MIT внутри файла. Браузер сверяет целостность JavaScript. При изменении файла QR не откроется, копирование останется доступно.
