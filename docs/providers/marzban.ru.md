<p align="center">
  <a href="marzban.md">English</a> &nbsp;·&nbsp; <strong>Русский</strong>
</p>

# Интеграция с Marzban

CarbonVPN автоматически получает **Clash Meta (`clash-meta`)** YAML от **Marzban**, а также напрямую поддерживает стандартные Base64 URI подписки Marzban.

## 1. Автоматический выбор формата

Официальный User-Agent CarbonVPN содержит подстроку **`mihomo/1.19.34`**:

```text
CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64
```

Актуальные версии Marzban распознают `mihomo` и сразу отдают `clash-meta` YAML с первого запроса без дополнительных правок.

### Явный формат для старых сборок или кастомного прокси

Если используется старая сборка Marzban или собственный reverse proxy:
- Настройте выдачу `clash-meta` при наличии `CarbonVPN` или `mihomo` в `User-Agent`, **либо**
- Указывайте в deep-link явный суффикс формата:
  ```text
  https://sub.provider.example/sub/<token>/clash-meta
  ```

Синтетический пример Clash Meta YAML: [`examples/marzban-clash-meta.yaml`](examples/marzban-clash-meta.yaml).  
Пример резервного Base64 URI: [`examples/uri-base64.txt`](examples/uri-base64.txt).

## 2. Рекомендуемые заголовки

Marzban из коробки отдаёт `Subscription-Userinfo`, `Profile-Title` и `Profile-Update-Interval`. Дополнительно в шаблоне или reverse proxy можно добавить:

- `Profile-Web-Page-Url: https://portal.provider.example/billing` (кнопка **Продлить** в карточке подписки)
- `Support-Url: https://t.me/provider_support_example` (пункт **Поддержка** в меню карточки)
- `Announce: base64:<utf8-сообщение>` (сворачиваемое уведомление провайдера)

## 3. Проверка через `curl`

```bash
curl -i -A "CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64" \
  "https://sub.provider.example/sub/demo-token"
```

Убедитесь, что ответ начинается с `proxies:` (Clash Meta YAML) или корректного Base64-списка URI, а заголовок `Subscription-Userinfo` присутствует.
