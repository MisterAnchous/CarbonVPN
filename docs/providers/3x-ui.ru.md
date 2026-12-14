<p align="center">
  <a href="3x-ui.md">English</a> &nbsp;·&nbsp; <strong>Русский</strong>
</p>

# Интеграция с 3x-ui

CarbonVPN напрямую импортирует как **Clash-подписку 3x-ui** (`subClashPath` / `subClashURI`), так и стандартную **Base64 URI подписку 3x-ui** (`subPath` / `subURI`) без внешних конвертеров.

## 1. Рекомендуемый вариант: Clash YAML (`subClashPath`)

В **Настройках панели 3x-ui → Подписка (Subscription)**:

1. Включите **Subscription Service** (`subEnable`) и **Clash Subscription** (`subClashEnable`, если присутствует в вашей сборке 3x-ui).
2. Настройте HTTPS с действующим TLS-сертификатом (`subDomain`, `subCertFile`, `subKeyFile`).
3. Задайте путь `subClashPath` (например `/clash/`) или используйте `subClashURI`:
   ```text
   https://sub.provider.example:2096/clash/<subId>
   ```
4. Передавайте эту ссылку в deep-link CarbonVPN:
   ```text
   carbonvpn://import?url=https%3A%2F%2Fsub.provider.example%3A2096%2Fclash%2Fdemo-sub-id&name=My%20VPN
   ```

Синтетический пример Clash YAML: [`examples/3x-ui-clash.yaml`](examples/3x-ui-clash.yaml).

## 2. Стандартный фолбэк: обычная Base64 URI подписка 3x-ui

Если в вашей версии 3x-ui нет отдельного Clash-эндпоинта (используется стандартный `subPath`, например `/sub/<subId>`):
- Отдавайте напрямую `https://sub.provider.example:2096/sub/<subId>`.
- CarbonVPN локально декодирует Base64-список URI (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `wireguard://`) и сохраняет заголовки `Subscription-Userinfo`, `Profile-Title` и `Profile-Update-Interval`.

Синтетический пример Base64 URI: [`examples/uri-base64.txt`](examples/uri-base64.txt).

## 3. Проверка через `curl`

```bash
# Clash YAML эндпоинт
curl -i -A "CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64" \
  "https://sub.provider.example:2096/clash/demo-sub-id"

# Стандартный Base64 URI эндпоинт
curl -i -A "CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64" \
  "https://sub.provider.example:2096/sub/demo-sub-id"
```
