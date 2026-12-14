<p align="center">
  <a href="remnawave.md">English</a> &nbsp;·&nbsp; <strong>Русский</strong>
</p>

# Интеграция с Remnawave

CarbonVPN работает с **Remnawave** (`remnawave/subscription-page`) напрямую через Response Rules, понимает сигналы лимита устройств HWID и поддерживает безопасный опциональный импорт заголовка `routing`.

## 1. Настройка Response Rule в Remnawave

В настройках страницы подписок Remnawave (`responseRules`) добавьте правило для `CarbonVPN` выше общих правил и укажите `responseType: "MIHOMO"`:

```json
{
  "name": "CarbonVPN Mihomo",
  "description": "Выдача нативного Mihomo YAML для CarbonVPN Windows",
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

Готовый синтетический файл правила: [`examples/remnawave-response-rule.json`](examples/remnawave-response-rule.json).  
Пример ожидаемого Mihomo YAML: [`examples/remnawave-mihomo.yaml`](examples/remnawave-mihomo.yaml).

### Поведение без отдельного правила

- Если панель по умолчанию отдаёт `XRAY_BASE64` (список URI в Base64), CarbonVPN разберёт его напрямую с первого запроса.
- Если панель отдаёт HTML-страницу для незнакомых клиентов, CarbonVPN автоматически переключится на резервный User-Agent (`clash-verge` / `FlClashX` / `v2rayN`) и зафиксирует это в отчёте импорта.

## 2. Лимит устройств HWID в Remnawave

При первом запросе новой подписки CarbonVPN **не отправляет** заголовки HWID.

Если на панели Remnawave включён контроль устройств:
1. Remnawave возвращает `x-hwid-not-supported: true` (HTTP `403` или пустой `200`).
2. CarbonVPN **один раз** спрашивает у пользователя разрешение отправить раздельный локальный псевдоним для этого источника.
3. После согласия клиент повторяет запрос с заголовками:
   - `x-hwid`: 32 строчных hex-символа (уникальный для каждого источника, постоянный для данного профиля Windows, соответствует формату Remnawave 10–64 ASCII)
   - `x-device-os: Windows`
   - `x-ver-os: x64`
   - `x-device-model: CarbonVPN Desktop`
4. Обработка заголовков Remnawave:
   - `x-hwid-active: true`
   - `x-hwid-not-supported: true` → разовый запрос согласия при ручном добавлении/обновлении (в фоновом автообновлении диалог не открывается)
   - `x-hwid-max-devices-reached: true` → понятное уведомление о превышении лимита устройств (отличается от отсутствия HWID)
   - `x-hwid-limit: <N>` → отображение числового лимита тарифа (не путается с ошибкой лимита на прочих ответах `403`/`404`)

## 3. Необязательный заголовок `routing` (профиль маршрутизации Happ)

Если ответ Remnawave содержит заголовок `routing` (например, `routing: happ://routing/add/<base64-json>`):
- CarbonVPN извлекает только безопасное подмножество правил доменов и IP (`DirectSites`, `DirectIp`, `ProxySites`, `ProxyIp`, `BlockSites`, `BlockIp`).
- Переопределение DNS, FakeDNS, `Geoipurl`/`Geositeurl`, `UseChunkFiles`, `geosite:`, `geoip:`, `regexp:` и управляющие команды `happ://routing/off` **полностью игнорируются**.
- Правила **никогда не включаются сами** — в карточке подписки появляется кнопка **Проверить**, где пользователь видит статистику, примеры правил и сам решает применить или отключить их.
- Туннели пользователя, Умные правила и Guard (блокирующий `DIRECT`) всегда имеют более высокий приоритет.

Синтетический пример JSON: [`examples/happ-routing-profile.json`](examples/happ-routing-profile.json).

## 4. Быстрая проверка через `curl`

```bash
# 1. Проверка выдачи Mihomo YAML без HWID
curl -i -A "CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64" \
  "https://sub.provider.example/token-demo"

# 2. Проверка с 32-символьным псевдонимом HWID
curl -i -A "CarbonVPN/2.0.0 mihomo/1.19.34 Windows/x64" \
  -H "x-hwid: 0123456789abcdef0123456789abcdef" \
  -H "x-device-os: Windows" \
  -H "x-ver-os: x64" \
  -H "x-device-model: CarbonVPN Desktop" \
  "https://sub.provider.example/token-demo"
```
