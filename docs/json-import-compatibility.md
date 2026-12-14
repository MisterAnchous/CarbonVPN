# Локальный импорт Xray JSON и sing-box JSON (Этап 13)

CarbonVPN локально конвертирует распространённые клиентские конфигурации **Xray JSON** и **sing-box JSON** без сторонних онлайн-конвертеров и без запуска второго сетевого ядра.

## Каналы импорта

1. **HTTPS/HTTP-ссылка подписки** — поддерживает повторное чтение из зашифрованного кэша Windows DPAPI и штатное автообновление.
2. **Локальный файл** (`.json`, `.yaml`, `.yml`, `.txt`, `.conf`) — кнопка **«Из файла»** в диалоге добавления источника (ограничение размера 8 МиБ, предпросмотр без утечки секретов).
3. **Вставка текста** — кнопка **«Вставить текст»** либо автоматическое переключение при вставке многострочного JSON/YAML в поле ссылки.

Поддерживаются как открытый JSON (включая JSONC-комментарии и завершающие запятые), так и Base64-обёрнутый JSON, одиночные `outbound`, объекты с `outbounds` / `endpoints` и массивы конфигураций (Remnawave, Marzban, 3x-ui `subJsonPath`).

## Политика совместимости (3 уровня)

Каждый узел получает один из трёх статусов в секретобезопасном отчёте:

| Статус | Поведение |
|---|---|
| **Совместим** | Импортируется автоматически. Все параметры аутентификации, TLS, REALITY, транспорта и цепочек переданы с сохранением семантики. |
| **Частично совместим** | Показывается сводка и список конкретных отличий (например, отключение несовместимого Xray Mux.Cool, игнорирование клиентских опций `sockopt`/`dialer`/`system_interface`). Пользователь явно выбирает: импортировать с отличиями или взять только полностью совместимые узлы. |
| **Несовместим** | Пропускается с объяснением причины. Критические параметры безопасности, аутентификации, TLS/REALITY, обязательных транспортов и неполных цепочек никогда не отбрасываются молча. |

## Границы безопасности

- Клиентские секции `inbounds`, `routing`/`route`, `dns`, `log`, `api`, `stats`, `policy`, `experimental`, `ntp`, `services`, `fakedns` **никогда не исполняются** и не попадают в конфигурацию `mihomo` (их число отображается в отчёте).
- Встроенные служебные выходы (`freedom`, `blackhole`, `dns`, `direct`, `block`) не добавляются как серверы VPN. Исключение — Xray `freedom` с `settings.fragment` (`packets: "tlshello"`), который безопасно переносится в собственный `tls-fragment` ядра CarbonVPN.
- Все ссылки на локальные файлы ключей и сертификатов (`certificateFile`, `certificate_path`, `private_key_path`, `ech.config_path`), mTLS и ограничения версий/шифров TLS (`min_version`, `cipher_suites`, `disableSystemRoot`, `mldsa65Verify`) **отклоняются как несовместимые**, чтобы не ослаблять проверку и не открывать доступ к файловой системе.
- Неполные, неоднозначные (повторяющийся `tag`) или циклические цепочки (`dialerProxy` / `detour`) и неполные статические группы (`selector` / `urltest`) отклоняются без подстановки `DIRECT`.
- Если совместимый узел зависит по цепочке от частично совместимого промежуточного узла, зависимость автоматически наследует статус **«Частично совместим»** (`depends_on_partial_hop`), исключая «висящие» цепочки в режиме «Только совместимые».
- Все итоговые узлы проходят строгую схему `CoreConfigSchema.TrySanitizeProxyObject` и проверку `mihomo -t`.

## Методика и результаты проверки корпуса

Автоматизированный корпус в [`tests/CarbonVPN.Tests/Stage13JsonImportTests.cs`](../tests/CarbonVPN.Tests/Stage13JsonImportTests.cs) включает **130+ синтетических и обезличенных примеров**:

- **Репрезентативная выборка из 100 примеров** (50 Xray JSON + 50 sing-box JSON):
  - Xray JSON: VLESS (REALITY + Vision / `xtls-rprx-vision-udp443`, XHTTP / SplitHTTP `auto`/`packet-up`/`stream-up`/`stream-one` + `xmux` + `downloadSettings`, WS + `?ed=`, HTTPUpgrade, gRPC, H2, TCP HTTP-header, ECH, VLESS post-quantum `mlkem768x25519plus`, `freedom` TLS-fragment), VMess (TCP, WS, gRPC, HTTPUpgrade, H2, mKCP), Trojan (TCP/WS/gRPC/HTTPUpgrade + TLS/REALITY), Shadowsocks (AEAD, 2022-blake3, UoT), WireGuard, SOCKS5, HTTP, цепочки `dialerProxy` / `proxySettings`, массивы Remnawave/3x-ui, Base64 JSON и JSONC.
  - sing-box JSON: VLESS, VMess (`global_padding`, `authenticated_length`), Trojan, Shadowsocks (AEAD, 2022, UoT, `obfs-local`, `v2ray-plugin`), Hysteria2 (Salamander, bandwidth, `server_ports`, `hop_interval`, ECH), Hysteria v1, TUIC v5, AnyTLS, WireGuard (`outbounds` и `endpoints` 1.11+, multi-peer, IPv4/IPv6, `reserved`), SOCKS5, HTTP, `multiplex` (`smux`/`yamux`/`h2mux` + brutal), TLS fragment, `detour`-цепочки и статические группы `selector`/`urltest`.
  - **Фактический процент совместимости на репрезентативном корпусе:** **98,11%** (`104 / 106` узлов; `100` полностью совместимых, `4` частично совместимых с подтверждением, `2` несовместимых — legacy QUIC и Tor).
  - **100%** всех совместимых и подтверждённых частично совместимых узлов проходят реальную проверку **`mihomo.exe -t`** без ошибок.
- **30+ негативных и security-сценариев**: проверка fail-closed отказа на критических параметрах TLS/REALITY/Vision/cipher/transport, циклических и неоднозначных цепочках, транзитивных зависимостях, враждебных `inbounds`/`route`/`experimental`, глубоко вложенных JSON-бомбах (глубина > 64), DPAPI-кэше и HTTP-автообновлении.

## Явные ограничения

- **Xray Mux.Cool** несовместим по проводу с sing-mux (`smux`), поэтому узлы с `mux.enabled: true` переводятся в статус «Частично совместим» с отключением Mux.
- **Транспорты, отсутствующие в mihomo** (`quic`, `domainsocket`, `meek`, `finalmask`, XHTTP для VMess/Trojan, mKCP для VLESS/Trojan) помечаются как **«Несовместим»**.
- **Специфичные протоколы** (`mtproto`, `dokodemo-door`, `loopback`, `tor`, `naive`, `tailscale`, отдельный outbound `shadowtls`) помечаются как **«Несовместим»**.
- **REALITY `mldsa65Verify`**, пользовательские CA/mTLS-сертификаты (`certificates`, `certificate_path`) и жёсткие политики версий/шифров TLS (`minVersion`, `cipherSuites`) отклоняются как несовместимые.
- Пользовательские правила маршрутизации `routing`/`route` внутри JSON не конвертируются автоматически; маршрутизацией управляют туннели и Smart Rules CarbonVPN.
