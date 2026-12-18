# Форк mihomo, матрица возможностей и диагностика совместимости (Этап 14)

Документ фиксирует архитектуру управляемого форка ядра `mihomo`, доработки сетевой надёжности Go-оверлея (`v1.19.34-carbon.8`), единую матрицу возможностей протоколов `ProtocolCapabilities`, диагностику совместимости с безопасным подбором режима и сравнительную матрицу с v2rayN.

---

## 1. Управляемый процесс проверки и обновления форка (14.1)

Форк строится на минимальном наборе расхождений с upstream: закреплённый манифест [`core/upstream.json`](../core/upstream.json), минимальный патч [`core/hooks.patch`](../core/hooks.patch) и изолированный Go-оверлей [`core/overlay/`](../core/overlay/).

- **Единый источник версии:** `core/upstream.json` хранит `upstreamRepo`, `upstreamTag`, `upstreamCommit`, `carbonRevision`, `version` (`v1.19.34-carbon.8`), `goVersion` (`1.26.11`), `minClientVersion` (`2.0.0`) и список обязательных хуков `requiredHooks`.
- **Проверка нового upstream без пересборки:**
  ```powershell
  .\scripts\Build-CarbonCore.ps1 -CheckPatchOnly -Upstream <path-to-candidate> -AllowCandidateUpstream
  ```
  Скрипт проверяет чистоту применения `git apply --check --no-index core/hooks.patch` и наличие всех 7 обязательных хуков (TLS-фрагментация, `/carbon/*`, `carbonControllerGuard`, `isSameConfigPath`, `defer trace.End`, счётчики трафика).
- **Воспроизводимая сборка и архив исходников:** `.\scripts\Build-CarbonCore.ps1 -SourcePackage` собирает `artifacts/core/mihomo.exe`, `artifacts/core/mihomo-LICENSE.txt`, `artifacts/core/mihomo-carbon-source.zip` (с `vendored` зависимостями, `CARBONVPN.md` и `CARBONVPN-UPSTREAM.json`) и `artifacts/core/core-manifest.json`.
- **Автоматический gate при каждом обновлении (подключён в `.github/workflows/ci.yml`):** `.\scripts\Test-CarbonForkUpdate.ps1` проверяет согласованность версий клиента/ядра/CI/`BUILD.md`, чистоту патча, Go unit-тесты (`./component/carbon` и `./hub/route`), `mihomo.exe -v` и чёрноящичный loopback-прогон [`scripts/Test-CarbonCore.py`](../scripts/Test-CarbonCore.py) (REST hardening, `/carbon/traffic`, `/carbon/dns`, определение цепочек `/carbon/main` `id` vs `firstHop`, реальная TLS ClientHello фрагментация).

---

Лимиты скорости в `carbon.7` применяются через авторизованный `PUT /carbon/limits` без перезагрузки конфигурации. Единица скорости — Мбит/с, ноль отключает ограничение направления. Замеры ниже относятся к предыдущей версии.

В `carbon.8` клиент получает через `GET /carbon/health` только имена групп с признаками отказа. Решение о замене принимает клиент после контрольного запроса. Для сравнения игровых маршрутов `POST /carbon/game` проверяет до четырёх разрешённых серверов через один региональный адрес STUN. Оба запроса требуют авторизации. Ядро разделяет назначения UDP на одном сокете TUN и SOCKS и блокирует неподдерживаемый UDP для управляемого маршрута. [Сценарии и границы проверки](roadmap-214.md).

Если для запроса задержки указан ожидаемый код HTTP, другой код считается отказом. В частности, страница входа с ответом 200 не подтверждает выход с ожидаемым 204. При запуске клиент сверяет версию локального и управляемого службой ядра со встроенным `core/upstream.json`. Клиент и служба обмениваются сообщениями версии 2. Смешанный комплект со службой версии 1 отклоняется до принятия сеанса. Версия формата локальных подписок не меняется.

## 2. Надёжность Go-оверлея `v1.19.34-carbon.6` (14.2)

Все замечания аудита к Go-оверлею закрыты с полным сохранением zero-copy пути и всех эндпоинтов Carbon API (`/carbon/main`, `/carbon/traffic`, `/carbon/dns`):

| Область | Что исправлено в `carbon.6` | Проверка |
|---|---|---|
| Конкурентные deadline | Добавлен `deadlineMu` в `tlsFragmentConn` (строгий порядок блокировок `deadlineMu -> stateMu`), сериализующий `SetDeadline`/`SetWriteDeadline` на сокете и внутреннем `writeDeadline` без инверсии порядка. | `TestTLSFragmentConn_ConcurrentDeadlineUpdatesPreserveOrder` (16 воркеров × 150 итераций) |
| Частичная запись TLS ClientHello | `writeFull` и `writeFragmentedClientHello` возвращают точное число логических байт; при ошибке после частичной отправки соединение переходит в `failed` (`WriterReplaceable() == false`, `WriterPossiblyReplaceable() == false`), предотвращая zero-copy splice повреждённого потока. При 0-байтовой ошибке по deadline до начала отправки буфер заголовка сохраняется для чистого повтора. | `TestTLSFragmentConn_PartialWriteReturnsAccurateCountAndDisablesZeroCopy`, `TestTLSFragmentConn_ZeroByteDeadlineErrorAllowsCleanRetry` |
| TCP Fast Open (`tfo: true`) | `enableTCPNoDelay` возвращает `bool` и повторно вызывается сразу после первого успешного фрагмента, когда ленивый `tfoConn` уже установил TCP-сокет и раскрывает `*net.TCPConn` через `Upstream()`. | `TestTLSFragmentConn_LazyTFODialerEnablesTCPNoDelayAfterFirstFragment` |
| Завершение DNS-трассировок | В `dns/service.go` вызов `trace.End(r, err, dnsContext.Type())` переведён в `defer` (при `trace != nil`), гарантируя закрытие трассировки при панике, отмене и раннем выходе. | `TestWatchDeferredTraceCompletesOnPanicAndCancellation` |
| Отмена, смена сети, простой, zero-copy | Проверены немедленная отмена задержки по `Close()` / `SetWriteDeadline()`, корректное закрытие при сбросе пира после простоя и сохранение `Upstream` / `ReaderReplaceable` / `WriterReplaceable` после успешной фрагментации. | `TestTLSFragmentConn_SupportsZeroCopySpliceUnwrap`, `TestTLSFragmentConn_LongIdleAndPeerResetShutdown` |
| Защита контроллера | `isAllowedLoopbackHost` отклоняет `Host` без порта (`127.0.0.1`, `localhost`, `[::1]`) при прослушивании не-80 порта. | `TestCarbonHardenedRouter_*`, `Test-CarbonCore.py` |

---

## 3. Единая матрица возможностей `ProtocolCapabilities` (14.3)

Класс [`ProtocolCapabilities`](../src/CarbonVPN.Core/Services/ProtocolCapabilities.cs) служит единственным источником истины для валидации импорта JSON, проекции Anti-DPI и per-node override (`AntiDpiSettings`), метаданных UI (`ServerNodeDto`) и диагностики совместимости (`NodeCompatibilityService`).

| Протокол / транспорт | TLS-Frag | ECH | smux | Vision | REALITY | XHTTP | HTTP/3 | UDP | Цепочки |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **VLESS** TCP + REALITY + Vision | Да | Нет | Нет | Да | Да | Да | Нет | Да | Да |
| **VLESS** TCP / WS / HTTPUpgrade / H2 + TLS | Да | Да | Да | TCP | Да | Да | Нет | Да | Да |
| **VLESS** XHTTP / gRPC + TLS | Да | Да | Нет | Нет | Да | Да | Нет | Да | Да |
| **VMess** TCP / WS / HTTPUpgrade / H2 + TLS | Да | Да | Да | Нет | Да | Нет | Нет | Да | Да |
| **VMess** gRPC + TLS | Да | Да | Нет | Нет | Да | Нет | Нет | Да | Да |
| **VMess** mKCP | Нет | Нет | Нет | Нет | Нет | Нет | Нет | Да | Да |
| **Trojan** TCP / WS / HTTPUpgrade + TLS | Да | Да | Да | Нет | Да | Нет | Нет | Да | Да |
| **Trojan** gRPC + TLS | Да | Да | Нет | Нет | Да | Нет | Нет | Да | Да |
| **Shadowsocks** (без TLS-плагина) | Нет | Нет | Да | Нет | Нет | Нет | Нет | Да | Да |
| **Shadowsocks** + `v2ray-plugin` / `gost-plugin` (TLS) | Да | Да *(plugin)* | Да | Нет | Нет | Нет | Нет | Да | Да |
| **Shadowsocks** + `shadow-tls` / `restls` / `jls` | Да | Нет | Да | Нет | Нет | Нет | Нет | Да | Да |
| **Hysteria / Hysteria2 / TUIC** (QUIC) | Нет | Да | Нет | Нет | Нет | Нет | Да | Да | Да |
| **AnyTLS** (TCP + TLS) | Да | Да | Нет | Нет | Нет | Нет | Нет | Да | Да |
| **TrustTunnel** H2 / QUIC | H2: Да / QUIC: Нет | Да | Нет | Нет | Нет | Нет | QUIC | Да | Да |
| **Gost-Relay** TLS / Plain | TLS: Да / Plain: Нет | Нет | Нет | Нет | Нет | Нет | Нет | Да | Да |
| **WireGuard / AmneziaWG** | Нет | Нет | Нет | Нет | Нет | Нет | Нет | Да | Да |
| **MASQUE** QUIC / H2 | H2: Да / QUIC: Нет | Нет | Нет | Нет | Нет | Нет | QUIC | Да | Да |
| **HTTP / SOCKS5** (с TLS / без TLS) | TLS: Да | Нет | Нет | Нет | Нет | Нет | Нет | SOCKS5 | Да |
| **SSH / Mieru / Snell / ShadowQUIC / Sudoku / OpenVPN** | По TLS-флагу | Нет | Нет | Нет | Нет | Нет | ShadowQUIC | Кроме SSH | Да |

Все 23 представительные комбинации из матрицы автоматически проверяются тестами `CoreAndCapabilitiesTests` на реальном `mihomo.exe -t`.

---

## 4. Диагностика совместимости и безопасный подбор режима (14.4)

Команда **«Проверить совместимость»** в строке сервера запускает изолированную проверку без TUN (`NodeCompatibilityService`), не вмешиваясь в действующее подключение, Guard и подписку.

- **Распознаваемые причины отказа (7 классов):**
  1. `dns_error` — ошибка разрешения DNS (с автоматической защитой от ложноположительного Fake-IP `198.18.0.0/15` через изолированный `redir-host` запрос `/dns/query`).
  2. `unreachable` — недоступность адреса или порта (TCP refusal / timeout / отсутствие ответа UDP/QUIC).
  3. `tls_error` — ошибка TLS/REALITY-рукопожатия, несовпадение/недоверие сертификата или сброс DPI на ClientHello.
  4. `server_mismatch` — отказ авторизации, пароля, UUID, шифра или версии протокола после установки транспорта/TLS.
  5. `transport_incompatible` — несовместимость транспорта (WS/HTTPUpgrade/gRPC/H2/XHTTP) или `smux` с сервером/ядром.
  6. `intermediate_hop_failed` — недоступность или сбой промежуточного узла цепочки `dialer-proxy`.
  7. `no_confirmed_exit` — туннель к узлу установлен, но контрольный выход HTTP 204 не подтверждён.
- **Безопасный подбор режима (только по явному запросу «Подобрать рабочий режим»):**
  - Строит кандидатов строго из `ProtocolCapabilities` узла (`disable_smux`, `tls_fragment_balanced`, `tls_fragment_aggressive`, `disable_tls_fragment`, `tls_fragment_balanced_no_smux`, `ech_auto`, `disable_ech`).
  - **Структурно не может** включить `skip-cert-verify` или изменить ключи/UUID/REALITY/SNI.
  - Сохраняет рабочий вариант локально в `AppConfig.NodeCompatibilityOverrides` по стабильному ID узла — исходная подписка остаётся неизменной, режим можно сбросить одной кнопкой.

---

## 5. Замеры изолированного стенда и сравнительная матрица с v2rayN

### 5.1. Замеры CarbonVPN Core (`v1.19.34-carbon.6`, Windows x64, loopback)

Получены воспроизводимым скриптом [`scripts/Measure-CoreCompatibility.py`](../scripts/Measure-CoreCompatibility.py) (изолированный loopback без TUN и без внешнего интернета):

| Сценарий | Успешность | Время установления (p50 / p95) | Скорость (bulk) | Примечание |
|---|---:|---:|---:|---|
| Прямой TCP-прокси (30 подключений + 32 МиБ) | **100,0%** (30/30) | **1,33 мс** / 30,55 мс | **645,3 МиБ/с** | Zero-copy splice активен |
| Цепочка `dialer-proxy` (20 подключений + 16 МиБ) | **100,0%** (20/20) | **15,25 мс** / 30,95 мс | **610,3 МиБ/с** | `/carbon/main` различает `id` и `firstHop` |
| UDP-релей (25 датаграмм) | **100,0%** (25/25) | **0,19 мс** / 0,25 мс (RTT) | — | Полный UDP echo без потерь |
| Стабильность серии (50 последовательных подключений) | **100,0%** (50/50) | **1,29 мс** / 28,55 мс | — | 0 обрывов и утечек |
| DPI SNI-фильтр + строгий cert pin (Trojan+TLS) | **100,0%** после автоподбора | — | — | Базовый режим: `tls_error`; автоподбор включает `tls_fragment_balanced` и подтверждает HTTP 204 |

### 5.2. Сравнительная матрица: CarbonVPN (`mihomo v1.19.34-carbon.6`) vs v2rayN (`Xray-core` / `sing-box`)

| Критерий | CarbonVPN (`mihomo carbon.6` + конвертеры) | v2rayN (`Xray-core` + `sing-box`) |
|---|---|---|
| Основные протоколы (VLESS REALITY/Vision/XHTTP, VMess, Trojan, SS/2022, Hysteria2, TUIC, AnyTLS, WireGuard/AWG, MASQUE) | Поддерживаются штатно в едином ядре | Поддерживаются (часть через Xray, часть через sing-box) |
| Локальный импорт Xray JSON / sing-box JSON | 98,11% на репрезентативном корпусе (100 примеров), честная 3-уровневая классификация | Нативный Xray JSON / sing-box JSON без конвертации |
| Специфичные транспорты Xray (`quic`, `domainsocket`, `meek`, `finalmask`, `mldsa65Verify`, Xray Mux.Cool) | Не поддерживаются или переводятся в частичную совместимость (явно сообщается пользователю) | Нативная поддержка в Xray-core |
| TLS ClientHello фрагментация | Встроенная `tls-fragment` (zero-copy после ClientHello, TFO-безопасная) + автоподбор по узлу | Через Xray `freedom` `fragment` / sing-box `tls_fragment` (ручная настройка) |
| Защита от утечек и привилегии | Служба `CarbonVPNGuard` (WFP, LocalSystem, валидация AST, ограниченный REST контроллер), UI без UAC | Требует прав администратора для TUN; нет встроенного WFP-Guard уровня службы |
| Диагностика совместимости и безопасный подбор режима | Команда «Проверить совместимость» (7 причин отказа, защита от Fake-IP, автоподбор без ослабления TLS) | Базовый `Real delay` / лог ядра без классификации причин и автоподбора |
| Визуальный Split-Tunneling и Диспетчер | Единый `RoutePlan`, предпросмотр конфликтов, отмена, статистика по приложениям | Ручные наборы правил маршрутизации |

### Ограничения методики

- На текущей сборочной машине **v2rayN и Xray-core не установлены** (`v2raynInstalledOnHost: false`), а активный VPN/TUN владельца не должен прерываться. Поэтому инструментальные метрики (успешность, p50/p95 установления, пропускная способность, стабильность 50 циклов) измерены изолированно на CarbonVPN `v1.19.34-carbon.6`, а сравнение с v2rayN в части протоколов и архитектуры опирается на спецификации и корпус Этапа 13 (`docs/json-import-compatibility.md`).
- Прямой парный прогон CarbonVPN vs v2rayN на одних и тех же внешних реальных серверах (с внешним DPI и интернет-каналом) требует отдельного стенда с установленным v2rayN и выполняется в рамках итогового независимого аудита (Этап 17).
