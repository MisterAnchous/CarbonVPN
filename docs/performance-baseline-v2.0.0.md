# Первичный отчёт производительности CarbonVPN v2.0.0 (Этап 01)

> **Версия клиента:** `CarbonVPN 2.0.0+cd62ef3d97f4b3a7b15b55204ae928c232d35ed9` (ядро `mihomo v1.19.34-carbon.5`)  
> **Дата снятия среза (UTC):** `2026-12-14T10:11:13Z`  
> **Методика и команды воспроизведения:** [performance-benchmark.md](performance-benchmark.md)  
> **Ограничение безопасности:** рабочий VPN, адаптер `CarbonVPN-TUN`, служба `CarbonVPNGuard` и установленная копия в `C:\Program Files\CarbonVPN` не останавливались и не перезапускались; сторонние клиенты на живую систему не устанавливались.

## 1. Окружение стенда

| Параметр | Значение |
| --- | --- |
| ОС | Windows 11 Pro · `10.0.26300 (Build 26300)` x64 |
| CPU / RAM | AMD Ryzen 7 7700 8-Core Processor (16 логич. ядер) · `31.1 GiB` |
| WebView2 Runtime | `158.0.4370.61` |
| PowerShell | `7.6.11` (проверена совместимость также с Windows PowerShell `5.1`) |
| Источник счётчиков | `System.Diagnostics.PerformanceCounterCategory` (`Process` + `Thread`, read-only без повышения прав) |
| Живой режим при срезе | `tun` (`CarbonVPN-TUN Up`, служба `CarbonVPNGuard Running`, `WfpGuardEnabled = 0`) |
| Каталог при живом срезе | Действующий локальный профиль (данные профиля не читались и не экспортировались) |

## 2. Безопасный read-only срез CarbonVPN v2.0.0 (`live-readonly`, режим `tun`)

Параметры прогона: прогрев `5 с`, `3` последовательных прогона по `20 с` с шагом `2.0 с` (`30` выборок, переключения контекста на границах каждого прогона). Сырые файлы экспорта (`samples.csv`, `summary.csv`, `summary.json`, `report.md`) формируются в `artifacts/perf/v2.0.0-live-readonly/`.

| Компонент | Proc (p50/max) | Private WS p50 (MiB) | Private WS p95 (MiB) | Private Bytes p50 (MiB) | CPU mean (ms/s) | CPU p50 (ms/s) | CPU p95 (ms/s) | Threads (p50) | Handles (p50) | Wakeups/s (p50) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Client** (`CarbonVPN.exe`) | 1/1 | 57.99 | 60.87 | 123.81 | 1.824 | 0.000 | 12.103 | 21 | 853 | 125.3 |
| **WebView2** (6 собственных процессов) | 6/6 | 5.39 | 5.41 | 393.06 | 0.520 | 0.000 | 4.288 | 160 | 3079 | 20.6 |
| **Guard** (`CarbonVPN.Guard.exe`) | 1/1 | 20.10 | 20.87 | 30.57 | 2.866 | 0.000 | 15.646 | 16 | 358 | 82.4 |
| **Core** (`mihomo.exe`) | 1/1 | 168.27 | 168.27 | 260.66 | 4.689 | 0.000 | 15.682 | 84 | 1103 | 223.1 |
| **Probe** (временные проверки серверов) | 0/0 | 0.00 | 0.00 | 0.00 | 0.000 | 0.000 | 0.000 | 0 | 0 | 0.0 |
| **TotalControlPlane** (`Client + WebView2 + Guard`) | 8/8 | **83.48** | **87.16** | **547.42** | **5.211** | 0.000 | 27.689 | 197 | 4290 | 228.1 |
| **TotalAll** (полное дерево) | 9/9 | **251.74** | **255.43** | **808.09** | **9.900** | 7.782 | 27.689 | 280 | 5392 | 451.1 |

> **Примечание о `CPU p50 = 0.000` при `CPU mean = 1.8–4.7 ms/s`:** планировщик Windows квантует процессорное время тиками по `15.625 ms`. При шаге выборки `2 с` и средней нагрузке ~`2–3 ms/s` большинство коротких интервалов содержат `0` тиков, а часть — `1` тик (`~7.8 ms/s`). Поэтому для фоновых режимов ориентироваться нужно на **`CPU mean (ms/s)`** и **`CPU p95 (ms/s)`** вместе с **`Wakeups/s`**.

### Сопоставление с бюджетами ROADMAP (глубокий трей)

| Компонент | Оценка аудита №3 | Фактический p50 v2.0.0 (MiB) | Цель ROADMAP | Отклонение |
| --- | ---: | ---: | --- | --- |
| `WebView2` | 10.5 MiB | 5.39 MiB *(commit 393.06 MiB, 6 процессов)* | `0 MiB` | `+5.4 MiB` (+393 MiB commit, 3079 handles) |
| `Client` | 72.9 MiB | 57.99 MiB *(commit 123.81 MiB)* | `25–40 MiB` | `+18.0 MiB` |
| `Guard` | 21.1 MiB | 20.10 MiB *(commit 30.57 MiB)* | `8–15 MiB` | `+5.1 MiB` |
| `TotalControlPlane` | ~104.5 MiB | **83.48 MiB** *(commit 547.42 MiB)* | `35–55 MiB` | `+28.5 MiB` |
| `Core` (`mihomo.exe`) | Не измерялось | 168.27 MiB *(commit 260.66 MiB)* | Измеряется отдельно | База зафиксирована |
| `Probe` | Не измерялось | 0.00 MiB (в простое) | `0 MiB` в простое | В норме |

### Ключевые инженерные наблюдения из первого среза

1. **Скрытая цена приостановленного WebView2 (`TrySuspendAsync`):** в `Private Working Set` 6 процессов WebView2 (`browser`, `crashpad-handler`, `StorageService`, `NetworkService`, `gpu-process`, `renderer`) занимают лишь `5.39 MiB`, однако удерживают **`393.06 MiB` Private Bytes**, **`160` потоков** и **`3079` дескрипторов**. Полное освобождение окна и WebView2 на этапе 05 уберёт не только `~5–10 MiB` резидентной памяти, но и основную долю commit/потоков/дескрипторов оболочки.
2. **Фоновый CPU не равен нулю:** суммарный `TotalControlPlane` расходует в среднем **`5.211 ms/s` CPU** (`Client 1.824 ms/s`, `Guard 2.866 ms/s`, `WebView2 0.520 ms/s`) и **`228.1` переключений контекста/с** — чуть выше целевого порога этапа 06 (`<= 5 ms/s` для клиента и Guard без активного трафика). Это подтверждает приоритет этапов 05–07.
3. **Учёт `mihomo.exe` обязателен для честного сравнения:** `mihomo.exe` занимает `168.27 MiB` Private WS (66.8% всего дерева `251.74 MiB`). Без раздельного учёта `TotalControlPlane` и `TotalAll` сравнение с Clash Verge Rev и v2rayN было бы искажено.

## 3. Изолированный замер холодного старта UI (`--self-test`)

Выполнен изолированно на релизной сборке `Release x64` в одноразовом `CARBONVPN_DATA_DIR` без запуска `mihomo.exe`, без TUN и без вмешательства в рабочий `SingleInstanceMutex` (`1` прогревочный запуск + `3` зачётных):

| Режим измерения | Повторы | Min (ms) | p50 (ms) | p95 (ms) | Max (ms) | Примечание |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `isolated-self-test-cold-ui` | 3 | 1945.1 | **1952.8** | **1958.8** | 1959.5 | Полный холодный запуск процесса .NET + WPF + WebView2 + React `uiReady` + `getState` IPC + снимок экрана |

> Этот показатель — верхняя оценка холодного старта; для целевого бюджета этапа 05 (`<= 1500 ms` p95 при повторном открытии окна из уже работающего процесса) используется сценарий `window-cycles` на тестовом стенде.

## 4. Подтверждённые синтетические каталоги (50 и 500 серверов)

Сгенерированы и проверены через `.\scripts\New-PerfCatalog.ps1 -Sizes 50,500 -ValidateWithMihomo` (`Seed = 202601`):

| Каталог | Размер (байт) | SHA-256 | Валидация `mihomo -t` |
| --- | ---: | --- | --- |
| `synthetic-catalog-50.yaml` | `13900` | `686fbeae8f9bdc0fa6e2e7f5c81af307e5baec3745034883f3ae44140473c7c5` | Пройдена (exit 0) |
| `synthetic-catalog-500.yaml` | `133957` | `126c729b4acbfbc713acd3f48a12fcc198ec0e77e768f49d2704f721d4b4f06c` | Пройдена (exit 0) |

## 5. Честный статус матрицы сценариев, режимов и конкурентов

| Блок проверки | Статус | Причина / условие выполнения | Команда воспроизведения |
| --- | --- | --- | --- |
| Изолированные тесты стенда (`Test-PerfBenchIsolation.ps1`) | **Выполнено** | Проверено в PowerShell 7 и Windows PowerShell 5.1, включая `mihomo -t` для 50/500 | `.\scripts\Test-PerfBenchIsolation.ps1` |
| Read-only срез CarbonVPN v2.0.0 (`live-readonly`, `tun`) | **Выполнено** | 3 × 20 с + изолированный `--self-test`, без вмешательства в живой VPN | `.\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario live-readonly -Runs 3 -WarmupSeconds 5 -DurationSeconds 20 -IncludeIsolatedWindowOpen` |
| `cold-tray` (10 мин × 3, каталоги 50 и 500) | **Ожидает стенда** | Требует холодного перезапуска клиента (запрещено на активном VPN) | `.\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario cold-tray -Mode tun-guard -CatalogSize 50` (и `500`) |
| `open-home` (10 мин × 3, каталоги 50 и 500) | **Ожидает стенда** | Требует открытого главного окна и синтетического каталога | `.\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario open-home -Mode tun -CatalogSize 50` |
| `active-monitor` (10 мин × 3) | **Ожидает стенда** | Требует открытого Диспетчера и контролируемого потока соединений | `.\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario active-monitor -Mode tun -CatalogSize 50` |
| `tray-after-open` (30 мин × 3) | **Ожидает стенда** | Требует открытия/скрытия окна и 90 мин чистого времени на 3 прогона | `.\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario tray-after-open -Mode tun-guard -CatalogSize 50` |
| `long-idle` (8 часов × 1) | **Ожидает стенда** | Требует 8 часов непрерывного простоя | `.\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario long-idle -Mode tun-guard -CatalogSize 50` |
| `window-cycles` (100 циклов открытия/закрытия) | **Ожидает стенда** | Взаимодействует с окном (`-AllowWindowInteraction`) | `.\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario window-cycles -Mode tun -CatalogSize 50 -Cycles 100 -AllowWindowInteraction` |
| Матрица режимов `tun` vs `tun-guard` vs `system-proxy` | **Частично (`tun`)** | Переключение режимов прерывает живую сессию VPN | Повторить `cold-tray` / `tray-after-open` с `-Mode tun`, `-Mode tun-guard`, `-Mode system-proxy` |
| Сравнение с **Clash Verge Rev** и **v2rayN** | **Ожидает отдельного стенда** | Запрещено устанавливать сторонние клиенты на живую рабочую систему | См. раздел 6 в [performance-benchmark.md](performance-benchmark.md) + `.\scripts\Compare-PerfReports.ps1` |
| ETW-трассировка (`wpr.exe` → `.etl`) | **Ожидает elevated запуска** | Требует PowerShell от администратора на стенде | `.\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario tray-after-open -Mode tun-guard -CaptureEtw` |
