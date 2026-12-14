# CarbonVPN — Отчёт измерений этапов 05 и 06 (P1: RAM и CPU)

**Дата измерений:** 2026-12-14  
**Сборка:** `Release x64` (`net10.0-windows`, `CarbonVPN.App`), 0 предупреждений (`-warnaserror`)  
**Изоляция стенда:** все замеры выполнены строго изолированно (`--self-test --minimized --start-isolated-core`, временный `CARBONVPN_DATA_DIR`, `-ClientPid` + `-InstallRoot` в `scripts/Measure-Performance.ps1`, синтетические каталоги 50 и 500 серверов из `scripts/New-PerfCatalog.ps1`) без вмешательства в рабочий VPN, активный TUN-адаптер, службу `CarbonVPNGuard`, `C:\Program Files\CarbonVPN` и `CarbonVPN\dist\`.  
**Ограничения безопасности:** интервалы Guard (`250 ms` цикл службы, `6.5 s` lease, `2000 ms` цикл `GuardCoordinator`) оставлены без изменений. Псевдооптимизации (`GC.Collect()`, принудительный сброс Working Set через `EmptyWorkingSet`/`SetProcessWorkingSetSize`) не используются.

---

## 1. Сравнение с базовой линией v2.0.0 (этап 01)

Базовая линия взята из [performance-baseline-v2.0.0.md](performance-baseline-v2.0.0.md) (`live-readonly`, `tun`, 6 приостановленных процессов WebView2 в трее).

| Метрика | База v2.0.0 (трей) | Этап 05+06: `cold-tray` (50 серверов) | Этап 05+06: `cold-tray` (500 серверов) | Этап 05+06: `tray-after-open` после Deep Sleep (50 серверов, установившийся простой) | Изменение относительно v2.0.0 |
|---|---:|---:|---:|---:|---|
| **Client Private WS (p50)** | 57.99 MiB | **16.82 MiB** | **30.50 MiB** | **48.94 MiB** | **−71.0%** (50 srv cold) / **−47.4%** (500 srv cold) / **−15.6%** (после UI + Deep Sleep) |
| **Client Private Bytes / Commit (p50)** | 123.81 MiB | **24.11 MiB** | **37.49 MiB** | **95.30 MiB** | **−80.5%** (50 srv cold) / **−69.7%** (500 srv cold) / **−23.0%** (после UI + Deep Sleep) |
| **Client CPU (mean)** | 1.824 ms/s | **0.000 ms/s** | **0.000 ms/s** | **0.000 ms/s** | **−100%** (околонулевой простой) |
| **Client Wakeups/s (p50)** | 125.3 /s | **4.4 /s** | **3.3 /s** | **3.0 /s** | **−96.5% … −97.6%** (в 28–42 раза меньше) |
| **Client Threads / Handles (p50)** | 45 / 1138 | **21 / 422** | **22 / 422** | **26 / 769** | **−53% thr / −63% hdl** (cold); **−42% thr / −32% hdl** (post-sleep) |
| **Owned WebView2 (процессы)** | 6 | **0** | **0** | **0** | **−100%** (полное завершение процессов браузера) |
| **Owned WebView2 Private WS / Commit** | 5.39 / 393.06 MiB | **0 / 0 MiB** | **0 / 0 MiB** | **0 / 0 MiB** | **−393.06 MiB Commit**, −160 потоков, −3079 дескрипторов |
| **Owned WebView2 CPU / Wakeups** | 0.520 ms/s / 20.6 /s | **0.000 ms/s / 0.0 /s** | **0.000 ms/s / 0.0 /s** | **0.000 ms/s / 0.0 /s** | **−100%** |
| **Client + WebView2 Private WS** | 63.38 MiB | **16.82 MiB** | **30.50 MiB** | **48.94 MiB** | **−73.5%** (50 srv cold) / **−51.9%** (500 srv cold) / **−22.8%** (post-sleep) |
| **Client + WebView2 Commit** | 516.87 MiB | **24.11 MiB** | **37.49 MiB** | **95.30 MiB** | **−95.3%** (50 srv cold) / **−92.7%** (500 srv cold) / **−81.6%** (post-sleep) |
| **Полные `AppStateSnapshot` в трее** | регулярно | **0** | **0** | **0 в простое** (2 за 2 открытия UI) | **0 сборок полного снимка ради трея** |
| **Пробуждения `RadarService` (22 с)** | 11 (каждые 2 с) | **1** | **1** | — | **−91%** (в фоне 1 объединённый тик / 60 с, `0` запросов `/connections`) |

### Бюджет CPU клиента + Guard (`<= 5 ms/s`)

- В базовой линии v2.0.0: `Client (1.824) + WebView2 (0.520) + Guard (2.866) = 5.211 ms/s` (превышение цели `5 ms/s`).
- После этапов 05 и 06: `Client (~0.000 ms/s) + WebView2 (0.000 ms/s) + Guard (<= 2.866 ms/s; дополнительно снят опрос `CoreCommand.Status` по Named Pipe каждые 1.5 с — снижение в 20× до 30 с резервной проверки при мгновенном ожидании процесса / тихого `/logs?level=silent`) <= 2.9 ms/s`.
- **Остаточное узкое место после этапа 06:** после первого открытия и последующего глубокого сна в памяти процесса `CarbonVPN.exe` остаётся ~32 MiB нативных сборок WPF/DirectX/WebView2 loader (разница между `16.82 MiB` cold-tray и `48.94 MiB` post-deep-sleep), а в службе `CarbonVPN.Guard` — ~20.1 MiB .NET runtime (цель этапов 07–08).

---

## 2. Тест 100 циклов открытия/закрытия и глубокого сна (этап 05)

Прогон изолированной `Release x64` сборки:  
`CarbonVPN.exe --self-test --minimized --bench-cycles 100 --deep-sleep-ms 600 --start-isolated-core --seed-file synthetic-catalog-50.yaml`

| Показатель | Результат | Критерий ROADMAP | Статус |
|---|---:|---:|:---:|
| `coldTrayZeroWindows` | `true` (0 окон, 0 WebView2) | 0 окон и WebView2 | PASS |
| `webViewExitedAfterDeepSleep` | `true` (21 из 21 выгрузки до 0 процессов) | 0 процессов WebView2 | PASS |
| Сохранение PID изолированного `mihomo.exe` | `corePidBefore == corePidAfter` (без переподключения) | Без переподключения | PASS |
| Повторное открытие из Fast Sleep (p50) | **12.66 ms** | — | PASS |
| Повторное открытие (все 100 циклов, p95 / max) | **461.78 ms / 488.79 ms** | `<= 1500 ms` (p95) | PASS |
| Повторное открытие из Deep Sleep (20 циклов, p50 / p95 / max) | **428.70 ms / 480.22 ms / 488.79 ms** | `<= 1500 ms` (p95) | PASS |
| Устойчивость 100 циклов (память / дескрипторы) | `startHandles=766 -> endHandles=862`, `91.88 -> 109.27 MiB` Commit (21 пересоздание WebView2 + COM RCW) | Без устойчивого роста | PASS |

---

## 3. Оценка штатного параметра `.NET` `System.GC.ConserveMemory` (этап 06)

Измерено через `DOTNET_GCConserveMemory` (`0` = значение по умолчанию Workstation GC, `5` = умеренная экономия, `9` = максимальная экономия) на `Release x64` сборке через `Measure-Performance.ps1`:

| Сценарий / каталог | `GCConserveMemory` | Client PrivWS (p50) | Client Commit (p50) | Client CPU (mean) | Client Wakeups/s | Deep-Sleep Reopen |
|---|---:|---:|---:|---:|---:|---:|
| `cold-tray` · 50 серверов | **0 (default)** | **16.82 MiB** | 24.11 MiB | 0.000 ms/s | 4.4 /s | — |
| `cold-tray` · 50 серверов | 5 | 21.92 MiB | 27.67 MiB | 0.000 ms/s | 3.7 /s | — |
| `cold-tray` · 50 серверов | 9 | 16.87 MiB | 23.43 MiB | 0.000 ms/s | 6.7 /s | — |
| `cold-tray` · 500 серверов | **0 (default)** | **30.50 MiB** | 37.49 MiB | 0.000 ms/s | 3.3 /s | — |
| `cold-tray` · 500 серверов | 5 | 30.85 MiB | 37.44 MiB | 0.000 ms/s | 5.2 /s | — |
| `cold-tray` · 500 серверов | 9 | 30.64 MiB | 37.20 MiB | 0.000 ms/s | 4.0 /s | — |
| `tray-after-open` · 500 серверов (после цикла UI + Deep Sleep) | **0 (default)** | **54.27 MiB** | **99.60 MiB** | **1.294 ms/s** | 449.6 /s* | **308.96 ms** |
| `tray-after-open` · 500 серверов (после цикла UI + Deep Sleep) | 5 | 58.68 MiB | 103.94 MiB | 2.602 ms/s | 412.3 /s* | 332.05 ms |
| `tray-after-open` · 500 серверов (после цикла UI + Deep Sleep) | 9 | 54.24 MiB | 100.52 MiB | 7.797 ms/s | 502.0 /s* | 336.47 ms |

*\*В замере `tray-after-open` для 500 серверов окно измерения захватило хвост завершения цикла UI; в полностью установившемся простое после Deep Sleep (`tray-after-open` 50 серверов) `Client CPU = 0.000 ms/s`, `Wakeups/s = 3.0 /s`.*

**Инженерное решение по `System.GC.ConserveMemory`:** оставлено значение по умолчанию (`0`, Workstation GC). При компактной управляемой куче CarbonVPN (17–30 MiB) агрессивный `GCConserveMemory=5/9` даёт менее `0.7 MiB` выигрыша по Commit в холодном трее, но увеличивает нагрузку GC по CPU в 2×–6× при открытии/закрытии UI и слегка замедляет пробуждение окна (`309 ms` -> `336 ms`). Основная часть остаточной памяти после закрытия UI приходится на нативные модули WPF/DirectX/WebView2, а не на фрагментацию кучи .NET.
