# Методика и стенд замеров производительности CarbonVPN

> **Этап дорожной карты:** P0 Этап 01 (база для этапов 05–08 и финального сравнения 17).  
> **Инструменты:** `scripts/Measure-Performance.ps1`, `scripts/New-PerfCatalog.ps1`, `scripts/Compare-PerfReports.ps1`, `scripts/perf/PerfBench.Core.psm1`, `scripts/Test-PerfBenchIsolation.ps1`.  
> **Первичный срез v2.0.0:** [performance-baseline-v2.0.0.md](performance-baseline-v2.0.0.md).

## 1. Зачем нужен стенд

Диспетчер задач Windows не подходит для инженерных решений по памяти и CPU:

- округляет фоновую нагрузку CPU ниже ~0,5–1% до `0%`, скрывая регулярные пробуждения таймеров;
- не отделяет принадлежащие клиенту процессы `msedgewebview2.exe` от системных (`SearchHost.exe`, виджеты) и от других приложений;
- не суммирует раздельно плоскость управления (`Client + WebView2 + Guard`) и полное дерево процессов с учётом сетевого ядра (`mihomo.exe`) и временных процессов проверки серверов.

Стенд снимает счётчики процессов и потоков Windows без прав администратора (включая службу `LocalSystem` и дочерний `mihomo.exe`), экспортирует сырые ряды (`samples.csv`), сводку (`summary.csv`, `summary.json`) и отчёт (`report.md`), а также формирует таблицы сравнения с конкурентами (`comparison.csv`, `comparison.md`).

## 2. Раздельное отслеживание процессов

Каждый замер раскладывает дерево процессов на **5 независимых категорий** и **2 сводных итога**:

| Категория | CarbonVPN | Clash Verge Rev | v2rayN |
| --- | --- | --- | --- |
| `Client` | `CarbonVPN.exe` | `clash-verge.exe` | `v2rayN.exe` |
| `WebView2` | `msedgewebview2.exe` из дерева `Client` или по `--webview-exe-name=CarbonVPN.exe` / `\CarbonVPN\WebView2` | `msedgewebview2.exe` из дерева `clash-verge.exe` / `io.github.clash-verge-rev` | `msedgewebview2.exe` из дерева `v2rayN.exe` (если используется) |
| `Guard` | `CarbonVPN.Guard.exe` (служба `CarbonVPNGuard`) | `clash-verge-service.exe` (служба `clash_verge_service`) | `v2rayN.Service.exe` (если установлен) |
| `Core` | Активный `mihomo.exe` (под `Guard` или прямой дочерний `Client`, не `probe_work` и не `-t`) | `verge-mihomo.exe` / `verge-mihomo-alpha.exe` / `mihomo.exe` | Основной `mihomo.exe` / `xray.exe` / `sing-box.exe` |
| `Probe` | Временные `mihomo.exe` (`probe_work`, `-t`, `--test`, вторичные процессы проверки серверов) | Временные процессы валидации/проверок (`-t`, `speedtest`, `probe`) | Временные процессы `speedtest` / `realping` / `-t` |
| `TotalControlPlane` | `Client + WebView2 + Guard` | `Client + WebView2 + Service` | `Client + WebView2 + Service` |
| `TotalAll` | Полное дерево (`TotalControlPlane + Core + Probe`) | Полное дерево | Полное дерево |

Процессы `msedgewebview2.exe` других приложений (`SearchHost.exe` и т.п.) и посторонние копии `mihomo.exe` строго исключаются. При наличии нескольких копий клиента на одной машине можно сузить выборку параметрами `-ClientPid` или `-InstallRoot`.

## 3. Метрики и статистика

| Метрика | Источник Windows | Формула / смысл |
| --- | --- | --- |
| `PrivateWorkingSetMiB` | `Process\Working Set - Private` | Приватная резидентная память в RAM (MiB) — главная метрика сравнения с бюджетом ROADMAP |
| `PrivateBytesMiB` | `Process\Private Bytes` | Зарезервированный приватный commit процесса (MiB) |
| `WorkingSetMiB` | `Process\Working Set` | Полный рабочий набор с учётом общих страниц (MiB) |
| `CpuMsPerSec` | `Process\% Processor Time` (100 нс тики) | `(ΔCPU_ticks / 10000) / Δt_wall_s` — мс процессорного времени за 1 с реального времени |
| `Threads` / `Handles` | `Process\Thread Count`, `Handle Count` | Активные потоки и дескрипторы ядра (контроль утечек в `long-idle` и `window-cycles`) |
| `WakeupsPerSec` | `Thread\Context Switches/sec` | Суммарные переключения контекста потоков процесса в секунду с сопоставлением по `(PID, TID)` |
| `WindowOpenLatencyMs` | `--self-test` / Win32 `EnumWindows` | Задержка открытия интерфейса (`p50`, `p95`, `max`), цель ROADMAP: `<= 1500 ms (p95)` |

**Правила агрегации:**
- Перед началом записи выполняется прогрев (`-WarmupSeconds`).
- Для коротких сценариев выполняется минимум **3 прогона** (`-Runs 3`), для `long-idle` — 1 прогон на 8 часов.
- Сохраняются `p50` (медиана), `p95` (линейная интерполяция R-7), `mean`, `min`, `max`.
- Числа в CSV всегда записываются с точкой (invariant culture) для надёжного импорта в Python/Excel/BI.

### Углублённая диагностика через ETW

Для точного поиска источников пробуждений (таймеры .NET, опрос IPC/службы, рендерер WebView2) и аллокаций памяти используйте встроенный `wpr.exe` (Windows Performance Recorder, требует PowerShell от администратора):

```powershell
# Вариант A: встроенная обёртка в стенде (только из elevated PowerShell)
.\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario tray-after-open -Mode tun-guard -CaptureEtw

# Вариант B: ручная запись короткого 60-секундного окна во время сценария
wpr.exe -start GeneralProfile -start CPU -start Heap -filemode
# ... выждать 60 секунд сценария ...
wpr.exe -stop .\artifacts\perf\etw\carbonvpn-tray.etl
```

Открыть `.etl` в **Windows Performance Analyzer (WPA)**:
- **Пробуждения и фоновый CPU:** `Computation -> CPU Usage (Precise)` -> группировка по `New Process`, `New Thread Id`, `Readying Process`, `Wait Reason` и стекам вызовов.
- **Память:** `Memory -> VirtualAlloc Commit LifeTimes` и `Heap Allocations`.

## 4. Синтетические каталоги на 50 и 500 серверов

Чтобы замеры CarbonVPN, Clash Verge Rev и v2rayN были сопоставимыми и не содержали личных подписок, используйте детерминированный генератор:

```powershell
.\scripts\New-PerfCatalog.ps1 -Sizes 50,500 -ValidateWithMihomo
```

Скрипт создаёт в `artifacts\perf\catalogs\` файлы `synthetic-catalog-50.yaml` и `synthetic-catalog-500.yaml` с фиксированным `Seed = 202601`, выводит их SHA-256 и проверяет синтаксис через `mihomo.exe -t`. Все серверы используют немаршрутизируемые тестовые адреса RFC 5737 (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) и домены `.example` (RFC 2606). Один и тот же файл каталога импортируется во все сравниваемые клиенты.

## 5. Режимы подключения и сценарии

### Матрица режимов (`-Mode`)

| Значение `-Mode` | Описание |
| --- | --- |
| `tun` | Системный TUN без усиленной защиты WFP (`WfpGuardEnabled = 0`, адаптер `CarbonVPN-TUN Up`) |
| `tun-guard` | Системный TUN с включённой защитой WFP (`CarbonVPNGuard` + `WfpGuardEnabled = 1`) |
| `system-proxy` | Режим системного прокси Windows без TUN (портативный или установленный клиент) |
| `auto` | Автоопределение по активному адаптеру, состоянию службы/реестра WFP и настройкам прокси Windows |

### Сценарии и воспроизводимые команды

> **Правило безопасности:** на рабочей машине с активным VPN выполняйте только `live-readonly` и изолированный `Test-PerfBenchIsolation.ps1`. Сценарии с холодным перезапуском, переключением режимов, 100 циклами окна и установкой конкурентов выполняйте на отдельном тестовом стенде / чистой Windows VM либо в запланированное окно обслуживания.

1. **Безопасный read-only срез уже запущенного CarbonVPN (без вмешательства в VPN/TUN):**
   ```powershell
   .\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario live-readonly -Runs 3 -WarmupSeconds 5 -DurationSeconds 30 -IntervalSeconds 2
   ```
   С добавлением изолированного замера холодного старта UI (`--self-test` во временном `CARBONVPN_DATA_DIR`, без запуска TUN/Guard):
   ```powershell
   .\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario live-readonly -Runs 3 -WarmupSeconds 5 -DurationSeconds 30 -IncludeIsolatedWindowOpen
   ```

2. **Холодный запуск сразу в трей (`cold-tray`, 10 мин × 3 прогона):**
   - Подготовка на стенде: завершить клиент, запустить `"C:\Program Files\CarbonVPN\CarbonVPN.exe" --start-on-launch --minimized`, окно не открывать.
   ```powershell
   .\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario cold-tray -Mode tun-guard -CatalogSize 50
   .\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario cold-tray -Mode tun-guard -CatalogSize 500
   ```
   Повторить для `-Mode tun` и `-Mode system-proxy`.

3. **Открытый главный экран (`open-home`, 10 мин × 3 прогона):**
   - Подготовка на стенде: открыть вкладку **Главная**, оставить окно видимым.
   ```powershell
   .\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario open-home -Mode tun -CatalogSize 50
   ```

4. **Диспетчер с активными соединениями (`active-monitor`, 10 мин × 3 прогона):**
   - Подготовка на стенде: открыть **Диспетчер → Соединения** при стабильном тестовом потоке соединений.
   ```powershell
   .\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario active-monitor -Mode tun -CatalogSize 50
   ```

5. **Трей после открытия интерфейса (`tray-after-open`, 30 мин × 3 прогона):**
   - Подготовка на стенде: открыть главный экран, дождаться прорисовки UI, закрыть окно в трей (крестиком), сразу запустить замер.
   ```powershell
   .\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario tray-after-open -Mode tun-guard -CatalogSize 50
   .\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario tray-after-open -Mode tun-guard -CatalogSize 500
   ```

6. **Продолжительный простой (`long-idle`, 8 часов × 1 прогон):**
   ```powershell
   .\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario long-idle -Mode tun-guard -CatalogSize 50
   ```

7. **Повторное открытие и закрытие окна (`window-cycles`, 100 циклов):**
   - Запускается без повышения прав. Требует явного флага `-AllowWindowInteraction` (защита от случайного вмешательства в живую сессию).
   ```powershell
   .\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario window-cycles -Mode tun -CatalogSize 50 -Cycles 100 -AllowWindowInteraction
   ```

8. **Предпросмотр плана любого сценария без запуска замера:**
   ```powershell
   .\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario cold-tray -Mode tun-guard -CatalogSize 500 -PrintPlanOnly
   ```

## 6. Сопоставимое сравнение с Clash Verge Rev и v2rayN

Условия честного сравнения:
1. Одна и та же машина (или клон одной Windows 10/11 x64 VM), одна сборка ОС и WebView2 Runtime.
2. Запущен **только один** VPN-клиент за раз (остальные полностью остановлены, включая их службы и TUN-адаптеры).
3. Импортирован один и тот же синтетический каталог (`synthetic-catalog-50.yaml` / `synthetic-catalog-500.yaml` с совпадающим SHA-256).
4. Сопоставимый режим подключения:
   - **TUN (без WFP Guard):** `CarbonVPN (-Mode tun)` vs `ClashVergeRev (-Mode tun)` vs `v2rayN (-Mode tun)` (с ядром `mihomo` для паритета, отдельно можно снять `v2rayN` с `xray`/`sing-box`).
   - **TUN + Guard:** `CarbonVPN (-Mode tun-guard)` (уникальный режим WFP Kill-Switch — фиксировать накладные расходы относительно `CarbonVPN -Mode tun`).
   - **System Proxy:** `CarbonVPN (-Mode system-proxy)` vs `ClashVergeRev (-Mode system-proxy)` vs `v2rayN (-Mode system-proxy)`.
5. Учитывать обе итоговые строки: `TotalControlPlane` (цена оболочки/службы) и `TotalAll` (полная цена дерева процессов вместе с ядром).

### Команды замера конкурентов на отдельном стенде

```powershell
# Clash Verge Rev (после импорта synthetic-catalog-50.yaml и перевода в трей)
.\scripts\Measure-Performance.ps1 -Target ClashVergeRev -Scenario tray-after-open -Mode tun -CatalogSize 50 -OutDir .\artifacts\perf\cmp-verge-50-tun

# v2rayN (после импорта того же профиля и перевода в трей)
.\scripts\Measure-Performance.ps1 -Target v2rayN -Scenario tray-after-open -Mode tun -CatalogSize 50 -OutDir .\artifacts\perf\cmp-v2rayn-50-tun

# CarbonVPN (аналогичный сценарий и каталог)
.\scripts\Measure-Performance.ps1 -Target CarbonVPN -Scenario tray-after-open -Mode tun -CatalogSize 50 -OutDir .\artifacts\perf\cmp-carbon-50-tun

# Сводная сравнительная таблица CSV + Markdown
.\scripts\Compare-PerfReports.ps1 `
  -SummaryJsonPaths `
    .\artifacts\perf\cmp-carbon-50-tun\summary.json, `
    .\artifacts\perf\cmp-verge-50-tun\summary.json, `
    .\artifacts\perf\cmp-v2rayn-50-tun\summary.json `
  -OutDir .\artifacts\perf\cmp-summary-50-tun `
  -Title "CarbonVPN v2.0.0 vs Clash Verge Rev vs v2rayN (tray-after-open, TUN, 50 серверов)"
```

## 7. Автоматическая проверка самого стенда

Изолированные тесты проверяют классификацию деревьев процессов (CarbonVPN, Clash Verge Rev, v2rayN), изоляцию WebView2 и временных probe-процессов, точность расчёта `CpuMsPerSec` и `WakeupsPerSec`, квантили `p50/p95`, детерминированность каталогов 50/500 (с проверкой `mihomo.exe -t`), экспорт CSV/JSON/Markdown, сравнительный отчёт и защитные блокировки:

```powershell
.\scripts\Test-PerfBenchIsolation.ps1
```
