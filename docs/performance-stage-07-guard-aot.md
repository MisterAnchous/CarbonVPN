# CarbonVPN — Отчёт эксперимента Native AOT для CarbonVPN.Guard (Этап 07)

**Дата измерений:** 2026-12-14  
**База эксперимента:** ветка `feat/stage-01-perf-bench`, поверх коммита `1d9bb46` (Этап 06)  
**Инструментарий:** `.NET SDK 10.0.405` (`Microsoft.DotNet.ILCompiler 10.0.16`), изолированный официальный MSVC `14.44.35207` (`link.exe` + CRT x64) + Windows 11 SDK `10.0.26100.0` (UM/UCRT x64, распакованы в scratch без UAC и изменений в ОС), `Inno Setup 6.7.3` (`lzma2/ultra64`, `SolidCompression=yes`), стенд этапа 01 (`scripts/Measure-Performance.ps1` + `scripts/perf/PerfBench.Core.psm1`).  
**Изоляция и безопасность:** рабочий VPN, адаптер `CarbonVPN-TUN`, служба `CarbonVPNGuard`, `C:\Program Files\CarbonVPN`, `%ProgramData%\CarbonVPN` и `CarbonVPN\dist\` не затрагивались и не перезапускались. Все замеры и прогоны выполнены строго в изолированных каталогах с уникальными именами Named Pipe и `-InstallRoot`.

---

## Итоговое инженерное решение (Вердикт: No-Go на внедрение Native AOT)

**Решение:** **сохранить обычную управляемую службу `CarbonVPN.Guard` на общем `.NET 10` runtime** (`guard\CarbonVPN.Guard.exe` apphost + `CarbonVPN.Guard.dll`), при этом **оставить в основном коде** перевод IPC-сериализации на генерацию исходного кода `System.Text.Json` (`CoreIpcJsonContext`) и постоянные статические анализаторы `EnableAotAnalyzer` / `EnableTrimAnalyzer` / `EnableSingleFileAnalyzer` в `CarbonVPN.Guard.csproj`.

### Сводка по воротам этапа 07

| Критерий этапа 07 | Требование | Фактический результат (`AotDefault` vs `Managed`) | Вердикт |
|---|---|---|---:|
| Экономия Private WS службы | `>= 30%` | Лёгкие/одиночные профили (`idle`, `50 srv`, `500 srv single`): **−36.4% … −67.9%**<br>500 серверов + 1 reload (`guard-active-500`): **−24.5%** p50 (`17.24 → 13.02 MiB`)<br>500 серверов + 5 reloads (`realistic-500-reloads5`, эквивалент живой службы): **−15.6%** (`24.87 → 20.99 MiB`) | **НЕ ПРОЙДЕН** на 500-серверных переконфигурациях |
| Целевое потребление Guard | `<= 15 MiB` | `idle` / `50 srv` / `500 single` / `active-500`: `1.89 – 13.02 MiB`<br>`realistic-500-reloads5` (5 переконфигураций): **`20.99 MiB`** (против `20.10–25.42 MiB` у живой службы) | **НЕ ПРОЙДЕН** на 500-серверных переконфигурациях |
| Прирост установщика `Setup.exe` | `<= 8 MiB` | `64.38 → 65.72 MiB` (**`+1.34 MiB`**; `AotSize`: `+1.30 MiB`; Portable ZIP: `+1.99 MiB`) | **ПРОЙДЕН** |
| Предупреждения AOT / trimming | `0` необъяснённых, без подавлений | **0 предупреждений** (`TrimmerSingleWarn=false`, `IlcTreatWarningsAsErrors=true`, `-warnaserror`), **0 подавлений**, **7/7** натурных проверок внутри AOT-бинарника | **ПРОЙДЕН** |
| Полностью зелёные сборки и тесты + воспроизводимость | Чистые сборки и тесты | На CI (`windows-latest`) MSVC предустановлен, но локально без Visual Studio C++ Build Tools (4–6 ГБ) `PublishAot=true` ломает автономную сборку `Build-Installer.ps1` / `Update-CarbonVPN.bat` ради `~4 MiB` фиксированной экономии | **Риск DX при невыполнении ворот по RAM** |

---

## 1. Аудит совместимости с Native AOT и trimming

До перевода `CoreProtocol.cs` на source generation анализаторы Roslyn на `CarbonVPN.Guard` выдавали ровно **4 предупреждения** (`IL2026` и `IL3050` в `CoreProtocol.WriteMessageAsync` и `CoreProtocol.ReadMessageAsync`). После ввода `CoreIpcJsonContext` (`[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, PropertyNameCaseInsensitive = true)]`, `[JsonSerializable(typeof(CoreIpcRequest))]`, `[JsonSerializable(typeof(CoreIpcResponse))]`):

- Чистая сборка `dotnet publish -c Release -r win-x64 -p:PublishAot=true -p:TrimmerSingleWarn=false -p:IlcTreatWarningsAsErrors=true -warnaserror` прошла с **0 предупреждений и 0 ошибок** как для `AotDefault`, так и для `AotSize` (`OptimizationPreference=Size`).
- Ни одно предупреждение `IL2xxx`/`IL3xxx` не подавлялось.
- **Проверенные подсистемы внутри скомпилированных AOT-бинарников (`IsReflectionEnabledByDefault = false`):**
  1. `CoreIpcJsonContext` / `CoreProtocol`: сериализация `camelCase`, регистронезависимая десериализация `PascalCase`, двусторонний framing.
  2. `YamlDotNet 16.3.0`: в `CoreYamlValidator` используется только низкоуровневый событийный парсер `YamlDotNet.Core.Parser` / `Events` (без рефлексивного `Deserializer`). Успешная валидация конфигов на 50 и 500 серверов + fail-closed отклонение опасных директив с локализацией RU/EN/zh-CN (`AppLocalization`).
  3. `CoreConfigSchema`: `IdnMapping` (`пример.рф → xn--e1afmkfd.xn--p1ai`), `[GeneratedRegex]` (`CoreErrorSanitizer.RedactSecrets`), нормализация IPv4/IPv6 CIDR.
  4. WFP / `CsWin32` (`allowMarshaling: false`): компиляция 36 базовых (`Boot` + `Persistent`) и 4 динамических структур `FWPM_FILTER0` в памяти, двоичный `RawSecurityDescriptor` для `S-1-5-18`, бинарный протокол `GuardRequest`.
  5. `IpHelper` / `CsWin32`: чтение 71 сетевого интерфейса через `NetworkInterface.GetAllNetworkInterfaces()`, `ConvertInterfaceGuidToLuid` и `GetIfEntry2`.
  6. Windows Service API (`System.ServiceProcess.ServiceController 10.0.16`): создание экземпляра `GuardService : ServiceBase` и read-only опрос `ServiceController("EventLog").Status`.
  7. `CorePipeServer` + `CoreHost` + Win32 P/Invoke: `NamedPipeServerStreamAcl`, `GetNamedPipeClientProcessId`, `ProcessIdToSessionId`, `OpenProcess`, `QueryFullProcessImageName`, `OpenProcessToken`, `GetTokenInformation`, `CreateJobObject` / `SetInformationJobObject` / `AssignProcessToJobObject`, запуск изолированного loopback `mihomo.exe`, `WriteConfig`, `StopCore` и удаление `config.yaml`.

Зависимости PE-образа (`dumpbin /dependents`) у AOT-бинарника: только штатные системные DLL Windows (`ADVAPI32`, `bcrypt`, `IPHLPAPI`, `KERNEL32`, `ole32`, `USER32`, `WS2_32`, `api-ms-win-crt-*`).

---

## 2. Сравнение потребления RAM, CPU, потоков и пробуждений (стенд этапа 01)

Измерения проведены штатным `scripts/Measure-Performance.ps1 -Target CarbonVPN -Scenario live-readonly -Mode tun -InstallRoot <isolated-stage>` (прогрев `5 с`, `3` прогона по `15–20 с`, шаг `2.0 с`). Во всех сценариях сохранены исходные интервалы безопасности (`250 ms` таймер `GuardService`, `1` канал `CorePipeServer` + `4` канала `GuardService.ServePipeLoopAsync`, подписки `NetworkChange`, `30 s` резервный опрос `Status`).

Справочная живая служба `CarbonVPN.Guard.exe` (v2.0.0 в `C:\Program Files\CarbonVPN`, read-only): `20.10 MiB` PrivWS p50 (`30.57 MiB` Commit, `2.866 ms/s` CPU, `16` потоков, `358` дескрипторов, `82.4` wakeups/s) в базовом отчёте этапа 01 и `25.42 MiB` PrivWS (`29.37 MiB` Commit, `60.91 MiB` WS, `14` потоков, `440` дескрипторов) на момент замера.

### 2.1. Базовые сценарии (`3 × 20 с`: `Managed` vs `AotDefault` vs `AotSize`)

| Сценарий | Вариант | PrivWS p50 (MiB) | PrivWS p95 (MiB) | Δ PrivWS p50 | Commit p50 (MiB) | Total WS p50 (MiB) | CPU mean (ms/s) | Threads | Handles | Wakeups/s |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `guard-idle` (трубы + 250 ms + 1 `Status`) | Managed | 5.88 | 6.88 | — | 8.73 | 34.05 | 2.870 | 14 | 299 | 50.0 |
| `guard-idle` | **AotDefault** | **1.89** | 1.96 | **−67.9%** | **4.16** | 12.79 | **0.264** | **4** | **181** | **13.1** |
| `guard-idle` | AotSize | 2.97 | 3.03 | −49.5% | 4.81 | 13.87 | 0.781 | 5 | 183 | 13.5 |
| `guard-active-50` (50 srv, `Start` + 1 `Write`) | Managed | 7.64 | 9.47 | — | 10.70 | 39.93 | 1.036 | 16 | 350 | 51.2 |
| `guard-active-50` | **AotDefault** | **3.60** | 3.60 | **−52.9%** | **5.93** | 16.93 | 1.559 | **7** | **232** | **13.3** |
| `guard-active-50` | AotSize | 4.64 | 4.66 | −39.3% | 6.58 | 17.85 | 0.780 | 7 | 232 | 13.6 |
| `guard-active-500` (500 srv, `Start` + 1 `Write`) | Managed | 17.24 | 19.21 | — | 21.39 | 49.80 | 2.344 | 17 | 352 | 47.9 |
| `guard-active-500` | **AotDefault** | **13.02** | 13.05 | **−24.5%** | **15.66** | 26.37 | **0.517** | **8** | **236** | **13.4** |
| `guard-active-500` | AotSize | 14.02 | 14.04 | −18.7% | 16.21 | 27.23 | 1.041 | 7 | 234 | 13.5 |

> Примечание: `AotSize` (`OptimizationPreference=Size`) оказался хуже `AotDefault` по Private Working Set на `+1.0 MiB` во всех сценариях при разнице размера `Setup.exe` всего `0.04 MiB` (`45 КБ`), поэтому основным кандидатом оценивался `AotDefault`.

### 2.2. Реалистичные профили с `ReadNetwork`, `Policy.Baseline` и переконфигурациями (`3 × 15 с`)

| Сценарий | Вариант | PrivWS p50 (MiB) | PrivWS p95 (MiB) | Δ PrivWS p50 | Commit p50 (MiB) | Total WS p50 (MiB) | CPU mean (ms/s) | Threads | Handles | Wakeups/s |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `realistic-50-reloads5` (50 srv, 5× `WriteConfig`) | Managed | 10.59 | 12.43 | — | 14.67 | 44.15 | 1.953 | 17 | 353 | 49.5 |
| `realistic-50-reloads5` | **AotDefault** | **5.98** | 5.99 | **−43.5%** | **8.50** | 19.45 | **0.324** | **8** | **235** | **15.4** |
| `realistic-500-single` (500 srv, 1× `StartCore`) | Managed | 12.35 | 14.04 | — | 16.07 | 45.89 | 2.590 | 16 | 349 | 58.2 |
| `realistic-500-single` | **AotDefault** | **7.86** | 7.88 | **−36.4%** | **10.47** | 21.34 | **0.647** | **7** | **234** | **13.4** |
| `realistic-500-reloads5` (500 srv, 5× `WriteConfig`) | Managed | 24.87 | 26.78 | — | 28.37 | 58.96 | 1.631 | 16 | 351 | 53.8 |
| `realistic-500-reloads5` | **AotDefault** | **20.99** | 21.02 | **−15.6%** | **23.62** | 34.71 | **0.327** | **7** | **232** | **14.5** |

---

## 3. Холодный запуск и размер упаковки (`Inno Setup 6.7.3`)

### 3.1. Время холодного запуска

| Вариант | Продакшен-бинарник, 0 аргументов (`exit 87`, 20 запусков) p50 / p95 | Полный старт подсистем Guard до ответа `CoreCommand.Status` по Named Pipe (10 запусков) p50 / p95 |
|---|---:|---:|
| **Managed** (общий runtime) | `41.05 ms` / `43.12 ms` (min `39.49`, max `43.25`) | `150.47 ms` / `154.82 ms` (min `135.83`, max `155.14`) |
| **AotDefault** | **`30.56 ms`** / `33.03 ms` (**−25.6%**) | **`86.18 ms`** / `89.41 ms` (**−42.7%**, 1.75× быстрее) |
| **AotSize** | **`25.82 ms`** / `27.49 ms` (**−37.1%**) | **`70.80 ms`** / `85.68 ms` (**−52.9%**, 2.13× быстрее) |

### 3.2. Размер установщика Setup и переносного ZIP (`ISCC 6.7.3`, `lzma2/ultra64`, `SolidCompression=yes`)

При переходе на AOT из каталога установки удаляются `CarbonVPN.Guard.dll`, `CarbonVPN.Guard.deps.json`, `CarbonVPN.Guard.runtimeconfig.json`, а также зависимости, не используемые `CarbonVPN.App` (`System.ServiceProcess.ServiceController.dll`, `System.Diagnostics.EventLog*.dll`).

| Вариант | Бинарник Guard (несжатый) | Каталог установки | `Setup.exe` (байт / MiB) | Прирост `Setup.exe` | Portable ZIP (байт / MiB) | Прирост ZIP |
|---|---:|---:|---:|---:|---:|---:|
| **Managed** | `0.715 MiB` (`exe` + `dll`) | `219.28 MiB` | `67 504 803` (`64.38 MiB`) | `0.00 MiB` | `24 931 005` (`23.78 MiB`) | `0.00 MiB` |
| **AotDefault** | `5.339 MiB` (`5 598 720 B`) | `222.68 MiB` | `68 910 480` (`65.72 MiB`) | **`+1.34 MiB`** (`<= 8 MiB`) | `27 021 868` (`25.77 MiB`) | `+1.99 MiB` |
| **AotSize** | `4.604 MiB` (`4 828 160 B`) | `221.94 MiB` | `68 864 535` (`65.67 MiB`) | **`+1.30 MiB`** (`<= 8 MiB`) | `26 909 119` (`25.66 MiB`) | `+1.89 MiB` |

---

## 4. Первопричина провала по RAM на крупных каталогах (`GC.GetGCMemoryInfo`)

Диагностика `GC.GetGCMemoryInfo()` на серии из 1–20 последовательных IPC-валидаций 500-серверного YAML (`125 КБ`) объясняет, почему выигрыш Native AOT остаётся константным (`~3.9–4.6 MiB`) и не масштабируется на тяжёлые профили:

| Итерация | Managed: PrivBytes / GCCommit / GCHeap (Frag) | Native AOT: PrivBytes / GCCommit / GCHeap (Frag) |
|---|---|---|
| До разбора (`before`) | `7.63` / `0.00` / `0.00 MiB` | `4.90` / `0.00` / `0.00 MiB` |
| После 1-го разбора | `18.13` / `4.59` / `3.49 MiB` | `13.23` / `3.84` / `3.25 MiB` |
| После 2-го разбора | `26.63` / `4.59` / `3.49 MiB` | `18.55` / `3.84` / `3.25 MiB` |
| После 6-го разбора | `35.91` / `22.26` / `6.11 MiB` | `27.78` / `21.95` / `5.87 MiB` |
| После 20-го разбора | `45.96` / `32.23` / `16.41 MiB` (`Frag 11.79`) | `36.39` / `31.05` / `14.46 MiB` (`Frag 10.21`) |

**Вывод:**
1. Нативный рантайм Native AOT (`Runtime.WorkstationGC`) использует **тот же сборщик мусора Workstation GC**, что и CoreCLR.
2. Постоянная экономия от отказа от JIT и метаданных CoreCLR составляет ровно **`~3.9–4.6 MiB` Private Working Set** (плюс `−73%` wakeups/s и `−60%…−91%` фонового CPU, однако после этапа 06 сумма `Client + Guard` и на Managed уже `<= 2.6 ms/s` при цели `<= 5 ms/s`).
3. Главный источник `20–25 MiB` у долгоживущей службы на крупных каталогах — временный DOM `StrictMapping` / `Dictionary` в `CoreYamlValidator` и LOH-буферы `> 85 КБ` (`byte[]` + `string Yaml`) при разборе `StartCore`/`WriteConfig`, которые закрепляют `22–31 MiB` `GCCommit` одинаково в Managed и в Native AOT.
4. На 50-серверных профилях управляемая служба и без AOT занимает `5.88–10.59 MiB` (уже внутри цели `<= 15 MiB`), а на 500-серверных с переконфигурациями Native AOT всё равно выходит за пределы `15 MiB` (`20.99 MiB`) и не даёт требуемых `>= 30%` экономии (`−24.5%` / `−15.6%`).

---

## 5. Что закреплено в кодовой базе по итогам этапа 07

1. **Source-generated IPC (`CoreIpcJsonContext`):** сериализация/десериализация `CoreIpcRequest` и `CoreIpcResponse` в [CoreProtocol.cs](../src/CarbonVPN.Core/Protection/CoreProtocol.cs) переведена на `System.Text.Json` Source Generation без изменения протокола (`camelCase`, `PropertyNameCaseInsensitive = true`, целочисленный `CoreCommand`) и без рефлексии.
2. **Постоянный AOT/trim-контроль без MSVC-зависимости:** в [CarbonVPN.Guard.csproj](../src/CarbonVPN.Guard/CarbonVPN.Guard.csproj) включены `EnableAotAnalyzer`, `EnableTrimAnalyzer` и `EnableSingleFileAnalyzer` (работают при обычном `dotnet build -warnaserror` без `PublishAot=true` и без установки Visual Studio C++ Build Tools).
3. **Регрессионные тесты:** [Stage07GuardAotReadinessTests.cs](../tests/CarbonVPN.Tests/Stage07GuardAotReadinessTests.cs) фиксирует использование `CoreIpcJsonContext.Default` в обеих сборках (`Core` и `Guard`), совместимость wire-формата, fail-closed отказ на неизвестных типах и отсутствие подавлений `IL`-предупреждений.
4. **Неизменность контрактов:** путь `guard\CarbonVPN.Guard.exe`, протоколы IPC (`CarbonVPN.Core.v1`, `CarbonVPN.Guard.v1`), правила WFP, CLI и упаковка управляемой службы сохранены полностью неизменными.
5. **Условие возврата к теме в будущем:** повторно оценивать Native AOT для Guard имеет смысл только если когда-либо будет переписан `CoreYamlValidator` на потоковую проверку с околонулевыми аллокациями (но даже тогда управляемая служба, вероятно, окажется в диапазоне `~6–10 MiB` и останется ниже порога `15 MiB` без усложнения тулчейна).
