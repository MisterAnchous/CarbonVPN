# CarbonVPN

Десктопный VPN-клиент для Windows на базе ядра [mihomo](https://github.com/MetaCubeX/mihomo) (Clash Meta) с системным TUN-адаптером, гибким раздельным туннелированием и современным интерфейсом (WPF + WebView2 + React 19).

## Возможности

- **Единый TUN-адаптер (`CarbonVPN-TUN`)** — маршрутизация всего системного трафика через `mihomo` без настройки системного прокси.
- **Раздельные туннели** — маршрутизация по процессам (`.exe`), доменам, суффиксам, IP и CIDR: отправка в выбранную страну/сервер, напрямую (`DIRECT`) или блокировка (`Kill-Switch`). Поддерживаются режим «Всегда включён», избранное и архив скрытых туннелей.
- **Диспетчер соединений** — просмотр активных потоков в реальном времени, быстрое переназначение трафика в нужный туннель и заморозка списка при удержании `Ctrl` (с поддержкой прокрутки `Ctrl + Wheel`).
- **Режим раздачи с телефона (LTE)** — переключение на совместимые узлы и параметры маршрутизации при работе через мобильный хотспот.
- **Защищённое хранение подписки** — URL подписки не хранится в открытом виде в `config.json`, а шифруется через Windows DPAPI (`DataProtectionScope.CurrentUser`) в `%LOCALAPPDATA%\CarbonVPN\subscription.dat`.
- **Системный трей и автозапуск** — сворачивание в трей с нативным тёмным контекстным меню и тихий автозапуск через Планировщик заданий Windows.

## Установка (Windows 10 / 11 x64)

- **Установщик (рекомендуется):** скачайте `CarbonVPN-Setup-1.0.0-win-x64.exe` со страницы [Releases](https://github.com/MisterAnchous/CarbonVPN/releases/latest) и запустите. Сборка автономная (self-contained) — отдельная установка .NET Runtime не требуется, создаются ярлыки в меню «Пуск» и на Рабочем столе, поддерживается корректное удаление через параметры Windows.
- **Портативная версия:** скачайте `CarbonVPN-v1.0.0-win-x64.zip`, распакуйте и запустите `CarbonVPN.exe` (требуется [.NET 10 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/10.0)).

## Требования для сборки

- **ОС:** Windows 10 / 11 (x64) с установленным Microsoft Edge WebView2 Runtime.
- **.NET:** [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0).
- **Frontend:** [Node.js](https://nodejs.org/) (LTS) и `npm`.
- **Ядро и гео-базы:** в каталоге `runtime/` (не входит в репозиторий) должны лежать:
  - `mihomo.exe` — сборка ядра mihomo для Windows x64;
  - `geoip.dat`, `geosite.dat`, `Country.mmdb`, `ASN.mmdb` — актуальные гео-базы для правил маршрутизации.

## Сборка

1. Соберите веб-интерфейс (артефакты автоматически попадут в `src/CarbonVPN.App/wwwroot/`):

```powershell
cd ui
npm install
npm run build
cd ..
```

2. Поместите `mihomo.exe` и гео-базы в папку `runtime/` в корне репозитория.

3. Соберите приложение в конфигурации `Release`:

```powershell
dotnet build CarbonVPN.sln -c Release
```

Готовый билд находится в `src/CarbonVPN.App/bin/x64/Release/net10.0-windows/`.

4. *(Опционально)* Соберите автономный Windows-установщик (требуется [Inno Setup 6](https://jrsoftware.org/isinfo.php)):

```powershell
.\scripts\Build-Installer.ps1 -Version 1.0.0
```

Готовый файл появится в `out/CarbonVPN-Setup-1.0.0-win-x64.exe`.

## Запуск

- **Обычный режим:** запустите `CarbonVPN.exe` (для создания и управления TUN-адаптером требуются права администратора). Вставьте URL подписки во вкладке **«Главная»** или **«Настройки»** и нажмите **«Сохранить и загрузить»**.
- **Безопасный предпросмотр UI (без создания TUN и прав администратора):**

```powershell
CarbonVPN.exe --preview
```

- **Флаги командной строки:**
  - `--start-on-launch` — автоматический запуск ядра при старте;
  - `--minimized` — запуск свёрнутым в трей;
  - `--preview` — запуск интерфейса без сетевого ядра и TUN.

## Тесты

```powershell
dotnet test CarbonVPN.sln -c Release --no-build --filter "FullyQualifiedName!~LiveIsolatedMihomoIntegrationTests"
```

Для запуска интеграционных тестов с локальным файлом подписки задайте переменную окружения `CARBONVPN_TEST_SUBSCRIPTION_FILE` с путём к файлу.

## Структура проекта

- `src/CarbonVPN.Core/` — генерация конфигурации `mihomo`, управление ядром, парсинг подписок, DPAPI-хранилище, детектор конфликтов.
- `src/CarbonVPN.App/` — WPF-оболочка, мост WebView2 IPC, иконка и меню системного трея.
- `ui/` — интерфейс на React 19, TypeScript, Tailwind CSS v4 и Vite.
- `tests/CarbonVPN.Tests/` — модульные и интеграционные тесты.
- `installer/` — скрипт Inno Setup 6 для сборки установщика Windows 10/11.
- `scripts/` — скрипты сборки установщика, деплоя и предпросмотра UI.

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
