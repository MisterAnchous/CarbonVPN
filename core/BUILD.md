# CarbonVPN · mihomo 1.19.34

Модификации от 13 декабря 2026 года распространяются вместе с ядром по GNU GPL v3. Лицензия приведена в LICENSE исходников mihomo. Исходная ревизия MetaCubeX/mihomo — `0455d0d28c4526937380505153e65a843d8612e8`. Приложение общается с отдельным процессом через локальный HTTP API с обязательной авторизацией.

Добавлены счётчики фактических потоков TCP и UDP, журнал DNS по запросу и локальные методы `/carbon/traffic`, `/carbon/dns` и `/carbon/main`. Счётчики относятся только к фактическому выходу через прокси из каталога CarbonVPN. Приложение хранит суммарное число байтов, это значение может отличаться от расчётов провайдера.

Из репозитория CarbonVPN запустите в PowerShell 7 с Git и Go 1.26.11 для Windows x64 в PATH команду `./scripts/Build-CarbonCore.ps1 -SourcePackage`. Проверки и сборка проходят в отдельном каталоге. При распространении приложите архив соответствующих исходников из `artifacts/core` и лицензию к пакету с исполняемым файлом.

Для автономной сборки из распакованного архива исходников с vendored-зависимостями выполните в PowerShell следующие команды.

```powershell
$env:CGO_ENABLED='0'
$env:GOOS='windows'
$env:GOARCH='amd64'
$env:GOAMD64='v1'
go test -mod=vendor -tags with_gvisor ./component/carbon
go build -mod=vendor -buildvcs=false -tags with_gvisor -trimpath -ldflags '-X github.com/metacubex/mihomo/constant.Version=v1.19.34-carbon.1 -w -s -buildid=' -o mihomo.exe .
```
