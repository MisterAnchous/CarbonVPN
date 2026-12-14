# CarbonVPN core · v1.19.34-carbon.5

The Windows client talks to a separate mihomo process over an authenticated local HTTP API. The core is based on [MetaCubeX/mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/tree/0455d0d28c4526937380505153e65a843d8612e8), revision `0455d0d28c4526937380505153e65a843d8612e8`. The core and CarbonVPN modifications are distributed under [GNU GPL v3](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/LICENSE). The CarbonVPN overlay files carry `GPL-3.0-only` headers. The Windows client's MIT license is separate.

## Changes to upstream

- CarbonVPN modifications started on 13 December 2026. The local endpoints `/carbon/traffic`, `/carbon/dns` and `/carbon/main` provide TCP and UDP counters, on-demand DNS inspection and the main route. Counters track actual proxy exits from the CarbonVPN catalog. Totals can differ from subscription usage.
- In `carbon.2`, `/carbon/main` returns the exit ID in `id` and the first node in `firstHop` when they differ. With `resolve=1`, `addresses` contains first-hop addresses. Guard permits a probe to the first hop and verifies the exit through the chain.
- In `carbon.3`, `tls-fragment` adds the `enabled`, `length` and `interval` options for compatible outbound TCP/TLS connections. It splits the initial ClientHello into TLS handshake records, disabling Nagle and introducing a randomized delay between fragments.
- In `carbon.4`, the local REST controller is locked down for privileged service isolation: `/upgrade`, `/restart`, `/storage`, `/providers/*`, `/debug`, `/ui`, `PATCH /configs`, `POST /configs/geo`, and non-loopback/TLS/unix/pipe controllers are disabled; `PUT /configs` rejects inline `payload` and non-active file paths; `ntp.write-to-system` and auto geo/UI downloads are disabled; CORS is disabled and `Origin`/`Host` headers plus mandatory Bearer authentication are enforced.
- In `carbon.5`, `tlsFragmentConn` restores zero-copy splice unwrapping (`Upstream`, `ReaderReplaceable`, `WriterReplaceable`, `WriterPossiblyReplaceable`), removes mutex-held blocking waits in favor of deadline/close-aware cancellation, handles split TLS ClientHello header writes, fixes DNS inspector upstream source preservation across singleflight deduplication, and caches the local calendar day for per-packet traffic counters.

## Build and distribute

From the CarbonVPN checkout, run `./scripts/Build-CarbonCore.ps1 -SourcePackage` in PowerShell 7 with Git and Go 1.26.11 on Windows x64. The script tests and builds in an isolated directory. Package `artifacts/core/mihomo.exe` and `artifacts/core/mihomo-LICENSE.txt` together under `runtime/`. Attach the matching `artifacts/core/mihomo-carbon-source.zip` to the same release as a separate download. It includes the modified source, vendored dependencies, upstream LICENSE and these instructions as `CARBONVPN.md`.

## Offline rebuild from the source archive

Extract the archive, open PowerShell in the directory containing `go.mod` and use the same Go version.

```powershell
$env:GOTOOLCHAIN='local'
$env:CGO_ENABLED='0'
$env:GOOS='windows'
$env:GOARCH='amd64'
$env:GOAMD64='v1'
go test -mod=vendor -tags with_gvisor ./component/carbon ./hub/route
go build -mod=vendor -buildvcs=false -tags with_gvisor -trimpath -ldflags '-X github.com/metacubex/mihomo/constant.Version=v1.19.34-carbon.5 -w -s -buildid=' -o mihomo.exe .
```
