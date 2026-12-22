# CarbonVPN core · v1.19.34-carbon.12

The Windows client talks to a separate mihomo process over an authenticated local HTTP API. The core is based on [MetaCubeX/mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/tree/0455d0d28c4526937380505153e65a843d8612e8), revision `0455d0d28c4526937380505153e65a843d8612e8` (pinned in `core/upstream.json`). The core and CarbonVPN modifications are distributed under [GNU GPL v3](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/LICENSE). The CarbonVPN overlay files carry `GPL-3.0-only` headers. The Windows client's MIT license is separate.

## Changes to upstream

- CarbonVPN modifications started on 13 December 2026. The local endpoints `/carbon/traffic`, `/carbon/dns` and `/carbon/main` provide TCP and UDP counters, on-demand DNS inspection and the main route. Counters track actual proxy exits from the CarbonVPN catalog. Totals can differ from subscription usage.
- In `carbon.2`, `/carbon/main` returns the exit ID in `id` and the first node in `firstHop` when they differ. With `resolve=1`, `addresses` contains first-hop addresses. Guard permits a probe to the first hop and verifies the exit through the chain.
- In `carbon.3`, `tls-fragment` adds the `enabled`, `length` and `interval` options for compatible outbound TCP/TLS connections. It splits the initial ClientHello into TLS handshake records, disabling Nagle and introducing a randomized delay between fragments.
- In `carbon.4`, the local REST controller is locked down for privileged service isolation: `/upgrade`, `/restart`, `/storage`, `/providers/*`, `/debug`, `/ui`, `PATCH /configs`, `POST /configs/geo`, and non-loopback/TLS/unix/pipe controllers are disabled; `PUT /configs` rejects inline `payload` and non-active file paths; `ntp.write-to-system` and auto geo/UI downloads are disabled; CORS is disabled and `Origin`/`Host` headers plus mandatory Bearer authentication are enforced.
- In `carbon.5`, `tlsFragmentConn` restores zero-copy splice unwrapping (`Upstream`, `ReaderReplaceable`, `WriterReplaceable`, `WriterPossiblyReplaceable`), removes mutex-held blocking waits in favor of deadline/close-aware cancellation, handles split TLS ClientHello header writes, fixes DNS inspector upstream source preservation across singleflight deduplication, and caches the local calendar day for per-packet traffic counters.
- In `carbon.6`, `tlsFragmentConn` serializes `SetDeadline`/`SetWriteDeadline` via `deadlineMu` to prevent socket vs internal deadline inversion, returns accurate written byte counts and keeps `WriterReplaceable()` false after partial ClientHello write errors (while allowing clean retry when zero bytes were transmitted), retries `TCP_NODELAY` right after the first fragment for lazy TCP Fast Open (`tfo: true`) sockets, wraps DNS `trace.End` in `defer` inside `dns/service.go`, and rejects portless loopback `Host` headers when the controller listens on a non-80 port.

- In `carbon.7`, authenticated `PUT /carbon/limits` replaces local per-executable speed limits. TCP and UDP share one clock per direction across all tracked routes, including DIRECT. Limits apply to payload bytes and can be changed on open connections.
- In `carbon.8`, authenticated `GET /carbon/health` consumes short-lived group hints and samples existing flow counters. Authenticated `POST /carbon/game` checks selected UDP proxies against fixed regional STUN targets. Managed UDP routes reject unsupported transports. The TUN and SOCKS UDP NAT key includes the destination to keep separate rules on one source socket independent.
- Exit checks with an explicit expected status fail on a different HTTP response. Upstream recorded this difference in the URL-specific health history but returned a positive delay to the caller.
- In `carbon.9`, `/carbon/health` identifies the Gemini and Antigravity routes separately, including unanswered TCP handshakes and requests that close before the next sample. Private probes never contribute failure hints. The client verifies a hint before making a routing decision.

- In `carbon.10`, configuration changes recheck both open and in-flight flows against the new policy and endpoint identities. Unsupported UDP fails closed for every matched outbound, including provider groups.

- In `carbon.11`, `GET /version` reports `listenersReady` after all configured local listeners have been bound. The client retries once with new ports on a bind conflict. A reload that fails to bind returns HTTP 409.

- In `carbon.12`, WireGuard waits for the userspace device and its peers to start before accepting the first packet. A failed bind prevents the adapter from becoming ready.

## Managed upstream update workflow

1. Keep upstream metadata pinned in `core/upstream.json` (`upstreamTag`, `upstreamCommit`, `carbonRevision`, `version`, `goVersion`, `minClientVersion`, `requiredHooks`).
2. To evaluate a new stable upstream mihomo tag on a separate branch:
   ```powershell
   .\scripts\Build-CarbonCore.ps1 -CheckPatchOnly -Upstream <candidate-clone> -AllowCandidateUpstream
   ```
   This verifies `git apply --check` on `core/hooks.patch` and confirms every required security/observability hook is present before compiling.
3. Update `core/upstream.json`, rebuild the isolated binary and source archive with `.\scripts\Build-CarbonCore.ps1 -SourcePackage`, then run the full fork gate:
   ```powershell
   .\scripts\Test-CarbonForkUpdate.ps1
   ```
   The gate checks client/core/CI version alignment, patch applicability, Go unit tests (`./component/carbon` and `./hub/route`), `mihomo.exe -v`, and black-box loopback verification (`scripts/Test-CarbonCore.py`: REST hardening, `/carbon/traffic`, `/carbon/dns`, `/carbon/main` chain detection, and wire-level TLS ClientHello fragmentation).
4. Ship matching `artifacts/core/mihomo.exe`, `artifacts/core/mihomo-LICENSE.txt`, and `artifacts/core/mihomo-carbon-source.zip` together with the compatible CarbonVPN client version (`>= minClientVersion`).

## Build and distribute

From the CarbonVPN checkout, run `./scripts/Build-CarbonCore.ps1 -SourcePackage` in PowerShell 7 with Git and Go 1.26.11 on Windows x64. The script tests and builds in an isolated directory. Package `artifacts/core/mihomo.exe` and `artifacts/core/mihomo-LICENSE.txt` together under `runtime/`. Attach the matching `artifacts/core/mihomo-carbon-source.zip` to the same release as a separate download. It includes the modified source, vendored dependencies, upstream LICENSE, `CARBONVPN-UPSTREAM.json`, and these instructions as `CARBONVPN.md`.

## Offline rebuild from the source archive

Extract the archive, open PowerShell in the directory containing `go.mod` and use the same Go version.

```powershell
$env:GOTOOLCHAIN='local'
$env:CGO_ENABLED='0'
$env:GOOS='windows'
$env:GOARCH='amd64'
$env:GOAMD64='v1'
go test -mod=vendor -tags with_gvisor ./component/carbon ./hub/route ./adapter/outbound
go build -mod=vendor -buildvcs=false -tags with_gvisor -trimpath -ldflags '-X github.com/metacubex/mihomo/constant.Version=v1.19.34-carbon.12 -w -s -buildid=' -o mihomo.exe .
```
