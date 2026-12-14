# Rebuild the separately licensed mihomo executable from a clean pinned tree.
[CmdletBinding()]
param([string]$Upstream, [switch]$SourcePackage = $true)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$revision = '0455d0d28c4526937380505153e65a843d8612e8'
$stage = Join-Path $root 'artifacts\core'
[void][IO.Directory]::CreateDirectory($stage)
function Assert-ToolResult([string]$operation) {
    if ($LASTEXITCODE -ne 0) { throw "$operation failed ($LASTEXITCODE)" }
}
if (-not $Upstream) {
    $Upstream = Join-Path $stage 'upstream'
    if (-not (Test-Path -LiteralPath $Upstream)) {
        git -c core.autocrlf=false clone --depth=1 --branch v1.19.34 https://github.com/MetaCubeX/mihomo.git $Upstream
        Assert-ToolResult 'git clone'
    }
}
$Upstream = (Resolve-Path -LiteralPath $Upstream).Path
if ((git -C $Upstream rev-parse HEAD) -ne $revision) { throw 'Expected upstream mihomo v1.19.34' }
$src = Join-Path $stage ('source-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($src)
$env:CGO_ENABLED = '0'
$env:GOAMD64 = 'v1'
$env:GOARCH = 'amd64'
$env:GOOS = 'windows'
$env:GOTOOLCHAIN = 'local'
Push-Location $src
try {
    git -c core.autocrlf=false -C $Upstream archive --format=tar --output="$src\original.tar" $revision
    Assert-ToolResult 'git archive'
    tar.exe -xf original.tar
    Assert-ToolResult 'tar'
    Remove-Item -LiteralPath "$src\original.tar"
    # Keep git apply rooted in the archive even when it lives in an ignored directory.
    $previousCeiling = $env:GIT_CEILING_DIRECTORIES
    try {
        $env:GIT_CEILING_DIRECTORIES = $stage
        git -c core.autocrlf=false apply --no-index "$root\core\hooks.patch"
        Assert-ToolResult 'git apply'
    }
    finally { $env:GIT_CEILING_DIRECTORIES = $previousCeiling }
    if (-not (Select-String -Path 'hub/route/server.go' -SimpleMatch 'carbonRouter()' -Quiet)) {
        throw 'Controller patch was not applied'
    }
    Copy-Item -Path "$root\core\overlay\*" -Destination $src -Recurse -Force
    go version
    go mod download
    Assert-ToolResult 'go mod download'
    go mod verify
    Assert-ToolResult 'go mod verify'
    go mod vendor
    Assert-ToolResult 'go mod vendor'
    go test -mod=vendor -tags with_gvisor ./component/carbon ./hub/route
    Assert-ToolResult 'counter, DNS, and controller security tests'
    go build -mod=vendor -buildvcs=false -tags with_gvisor -trimpath -ldflags '-X github.com/metacubex/mihomo/constant.Version=v1.19.34-carbon.5 -w -s -buildid=' -o "$stage\mihomo.next.exe" .
    Assert-ToolResult 'go build'
    if ($SourcePackage) {
        Copy-Item -LiteralPath "$root\core\BUILD.md" -Destination 'CARBONVPN.md'
        . "$PSScriptRoot/New-DeterministicZip.ps1"
        New-DeterministicZip $src "$stage\mihomo-carbon-source.next.zip"
        Move-Item -LiteralPath "$stage\mihomo-carbon-source.next.zip" -Destination "$stage\mihomo-carbon-source.zip" -Force
    }
    Copy-Item -LiteralPath 'LICENSE' -Destination "$stage\mihomo-LICENSE.txt"
    Move-Item -LiteralPath "$stage\mihomo.next.exe" -Destination "$stage\mihomo.exe" -Force
    Get-FileHash -LiteralPath "$stage\mihomo.exe" -Algorithm SHA256
}
finally {
    Pop-Location
    $resolved = (Resolve-Path -LiteralPath $src).Path
    if ((Split-Path -Parent $resolved) -eq $stage -and (Split-Path -Leaf $resolved) -match '^source-[0-9a-f]{32}$') {
        Remove-Item -Recurse -Force -LiteralPath $resolved
    }
}
