# Rebuild or verify the separately licensed mihomo executable from the pinned upstream manifest (core/upstream.json).
[CmdletBinding()]
param(
    [string]$Upstream,
    [string]$CandidateCommit,
    [switch]$AllowCandidateUpstream,
    [switch]$CheckPatchOnly,
    [switch]$SourcePackage = $true
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifestPath = Join-Path $root 'core\upstream.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw "Missing core upstream manifest: $manifestPath"
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$pinnedRevision = [string]$manifest.upstreamCommit
$pinnedTag = [string]$manifest.upstreamTag
$upstreamRepo = [string]$manifest.upstreamRepo
$coreVersion = [string]$manifest.version
$patchPath = Join-Path $root ([string]$manifest.patchFile)
$overlayPath = Join-Path $root ([string]$manifest.overlayDir)

$stage = Join-Path $root 'artifacts\core'
[void][IO.Directory]::CreateDirectory($stage)

function Assert-ToolResult([string]$operation) {
    if ($LASTEXITCODE -ne 0) { throw "$operation failed ($LASTEXITCODE)" }
}

if (-not $Upstream) {
    $Upstream = Join-Path $stage 'upstream'
    if (-not (Test-Path -LiteralPath $Upstream)) {
        git -c core.autocrlf=false clone --depth=1 --branch $pinnedTag $upstreamRepo $Upstream
        Assert-ToolResult 'git clone'
    }
}
$Upstream = (Resolve-Path -LiteralPath $Upstream).Path

$targetRevision = if ($CandidateCommit) { $CandidateCommit } else { $pinnedRevision }
$actualHead = (git --no-replace-objects -C $Upstream rev-parse HEAD).Trim()
Assert-ToolResult 'git rev-parse HEAD'

if (-not $AllowCandidateUpstream -and -not $CandidateCommit) {
    if ($actualHead -ne $pinnedRevision) {
        throw "Expected pinned upstream mihomo $pinnedTag ($pinnedRevision), got $actualHead. Pass -AllowCandidateUpstream or -CandidateCommit to evaluate a candidate update on a separate branch."
    }
}
elseif ($CandidateCommit) {
    $resolvedCandidate = (git --no-replace-objects -C $Upstream rev-parse --verify "$CandidateCommit^{commit}").Trim()
    Assert-ToolResult "git rev-parse $CandidateCommit"
    $targetRevision = $resolvedCandidate
}
else {
    $targetRevision = $actualHead
}

$src = Join-Path $stage ('source-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($src)
$env:CGO_ENABLED = '0'
$env:GOAMD64 = 'v1'
$env:GOARCH = 'amd64'
$env:GOOS = 'windows'
$env:GOTOOLCHAIN = 'local'

Push-Location $src
try {
    git --no-replace-objects -c core.autocrlf=false -C $Upstream archive --format=tar --output="$src\original.tar" $targetRevision
    Assert-ToolResult 'git archive'
    tar.exe -xf original.tar
    Assert-ToolResult 'tar'
    Remove-Item -LiteralPath "$src\original.tar"

    # Keep git apply rooted in the archive even when it lives in an ignored directory.
    $previousCeiling = $env:GIT_CEILING_DIRECTORIES
    try {
        $env:GIT_CEILING_DIRECTORIES = $stage
        git -c core.autocrlf=false apply --check --no-index $patchPath
        Assert-ToolResult 'git apply --check'
        git -c core.autocrlf=false apply --no-index $patchPath
        Assert-ToolResult 'git apply'
    }
    finally { $env:GIT_CEILING_DIRECTORIES = $previousCeiling }

    foreach ($hook in $manifest.requiredHooks) {
        $relFile = [string]$hook.file
        $needle = [string]$hook.contains
        if (-not (Test-Path -LiteralPath $relFile -PathType Leaf)) {
            throw "Required patched file missing: $relFile"
        }
        if (-not (Select-String -Path $relFile -SimpleMatch $needle -Quiet)) {
            throw "Required CarbonVPN hook '$needle' was not found in '$relFile' after applying patch."
        }
    }

    if ($CheckPatchOnly) {
        Write-Host "Patch check OK: hooks.patch applies cleanly to $targetRevision and all $($manifest.requiredHooks.Count) required hooks are present."
        return
    }

    Copy-Item -Path "$overlayPath\*" -Destination $src -Recurse -Force
    go version
    go mod download
    Assert-ToolResult 'go mod download'
    go mod verify
    Assert-ToolResult 'go mod verify'
    go mod vendor
    Assert-ToolResult 'go mod vendor'
    go test -mod=vendor -tags with_gvisor -count=1 ./component/carbon ./hub/route ./adapter/outbound
    Assert-ToolResult 'counter, DNS, TLS fragment, controller and outbound tests'
    $ldFlags = "-X github.com/metacubex/mihomo/constant.Version=$coreVersion -w -s -buildid="
    go build -mod=vendor -buildvcs=false -tags with_gvisor -trimpath -ldflags $ldFlags -o "$stage\mihomo.next.exe" .
    Assert-ToolResult 'go build'
    if ($SourcePackage) {
        Copy-Item -LiteralPath "$root\core\BUILD.md" -Destination 'CARBONVPN.md'
        Copy-Item -LiteralPath $manifestPath -Destination 'CARBONVPN-UPSTREAM.json'
        . "$PSScriptRoot/New-DeterministicZip.ps1"
        New-DeterministicZip $src "$stage\mihomo-carbon-source.next.zip"
        Move-Item -LiteralPath "$stage\mihomo-carbon-source.next.zip" -Destination "$stage\mihomo-carbon-source.zip" -Force
    }
    Copy-Item -LiteralPath 'LICENSE' -Destination "$stage\mihomo-LICENSE.txt"
    Move-Item -LiteralPath "$stage\mihomo.next.exe" -Destination "$stage\mihomo.exe" -Force
    $hash = Get-FileHash -LiteralPath "$stage\mihomo.exe" -Algorithm SHA256
    $coreManifest = [ordered]@{
        version          = $coreVersion
        upstreamTag      = $pinnedTag
        upstreamCommit   = $targetRevision
        minClientVersion = [string]$manifest.minClientVersion
        goVersion        = [string]$manifest.goVersion
        sha256           = $hash.Hash
        builtUtc         = [DateTime]::UtcNow.ToString('O')
    }
    $coreManifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$stage\core-manifest.json" -Encoding utf8
    $hash
}
finally {
    Pop-Location
    $resolved = (Resolve-Path -LiteralPath $src).Path
    if ((Split-Path -Parent $resolved) -eq $stage -and (Split-Path -Leaf $resolved) -match '^source-[0-9a-f]{32}$') {
        Remove-Item -Recurse -Force -LiteralPath $resolved
    }
}
