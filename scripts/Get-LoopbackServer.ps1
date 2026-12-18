# Test-only binary, never included in the Windows app or installation payload.
# Verify the upstream archive before extraction. No configuration or process is started.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Join-Path (Split-Path -Parent $PSScriptRoot) 'artifacts'
[void][IO.Directory]::CreateDirectory($root)
$folder = 'sing-box-1.14.9-windows-amd64'
$archive = Join-Path $root 'singbox-win.zip'
$digest = '51FE912F6B357ACA1863A747E9E521603C922FDC1557EECBEF5F1271186C76F1'
$binaryDigest = '3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C'
$bin = Join-Path $root "sbox-win\$folder\sing-box.exe"
if (-not (Test-Path -LiteralPath $archive)) {
    $uri = "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/$folder.zip"
    $temp = Join-Path $root ("test-server-" + [Guid]::NewGuid().ToString('N') + ".tmp")
    try {
        Invoke-WebRequest -Uri $uri -OutFile $temp -TimeoutSec 120 -MaximumRetryCount 2
        if ((Get-FileHash -LiteralPath $temp).Hash -ne $digest) { throw 'Unexpected test archive.' }
        Move-Item -LiteralPath $temp -Destination $archive
    } finally {
        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp }
    }
}
if ((Get-FileHash -LiteralPath $archive).Hash -ne $digest) { throw 'Test archive verification failed.' }
if (-not (Test-Path -LiteralPath $bin)) {
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        $entry = $zip.GetEntry("$folder/sing-box.exe")
        if (-not $entry) { throw 'Missing test server.' }
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $bin))
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $bin, $false)
    } finally { $zip.Dispose() }
}
if ((Get-FileHash -LiteralPath $bin).Hash -ne $binaryDigest) { throw 'Unexpected test executable.' }
return $bin
