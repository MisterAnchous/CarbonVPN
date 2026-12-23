# Run on Windows with the packaged portable ZIP. Every operation targets a new disposable directory.
param(
    [Parameter(Mandatory)][string]$ReleaseDir,
    [string]$Baselines,
    [switch]$TestSetup,
    [string]$ReportDir = (Join-Path $PSScriptRoot '..\artifacts\upgrades')
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/Update-Payload.ps1"
$release = Get-Content (Join-Path $ReleaseDir 'release.json') -Raw | ConvertFrom-Json
$zip = Join-Path $ReleaseDir "CarbonVPN-v$($release.version)-win-x64.zip"
$ReportDir = [IO.Directory]::CreateDirectory($ReportDir).FullName
$scratch = [IO.Directory]::CreateTempSubdirectory('CarbonUpgrade-')
$source = $scratch.CreateSubdirectory('staged').FullName
$baselineHashes = [ordered]@{
    '2.1.0' = 'e6555d2e70a39850e406e4949cc7964797f4c3622a7e8fc1306e0757634dea2d'
    '2.1.1' = 'dff366ac4dbb5435945382ac4a2a985ecb2efe47fac169132f48e1aaccb755bf'
    '2.1.2' = 'd0ed3a25484dfb49ddbf921097850ce9e3d099d296109292bde206bf701a3be8'
    '2.1.3' = '27c3f6a28b695dbb7ea79220d59a29250943a8ce499015f399a71919e52a91a4'
    '2.1.4' = '108a0605f5a8ecce84cec19747e07eb8db665c81ec159e97d8efdfa37218f0bf'
    '2.1.6' = '20623d57a66005e3735b77a5f3c0fb72c62e4761c5058474bdbfcc6ec1b388c8'
    '2.2.0' = '40c1774c3bbf01e624cae35cfd3554c23f912bbc12c966e32bb38d2493473c8b'
}

function Test-Window([string]$Directory, [string]$Case, [switch]$ExpectFailure) {
    $exe = Join-Path $Directory 'CarbonVPN.exe'
    $report = Join-Path $ReportDir "$Case.json"
    $shot = Join-Path $ReportDir "$Case.png"
    [IO.File]::Delete($report)
    [IO.File]::Delete($shot)
    $psi = [Diagnostics.ProcessStartInfo]::new($exe)
    $psi.WorkingDirectory = $Directory
    $psi.UseShellExecute = $false
    $psi.WindowStyle = 'Hidden'
    $psi.Environment.Remove('CARBONVPN_TEST_SUBSCRIPTION_FILE') | Out-Null
    $psi.Environment['CARBONVPN_DATA_DIR'] = Join-Path $scratch.FullName "data-$Case"
    $psi.Environment['WEBVIEW2_USER_DATA_FOLDER'] = Join-Path $scratch.FullName "web-$Case"
    foreach ($arg in '--self-test','--report',$report,'--screenshot',$shot) { $psi.ArgumentList.Add($arg) }
    $proc = [Diagnostics.Process]::Start($psi)
    try {
        if (!$proc.WaitForExit(48000)) { throw "$Case hung." }
        $r = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
        if ($r.coreRunning) { throw 'Self-test started a core.' }
        if ($ExpectFailure) {
            if (!$proc.ExitCode -or $r.ok -or $r.uiReadyReceived) { throw "$Case accepted incomplete UI." }
        } elseif ($proc.ExitCode -or !$r.ok -or !$r.uiReadyReceived -or !$r.ipcGetStateVerified -or
            !$r.isSelfTestMode -or !(Test-Path -LiteralPath $shot)) { throw "$Case failed: $($r.error)" }
        if (!$ExpectFailure) {
            python "$PSScriptRoot/Test-DesktopPreview.py" --validate-shot $shot
            if ($LASTEXITCODE) { throw "$Case failed screenshot validation." }
        }
        Write-Host "$Case OK"
    } finally { $proc.Dispose() }
}

function Test-SetupUpgrade {
    if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Requires a disposable hosted runner.' }
    $dir = Join-Path $scratch.FullName 'Тест обновления\CarbonVPN'
    # Preserve coverage of the updater before the 2.1.2 migration.
    $baseline = '2.1.1'
    $installer = "CarbonVPN-Setup-$baseline-win-x64.exe"
    $old = Join-Path $scratch.FullName $installer
    Invoke-WebRequest "https://github.com/MisterAnchous/CarbonVPN/releases/download/v$baseline/$installer" -OutFile $old -MaximumRetryCount 3
    if ((Get-FileHash $old -Algorithm SHA256).Hash -ne '8020ff63f09a28297518caf005d416610b96e50541b40df9b99c4c11e38442a1') {
      throw 'Unexpected baseline installer.'
    }
    $version = $release.version
    $exe = Join-Path $dir 'CarbonVPN.exe'
    $marker = Join-Path $dir 'keep.txt'
    function Install-CarbonTestPackage([string]$path, [string]$expected, [switch]$ReusePath) {
      # Silent Setup skips UI launch. This custom path never installs the TUN service.
      $arguments = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-')
      if (!$ReusePath) { $arguments += ('/DIR="' + $dir + '"') }
      $process = Start-Process $path -WindowStyle Hidden -Wait -PassThru -ArgumentList $arguments
      if ($process.ExitCode -ne 0) { throw "Setup failed ($($process.ExitCode))." }
      $actual = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion.Split('+')[0]
      if ($actual -ne $expected) { throw "Expected $expected, found $actual." }
    }
    Install-CarbonTestPackage $old $baseline
    Set-Content -LiteralPath $marker -Value 'preserve'
    $previousSetup = Join-Path $scratch.FullName 'CarbonVPN-Setup-2.1.3-win-x64.exe'
    Invoke-WebRequest 'https://github.com/MisterAnchous/CarbonVPN/releases/download/v2.1.3/CarbonVPN-Setup-2.1.3-win-x64.exe' -OutFile $previousSetup -MaximumRetryCount 3
    if ((Get-CarbonHash $previousSetup) -ne 'ad355b32295804bb886e177998cd405e23bb4cbaf1dec0d810f9d3e0dcbca323') {
        throw 'Unexpected 2.1.3 installer.'
    }
    Install-CarbonTestPackage $previousSetup '2.1.3'
    $previousSetup = Join-Path $scratch.FullName 'CarbonVPN-Setup-2.1.4-win-x64.exe'
    Invoke-WebRequest 'https://github.com/MisterAnchous/CarbonVPN/releases/download/v2.1.4/CarbonVPN-Setup-2.1.4-win-x64.exe' -OutFile $previousSetup -MaximumRetryCount 3
    if ((Get-CarbonHash $previousSetup) -ne '25c87b4910380b8a1cf689af7913b7b72faa635fb1498231f49b0dfe8c52f5e7') {
        throw 'Unexpected 2.1.4 installer.'
    }
    Install-CarbonTestPackage $previousSetup '2.1.4'
    $previousSetup = Join-Path $scratch.FullName 'CarbonVPN-Setup-2.1.6-win-x64.exe'
    Invoke-WebRequest 'https://github.com/MisterAnchous/CarbonVPN/releases/download/v2.1.6/CarbonVPN-Setup-2.1.6-win-x64.exe' -OutFile $previousSetup -MaximumRetryCount 3
    if ((Get-CarbonHash $previousSetup) -ne 'b3ccc32a87bc3b15f3efb48cc05a54813fbdc5a4143e4b03751e72f9256ca90d') {
        throw 'Unexpected 2.1.6 installer.'
    }
    Install-CarbonTestPackage $previousSetup '2.1.6'
    $previousSetup = Join-Path $scratch.FullName 'CarbonVPN-Setup-2.2.0-win-x64.exe'
    Invoke-WebRequest 'https://github.com/MisterAnchous/CarbonVPN/releases/download/v2.2.0/CarbonVPN-Setup-2.2.0-win-x64.exe' -OutFile $previousSetup -MaximumRetryCount 3
    if ((Get-CarbonHash $previousSetup) -ne '4af25223f824b61de1627ea2f296379f8dfc3882d7f5b31e89e48a1a5fd4c5b2') {
        throw 'Unexpected 2.2.0 installer.'
    }
    Install-CarbonTestPackage $previousSetup '2.2.0'
    $candidate = (Resolve-Path (Join-Path $ReleaseDir "CarbonVPN-Setup-$version-win-x64.exe")).Path
    Install-CarbonTestPackage $candidate $version -ReusePath
    if ([IO.File]::ReadAllText((Join-Path $dir 'CarbonVPN.mode')) -cne 'installer') { throw 'Incorrect Setup mode.' }
    Install-CarbonTestPackage $candidate $version
    if ((Get-Content -LiteralPath $marker) -ne 'preserve') { throw 'Unrelated file changed.' }
    if (@(Get-ChildItem -LiteralPath $dir -Recurse -Filter CarbonVPN.exe).Count -ne 1) { throw 'Duplicate client.' }
    $null = Read-CarbonPayload $dir
    Test-Window $dir 'setup-upgrade'
}

try {
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $source)
    $expected = Read-CarbonPayload $source -Exact
    if ([IO.File]::ReadAllText((Join-Path $source 'CarbonVPN.mode')) -cne 'portable') { throw 'Incorrect Portable mode.' }
    Test-Window $source 'clean'
    if ($TestSetup) { Test-SetupUpgrade }
    # A same-size edit outside the web root must fail even if the UI can still render.
    $core = Join-Path $source 'runtime\mihomo.exe'
    $file = [IO.File]::Open($core, 'Open', 'ReadWrite')
    try {
        $first = $file.ReadByte()
        $file.Position = 0
        $file.WriteByte($first -bxor 1)
    } finally { $file.Dispose() }
    Test-Window $source 'changed-runtime' -ExpectFailure
    $file = [IO.File]::OpenWrite($core)
    try { $file.WriteByte($first) } finally { $file.Dispose() }
    foreach ($case in @($baselineHashes.Keys) + 'mixed') {
        $v = if ($case -eq 'mixed') { '2.1.2' } else { $case }
        $filename = "CarbonVPN-v$v-win-x64.zip"
        if ($Baselines) {
            $archive = Join-Path $Baselines "$($v.Replace('.',''))-public\$filename"
        } else {
            # 2.1.2 is retained offline for the final pre-publication matrix.
            if ($v -eq '2.1.2') {
                Write-Warning "SKIP from-$case. The 2.1.2 archive was withdrawn. Full matrix requires -Baselines."
                continue
            }
            $archive = Join-Path $scratch.FullName $filename
            Invoke-WebRequest "https://github.com/MisterAnchous/CarbonVPN/releases/download/v$v/$filename" -OutFile $archive -MaximumRetryCount 3
        }
        if ((Get-CarbonHash $archive) -ne $baselineHashes[$v]) { throw "Unexpected baseline $v." }
        $target = $scratch.CreateSubdirectory("upgrade-$case").FullName
        [IO.Compression.ZipFile]::ExtractToDirectory($archive, $target)
        if ($v -eq '2.1.1') { $previous = [IO.File]::ReadAllBytes((Join-Path $target 'wwwroot\index.html')) }
        if ($case -eq 'mixed') {
            # Reproduce the exact stale files before exercising the 2.1.2 copy algorithm.
            $old = [IO.Compression.ZipFile]::OpenRead((Join-Path $Baselines '211-public\CarbonVPN-v2.1.1-win-x64.zip'))
            try {
                foreach ($name in 'CarbonVPN.exe','guard/CarbonVPN.Guard.exe','wwwroot/index.html') {
                    [IO.Compression.ZipFileExtensions]::ExtractToFile($old.GetEntry($name), (Join-Path $target $name), $true)
                }
            } finally { $old.Dispose() }
        }
        if (!$target.StartsWith($scratch.FullName + '\') -or !$target.EndsWith("upgrade-$case")) { throw 'Unexpected target.' }
        if ([version]$v -ge [version]'2.1.3') {
            # Exercise the embedded portable copy and verification with data alongside the client.
            $null = Read-CarbonPayload $target -Exact
            $personal = @('profiles\local.dat','profiles\local.dat.bak','config.json','config.json.bak',
                'hwid_seed.dat','hwid_seed.dat.bak','webdav.dat','keep.txt','wwwroot\assets\user.js')
            [void][IO.Directory]::CreateDirectory((Join-Path $target 'profiles'))
            foreach ($rel in $personal) { [IO.File]::WriteAllText((Join-Path $target $rel), 'preserve') }
            $retired = @(Get-PreviousAssets $target | Where-Object { !$expected.ContainsKey($_) })
            Install-CarbonPayload $source $target $expected $retired
            foreach ($rel in $retired) {
                if ([IO.File]::Exists((Resolve-CarbonFile $target $rel))) { throw "Stale asset $rel." }
            }
            foreach ($rel in $personal) {
                if ([IO.File]::ReadAllText((Join-Path $target $rel)) -cne 'preserve') { throw "Changed $rel." }
            }
        } else {
            if ($v -eq '2.1.2') { $flags = @('/E','/IS','/IT','/XJ') } else { $flags = @('/MIR') }
            & "$env:SystemRoot\System32\robocopy.exe" $source $target @flags /R:1 /W:1 /NP /NFL /NDL /NJH /NJS | Out-Null
            if ($LASTEXITCODE -ge 8) { throw "Legacy copy failed from $v" }
        }
        if (@(Get-ChildItem -LiteralPath $target -Recurse -Filter CarbonVPN.exe).Count -ne 1) { throw 'Duplicate client.' }
        $version = (Get-Item -LiteralPath (Join-Path $target 'CarbonVPN.exe')).VersionInfo.ProductVersion.Split('+')[0]
        if ($version -ne $release.version) { throw 'Unexpected installed EXE version.' }
        $actual = Read-CarbonPayload $target
        if ($actual['CarbonVPN.sha256'] -ne $expected['CarbonVPN.sha256']) { throw 'Wrong installed release.' }
        Test-Window $target "from-$case"
    }
    # Simulate the development layout so the rendering checks are exercised independently.
    [IO.File]::Delete((Join-Path $source 'CarbonVPN.sha256'))
    [IO.File]::Delete((Join-Path $source 'CarbonVPN.files'))
    $css = @(Get-ChildItem (Join-Path $source 'wwwroot\assets') -Filter '*.css')[0]
    $styles = [IO.File]::ReadAllBytes($css.FullName)
    [IO.File]::WriteAllBytes($css.FullName, @())
    Test-Window $source 'no-styles' -ExpectFailure
    [IO.File]::WriteAllBytes($css.FullName, $styles)
    [IO.File]::WriteAllBytes((Join-Path $source 'wwwroot\index.html'), $previous)
    Test-Window $source 'stale-index' -ExpectFailure
} finally {
    # Give the WebView2 child processes time to release their private browser folders.
    for ($i = 0; $i -lt 30; $i++) {
        try { $scratch.Delete($true); break }
        catch {
            if ($i -eq 29 -or $_.Exception.GetBaseException() -isnot [IO.IOException]) { throw }
            Start-Sleep -Milliseconds 500
        }
    }
}
$global:LASTEXITCODE = 0
