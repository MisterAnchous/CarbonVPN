[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$writer = Join-Path $PSScriptRoot 'Write-CiSkipReport.ps1'
$work = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$trx = Join-Path $work 'test.trx'
$report = Join-Path $work 'report.md'
$summary = Join-Path $work 'summary.md'

function Test-ReportCase([string]$Xml, [string]$Failure = '', [hashtable]$Options = @{}) {
    Set-Content -LiteralPath $trx -Value $Xml -Encoding UTF8
    try {
        & $writer -TrxPath $trx -OutputPath $report -SummaryPath $summary @Options 6>$null
    } catch {
        if ($Failure -and $_.Exception.Message.Contains($Failure)) { return }
        throw
    }
    if ($Failure) { throw "Report incorrectly accepted a fixture. Expected '$Failure'." }
}

try {
    $valid = @'
<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">
  <Results><UnitTestResult testName="Example.Test" outcome="Passed"/></Results>
  <ResultSummary><Counters total="1" executed="1" passed="1" failed="0" notExecuted="0"/></ResultSummary>
</TestRun>
'@
    Test-ReportCase $valid
    if ((Get-Content $report -Raw).Contains('[x]')) { throw 'Reported unexecuted checks.' }
    Test-ReportCase $valid 'Mandatory suite missing' @{RequireIsolatedSuite=$true}
    Test-ReportCase $valid -Options @{ExecutedChecks=@('one explicit check')}
    $checks = @(Get-Content $report | Where-Object { $_.Contains('[x]') })
    if ($checks.Count -ne 1 -or $checks[0] -cne '- [x] one explicit check') { throw 'Incorrect check list.' }

    $skip = $valid.Replace('total="1"', 'total="2"').Replace('</Results>',
        '<UnitTestResult testName="Example.Optional" outcome="NotExecuted"/></Results>')
    Test-ReportCase $skip '1 unexpected skipped test'
    $text = Get-Content $report -Raw
    if (!$text.Contains('skipped=1') -or !$text.Contains('Example.Optional')) { throw 'Omitted skipped test from report.' }
    Test-ReportCase $skip -Options @{AllowUnexpectedDotnetSkips=$true}
    Test-ReportCase ($valid.Replace('Passed','Failed')) 'Inconsistent TRX'
    Test-ReportCase ($valid.Replace('executed="1"','executed="0"')) 'executed 0 tests'
    Test-ReportCase ($valid.Replace('failed="0"','failed="1"')) '1 failed test'
    Write-Host 'PASS CI report handles omitted gates, missing suites, inconsistent counts, skips and failures.'
} finally {
    foreach ($file in $trx, $report, $summary) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($work)
}
