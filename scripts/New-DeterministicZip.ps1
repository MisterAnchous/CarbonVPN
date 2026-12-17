function New-DeterministicZip([string]$sourceDir, [string]$zipPath, [string]$ReleaseVersion) {
    $fixedTimestamp = [DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
    if ($ReleaseVersion) {
        # Older updaters compare size and ZIP modification time. DOS time has
        # two-second precision. Reserve slot zero for pre-2.1.3 and source ZIPs.
        if ($ReleaseVersion -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') {
            throw 'Portable versions require three numeric components (0..999).'
        }
        $slot = 1 + [int]$Matches[1] * 1000000 + [int]$Matches[2] * 1000 + [int]$Matches[3]
        $fixedTimestamp = $fixedTimestamp.AddSeconds(2 * $slot)
    }
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path -LiteralPath $zipPath) {
        Remove-Item -LiteralPath $zipPath -Force
    }
    $sourceFull = [System.IO.Path]::GetFullPath($sourceDir).TrimEnd('\')
    $fs = [System.IO.File]::Create($zipPath)
    try {
        $archive = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create, $false)
        try {
            $files = [IO.Directory]::GetFiles($sourceFull, '*', [IO.SearchOption]::AllDirectories)
            [Array]::Sort($files, [StringComparer]::Ordinal)
            foreach ($file in $files) {
                $rel = $file.Substring($sourceFull.Length + 1).Replace('\', '/')
                $entry = $archive.CreateEntry($rel, [System.IO.Compression.CompressionLevel]::Optimal)
                $entry.LastWriteTime = $fixedTimestamp
                $inStream = [System.IO.File]::OpenRead($file)
                try {
                    $outStream = $entry.Open()
                    try { $inStream.CopyTo($outStream) } finally { $outStream.Dispose() }
                } finally {
                    $inStream.Dispose()
                }
            }
        } finally {
            $archive.Dispose()
        }
    } finally {
        $fs.Dispose()
    }
}
