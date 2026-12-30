param([switch]$LabMode)
$ErrorActionPreference = "Stop"

$base = Join-Path $env:ProgramData "DATN-ClamAV"
$watch = Join-Path $base "watch"
$stateDir = Join-Path $base "state"
$stateFile = Join-Path $stateDir "auto-scan-v1.json"
$lockFile = Join-Path $stateDir "auto-scan-v1.lock"
$logFile = Join-Path $base "logs\scan-results.json"
$db = Join-Path $base "database"
$clam = Join-Path $env:ProgramFiles "ClamAV\clamscan.exe"
$runId = [guid]::NewGuid().ToString("N")
$limit = 5
$processed = 0
$eventsWritten = 0
$lock = $null

try {
    $lock = [System.IO.File]::Open(
        $lockFile,
        [System.IO.FileMode]::OpenOrCreate,
        [System.IO.FileAccess]::ReadWrite,
        [System.IO.FileShare]::None
    )
}
catch [System.IO.IOException] {
    Write-Host "AUTO_SCAN_ALREADY_RUNNING=YES"
    exit 0
}

try {
    if (-not (Test-Path -LiteralPath $clam -PathType Leaf)) {
        throw "CLAMSCAN_MISSING"
    }

    $recoveryJournal = Join-Path $stateDir 'freshclam-v3-transaction.json'
if (Test-Path -LiteralPath $recoveryJournal) {
    Write-Host 'FRESHCLAM_RECOVERY_PENDING=YES'
    throw 'DATN_DATABASE_TRANSACTION_REQUIRES_RECOVERY'
}
if (-not (Test-Path -LiteralPath $db -PathType Container)) {
        throw "DATABASE_MISSING"
    }

    $state = @{}

    if (Test-Path -LiteralPath $stateFile -PathType Leaf) {
        $raw = [System.IO.File]::ReadAllText($stateFile)
        $saved = ConvertFrom-Json -InputObject $raw -ErrorAction Stop

        foreach ($property in $saved.PSObject.Properties) {
            $state[$property.Name] = [string]$property.Value
        }
    }

    $files = @(
        Get-ChildItem -LiteralPath $watch -File -ErrorAction Stop |
        Where-Object {
            ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0 -and
            $_.Length -le 5MB -and
            $_.LastWriteTimeUtc -lt [datetime]::UtcNow.AddSeconds(-2)
        } |
        Sort-Object LastWriteTimeUtc
    )

    foreach ($file in $files) {
        if ($processed -ge $limit) { break }

        try {
            $beforeHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
            $fingerprint = "$beforeHash|$($file.Length)|$($file.LastWriteTimeUtc.Ticks)"

            if ($state.ContainsKey($file.Name) -and
                $state[$file.Name] -eq $fingerprint) {
                continue
            }

            $processed++

            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $clam
            $psi.Arguments = '--database="' + $db +
                '" --stdout --no-summary "' + $file.FullName + '"'
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true

            $p = New-Object System.Diagnostics.Process
            $p.StartInfo = $psi

            try {
                if (-not $p.Start()) { throw "SCANNER_START_FAILED" }

                $outputTask = $p.StandardOutput.ReadToEndAsync()
                $errorTask = $p.StandardError.ReadToEndAsync()

                if (-not $p.WaitForExit(60000)) {
                    $p.Kill()
                    $p.WaitForExit()
                    throw "SCANNER_TIMEOUT"
                }

                $code = $p.ExitCode
                $output = [string]$outputTask.Result
                $errorOutput = [string]$errorTask.Result
            }
            finally {
                $p.Dispose()
            }

            $result = "ERROR"
            $signature = ""
            $errorType = ""

            if ($code -eq 0 -and $output -match '(?i): OK') {
                $result = "CLEAN"
            }
            elseif ($code -eq 1 -and $output -match '(?i)\sFOUND') {
                $result = "DETECTED"

                $match = [regex]::Match(
                    $output,
                    ':\s+([A-Za-z0-9_.-]{1,100})\s+FOUND'
                )

                if ($match.Success) {
                    $signature = $match.Groups[1].Value
                }
            }
            else {
                $errorType = "SCANNER_ERROR"
            }

            $after = Get-Item -LiteralPath $file.FullName -ErrorAction Stop
            $afterHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash

            $stable = (
                $beforeHash -eq $afterHash -and
                $after.Length -eq $file.Length -and
                $after.LastWriteTimeUtc.Ticks -eq $file.LastWriteTimeUtc.Ticks
            )

            if (-not $stable) {
                $result = "ERROR"
                $errorType = "FILE_CHANGED_DURING_SCAN"
            }

            $record = [ordered]@{
                datn_clamav = "v1"
                result = $result
                scan_mode = "AUTO_WATCH"
                run_id = $runId
                timestamp_utc = [datetime]::UtcNow.ToString("o")
                file_sha256 = $beforeHash.ToLowerInvariant()
                signature = $signature
                error_type = $errorType
                exit_code = $code
                lab_test = [bool]$LabMode
            }

            $line = ConvertTo-Json -InputObject $record -Compress

            [System.IO.File]::AppendAllText(
                $logFile,
                $line + "`n",
                (New-Object System.Text.UTF8Encoding($false))
            )

            $eventsWritten++

            if ($stable -and ($result -eq "CLEAN" -or $result -eq "DETECTED")) {
                $state[$file.Name] = $fingerprint
            }

            Write-Host "SCAN_RESULT=$result"
            Write-Host "SCANNER_EXIT_CODE=$code"
        }
        catch {
            Write-Host "SCAN_ITEM_ERROR=$($_.Exception.GetType().Name)"

            $recentError = $false
            $cutoffUtc = [datetime]::UtcNow.AddMinutes(-10)

            foreach ($recentLine in @(Get-Content -LiteralPath $logFile -Tail 500 -ErrorAction Stop)) {
                try {
                    $previous = ConvertFrom-Json -InputObject ([string]$recentLine) -ErrorAction Stop
                }
                catch {
                    continue
                }

                if (
                    $previous.datn_clamav -ne "v1" -or
                    $previous.result -ne "ERROR" -or
                    $previous.scan_mode -ne "AUTO_WATCH" -or
                    $previous.file_name -ne $file.Name -or
                    $previous.error_type -ne "SCAN_ITEM_EXCEPTION"
                ) {
                    continue
                }

                $parsedTime = [datetimeoffset]::MinValue

                if (
                    [datetimeoffset]::TryParse(
                        [string]$previous.timestamp_utc,
                        [ref]$parsedTime
                    ) -and
                    $parsedTime.UtcDateTime -ge $cutoffUtc
                ) {
                    $recentError = $true
                    break
                }
            }

            if (-not $recentError) {
                $errorRecord = [ordered]@{
                datn_clamav = "v1"
                result = "ERROR"
                scan_mode = "AUTO_WATCH"
                run_id = $runId
                timestamp_utc = [datetime]::UtcNow.ToString("o")
                file_name = $file.Name
                error_type = "SCAN_ITEM_EXCEPTION"
                exception_type = $_.Exception.GetType().Name
                error_line_number = [int]$_.InvocationInfo.ScriptLineNumber
                exit_code = -1
                lab_test = [bool]$LabMode
            }

            $errorJson = ConvertTo-Json -InputObject $errorRecord -Compress -Depth 5

            [System.IO.File]::AppendAllText(
                $logFile,
                $errorJson + "`n",
                (New-Object System.Text.UTF8Encoding($false))
            )

            $eventsWritten++
            Write-Host "SCAN_ERROR_EVENT_WRITTEN=YES"
            }
            else {
                Write-Host "SCAN_ERROR_DEDUP_SUPPRESSED=YES"
            }
        }
    }

    if ($processed -eq 0 -and $eventsWritten -eq 0) {
        Write-Host "AUTO_SCAN_RUN_ID=$runId"
        Write-Host "FILES_SCANNED=0"
        Write-Host "EVENTS_WRITTEN=0"
        Write-Host "AUTO_SCAN_CYCLE=COMPLETED"
        return
    }
$temp = Join-Path $stateDir ("state_" + [guid]::NewGuid().ToString("N") + ".tmp")

    try {
        $json = ConvertTo-Json -InputObject $state -Compress -Depth 4

        [System.IO.File]::WriteAllText(
            $temp,
            $json,
            (New-Object System.Text.UTF8Encoding($false))
        )

        if (Test-Path -LiteralPath $stateFile) {
            $replaceBackup = Join-Path $stateDir ("replace_backup_" + [guid]::NewGuid().ToString("N") + ".bak")
            [System.IO.File]::Replace($temp, $stateFile, $replaceBackup)
            $null = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($stateFile)) -ErrorAction Stop
            Remove-Item -LiteralPath $replaceBackup -Force -ErrorAction Stop
        }
        else {
            [System.IO.File]::Move($temp, $stateFile)
        }
    }
    finally {
        if (Test-Path -LiteralPath $temp) {
            Remove-Item -LiteralPath $temp -Force
        }
    }

    Write-Host "AUTO_SCAN_RUN_ID=$runId"
    Write-Host "FILES_SCANNED=$processed"
    Write-Host "EVENTS_WRITTEN=$eventsWritten"
    Write-Host "AUTO_SCAN_CYCLE=COMPLETED"
}
catch {
    Write-Host "AUTO_SCAN_FATAL=$($_.Exception.GetType().Name)"
    exit 2
}
finally {
    if ($lock) { $lock.Dispose() }
}