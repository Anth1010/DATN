# DATN Privacy Backup Coordinator V1 - Windows PowerShell 5.1
# Runs via the existing DATN-Privacy-AutoBackup task at 1-minute heartbeat.
# Logical 5-minute period is anchored to the END of last successful V4 run.
# An incoming Wazuh FIM event creates a persistent file to request immediate backup.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Base = 'C:\DATN-Backup'
$BackupScript = Join-Path $Base 'backup_upload_v4_candidate.ps1'
$ExpectedHash = '935ac4822a9fa38bd31a65af9e7eb3f9a6650b0a34c7862190687245827c909b'
$StateDir = Join-Path $Base 'state'
$QueueDir = Join-Path $StateDir 'privacy_backup_events'
$DoneDir = Join-Path $StateDir 'privacy_backup_events_done'
$Clock = Join-Path $StateDir 'privacy_backup_clock_v1.json'
$Log = Join-Path $Base 'logs\privacy_backup_coordinator_v1.jsonl'
$Interval = [TimeSpan]::FromMinutes(5)
$mutex = New-Object Threading.Mutex($false, 'Global\DATN_Privacy_Backup_Coordinator_V1')
$locked = $false

function Log-Event([string]$status, [string]$message, [object]$details = $null) {
    $record = [ordered]@{ time_utc = [DateTime]::UtcNow.ToString('o'); status = $status; message = $message }
    if ($null -ne $details) { $record.details = $details }
    ($record | ConvertTo-Json -Compress -Depth 6) | Add-Content -LiteralPath $Log -Encoding UTF8
}
function Save-Clock([DateTime]$whenUtc) {
    $obj = [ordered]@{
        schema = 'DATN_PRIVACY_BACKUP_CLOCK_V1'
        last_success_utc = $whenUtc.ToString('o')
        next_due_utc = $whenUtc.Add($Interval).ToString('o')
    }
    $temp = Join-Path $StateDir ('clock_' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        ($obj | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $temp -Encoding UTF8
        if (Test-Path -LiteralPath $Clock -PathType Leaf) {
            [IO.File]::Replace($temp, $Clock, ($Clock + '.previous'))
        } else { [IO.File]::Move($temp, $Clock) }
    } finally { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force } }
}

try {
    $locked = $mutex.WaitOne(0)
    if (-not $locked) { Write-Output 'COORDINATOR_ALREADY_RUNNING=YES'; exit 0 }
    foreach ($dir in @($Base, $StateDir, (Join-Path $Base 'logs'), $QueueDir, $DoneDir)) {
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) { throw "DIRECTORY_MISSING: $dir" }
    }
    if (-not (Test-Path -LiteralPath $BackupScript -PathType Leaf)) { throw 'V4_SCRIPT_NOT_FOUND' }
    $actualHash = (Get-FileHash -LiteralPath $BackupScript -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $ExpectedHash) { throw 'V4_SCRIPT_HASH_MISMATCH' }

    $now = [DateTime]::UtcNow
    $lastSuccess = [DateTime]::MinValue
    if (Test-Path -LiteralPath $Clock -PathType Leaf) {
        $saved = Get-Content -LiteralPath $Clock -Raw | ConvertFrom-Json
        if ($saved.schema -ne 'DATN_PRIVACY_BACKUP_CLOCK_V1') { throw 'INVALID_BACKUP_CLOCK' }
        $lastSuccess = [DateTime]::Parse($saved.last_success_utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
        if ($lastSuccess -gt $now.AddMinutes(1)) { throw 'BACKUP_CLOCK_IN_FUTURE' }
    }

    $eventsAtStart = @(Get-ChildItem -LiteralPath $QueueDir -File -Filter '*.json' | Sort-Object Name)
    if ($eventsAtStart.Count -gt 300) { throw 'BACKUP_EVENT_QUEUE_TOO_LARGE' }
    $due = ($now - $lastSuccess) -ge $Interval
    if (-not $due -and $eventsAtStart.Count -eq 0) {
        Write-Output 'BACKUP_NOT_DUE=YES'
        Write-Output ('NEXT_DUE_UTC=' + $lastSuccess.Add($Interval).ToString('o'))
        exit 0
    }

    $reason = if ($eventsAtStart.Count -gt 0) { 'FIM_EVENT' } else { 'PERIODIC_5_MIN' }
    Log-Event 'STARTED' $reason @{ events = $eventsAtStart.Count }
    # V4 uses the same task principal as before, hence the same SSH key and profile.
    $lines = @(& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $BackupScript 2>&1 | ForEach-Object { [string]$_ })
    $exitCode = $LASTEXITCODE
    $successToken = @($lines | Where-Object { $_ -eq 'PRIVACY_DIRECTORY_BACKUP=PASS' -or $_ -eq 'PRIVACY_DIRECTORY_UNCHANGED' })
    $busy = @($lines | Where-Object { $_ -eq 'BACKUP_ALREADY_RUNNING' })
    if ($exitCode -ne 0 -or $successToken.Count -ne 1 -or $busy.Count -gt 0) {
        Log-Event 'FAILED' 'V4_RUN_FAILED_OR_NOT_CONFIRMED' @{ exit_code = $exitCode; output = ($lines -join ' | ') }
        throw 'V4_BACKUP_NOT_CONFIRMED'
    }

    $finished = [DateTime]::UtcNow
    Save-Clock $finished
    # Move only events that existed before the backup started. Later events remain queued.
    foreach ($event in $eventsAtStart) {
        $destination = Join-Path $DoneDir $event.Name
        if (Test-Path -LiteralPath $destination) { throw 'EVENT_ARCHIVE_COLLISION' }
        if (Test-Path -LiteralPath $event.FullName) {
            [IO.File]::Move($event.FullName, $destination)
        }
    }
    Log-Event 'SUCCESS' $reason @{ outcome = $successToken[0]; event_count = $eventsAtStart.Count; next_due_utc = $finished.Add($Interval).ToString('o') }
    Write-Output ('V4_RESULT=' + $successToken[0])
    Write-Output ('BACKUP_REASON=' + $reason)
    Write-Output ('NEXT_DUE_UTC=' + $finished.Add($Interval).ToString('o'))
    Write-Output 'BACKUP_COORDINATOR=PASS'
} catch {
    try { Log-Event 'ERROR' $_.Exception.Message } catch {}
    Write-Error ('BACKUP_COORDINATOR_FAILED: ' + $_.Exception.Message)
    exit 1
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
