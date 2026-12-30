# DATN Privacy Wazuh Active Response wake-up, Windows PowerShell 5.1.
# Reads one Wazuh JSON line from stdin, validates rule, endpoint and file path.
# Only ENQUEUES an event and starts the EXISTING backup task; no file content read.
param([switch]$SelfTest)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Base = 'C:\DATN-Backup'
$Queue = Join-Path $Base 'state\privacy_backup_events'
$Log = Join-Path $Base 'logs\privacy_backup_wakeup_v1.jsonl'
$Task = 'DATN-Privacy-AutoBackup'
function Write-Log([string]$status, [string]$detail) {
    try { (@{time_utc=[DateTime]::UtcNow.ToString('o');status=$status;detail=$detail} | ConvertTo-Json -Compress) | Add-Content -LiteralPath $Log -Encoding UTF8 } catch {}
}
try {
    $raw = [Console]::In.ReadLine()
    if ([string]::IsNullOrWhiteSpace($raw) -or $raw.Length -gt 1048576) { throw 'INVALID_ACTIVE_RESPONSE_INPUT' }
    $message = $raw | ConvertFrom-Json
    if ($message.command -ne 'add') { Write-Output 'IGNORED_NON_ADD=YES'; exit 0 }
    $alert = $message.parameters.alert
    if ($null -eq $alert) { throw 'MISSING_ALERT' }
    $rule = [string]$alert.rule.id
    $agentId = [string]$alert.agent.id
    $alertId = [string]$alert.id
    $path = [string]$alert.syscheck.path
    if ($agentId -ne '001') { Write-Output 'IGNORED_OTHER_AGENT=YES'; exit 0 }
    if ($rule -notin @('554', '100420')) { Write-Output 'IGNORED_OTHER_RULE=YES'; exit 0 }
    if ($path -notmatch '(?i)^c:\\fim-lab\\privacy\\[^\r\n]+$') { Write-Output 'IGNORED_OUTSIDE_PRIVACY=YES'; exit 0 }
    if ($alertId -notmatch '^[0-9]+\.[0-9]+$') { throw 'INVALID_ALERT_ID' }
    if ($SelfTest) { Write-Output 'AR_PAYLOAD_VALIDATION=PASS'; Write-Output 'NO_EVENT_QUEUED=YES'; exit 0 }
    if (-not (Test-Path -LiteralPath $Queue -PathType Container)) { throw 'BACKUP_EVENT_QUEUE_NOT_INSTALLED' }
    $file = Join-Path $Queue ($alertId + '.json')
    $payload = @{ alert_id=$alertId; rule_id=$rule; received_utc=[DateTime]::UtcNow.ToString('o') } | ConvertTo-Json -Compress
    try {
        $fs = [IO.File]::Open($file, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $bytes = [Text.UTF8Encoding]::new($false).GetBytes($payload)
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush($true)
        } finally { $fs.Dispose() }
    } catch [IO.IOException] {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw }
        Write-Log 'DUPLICATE' $alertId
        Write-Output 'ALERT_ALREADY_QUEUED=YES'
        exit 0
    }
    # If Task Scheduler is busy, the durable event remains for the next 1-min tick.
    try {
        Start-ScheduledTask -TaskName $Task -ErrorAction Stop
        Write-Log 'QUEUED_AND_TRIGGERED' $alertId
        Write-Output 'BACKUP_TASK_WAKEUP=PASS'
    } catch {
        Write-Log 'QUEUED_WAKEUP_FAILED' $alertId
        Write-Output 'BACKUP_EVENT_DURABLY_QUEUED=YES'
        exit 1
    }
} catch {
    Write-Log 'ERROR' $_.Exception.Message
    Write-Error ('WAZUH_BACKUP_WAKEUP_FAILED: ' + $_.Exception.Message)
    exit 1
}
