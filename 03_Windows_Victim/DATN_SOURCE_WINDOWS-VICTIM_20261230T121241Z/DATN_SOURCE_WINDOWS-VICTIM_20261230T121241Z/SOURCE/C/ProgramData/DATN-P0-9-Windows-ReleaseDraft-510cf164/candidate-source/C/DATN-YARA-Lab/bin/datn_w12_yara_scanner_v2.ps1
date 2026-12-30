# DATN W12 YARA scanner V2 - STAGED CANDIDATE, PowerShell 5.1
# Input: one Wazuh Active Response JSON line on STDIN.
# Scan: benign lab only; source files are NEVER modified or quarantined.
# -TestMode writes to a separate test JSONL, never the proposed production JSONL.
[CmdletBinding()]
param(
    [ValidateSet('Validate', 'Scan')]
    [string]$Mode = 'Validate',
    [switch]$TestMode
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$Base = 'C:\DATN-YARA-Lab'
$Yara = Join-Path $Base 'bin\yara64.exe'
$Rules = Join-Path $Base 'rules\datn_w12_safe.yar'
$Staging = Join-Path $Base 'staging'
$StateDir = Join-Path $Base 'state'
$LockPath = Join-Path $StateDir 'w12_scanner_v2.lock'
$LogDir = Join-Path $Base 'logs'
$LogPath = if ($TestMode) {
    Join-Path $LogDir 'w12_yara_results_v2_test.jsonl'
} else {
    Join-Path $LogDir 'w12_yara_results.jsonl'
}

$ExpectedYaraHash = '1C45EB279D820ABA81FD41C22384428EBE44037CF5793BE4B52A9D3B3DF62B33'
$ExpectedRuleHash = 'EFD084C569245D51262C309A628AC9EC891F8C2BD517AC00AC49070E67F9A9A2'

$Agent = ''
$RuleId = ''
$AlertId = ''
$FilePath = ''
$ExpectedHash = ''
$Event = ''
$LockStream = $null

function Assert-SafeDirectory([string]$DirPath) {
    $item = Get-Item -LiteralPath $DirPath -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'UNSAFE_DIRECTORY'
    }
}

function Get-ScanLock {
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while ([DateTime]::UtcNow -lt $deadline) {
        try {
            return [IO.FileStream]::new(
                $LockPath, [IO.FileMode]::OpenOrCreate,
                [IO.FileAccess]::ReadWrite, [IO.FileShare]::None
            )
        } catch [System.IO.IOException] {
            Start-Sleep -Milliseconds 150
        }
    }
    throw 'SCANNER_LOCK_TIMEOUT'
}

function Find-PriorResult {
    if (-not (Test-Path -LiteralPath $LogPath -PathType Leaf)) { return $false }
    $item = Get-Item -LiteralPath $LogPath
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 67108864) {
        throw 'UNSAFE_OR_OVERSIZED_RESULT_LOG'
    }
    $seen = $false
    foreach ($line in [IO.File]::ReadLines($LogPath)) {
        if ([string]::IsNullOrWhiteSpace($line) -or $line.Length -gt 16384) {
            throw 'INVALID_RESULT_LOG_LINE'
        }
        try { $row = $line | ConvertFrom-Json -ErrorAction Stop }
        catch { throw 'INVALID_RESULT_LOG_JSON' }
        if ([string]$row.datn_w12_alert_id -eq $AlertId) {
            if ([string]$row.datn_w12_agent -ne $Agent -or
                [string]$row.datn_w12_trigger_rule -ne $RuleId -or
                [string]$row.datn_w12_file -ne $FilePath.ToLowerInvariant() -or
                [string]$row.datn_w12_sha256 -ne $ExpectedHash.ToLowerInvariant()) {
                throw 'ALERT_ID_COLLISION'
            }
            if ($seen) { throw 'DUPLICATE_LEDGER_RECORD' }
            $seen = $true
        }
    }
    return $seen
}

function Write-Result([string]$Status, [string]$ErrorCode = '') {
    $name = if ($Status -eq 'MATCH') { 'YARA_MATCH' } elseif ($Status -eq 'CLEAN') { 'YARA_CLEAN' } else { 'YARA_ERROR' }
    $record = [ordered]@{
        datn_w12_schema       = 'v1'
        datn_w12_event        = $name
        datn_w12_status       = $Status
        datn_w12_agent        = $Agent
        datn_w12_trigger_rule = $RuleId
        datn_w12_alert_id     = $AlertId
        datn_w12_file         = $FilePath.ToLowerInvariant()
        datn_w12_sha256       = $ExpectedHash.ToLowerInvariant()
        datn_w12_yara_rule    = if ($Status -eq 'MATCH') { 'DATN_W12_SAFE_TEST' } else { 'NONE' }
        datn_w12_time_utc     = [DateTime]::UtcNow.ToString('o')
    }
    if ($Status -eq 'ERROR') { $record['datn_w12_error_code'] = $ErrorCode }

    $item = Get-Item -LiteralPath $LogDir -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'UNSAFE_LOG_DIRECTORY'
    }
    if (Test-Path -LiteralPath $LogPath) {
        $existing = Get-Item -LiteralPath $LogPath
        if ($existing.PSIsContainer -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'UNSAFE_RESULT_LOG'
        }
    }
    $json = ($record | ConvertTo-Json -Compress -Depth 6) + "`n"
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($json)
    $stream = [IO.FileStream]::new(
        $LogPath, [IO.FileMode]::OpenOrCreate,
        [IO.FileAccess]::ReadWrite, [IO.FileShare]::Read
    )
    try {
        [void]$stream.Seek(0, [IO.SeekOrigin]::End)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
}

function Invoke-SafeYaraScan {
    if ((Get-FileHash -LiteralPath $Yara -Algorithm SHA256).Hash -ne $ExpectedYaraHash) {
        throw 'YARA_BINARY_CHANGED'
    }
    if ((Get-FileHash -LiteralPath $Rules -Algorithm SHA256).Hash -ne $ExpectedRuleHash) {
        throw 'YARA_RULE_CHANGED'
    }
    foreach ($dir in @('C:\FIM-Lab', 'C:\FIM-Lab\YARA-Lab', $Staging, $StateDir, $LogDir)) {
        Assert-SafeDirectory $dir
    }
    $file = Get-Item -LiteralPath $FilePath -ErrorAction Stop
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'UNSAFE_SOURCE_FILE'
    }
    if ($file.Length -le 0 -or $file.Length -gt 1048576) {
        throw 'FILE_SIZE_OUT_OF_RANGE'
    }
    $before = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash
    if ($before -ne $ExpectedHash) { throw 'FIM_SOURCE_HASH_MISMATCH' }

    $snapshot = Join-Path $Staging ('w12_' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::Copy($FilePath, $snapshot, $false)
        $snapshotHash = (Get-FileHash -LiteralPath $snapshot -Algorithm SHA256).Hash
        $after = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash
        if ($snapshotHash -ne $ExpectedHash -or $after -ne $ExpectedHash) {
            throw 'SNAPSHOT_INTEGRITY_MISMATCH'
        }
        $info = New-Object Diagnostics.ProcessStartInfo
        $info.FileName = $Yara
        $info.Arguments = ('"{0}" "{1}"' -f $Rules, $snapshot)
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $proc = New-Object Diagnostics.Process
        $proc.StartInfo = $info
        try {
            if (-not $proc.Start()) { throw 'YARA_PROCESS_NOT_STARTED' }
            $outTask = $proc.StandardOutput.ReadToEndAsync()
            $errTask = $proc.StandardError.ReadToEndAsync()
            if (-not $proc.WaitForExit(15000)) {
                try { $proc.Kill(); $proc.WaitForExit(5000) | Out-Null } catch {}
                throw 'YARA_SCAN_TIMEOUT'
            }
            $stdout = $outTask.GetAwaiter().GetResult()
            $stderr = $errTask.GetAwaiter().GetResult()
            if ($proc.ExitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($stderr)) {
                throw 'YARA_SCAN_FAILED'
            }
        } finally {
            $proc.Dispose()
        }
        $matchLines = @($stdout -split '\r?\n' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($matchLines.Count -gt 1) { throw 'UNEXPECTED_YARA_OUTPUT' }
        if ($matchLines.Count -eq 1 -and $matchLines[0] -notmatch '^DATN_W12_SAFE_TEST\s+') {
            throw 'UNEXPECTED_YARA_RULE_MATCH'
        }
        return $(if ($matchLines.Count -eq 1) { 'MATCH' } else { 'CLEAN' })
    } finally {
        if (Test-Path -LiteralPath $snapshot -PathType Leaf) {
            Remove-Item -LiteralPath $snapshot -Force -ErrorAction SilentlyContinue
        }
    }
}

try {
    $raw = [Console]::In.ReadLine()
    if ([string]::IsNullOrWhiteSpace($raw) -or $raw.Length -gt 1048576) {
        throw 'INVALID_ACTIVE_RESPONSE_INPUT'
    }
    $message = $raw | ConvertFrom-Json -ErrorAction Stop
    if ([string]$message.command -ne 'add') {
        Write-Output 'IGNORED_NON_ADD=YES'
        exit 0
    }
    $alert = $message.parameters.alert
    if ($null -eq $alert -or $null -eq $alert.syscheck) { throw 'MISSING_FIM_ALERT' }

    $Agent = [string]$alert.agent.id
    $RuleId = [string]$alert.rule.id
    $AlertId = [string]$alert.id
    $FilePath = [string]$alert.syscheck.path
    $Event = [string]$alert.syscheck.event
    $ExpectedHash = [string]$alert.syscheck.sha256_after

    if ($Agent -ne '001') { Write-Output 'IGNORED_OTHER_AGENT=YES'; exit 0 }
    if ($RuleId -notin @('100660', '100661')) { Write-Output 'IGNORED_OTHER_RULE=YES'; exit 0 }
    if ($FilePath -notmatch '(?i)^c:\\fim-lab\\yara-lab\\[a-z0-9][a-z0-9._-]{0,127}\.txt$') {
        Write-Output 'IGNORED_OUTSIDE_LAB=YES'; exit 0
    }
    if ($AlertId -notmatch '^[0-9]+\.[0-9]+$') { throw 'INVALID_ALERT_ID' }
    if (($RuleId -eq '100660' -and $Event -ne 'added') -or
        ($RuleId -eq '100661' -and $Event -ne 'modified')) { throw 'EVENT_RULE_MISMATCH' }

    if ($Mode -eq 'Validate') {
        if ($ExpectedHash -notmatch '^[a-fA-F0-9]{64}$') { throw 'INVALID_FIM_SHA256' }
        Write-Output 'W12_PAYLOAD_VALIDATION=PASS'
        Write-Output 'YARA_EXECUTED=NO'
        Write-Output 'RESULT_LOG_WRITTEN=NO'
        exit 0
    }

    $LockStream = Get-ScanLock
    if (Find-PriorResult) {
        Write-Output 'W12_DUPLICATE_ALERT=YES'
        Write-Output 'YARA_EXECUTED=NO'
        Write-Output 'RESULT_LOG_WRITTEN=NO'
        exit 0
    }
    try {
        if ($ExpectedHash -notmatch '^[a-fA-F0-9]{64}$') { throw 'INVALID_FIM_SHA256' }
        $status = Invoke-SafeYaraScan
        Write-Result $status
        Write-Output ("W12_SCAN_STATUS=" + $status)
        Write-Output 'W12_RESULT_LOG_WRITTEN=YES'
    } catch {
        $code = [string]$_.Exception.Message
        if ($code -notmatch '^[A-Z][A-Z0-9_]{3,80}$') { $code = 'W12_SCANNER_EXCEPTION' }
        try {
            Write-Result 'ERROR' $code
            Write-Output ("W12_SCAN_ERROR_CODE=" + $code)
            Write-Output 'W12_RESULT_LOG_WRITTEN=YES'
        } catch {
            Write-Output 'W12_ERROR_LOG_WRITE_FAILED=YES'
        }
        exit 5
    }
} catch {
    $code = [string]$_.Exception.Message
    if ($code -notmatch '^[A-Z][A-Z0-9_]{3,80}$') { $code = 'W12_SCANNER_EXCEPTION' }
    Write-Output ("W12_SCANNER_ERROR=" + $code)
    exit 5
} finally {
    if ($null -ne $LockStream) { $LockStream.Dispose() }
}
