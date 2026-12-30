# DATN FreshClam v3 - pre-promotion gate (read-only)
# Designed for Windows PowerShell 5.1, Administrator.
# This program DOES NOT execute FreshClam, move any databases, or modify scheduled tasks.
# It validates an already completed StageOnly run before later transaction integration.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidatePattern('^[0-9a-fA-F]{32}$')]
    [string]$StageRunId
)

$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$ProdDb = Join-Path $Base 'database'
$StateDir = Join-Path $Base 'state'
$History = Join-Path $Base 'logs\freshclam-updates.jsonl'
$WorkerV1 = Join-Path $Base 'bin\datn_freshclam_worker_v1_candidate.ps1'
$ScannerV4 = Join-Path $Base 'bin\datn_clamav_auto_v4_candidate.ps1'
$Clam = 'C:\Program Files\ClamAV\clamscan.exe'
$SharedLock = Join-Path $StateDir 'auto-scan-v1.lock'
$ScannerTaskName = 'DATN-ClamAV-AutoScan-v2'
$RecoveryTaskName = 'DATN-FreshClam-Recovery-v3'
$WorkerHash = 'E9776913AD64F27179262D1BFED25CAF025618448C34A840A5159EF9DA52DEE7'
$ScannerHash = 'BEDCF82C1306BA9DF6B89099EDD77D94170BEAA69F8C78D8D5D90E4902509E00'
$StageRoot = Join-Path $StateDir ('freshclam_run_' + $StageRunId.ToLowerInvariant())
$StageDb = Join-Path $StageRoot 'database'
$Ready = $false
$AuditPass = $false

function Get-Manifest {
    param([string]$Path)
    $result = @{}
    foreach ($item in @(Get-ChildItem -LiteralPath $Path -File -Force -ErrorAction Stop)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw ('REPARSE_FILE_DENIED=' + $item.FullName)
        }
        $result[$item.Name] = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    }
    return $result
}

function Test-CoreSignature {
    param([string]$Path)
    foreach ($name in @('daily', 'main', 'bytecode')) {
        $matches = @(Get-ChildItem -LiteralPath $Path -File -Force | Where-Object {
            $_.Name -match ('^' + $name + '\.(cvd|cld)$')
        })
        if ($matches.Count -ne 1) { throw ('CORE_SIGNATURE_INVALID=' + $name) }
        Write-Host ('CORE_' + $name + '=' + $matches[0].Name)
    }
}

try {
    Write-Host '========== 1. SAFETY PRECHECK =========='
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'ADMINISTRATOR_REQUIRED'
    }
    foreach ($path in @($ProdDb, $StageDb, $History, $WorkerV1, $ScannerV4, $Clam, $SharedLock)) {
        if (-not (Test-Path -LiteralPath $path)) { throw ('MISSING_PATH=' + $path) }
    }
    if ((Get-FileHash -LiteralPath $WorkerV1 -Algorithm SHA256).Hash -ne $WorkerHash) {
        throw 'V1_HASH_MISMATCH'
    }
    if ((Get-FileHash -LiteralPath $ScannerV4 -Algorithm SHA256).Hash -ne $ScannerHash) {
        throw 'V4_HASH_MISMATCH'
    }
    foreach ($dir in @($ProdDb, $StateDir, $StageRoot, $StageDb)) {
        $info = Get-Item -LiteralPath $dir -Force -ErrorAction Stop
        if (-not $info.PSIsContainer) { throw ('NOT_DIRECTORY=' + $dir) }
        if ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw ('REPARSE_DIRECTORY_DENIED=' + $dir)
        }
    }
    $scannerTask = Get-ScheduledTask -TaskName $ScannerTaskName -ErrorAction Stop
    if (-not $scannerTask.Settings.Enabled) { throw 'SCANNER_TASK_DISABLED' }
    if (@($scannerTask.Actions).Count -ne 1) { throw 'SCANNER_TASK_ACTION_COUNT_INVALID' }
    if ([string]$scannerTask.Actions[0].Arguments -notlike '*datn_clamav_auto_v4_candidate.ps1*') {
        throw 'SCANNER_TASK_NOT_USING_V4'
    }
    if ([string]$scannerTask.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')) {
        throw 'SCANNER_PRINCIPAL_UNEXPECTED'
    }
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'WAZUH_AGENT_NOT_RUNNING' }
    if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'DEFENDER_DISABLED' }
    Write-Host 'PRECHECK=PASS'
    Write-Host 'ORIGINAL_V1_INTEGRITY=PASS'
    Write-Host 'CLAMAV_V4_INTEGRITY=PASS'
    Write-Host 'SCANNER_TASK_STABLE=YES'

    Write-Host '========== 2. STAGE RUN AUDIT =========='
    $records = @()
    foreach ($line in (Get-Content -LiteralPath $History -ErrorAction Stop)) {
        try {
            $r = ConvertFrom-Json -InputObject ([string]$line) -ErrorAction Stop
            if ([string]$r.run_id -eq $StageRunId) { $records += $r }
        }
        catch { continue }
    }
    if ($records.Count -ne 1) { throw ('STAGE_HISTORY_RECORD_COUNT=' + $records.Count) }
    $record = $records[0]
    if ($record.datn_freshclam -ne 'v1' -or $record.mode -ne 'STAGE_ONLY' -or
        $record.result -ne 'PASS' -or [string]$record.freshclam_exit_code -ne '0' -or
        $record.promoted -ne $false) { throw 'STAGE_HISTORY_STATUS_INVALID' }
    if ([string]$record.stage_path -ine $StageRoot) { throw 'STAGE_HISTORY_PATH_MISMATCH' }
    Write-Host 'STAGE_RUN_HISTORY=PASS'
    Write-Host ('STAGE_RUN_ID=' + $StageRunId)
    Write-Host 'FRESHCLAM_ORIGINAL_EXIT_CODE=0'

    Write-Host '========== 3. DATABASE MANIFEST =========='
    $prod = Get-Manifest -Path $ProdDb
    $stage = Get-Manifest -Path $StageDb
    if ($prod.Count -ne 7 -or $stage.Count -ne 7) { throw 'DATABASE_FILE_COUNT_UNEXPECTED' }
    Test-CoreSignature -Path $ProdDb
    Test-CoreSignature -Path $StageDb
    $changed = @($stage.Keys | Where-Object {
        -not $prod.ContainsKey($_) -or $prod[$_] -ne $stage[$_]
    })
    $missing = @($prod.Keys | Where-Object { -not $stage.ContainsKey($_) })
    Write-Host ('PRODUCTION_DB_FILES=' + $prod.Count)
    Write-Host ('STAGING_DB_FILES=' + $stage.Count)
    Write-Host ('CHANGED_FILE_COUNT=' + $changed.Count)
    Write-Host ('MISSING_FILE_COUNT=' + $missing.Count)
    if ($missing.Count -gt 0) { throw 'STAGE_DATABASE_MISSING_PRODUCTION_FILE' }
    Write-Host ('CORE_SIGNATURES_CHANGED=' + [string][bool]$record.core_signatures_changed)
    Write-Host 'DATABASE_MANIFEST=PASS'

    Write-Host '========== 4. STORAGE AND RECOVERY READINESS =========='
    $volume = Get-Volume -DriveLetter C -ErrorAction Stop
    $filesystemOK = ($volume.FileSystem -eq 'NTFS')
    $sameVolume = ([IO.Path]::GetPathRoot($StageDb) -ieq [IO.Path]::GetPathRoot($ProdDb))
    $free = [long](Get-PSDrive -Name C).Free
    $prodBytes = [long]((Get-ChildItem -LiteralPath $ProdDb -File | Measure-Object Length -Sum).Sum)
    $spaceOK = ($free -ge ($prodBytes * 3 + 250MB))
    $recoveryTask = Get-ScheduledTask -TaskName $RecoveryTaskName -ErrorAction SilentlyContinue
    $recoveryPresent = ($null -ne $recoveryTask)
    $recoveryEnabled = ($recoveryPresent -and $recoveryTask.Settings.Enabled)
    $recoveryValid = $false
    if ($recoveryEnabled) {
        $recoveryValid = (@($recoveryTask.Actions).Count -eq 1 -and
            [string]$recoveryTask.Actions[0].Arguments -like '*-Recover*' -and
            [string]$recoveryTask.Principal.UserId -in @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18'))
    }
    $journalExists = Test-Path -LiteralPath (Join-Path $StateDir 'freshclam-v3-transaction.json')
    Write-Host ('NTFS_VOLUME=' + $filesystemOK)
    Write-Host ('STAGE_AND_PRODUCTION_SAME_VOLUME=' + $sameVolume)
    Write-Host ('FREE_SPACE_SUFFICIENT=' + $spaceOK)
    Write-Host ('RECOVERY_TASK_PRESENT=' + $recoveryPresent)
    Write-Host ('RECOVERY_TASK_ENABLED=' + $recoveryEnabled)
    Write-Host ('RECOVERY_TASK_ACTION_VALID=' + $recoveryValid)
    Write-Host ('PENDING_PRODUCTION_JOURNAL=' + $journalExists)
    $Ready = ($filesystemOK -and $sameVolume -and $spaceOK -and $recoveryValid -and -not $journalExists)
    Write-Host '========== 5. VERDICT =========='
    Write-Host 'FRESHCLAM_V3_PREPROMOTION_AUDIT=PASS'
    Write-Host ('PRODUCTION_PROMOTION_PREREQUISITES_READY=' + $Ready)
    Write-Host 'PRODUCTION_PROMOTION_EXECUTED=NO'
    Write-Host 'FRESHCLAM_EXECUTED=NO'
    Write-Host 'TASKS_MODIFIED=NO'
    Write-Host 'DATABASE_MODIFIED=NO'
    $AuditPass = $true
}
catch {
    Write-Host ('AUDIT_ERROR=' + $_.Exception.Message)
    Write-Host 'FRESHCLAM_V3_PREPROMOTION_AUDIT=REVIEW_REQUIRED'
    Write-Host 'PRODUCTION_PROMOTION_EXECUTED=NO'
}

if (-not $AuditPass) { exit 2 }
exit 0
