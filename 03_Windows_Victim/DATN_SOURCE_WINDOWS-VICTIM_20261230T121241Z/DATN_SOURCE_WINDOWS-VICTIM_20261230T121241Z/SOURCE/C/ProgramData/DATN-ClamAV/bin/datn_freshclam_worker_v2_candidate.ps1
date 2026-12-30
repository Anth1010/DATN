# DATN FreshClam Worker v2 Candidate - LAB TRANSACTION VALIDATION ONLY
# No network calls, no database promotion, no Task Scheduler modifications.
# Requires Windows PowerShell 5.1 (Administrator).
[CmdletBinding()]
param(
    [switch]$LabTransactionTest
)

$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$ProductionDb = Join-Path $Base 'database'
$SourceStageDb = Join-Path $Base 'state\freshclam_run_f2d5173a68a44ff09cad45434d615d88\database'
$SharedLockPath = Join-Path $Base 'state\auto-scan-v1.lock'
$V4Script = Join-Path $Base 'bin\datn_clamav_auto_v4_candidate.ps1'
$V1Script = Join-Path $Base 'bin\datn_freshclam_worker_v1_candidate.ps1'
$ExpectedV4 = 'BEDCF82C1306BA9DF6B89099EDD77D94170BEAA69F8C78D8D5D90E4902509E00'
$ExpectedV1 = 'E9776913AD64F27179262D1BFED25CAF025618448C34A840A5159EF9DA52DEE7'
$TaskName = 'DATN-ClamAV-AutoScan-v2'
$LabRoot = $null
$AllPass = $false
$Baseline = $null
$StageBaseline = $null
$Utf8 = New-Object System.Text.UTF8Encoding($false)

function Get-Manifest {
    param([string]$Folder)
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) {
        throw "MANIFEST_DIRECTORY_MISSING=$Folder"
    }
    $files = @(Get-ChildItem -LiteralPath $Folder -File -Force -ErrorAction Stop)
    $map = @{}
    foreach ($file in $files) {
        $map[$file.Name] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
    }
    return $map
}

function Test-ManifestEqual {
    param([hashtable]$A, [hashtable]$B)
    if ($A.Count -ne $B.Count) { return $false }
    foreach ($key in $A.Keys) {
        if (-not $B.ContainsKey($key)) { return $false }
        if ($A[$key] -ne $B[$key]) { return $false }
    }
    return $true
}

function Assert-Manifest {
    param([string]$Folder, [hashtable]$Expected)
    if (-not (Test-ManifestEqual -A $Expected -B (Get-Manifest -Folder $Folder))) {
        throw "MANIFEST_MISMATCH=$Folder"
    }
}

function Write-LabJournal {
    param([string]$CasePath, [string]$Phase)
    if ($Phase -notin @('PREPARED','OLD_MOVED','NEW_MOVED','COMMITTED','ROLLED_BACK')) {
        throw 'JOURNAL_INVALID_PHASE'
    }
    $journal = Join-Path $CasePath 'transaction.json'
    $temp = Join-Path $CasePath 'transaction.json.tmp'
    $previous = Join-Path $CasePath 'transaction.json.prev'
    if (Test-Path -LiteralPath $temp) { throw 'JOURNAL_TEMP_ALREADY_EXISTS' }

    $body = [ordered]@{
        schema = 'DATN_FRESHCLAM_V2_LAB_V1'
        case_id = (Split-Path -Leaf $CasePath)
        phase = $Phase
        timestamp_utc = [DateTime]::UtcNow.ToString('o')
    }
    $bytes = $Utf8.GetBytes((ConvertTo-Json -InputObject $body -Compress))
    $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }

    if (Test-Path -LiteralPath $journal -PathType Leaf) {
        [IO.File]::Replace($temp, $journal, $previous, $true)
    }
    else {
        [IO.File]::Move($temp, $journal)
    }
}

function Read-LabJournal {
    param([string]$CasePath)
    $journalPath = Join-Path $CasePath 'transaction.json'
    if (-not (Test-Path -LiteralPath $journalPath -PathType Leaf)) {
        throw 'JOURNAL_MISSING'
    }
    $record = Get-Content -LiteralPath $journalPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($record.schema -ne 'DATN_FRESHCLAM_V2_LAB_V1' -or
        $record.case_id -ne (Split-Path -Leaf $CasePath)) {
        throw 'JOURNAL_IDENTITY_MISMATCH'
    }
    if ($record.phase -notin @('PREPARED','OLD_MOVED','NEW_MOVED','COMMITTED','ROLLED_BACK')) {
        throw 'JOURNAL_PHASE_INVALID'
    }
    return $record
}

function Recover-LabTransaction {
    param([string]$CasePath, [hashtable]$OldHash, [hashtable]$NewHash)
    $live = Join-Path $CasePath 'database'
    $backup = Join-Path $CasePath 'database.backup'
    $incoming = Join-Path $CasePath 'incoming\database'
    $record = Read-LabJournal -CasePath $CasePath
    $hasLive = Test-Path -LiteralPath $live -PathType Container
    $hasBackup = Test-Path -LiteralPath $backup -PathType Container
    $hasIncoming = Test-Path -LiteralPath $incoming -PathType Container

    if ($record.phase -eq 'COMMITTED') {
        if (-not ($hasLive -and $hasBackup -and -not $hasIncoming)) {
            throw 'COMMITTED_LAYOUT_INVALID'
        }
        Assert-Manifest -Folder $live -Expected $NewHash
        Assert-Manifest -Folder $backup -Expected $OldHash
        return 'COMMITTED_PRESERVED'
    }

    if ($hasLive -and -not $hasBackup -and $hasIncoming) {
        Assert-Manifest -Folder $live -Expected $OldHash
        Assert-Manifest -Folder $incoming -Expected $NewHash
        Write-LabJournal -CasePath $CasePath -Phase 'ROLLED_BACK'
        return 'ROLLED_BACK'
    }

    if (-not $hasLive -and $hasBackup -and $hasIncoming) {
        Assert-Manifest -Folder $backup -Expected $OldHash
        Assert-Manifest -Folder $incoming -Expected $NewHash
        [IO.Directory]::Move($backup, $live)
        Write-LabJournal -CasePath $CasePath -Phase 'ROLLED_BACK'
        return 'ROLLED_BACK'
    }

    if ($hasLive -and $hasBackup -and -not $hasIncoming) {
        Assert-Manifest -Folder $live -Expected $NewHash
        Assert-Manifest -Folder $backup -Expected $OldHash
        [IO.Directory]::Move($live, $incoming)
        [IO.Directory]::Move($backup, $live)
        Write-LabJournal -CasePath $CasePath -Phase 'ROLLED_BACK'
        return 'ROLLED_BACK'
    }

    throw 'AMBIGUOUS_LAYOUT_MANUAL_REVIEW_REQUIRED'
}

function Acquire-ScannerLock {
    param([string]$Path)
    for ($i = 0; $i -lt 20; $i++) {
        try {
            return [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        }
        catch [IO.IOException] { Start-Sleep -Milliseconds 500 }
    }
    throw 'SCANNER_LOCK_BUSY'
}

function Invoke-LabCase {
    param([string]$Name, [string]$Type)
    $casePath = Join-Path $LabRoot $Name
    $live = Join-Path $casePath 'database'
    $incoming = Join-Path $casePath 'incoming\database'
    $backup = Join-Path $casePath 'database.backup'
    [IO.Directory]::CreateDirectory($live) | Out-Null
    [IO.Directory]::CreateDirectory($incoming) | Out-Null

    foreach ($item in @(Get-ChildItem -LiteralPath $ProductionDb -File -Force -ErrorAction Stop)) {
        Copy-Item -LiteralPath $item.FullName -Destination (Join-Path $live $item.Name) -ErrorAction Stop
    }
    foreach ($item in @(Get-ChildItem -LiteralPath $SourceStageDb -File -Force -ErrorAction Stop)) {
        Copy-Item -LiteralPath $item.FullName -Destination (Join-Path $incoming $item.Name) -ErrorAction Stop
    }

    # Markers make two otherwise identical real DB copies distinguishable in the LAB only.
    [IO.File]::WriteAllText((Join-Path $live 'DATN_OLD_LAB_MARKER.txt'), 'OLD', $Utf8)
    [IO.File]::WriteAllText((Join-Path $incoming 'DATN_NEW_LAB_MARKER.txt'), 'NEW', $Utf8)
    $oldHash = Get-Manifest -Folder $live
    $newHash = Get-Manifest -Folder $incoming
    if ($oldHash.Count -ne 8 -or $newHash.Count -ne 8) {
        throw "LAB_COPY_COUNT_INVALID=$Name"
    }
    foreach ($key in $Baseline.Keys) {
        if ($oldHash[$key] -ne $Baseline[$key]) { throw "OLD_COPY_SHA_MISMATCH=$key" }
    }
    foreach ($key in $StageBaseline.Keys) {
        if ($newHash[$key] -ne $StageBaseline[$key]) { throw "NEW_COPY_SHA_MISMATCH=$key" }
    }
    Write-Host "${Name}_COPIES_VERIFIED=YES"

    $lock = Acquire-ScannerLock -Path $SharedLockPath
    try {
        $contention = $false
        try {
            $second = [IO.File]::Open($SharedLockPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            $second.Dispose()
        }
        catch [IO.IOException] { $contention = $true }
        if (-not $contention) { throw 'EXCLUSIVE_LOCK_FAILED' }

        Write-LabJournal -CasePath $casePath -Phase 'PREPARED'
        [IO.Directory]::Move($live, $backup)

        if ($Type -ne 'OLD_MOVED_INTERRUPTED') {
            Write-LabJournal -CasePath $casePath -Phase 'OLD_MOVED'
            [IO.Directory]::Move($incoming, $live)
        }
        if ($Type -eq 'COMMITTED') {
            Write-LabJournal -CasePath $casePath -Phase 'NEW_MOVED'
            Assert-Manifest -Folder $live -Expected $newHash
            Assert-Manifest -Folder $backup -Expected $oldHash
            Write-LabJournal -CasePath $casePath -Phase 'COMMITTED'
        }

        $outcome = Recover-LabTransaction -CasePath $casePath -OldHash $oldHash -NewHash $newHash
        $journalAfter = Read-LabJournal -CasePath $casePath

        if ($Type -eq 'COMMITTED') {
            if ($outcome -ne 'COMMITTED_PRESERVED' -or $journalAfter.phase -ne 'COMMITTED') {
                throw 'COMMIT_RECOVERY_FAILED'
            }
            Assert-Manifest -Folder $live -Expected $newHash
            Assert-Manifest -Folder $backup -Expected $oldHash
        }
        else {
            if ($outcome -ne 'ROLLED_BACK' -or $journalAfter.phase -ne 'ROLLED_BACK') {
                throw 'ROLLBACK_RECOVERY_FAILED'
            }
            Assert-Manifest -Folder $live -Expected $oldHash
            Assert-Manifest -Folder $incoming -Expected $newHash
            if (Test-Path -LiteralPath $backup) { throw 'LEFTOVER_BACKUP_AFTER_ROLLBACK' }
        }
        Write-Host "${Name}_LOCK_CONTENTION_PASS=True"
        Write-Host "${Name}_RECOVERY=$outcome"
        Write-Host "${Name}_PASS=True"
        return $true
    }
    finally {
        $lock.Dispose()
    }
}

try {
    Write-Host '========== 1. PRECHECK =========='
    if (-not $LabTransactionTest) { throw 'LAB_TRANSACTION_TEST_SWITCH_REQUIRED' }
    $admin = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) { throw 'ADMIN_REQUIRED' }
    if ((Get-FileHash -LiteralPath $V4Script -Algorithm SHA256).Hash -ne $ExpectedV4) { throw 'V4_HASH_MISMATCH' }
    if ((Get-FileHash -LiteralPath $V1Script -Algorithm SHA256).Hash -ne $ExpectedV1) { throw 'V1_HASH_MISMATCH' }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    if (-not $task.Settings.Enabled -or [string]$task.Actions[0].Arguments -notlike '*datn_clamav_auto_v4_candidate.ps1*') {
        throw 'V4_SCHEDULED_TASK_MISMATCH'
    }
    if ([string]$task.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')) {
        throw 'TASK_PRINCIPAL_MISMATCH'
    }
    if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'DEFENDER_DISABLED' }
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'WAZUH_AGENT_NOT_RUNNING' }
    if (-not (Test-Path -LiteralPath $SharedLockPath -PathType Leaf)) { throw 'SCANNER_LOCK_MISSING' }
    $Baseline = Get-Manifest -Folder $ProductionDb
    $StageBaseline = Get-Manifest -Folder $SourceStageDb
    if ($Baseline.Count -ne 7 -or $StageBaseline.Count -ne 7) { throw 'DATABASE_FILE_COUNT_UNEXPECTED' }
    if ([long](Get-PSDrive C).Free -lt 1200MB) { throw 'INSUFFICIENT_LAB_DISK_SPACE' }
    Write-Host 'PRECHECK=PASS'
    Write-Host 'PRODUCTION_DB_BASELINE=7_FILES'
    Write-Host 'SOURCE_STAGE_DB=7_FILES'

    Write-Host '========== 2. ISOLATED LAB =========='
    $id = [guid]::NewGuid().ToString('N')
    $LabRoot = Join-Path $Base "state\freshclam_v2_tx_lab_$id"
    if (Test-Path -LiteralPath $LabRoot) { throw 'LAB_ALREADY_EXISTS' }
    [IO.Directory]::CreateDirectory($LabRoot) | Out-Null
    Write-Host 'ISOLATED_LAB_CREATED=YES'

    Write-Host '========== 3. TRANSACTION RECOVERY =========='
    $t1 = Invoke-LabCase -Name 'T1' -Type 'OLD_MOVED_INTERRUPTED'
    $t2 = Invoke-LabCase -Name 'T2' -Type 'NEW_MOVED_INTERRUPTED'
    $t3 = Invoke-LabCase -Name 'T3' -Type 'COMMITTED'

    Write-Host '========== 4. PRODUCTION POSTCHECK =========='
    $prodSame = Test-ManifestEqual -A $Baseline -B (Get-Manifest -Folder $ProductionDb)
    Write-Host "PRODUCTION_DB_UNCHANGED=$prodSame"
    $v4Same = (Get-FileHash -LiteralPath $V4Script -Algorithm SHA256).Hash -eq $ExpectedV4
    $v1Same = (Get-FileHash -LiteralPath $V1Script -Algorithm SHA256).Hash -eq $ExpectedV1
    Write-Host "V4_INTEGRITY=$v4Same"
    Write-Host "V1_INTEGRITY=$v1Same"
    if (-not ($t1 -and $t2 -and $t3 -and $prodSame -and $v4Same -and $v1Same)) {
        throw 'POSTCHECK_FAILED'
    }
    $AllPass = $true
    Write-Host 'FRESHCLAM_V2_INTEGRATED_LAB_PASS=True'
    Write-Host 'PRODUCTION_PROMOTION_EXECUTED=NO'
    Write-Host 'FRESHCLAM_TASK_REGISTERED=NO'
    Write-Host 'SCHEDULED_TASK_MODIFIED=NO'
}
catch {
    Write-Host "LAB_ERROR=$($_.Exception.Message)"
    Write-Host 'FRESHCLAM_V2_INTEGRATED_LAB_PASS=False'
}
finally {
    Write-Host '========== 5. CLEANUP =========='
    if ($AllPass -and $LabRoot -and (Test-Path -LiteralPath $LabRoot -PathType Container)) {
        try {
            Remove-Item -LiteralPath $LabRoot -Recurse -Force -ErrorAction Stop
            Write-Host 'LAB_CLEANUP=PASS'
        }
        catch { Write-Host "LAB_CLEANUP_ERROR=$($_.Exception.Message)" }
    }
    elseif ($LabRoot -and (Test-Path -LiteralPath $LabRoot -PathType Container)) {
        Write-Host "LAB_RETAINED_FOR_DIAGNOSIS=$LabRoot"
    }
    Write-Host 'REAL_FRESHCLAM_EXECUTED=NO'
    Write-Host 'PRODUCTION_CONFIG_CHANGED=NO'
}
if (-not $AllPass) { exit 2 }
exit 0
