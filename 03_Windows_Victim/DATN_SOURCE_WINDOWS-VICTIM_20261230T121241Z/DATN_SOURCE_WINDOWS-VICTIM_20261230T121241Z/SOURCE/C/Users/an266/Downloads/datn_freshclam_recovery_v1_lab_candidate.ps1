# DATN - FreshClam Recovery Worker v1, LAB VALIDATION ONLY.
# Windows PowerShell 5.1, Administrator. Does NOT touch production databases,
# does NOT register tasks, and cannot perform production recovery.
[CmdletBinding()]
param([switch]$LabRecoveryTest)

$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$StateDir = Join-Path $Base 'state'
$ProductionDb = Join-Path $Base 'database'
$ProductionJournal = Join-Path $StateDir 'freshclam-v3-transaction.json'
$V4 = Join-Path $Base 'bin\datn_clamav_auto_v4_candidate.ps1'
$V5 = Join-Path $Base 'bin\datn_clamav_auto_v5_recovery_guard_candidate.ps1'
$ExpectedV4 = 'BEDCF82C1306BA9DF6B89099EDD77D94170BEAA69F8C78D8D5D90E4902509E00'
$ExpectedV5 = '40E2D34FDE59C3D10D854EFFC8DA7F20C3C29D32994DB7C10724ED73A971BBB0'
$TaskName = 'DATN-ClamAV-AutoScan-v2'
$LabRoot = $null
$AllPass = $false
$Utf8 = New-Object System.Text.UTF8Encoding($false)

function Assert-Directory {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'UNSAFE_DIRECTORY_OR_REPARSE_POINT'
    }
}

function Assert-CaseScope {
    param([string]$CasePath)
    $full = [IO.Path]::GetFullPath($CasePath)
    $parent = [IO.Path]::GetDirectoryName($full)
    if (-not [string]::Equals($parent, $LabRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'CASE_OUTSIDE_LAB'
    }
    Assert-Directory -Path $full
    Assert-Directory -Path (Join-Path $full 'state')
    Assert-Directory -Path (Join-Path $full 'incoming')
}

function Assert-Marker {
    param([string]$Path, [string]$ExpectedHash)
    Assert-Directory -Path $Path
    $items = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)
    if ($items.Count -ne 1 -or $items[0].Name -ne 'marker.txt' -or $items[0].PSIsContainer -or
        ($items[0].Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'UNEXPECTED_DATABASE_CONTENT'
    }
    $actual = (Get-FileHash -LiteralPath $items[0].FullName -Algorithm SHA256).Hash
    if ($actual -ne $ExpectedHash) { throw 'DATABASE_HASH_MISMATCH' }
}

function New-LabCase {
    param([string]$Name)
    $root = Join-Path $LabRoot $Name
    if (Test-Path -LiteralPath $root) { throw 'CASE_EXISTS' }
    $null = [IO.Directory]::CreateDirectory((Join-Path $root 'database'))
    $null = [IO.Directory]::CreateDirectory((Join-Path $root 'incoming\database'))
    $null = [IO.Directory]::CreateDirectory((Join-Path $root 'state\history'))
    $oldText = 'DATN_SAFE_OLD_DATABASE_' + $Name
    $newText = 'DATN_SAFE_NEW_DATABASE_' + $Name
    $oldFile = Join-Path $root 'database\marker.txt'
    $newFile = Join-Path $root 'incoming\database\marker.txt'
    [IO.File]::WriteAllText($oldFile, $oldText, $Utf8)
    [IO.File]::WriteAllText($newFile, $newText, $Utf8)
    $oldHash = (Get-FileHash -LiteralPath $oldFile -Algorithm SHA256).Hash
    $newHash = (Get-FileHash -LiteralPath $newFile -Algorithm SHA256).Hash
    $record = [ordered]@{
        schema = 'DATN_FRESHCLAM_RECOVERY_LAB_V1'
        transaction_id = [guid]::NewGuid().ToString('N')
        case_name = $Name
        phase = 'PREPARED'
        expected_old_sha256 = $oldHash
        expected_new_sha256 = $newHash
    }
    [IO.File]::WriteAllText((Join-Path $root 'state\freshclam-v3-transaction.json'),
        (ConvertTo-Json -InputObject $record -Compress), $Utf8)
    return $root
}

function Set-LabJournalPhase {
    param([string]$CasePath, [string]$Phase)
    $path = Join-Path $CasePath 'state\freshclam-v3-transaction.json'
    $record = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $record.phase = $Phase
    [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $record -Compress), $Utf8)
}

function Invoke-LabRecover {
    param([string]$CasePath)
    Assert-CaseScope -CasePath $CasePath
    $live = Join-Path $CasePath 'database'
    $backup = Join-Path $CasePath 'database.backup'
    $incoming = Join-Path $CasePath 'incoming\database'
    $journal = Join-Path $CasePath 'state\freshclam-v3-transaction.json'
    $lockPath = Join-Path $CasePath 'state\auto-scan-v1.lock'
    $historyDir = Join-Path $CasePath 'state\history'
    $lock = $null
    try {
        # The same exclusive file-sharing semantics used by the scanner.
        $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate,
            [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)

        if (-not (Test-Path -LiteralPath $journal -PathType Leaf)) {
            return 'NO_PENDING_JOURNAL'
        }
        $record = Get-Content -LiteralPath $journal -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($record.schema -ne 'DATN_FRESHCLAM_RECOVERY_LAB_V1' -or
            [string]$record.case_name -ne (Split-Path -Leaf $CasePath) -or
            [string]$record.transaction_id -notmatch '^[0-9a-f]{32}$' -or
            [string]$record.expected_old_sha256 -notmatch '^[0-9a-fA-F]{64}$' -or
            [string]$record.expected_new_sha256 -notmatch '^[0-9a-fA-F]{64}$' -or
            [string]$record.phase -notin @('PREPARED','OLD_MOVED','NEW_MOVED','COMMITTED','ROLLED_BACK')) {
            throw 'JOURNAL_VALIDATION_FAILED'
        }

        $hasLive = Test-Path -LiteralPath $live -PathType Container
        $hasBackup = Test-Path -LiteralPath $backup -PathType Container
        $hasIncoming = Test-Path -LiteralPath $incoming -PathType Container
        $outcome = $null
        $finalPhase = $null

        if ($record.phase -eq 'COMMITTED') {
            if (-not ($hasLive -and $hasBackup -and -not $hasIncoming)) {
                throw 'COMMITTED_LAYOUT_INVALID'
            }
            Assert-Marker -Path $live -ExpectedHash $record.expected_new_sha256
            Assert-Marker -Path $backup -ExpectedHash $record.expected_old_sha256
            $outcome = 'COMMITTED_PRESERVED'
            $finalPhase = 'COMMITTED'
        }
        elseif ($hasLive -and -not $hasBackup -and $hasIncoming) {
            # No move yet, or rollback already completed.
            Assert-Marker -Path $live -ExpectedHash $record.expected_old_sha256
            Assert-Marker -Path $incoming -ExpectedHash $record.expected_new_sha256
            $outcome = 'ROLLED_BACK'
            $finalPhase = 'ROLLED_BACK'
        }
        elseif (-not $hasLive -and $hasBackup -and $hasIncoming) {
            # Old DB moved, but new DB has not been installed.
            Assert-Marker -Path $backup -ExpectedHash $record.expected_old_sha256
            Assert-Marker -Path $incoming -ExpectedHash $record.expected_new_sha256
            Move-Item -LiteralPath $backup -Destination $live -ErrorAction Stop
            Assert-Marker -Path $live -ExpectedHash $record.expected_old_sha256
            $outcome = 'ROLLED_BACK'
            $finalPhase = 'ROLLED_BACK'
        }
        elseif ($hasLive -and $hasBackup -and -not $hasIncoming) {
            # New DB moved, but transaction not yet confirmed.
            Assert-Marker -Path $live -ExpectedHash $record.expected_new_sha256
            Assert-Marker -Path $backup -ExpectedHash $record.expected_old_sha256
            Move-Item -LiteralPath $live -Destination $incoming -ErrorAction Stop
            Move-Item -LiteralPath $backup -Destination $live -ErrorAction Stop
            Assert-Marker -Path $live -ExpectedHash $record.expected_old_sha256
            Assert-Marker -Path $incoming -ExpectedHash $record.expected_new_sha256
            $outcome = 'ROLLED_BACK'
            $finalPhase = 'ROLLED_BACK'
        }
        else {
            throw 'AMBIGUOUS_LAYOUT_MANUAL_REVIEW_REQUIRED'
        }

        # Do not release the scanner guard until the layout and hashes are verified.
        $finalRecord = [ordered]@{
            schema = $record.schema
            transaction_id = $record.transaction_id
            case_name = $record.case_name
            phase = $finalPhase
            expected_old_sha256 = $record.expected_old_sha256
            expected_new_sha256 = $record.expected_new_sha256
            recovered_utc = [DateTime]::UtcNow.ToString('o')
        }
        $temp = Join-Path $CasePath 'state\transaction-final.tmp'
        $prev = Join-Path $CasePath 'state\transaction-prev.bak'
        [IO.File]::WriteAllText($temp, (ConvertTo-Json -InputObject $finalRecord -Compress), $Utf8)
        [IO.File]::Replace($temp, $journal, $prev, $true)
        $archive = Join-Path $historyDir ($record.transaction_id + '.' + $finalPhase + '.json')
        if (Test-Path -LiteralPath $archive) { throw 'ARCHIVE_ALREADY_EXISTS' }
        [IO.File]::Move($journal, $archive)
        if (Test-Path -LiteralPath $journal) { throw 'GUARD_JOURNAL_STILL_PRESENT' }
        return $outcome
    }
    finally {
        if ($null -ne $lock) { $lock.Dispose() }
    }
}

function Assert-FinalCase {
    param([string]$CasePath, [string]$ExpectedStatus)
    $journals = @(Get-ChildItem -LiteralPath (Join-Path $CasePath 'state\history') -Filter '*.json' -File)
    if ($journals.Count -ne 1) { throw 'ARCHIVE_COUNT_INVALID' }
    $record = Get-Content -LiteralPath $journals[0].FullName -Raw | ConvertFrom-Json -ErrorAction Stop
    if ($record.phase -ne $ExpectedStatus) { throw 'FINAL_JOURNAL_STATUS_INVALID' }
    $live = Join-Path $CasePath 'database'
    $backup = Join-Path $CasePath 'database.backup'
    $incoming = Join-Path $CasePath 'incoming\database'
    if ($ExpectedStatus -eq 'COMMITTED') {
        Assert-Marker -Path $live -ExpectedHash $record.expected_new_sha256
        Assert-Marker -Path $backup -ExpectedHash $record.expected_old_sha256
    }
    else {
        Assert-Marker -Path $live -ExpectedHash $record.expected_old_sha256
        Assert-Marker -Path $incoming -ExpectedHash $record.expected_new_sha256
        if (Test-Path -LiteralPath $backup) { throw 'ROLLBACK_BACKUP_STILL_PRESENT' }
    }
    if (Test-Path -LiteralPath (Join-Path $CasePath 'state\freshclam-v3-transaction.json')) {
        throw 'GUARD_JOURNAL_NOT_CLEARED'
    }
}

try {
    Write-Host '========== 1. SAFETY PRECHECK =========='
    if (-not $LabRecoveryTest) { throw 'LAB_RECOVERY_TEST_SWITCH_REQUIRED' }
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'ADMIN_REQUIRED' }
    if ((Get-FileHash -LiteralPath $V4 -Algorithm SHA256).Hash -ne $ExpectedV4) { throw 'STABLE_V4_HASH_MISMATCH' }
    if ((Get-FileHash -LiteralPath $V5 -Algorithm SHA256).Hash -ne $ExpectedV5) { throw 'V5_CANDIDATE_HASH_MISMATCH' }
    if (-not (Test-Path -LiteralPath $ProductionDb -PathType Container)) { throw 'PRODUCTION_DATABASE_MISSING' }
    if (Test-Path -LiteralPath $ProductionJournal) { throw 'PRODUCTION_JOURNAL_EXISTS_REVIEW_FIRST' }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    if (-not $task.Settings.Enabled -or @($task.Actions).Count -ne 1 -or
        [string]$task.Actions[0].Arguments -notlike '*datn_clamav_auto_v4_candidate.ps1*') {
        throw 'STABLE_TASK_NOT_USING_V4'
    }
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'WAZUH_AGENT_NOT_RUNNING' }
    if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'DEFENDER_DISABLED' }
    $before = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $ProductionDb -File -Force)) {
        $before[$f.Name] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    }
    Write-Host 'PRECHECK=PASS'
    Write-Host 'V4_AND_V5_INTEGRITY=PASS'
    Write-Host 'TASK_STILL_USES_V4=YES'
    Write-Host ('PRODUCTION_DB_FILE_COUNT=' + $before.Count)

    Write-Host '========== 2. CREATE ISOLATED LAB =========='
    $LabRoot = Join-Path $StateDir ('freshclam_recovery_worker_lab_' + [guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $LabRoot) { throw 'LAB_PATH_ALREADY_EXISTS' }
    $null = [IO.Directory]::CreateDirectory($LabRoot)
    Write-Host 'ISOLATED_LAB_READY=YES'

    Write-Host '========== 3. RECOVER INTERRUPTED TRANSACTIONS =========='
    $t1 = New-LabCase -Name 'T1_OLD_MOVED'
    Move-Item -LiteralPath (Join-Path $t1 'database') -Destination (Join-Path $t1 'database.backup') -ErrorAction Stop
    $r1 = Invoke-LabRecover -CasePath $t1
    Assert-FinalCase -CasePath $t1 -ExpectedStatus 'ROLLED_BACK'
    $r1b = Invoke-LabRecover -CasePath $t1
    $t1ok = ($r1 -eq 'ROLLED_BACK' -and $r1b -eq 'NO_PENDING_JOURNAL')
    Write-Host ('T1_INTERRUPTED_OLD_MOVE_PASS=' + $t1ok)
    Write-Host ('T1_IDEMPOTENT=' + ($r1b -eq 'NO_PENDING_JOURNAL'))

    $t2 = New-LabCase -Name 'T2_NEW_MOVED'
    Move-Item -LiteralPath (Join-Path $t2 'database') -Destination (Join-Path $t2 'database.backup') -ErrorAction Stop
    Set-LabJournalPhase -CasePath $t2 -Phase 'OLD_MOVED'
    Move-Item -LiteralPath (Join-Path $t2 'incoming\database') -Destination (Join-Path $t2 'database') -ErrorAction Stop
    $r2 = Invoke-LabRecover -CasePath $t2
    Assert-FinalCase -CasePath $t2 -ExpectedStatus 'ROLLED_BACK'
    $t2ok = ($r2 -eq 'ROLLED_BACK')
    Write-Host ('T2_INTERRUPTED_NEW_MOVE_PASS=' + $t2ok)

    $t3 = New-LabCase -Name 'T3_COMMITTED'
    Move-Item -LiteralPath (Join-Path $t3 'database') -Destination (Join-Path $t3 'database.backup') -ErrorAction Stop
    Move-Item -LiteralPath (Join-Path $t3 'incoming\database') -Destination (Join-Path $t3 'database') -ErrorAction Stop
    Set-LabJournalPhase -CasePath $t3 -Phase 'COMMITTED'
    $r3 = Invoke-LabRecover -CasePath $t3
    Assert-FinalCase -CasePath $t3 -ExpectedStatus 'COMMITTED'
    $t3ok = ($r3 -eq 'COMMITTED_PRESERVED')
    Write-Host ('T3_COMMITTED_PRESERVED_PASS=' + $t3ok)

    Write-Host '========== 4. NEGATIVE SAFETY TESTS =========='
    $t4 = New-LabCase -Name 'T4_INVALID_JOURNAL'
    $t4Journal = Join-Path $t4 'state\freshclam-v3-transaction.json'
    [IO.File]::WriteAllText($t4Journal, '{invalid-json', $Utf8)
    $t4blocked = $false
    try { $null = Invoke-LabRecover -CasePath $t4 }
    catch { $t4blocked = $true }
    $t4ok = ($t4blocked -and (Test-Path -LiteralPath $t4Journal) -and
        (Test-Path -LiteralPath (Join-Path $t4 'database\marker.txt')))
    Write-Host ('T4_INVALID_JOURNAL_BLOCKED=' + $t4ok)

    $t5 = New-LabCase -Name 'T5_TAMPERED_BACKUP'
    Move-Item -LiteralPath (Join-Path $t5 'database') -Destination (Join-Path $t5 'database.backup') -ErrorAction Stop
    [IO.File]::WriteAllText((Join-Path $t5 'database.backup\marker.txt'), 'TAMPERED', $Utf8)
    $t5blocked = $false
    try { $null = Invoke-LabRecover -CasePath $t5 }
    catch { $t5blocked = $true }
    $t5ok = ($t5blocked -and (Test-Path -LiteralPath (Join-Path $t5 'state\freshclam-v3-transaction.json')) -and
        (Test-Path -LiteralPath (Join-Path $t5 'database.backup\marker.txt')))
    Write-Host ('T5_TAMPERED_BACKUP_BLOCKED=' + $t5ok)

    $t6 = New-LabCase -Name 'T6_LOCK_CONTENTION'
    $held = [IO.File]::Open((Join-Path $t6 'state\auto-scan-v1.lock'),
        [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $t6blocked = $false
        try { $null = Invoke-LabRecover -CasePath $t6 }
        catch [IO.IOException] { $t6blocked = $true }
        $t6ok = ($t6blocked -and (Test-Path -LiteralPath (Join-Path $t6 'state\freshclam-v3-transaction.json')))
    }
    finally { $held.Dispose() }
    Write-Host ('T6_LOCK_CONTENTION_BLOCKED=' + $t6ok)

    Write-Host '========== 5. PRODUCTION POSTCHECK =========='
    $after = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $ProductionDb -File -Force)) {
        $after[$f.Name] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    }
    $prodSame = $before.Count -eq $after.Count
    if ($prodSame) {
        foreach ($key in $before.Keys) {
            if (-not $after.ContainsKey($key) -or $before[$key] -ne $after[$key]) { $prodSame = $false; break }
        }
    }
    $all = ($t1ok -and $t2ok -and $t3ok -and $t4ok -and $t5ok -and $t6ok -and $prodSame)
    Write-Host ('PRODUCTION_DATABASE_UNCHANGED=' + $prodSame)
    Write-Host ('PRODUCTION_JOURNAL_ABSENT=' + (-not (Test-Path -LiteralPath $ProductionJournal)))
    Write-Host ('V4_INTEGRITY=' + ((Get-FileHash -LiteralPath $V4 -Algorithm SHA256).Hash -eq $ExpectedV4))
    Write-Host ('V5_INTEGRITY=' + ((Get-FileHash -LiteralPath $V5 -Algorithm SHA256).Hash -eq $ExpectedV5))
    if (-not $all) { throw 'RECOVERY_LAB_VALIDATION_FAILED' }
    $AllPass = $true
    Write-Host 'FRESHCLAM_RECOVERY_WORKER_LAB_PASS=True'
    Write-Host 'PRODUCTION_RECOVERY_EXECUTED=NO'
    Write-Host 'TASKS_MODIFIED=NO'
    Write-Host 'FRESHCLAM_EXECUTED=NO'
}
catch {
    Write-Host ('RECOVERY_LAB_ERROR=' + $_.Exception.Message)
    Write-Host 'FRESHCLAM_RECOVERY_WORKER_LAB_PASS=False'
}
finally {
    Write-Host '========== 6. CLEANUP =========='
    if ($AllPass -and $LabRoot -and (Test-Path -LiteralPath $LabRoot -PathType Container)) {
        try {
            Remove-Item -LiteralPath $LabRoot -Recurse -Force -ErrorAction Stop
            Write-Host 'ISOLATED_LAB_CLEANUP=PASS'
        }
        catch { Write-Host 'ISOLATED_LAB_CLEANUP=FAILED' }
    }
    elseif ($LabRoot -and (Test-Path -LiteralPath $LabRoot)) {
        Write-Host ('ISOLATED_LAB_RETAINED=' + $LabRoot)
    }
    Write-Host 'SCANNER_TASK_NOT_RECONFIGURED=YES'
}
if (-not $AllPass) { exit 2 }
exit 0
