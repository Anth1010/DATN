# DATN Windows: FreshClam transaction recovery v2 candidate.
# Modes: -Audit (read only, default), -LabRecoveryTest (isolated), -Recover -ApprovedForProduction (future use).
# This file never creates a production update transaction and never runs FreshClam.
# PowerShell 5.1. Run as Administrator; SYSTEM will be required for the future Recovery Task.
[CmdletBinding(DefaultParameterSetName='Audit')]
param(
    [Parameter(ParameterSetName='Audit')][switch]$Audit,
    [Parameter(ParameterSetName='Lab')][switch]$LabRecoveryTest,
    [Parameter(ParameterSetName='Recover')][switch]$Recover,
    [Parameter(ParameterSetName='Recover')][switch]$ApprovedForProduction
)

$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$ScannerV5 = Join-Path $Base 'release-quarantine-v1\autoscan-quarantine-v2.ps1'
$ExpectedV5 = '2EECFC21542F3B0AB8248032D8719601247FAB7AC65023F3FEDEF2AC7CA49230'
$TaskName = 'DATN-ClamAV-AutoScan-v2'
$JournalName = 'freshclam-v3-transaction.json'
$Schema = 'DATN_FRESHCLAM_TX_V3'
$Utf8 = New-Object Text.UTF8Encoding($false)
$LabRoot = $null
$Success = $false
$RecoveryOutcome = 'NOT_RUN'
$RecoveryError = ''

function Test-SafeDir {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw ('UNSAFE_DIRECTORY=' + $Path)
    }
}
function Test-SafeFile {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw ('UNSAFE_FILE=' + $Path)
    }
}
function Get-Manifest {
    param([string]$Path, [bool]$RequireCore)
    Test-SafeDir -Path $Path
    $items = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)
    if ($items.Count -lt 1 -or $items.Count -gt 48) { throw 'MANIFEST_FILE_COUNT_INVALID' }
    $manifest = @{}
    foreach ($item in $items) {
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.Name -cnotmatch '^[a-zA-Z0-9._-]{1,180}$') { throw 'MANIFEST_UNSAFE_ITEM' }
        $manifest[$item.Name] = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
    }
    if ($RequireCore) {
        foreach ($core in @('main','daily','bytecode')) {
            $hits = @($manifest.Keys | Where-Object { $_ -match ('^' + $core + '\.(cvd|cld)$') })
            if ($hits.Count -ne 1) { throw ('CORE_SIGNATURE_INVALID=' + $core) }
        }
    }
    return $manifest
}
function Convert-Manifest {
    param($Value)
    if ($null -eq $Value) { throw 'EXPECTED_MANIFEST_NULL' }
    $map = @{}
    foreach ($property in @($Value.PSObject.Properties)) {
        if ($property.Name -cnotmatch '^[a-zA-Z0-9._-]{1,180}$' -or
            [string]$property.Value -cnotmatch '^[A-Fa-f0-9]{64}$') { throw 'EXPECTED_MANIFEST_INVALID' }
        if ($map.ContainsKey($property.Name)) { throw 'DUPLICATE_MANIFEST_KEY' }
        $map[$property.Name] = ([string]$property.Value).ToUpperInvariant()
    }
    if ($map.Count -lt 1 -or $map.Count -gt 48) { throw 'EXPECTED_MANIFEST_COUNT_INVALID' }
    return $map
}
function Assert-Manifest {
    param([string]$Path, [hashtable]$Expected, [bool]$RequireCore)
    $actual = Get-Manifest -Path $Path -RequireCore $RequireCore
    if ($actual.Count -ne $Expected.Count) { throw 'DB_MANIFEST_COUNT_MISMATCH' }
    foreach ($name in $Expected.Keys) {
        if (-not $actual.ContainsKey($name) -or $actual[$name] -ne $Expected[$name]) {
            throw ('DB_MANIFEST_SHA_MISMATCH=' + $name)
        }
    }
}
function Write-JournalAtomically {
    param([string]$Path, [object]$Record)
    $dir = Split-Path -Parent $Path
    Test-SafeDir -Path $dir
    $tmp = Join-Path $dir ('tx_' + [guid]::NewGuid().ToString('N') + '.tmp')
    $previous = Join-Path $dir ('tx_' + [guid]::NewGuid().ToString('N') + '.previous')
    $data = ConvertTo-Json -InputObject $Record -Compress -Depth 8
    $stream = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $bytes = $Utf8.GetBytes($data)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
    try {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            [IO.File]::Replace($tmp, $Path, $previous, $true)
        }
        else { [IO.File]::Move($tmp, $Path) }
    }
    finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction Stop }
    }
}
function Invoke-TransactionRecovery {
    param([string]$Root, [bool]$RequireCore)
    $state = Join-Path $Root 'state'
    $live = Join-Path $Root 'database'
    $journal = Join-Path $state $JournalName
    $lockFile = Join-Path $state 'auto-scan-v1.lock'
    Test-SafeDir -Path $Root
    Test-SafeDir -Path $state
    Test-SafeFile -Path $lockFile
    $lock = $null
    try {
        # The scanner v5 checks the journal AFTER acquiring this same lock.
        $lock = [IO.File]::Open($lockFile, [IO.FileMode]::Open,
            [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        if (-not (Test-Path -LiteralPath $journal)) {
            Assert-Manifest -Path $live -Expected (Get-Manifest -Path $live -RequireCore $RequireCore) -RequireCore $RequireCore
            return 'NO_PENDING_JOURNAL'
        }
        Test-SafeFile -Path $journal
        $record = Get-Content -LiteralPath $journal -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $id = [string]$record.transaction_id
        $phase = [string]$record.phase
        if ($record.schema -ne $Schema -or $id -cnotmatch '^[a-f0-9]{32}$' -or
            $phase -notin @('PREPARED','OLD_MOVED','NEW_MOVED','COMMITTED','ROLLED_BACK')) {
            throw 'JOURNAL_SCHEMA_OR_PHASE_INVALID'
        }
        $old = Convert-Manifest -Value $record.expected_old_manifest
        $new = Convert-Manifest -Value $record.expected_new_manifest
        $tx = Join-Path $state ('freshclam-transactions\' + $id)
        $incomingParent = Join-Path $tx 'incoming'
        $backupParent = Join-Path $tx 'backup'
        $incoming = Join-Path $incomingParent 'database'
        $backup = Join-Path $backupParent 'database'
        Test-SafeDir -Path (Join-Path $state 'freshclam-transactions')
        Test-SafeDir -Path $tx
        Test-SafeDir -Path $incomingParent
        Test-SafeDir -Path $backupParent
        $hasLive = Test-Path -LiteralPath $live -PathType Container
        $hasBackup = Test-Path -LiteralPath $backup -PathType Container
        $hasIncoming = Test-Path -LiteralPath $incoming -PathType Container
        $outcome = 'UNKNOWN'
        $final = 'ROLLED_BACK'
        if ($phase -eq 'COMMITTED') {
            if (-not ($hasLive -and $hasBackup -and -not $hasIncoming)) { throw 'COMMITTED_LAYOUT_INVALID' }
            Assert-Manifest -Path $live -Expected $new -RequireCore $RequireCore
            Assert-Manifest -Path $backup -Expected $old -RequireCore $RequireCore
            $outcome = 'COMMITTED_PRESERVED'
            $final = 'COMMITTED'
        }
        elseif ($hasLive -and -not $hasBackup -and $hasIncoming) {
            Assert-Manifest -Path $live -Expected $old -RequireCore $RequireCore
            Assert-Manifest -Path $incoming -Expected $new -RequireCore $RequireCore
            $outcome = 'ROLLED_BACK'
        }
        elseif (-not $hasLive -and $hasBackup -and $hasIncoming) {
            Assert-Manifest -Path $backup -Expected $old -RequireCore $RequireCore
            Assert-Manifest -Path $incoming -Expected $new -RequireCore $RequireCore
            Move-Item -LiteralPath $backup -Destination $live -ErrorAction Stop
            Assert-Manifest -Path $live -Expected $old -RequireCore $RequireCore
            $outcome = 'ROLLED_BACK'
        }
        elseif ($hasLive -and $hasBackup -and -not $hasIncoming) {
            Assert-Manifest -Path $live -Expected $new -RequireCore $RequireCore
            Assert-Manifest -Path $backup -Expected $old -RequireCore $RequireCore
            Move-Item -LiteralPath $live -Destination $incoming -ErrorAction Stop
            Move-Item -LiteralPath $backup -Destination $live -ErrorAction Stop
            Assert-Manifest -Path $live -Expected $old -RequireCore $RequireCore
            Assert-Manifest -Path $incoming -Expected $new -RequireCore $RequireCore
            $outcome = 'ROLLED_BACK'
        }
        else { throw 'AMBIGUOUS_LAYOUT_MANUAL_REVIEW_REQUIRED' }
        # Recheck live before clearing scanner guard.
        if ($final -eq 'ROLLED_BACK') {
            Assert-Manifest -Path $live -Expected $old -RequireCore $RequireCore
        }
        else { Assert-Manifest -Path $live -Expected $new -RequireCore $RequireCore }
        $record.phase = $final
        $record | Add-Member -NotePropertyName 'recovered_utc' -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force
        Write-JournalAtomically -Path $journal -Record $record
        $history = Join-Path $state 'freshclam-transaction-history'
        if (-not (Test-Path -LiteralPath $history)) {
            [IO.Directory]::CreateDirectory($history) | Out-Null
        }
        Test-SafeDir -Path $history
        $archive = Join-Path $history ($id + '.' + $final + '.json')
        if (Test-Path -LiteralPath $archive) { throw 'JOURNAL_ARCHIVE_COLLISION' }
        [IO.File]::Move($journal, $archive)
        if (Test-Path -LiteralPath $journal) { throw 'GUARD_JOURNAL_NOT_CLEARED' }
        return $outcome
    }
    finally { if ($null -ne $lock) { $lock.Dispose() } }
}
function New-LabTransaction {
    param([string]$Root, [string]$Scenario)
    [IO.Directory]::CreateDirectory((Join-Path $Root 'database')) | Out-Null
    [IO.Directory]::CreateDirectory((Join-Path $Root 'state\freshclam-transactions')) | Out-Null
    $id = [guid]::NewGuid().ToString('N')
    $tx = Join-Path $Root ('state\freshclam-transactions\' + $id)
    $incoming = Join-Path $tx 'incoming\database'
    $backupParent = Join-Path $tx 'backup'
    [IO.Directory]::CreateDirectory($incoming) | Out-Null
    [IO.Directory]::CreateDirectory($backupParent) | Out-Null
    $oldMarker = Join-Path $Root 'database\marker.txt'
    $newMarker = Join-Path $incoming 'marker.txt'
    [IO.File]::WriteAllText($oldMarker, ('SAFE_OLD_' + $Scenario), $Utf8)
    [IO.File]::WriteAllText($newMarker, ('SAFE_NEW_' + $Scenario), $Utf8)
    $oldManifest = Get-Manifest -Path (Join-Path $Root 'database') -RequireCore $false
    $newManifest = Get-Manifest -Path $incoming -RequireCore $false
    $j = [ordered]@{
        schema=$Schema
        transaction_id=$id
        phase='PREPARED'
        expected_old_manifest=$oldManifest
        expected_new_manifest=$newManifest
    }
    $journal = Join-Path $Root ('state\' + $JournalName)
    Write-JournalAtomically -Path $journal -Record $j
    [IO.File]::WriteAllText((Join-Path $Root 'state\auto-scan-v1.lock'), '', $Utf8)
    return [pscustomobject]@{ id=$id; journal=$journal; incoming=$incoming; backup=(Join-Path $backupParent 'database'); live=(Join-Path $Root 'database') }
}

try {
    Write-Host '========== 1. PRECHECK =========='
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'ADMIN_REQUIRED' }
    if ((Get-FileHash -LiteralPath $ScannerV5 -Algorithm SHA256).Hash -ne $ExpectedV5) { throw 'SCANNER_V2_HASH_MISMATCH' }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    if (-not $task.Settings.Enabled -or @($task.Actions).Count -ne 1 -or
        [string]$task.Actions[0].Arguments -cne '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\ProgramData\DATN-ClamAV\release-quarantine-v1\autoscan-quarantine-v2.ps1" -EnableQuarantine' -or
        [string]$task.Actions[0].Execute -ine (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -or
        [string]$task.Principal.RunLevel -ne 'Highest' -or
        [string]$task.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')) { throw 'SCANNER_TASK_UNEXPECTED' }
    # Recovery at boot must not depend on Wazuh/Defender services starting first.
    if (-not $Recover) {
        if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'WAZUH_AGENT_NOT_RUNNING' }
        if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'DEFENDER_DISABLED' }
    }
    $production = Join-Path $Base 'database'
    $pendingJournal = Test-Path -LiteralPath (Join-Path $Base ('state\' + $JournalName))
    # During an interrupted OLD_MOVED step the live DB directory may be absent.
    # Never preempt recovery by trying to read a missing production DB.
    $manifestBefore = @{}
    if (-not ($Recover -and $pendingJournal)) {
        $manifestBefore = Get-Manifest -Path $production -RequireCore $true
    }
    Write-Host 'PRECHECK=PASS'
    Write-Host 'SCANNER_V2_INTEGRITY=PASS'
    Write-Host ('PRODUCTION_DB_FILE_COUNT=' + $manifestBefore.Count)
    Write-Host ('PRODUCTION_JOURNAL_PRESENT=' + $pendingJournal)

    if ($LabRecoveryTest) {
        Write-Host '========== 2. INTEGRATED RECOVERY LAB =========='
        $LabRoot = Join-Path $Base ('state\freshclam_recovery_v2_lab_' + [guid]::NewGuid().ToString('N'))
        [IO.Directory]::CreateDirectory($LabRoot) | Out-Null
        $results = @{}
        foreach ($scenario in @('T1_OLD_MOVED','T2_NEW_MOVED','T3_COMMITTED','T4_INVALID_JOURNAL')) {
            $caseRoot = Join-Path $LabRoot $scenario
            [IO.Directory]::CreateDirectory($caseRoot) | Out-Null
            $case = New-LabTransaction -Root $caseRoot -Scenario $scenario
            if ($scenario -eq 'T1_OLD_MOVED') {
                Move-Item -LiteralPath $case.live -Destination $case.backup -ErrorAction Stop
            }
            elseif ($scenario -eq 'T2_NEW_MOVED' -or $scenario -eq 'T3_COMMITTED') {
                Move-Item -LiteralPath $case.live -Destination $case.backup -ErrorAction Stop
                Move-Item -LiteralPath $case.incoming -Destination $case.live -ErrorAction Stop
                if ($scenario -eq 'T3_COMMITTED') {
                    $record = Get-Content -LiteralPath $case.journal -Raw | ConvertFrom-Json -ErrorAction Stop
                    $record.phase = 'COMMITTED'
                    Write-JournalAtomically -Path $case.journal -Record $record
                }
            }
            else { [IO.File]::WriteAllText($case.journal, '{not-json', $Utf8) }
            if ($scenario -eq 'T4_INVALID_JOURNAL') {
                $blocked = $false
                try { $null = Invoke-TransactionRecovery -Root $caseRoot -RequireCore $false }
                catch { $blocked = $true }
                $ok = ($blocked -and (Test-Path -LiteralPath $case.journal))
            }
            else {
                $outcome = Invoke-TransactionRecovery -Root $caseRoot -RequireCore $false
                $expected = if ($scenario -eq 'T3_COMMITTED') { 'COMMITTED_PRESERVED' } else { 'ROLLED_BACK' }
                $second = Invoke-TransactionRecovery -Root $caseRoot -RequireCore $false
                $ok = ($outcome -eq $expected -and $second -eq 'NO_PENDING_JOURNAL')
            }
            $results[$scenario] = $ok
            Write-Host ($scenario + '_PASS=' + $ok)
            if (-not $ok) { throw ('LAB_CASE_FAILED=' + $scenario) }
        }
        $after = Get-Manifest -Path $production -RequireCore $true
        if ($after.Count -ne $manifestBefore.Count) { throw 'PRODUCTION_MANIFEST_CHANGED' }
        foreach ($name in $manifestBefore.Keys) {
            if (-not $after.ContainsKey($name) -or $after[$name] -ne $manifestBefore[$name]) {
                throw ('PRODUCTION_MANIFEST_CHANGED=' + $name)
            }
        }
        Write-Host 'PRODUCTION_DATABASE_UNCHANGED=True'
        Write-Host 'FRESHCLAM_RECOVERY_V2_LAB=PASS'
    }
    elseif ($Recover) {
        if (-not $ApprovedForProduction) { throw 'PRODUCTION_APPROVAL_SWITCH_REQUIRED' }
        $outcome = Invoke-TransactionRecovery -Root $Base -RequireCore $true
        $RecoveryOutcome = $outcome
        Write-Host ('PRODUCTION_RECOVERY_OUTCOME=' + $outcome)
        Write-Host 'FRESHCLAM_RECOVERY_V2_PRODUCTION=PASS'
    }
    else {
        Write-Host '========== 2. READ ONLY AUDIT =========='
        $journal = Join-Path $Base ('state\' + $JournalName)
        $present = Test-Path -LiteralPath $journal
        Write-Host ('PENDING_JOURNAL=' + $present)
        if ($present) { throw 'PENDING_JOURNAL_REQUIRES_RECOVERY' }
        Write-Host ('PRODUCTION_MANIFEST_VALID=' + ($manifestBefore.Count -ge 3))
        Write-Host 'RECOVERY_CODE_READY=NOT_YET_APPROVED'
        Write-Host 'FRESHCLAM_RECOVERY_V2_AUDIT=PASS'
    }
    $Success = $true
}
catch {
    $RecoveryError = $_.Exception.Message
    $RecoveryOutcome = 'FAILED'
    Write-Host ('RECOVERY_ERROR=' + $RecoveryError)
    Write-Host 'FRESHCLAM_RECOVERY_V2=REVIEW_REQUIRED'
}
finally {
    Write-Host '========== FINAL SAFETY =========='
    if ($LabRoot -and (Test-Path -LiteralPath $LabRoot)) {
        if ($Success -and $LabRecoveryTest) {
            try {
                Remove-Item -LiteralPath $LabRoot -Recurse -Force -ErrorAction Stop
                Write-Host 'LAB_CLEANUP=PASS'
            }
            catch { Write-Host 'LAB_CLEANUP=FAILED'; $Success = $false }
        }
        else { Write-Host ('LAB_RETAINED_FOR_DIAGNOSIS=' + $LabRoot) }
    }
    if ($Recover) {
        # Independent audit history; a failed recovery must remain visible.
        try {
            $historyRecord = [ordered]@{
                datn_recovery='v2'; timestamp_utc=[DateTime]::UtcNow.ToString('o');
                result=$RecoveryOutcome; success=$Success; error=$RecoveryError
            }
            $historyPath = Join-Path $Base 'logs\freshclam-recovery-history.jsonl'
            $historyLine = (ConvertTo-Json -InputObject $historyRecord -Compress) + "`n"
            [IO.File]::AppendAllText($historyPath, $historyLine, $Utf8)
            Write-Host 'RECOVERY_AUDIT_HISTORY_WRITTEN=YES'
        }
        catch {
            Write-Host ('RECOVERY_HISTORY_WRITE_FAILED=' + $_.Exception.Message)
            $Success = $false
        }
    }
    Write-Host 'FRESHCLAM_EXECUTED=NO'
    Write-Host 'SCHEDULED_TASK_MODIFIED=NO'
    if (-not $Recover) { Write-Host 'PRODUCTION_DATABASE_MODIFIED=NO' }
}
if (-not $Success) { exit 2 }
exit 0
