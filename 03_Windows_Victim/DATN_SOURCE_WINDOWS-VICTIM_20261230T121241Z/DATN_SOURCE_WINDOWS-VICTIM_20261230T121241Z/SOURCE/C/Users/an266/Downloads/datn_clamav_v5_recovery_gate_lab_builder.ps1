# DATN Windows - Build and test the ClamAV v5 recovery guard in an isolated LAB.
# Windows PowerShell 5.1, run as Administrator.
# Does not change the active v4 Scheduled Task, production database, or Wazuh settings.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$V4 = Join-Path $Base 'bin\datn_clamav_auto_v4_candidate.ps1'
$V5 = Join-Path $Base 'bin\datn_clamav_auto_v5_recovery_guard_candidate.ps1'
$ExpectedV4 = 'BEDCF82C1306BA9DF6B89099EDD77D94170BEAA69F8C78D8D5D90E4902509E00'
$TaskName = 'DATN-ClamAV-AutoScan-v2'
$LabRoot = $null
$Pass = $false
$CreatedV5 = $false

try {
    Write-Host '========== 1. SAFETY PRECHECK =========='
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'ADMIN_REQUIRED' }
    if ((Get-FileHash -LiteralPath $V4 -Algorithm SHA256).Hash -ne $ExpectedV4) { throw 'V4_INTEGRITY_MISMATCH' }
    if (Test-Path -LiteralPath $V5) { throw 'V5_CANDIDATE_ALREADY_EXISTS_REVIEW_FIRST' }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    if (-not $task.Settings.Enabled -or @($task.Actions).Count -ne 1 -or
        [string]$task.Actions[0].Arguments -notlike '*datn_clamav_auto_v4_candidate.ps1*') {
        throw 'ACTIVE_TASK_NOT_USING_STABLE_V4'
    }
    if ([string]$task.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')) {
        throw 'TASK_PRINCIPAL_UNEXPECTED'
    }
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'WAZUH_AGENT_NOT_RUNNING' }
    if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'DEFENDER_DISABLED' }
    Write-Host 'PRECHECK=PASS'
    Write-Host 'STABLE_V4_INTEGRITY=PASS'
    Write-Host 'TASK_STILL_USES_V4=YES'

    Write-Host '========== 2. BUILD FAIL-CLOSED CANDIDATE =========='
    $source = [IO.File]::ReadAllText($V4)
    $anchor = 'if (-not (Test-Path -LiteralPath $db -PathType Container)) {'
    $baseAnchor = '$base = Join-Path $env:ProgramData "DATN-ClamAV"'
    if ([regex]::Matches($source, [regex]::Escape($anchor)).Count -ne 1) { throw 'DATABASE_CHECK_ANCHOR_NOT_UNIQUE' }
    if ([regex]::Matches($source, [regex]::Escape($baseAnchor)).Count -ne 1) { throw 'BASE_ANCHOR_NOT_UNIQUE' }
    if ($source.Contains('FRESHCLAM_RECOVERY_PENDING=YES')) { throw 'SOURCE_ALREADY_HAS_GATE' }

    # Insert guard immediately before the scanner's DB existence check,
    # inside its already-acquired exclusive scanner lock.
    $guard = @'
$recoveryJournal = Join-Path $stateDir 'freshclam-v3-transaction.json'
if (Test-Path -LiteralPath $recoveryJournal) {
    Write-Host 'FRESHCLAM_RECOVERY_PENDING=YES'
    throw 'DATN_DATABASE_TRANSACTION_REQUIRES_RECOVERY'
}

'@
    $candidateText = $source.Replace($anchor, ($guard + $anchor))
    [IO.File]::WriteAllText($V5, $candidateText, (New-Object Text.UTF8Encoding($false)))
    $CreatedV5 = $true
    $tokens = $null
    $parseErrors = $null
    [Management.Automation.Language.Parser]::ParseFile($V5, [ref]$tokens, [ref]$parseErrors) | Out-Null
    if (@($parseErrors).Count -ne 0) {
        foreach ($err in $parseErrors) { Write-Host "V5_PARSE_ERROR=$($err.Message)" }
        throw 'V5_SYNTAX_INVALID'
    }
    $v5Hash = (Get-FileHash -LiteralPath $V5 -Algorithm SHA256).Hash
    Write-Host 'V5_CANDIDATE_CREATED=YES'
    Write-Host 'V5_SYNTAX=PASS'
    Write-Host "V5_SHA256=$v5Hash"

    Write-Host '========== 3. CREATE ISOLATED TEST COPY =========='
    $id = [guid]::NewGuid().ToString('N')
    $LabRoot = Join-Path $Base "state\clamav_v5_gate_lab_$id"
    if (Test-Path -LiteralPath $LabRoot) { throw 'LAB_PATH_COLLISION' }
    foreach ($name in @('state','logs','watch','database')) {
        [IO.Directory]::CreateDirectory((Join-Path $LabRoot $name)) | Out-Null
    }
    $testCopy = Join-Path $LabRoot 'scanner_lab.ps1'
    $labText = $candidateText.Replace($baseAnchor, ('$base = ''' + $LabRoot + ''''))
    if ($labText -eq $candidateText) { throw 'LAB_BASE_REWRITE_FAILED' }
    if ($labText.Contains($baseAnchor)) { throw 'LAB_BASE_REWRITE_STILL_PRESENT' }
    [IO.File]::WriteAllText($testCopy, $labText, (New-Object Text.UTF8Encoding($false)))
    $tokens = $null
    $parseErrors = $null
    [Management.Automation.Language.Parser]::ParseFile($testCopy, [ref]$tokens, [ref]$parseErrors) | Out-Null
    if (@($parseErrors).Count -ne 0) { throw 'LAB_SCRIPT_SYNTAX_INVALID' }
    $canary = Join-Path $LabRoot 'watch\DATN_SAFE_GUARD_TEST.txt'
    [IO.File]::WriteAllText($canary, 'DATN_SAFE_GUARD_CANARY', [Text.Encoding]::ASCII)
    $log = Join-Path $LabRoot 'logs\scan-results.json'
    [IO.File]::WriteAllText($log, '', (New-Object Text.UTF8Encoding($false)))
    $journal = Join-Path $LabRoot 'state\freshclam-v3-transaction.json'
    [IO.File]::WriteAllText($journal, '{"schema":"DATN_TEST_ONLY","phase":"OLD_MOVED"}', (New-Object Text.UTF8Encoding($false)))
    Write-Host 'ISOLATED_LAB_READY=YES'
    Write-Host 'FAKE_JOURNAL_IN_LAB_ONLY=YES'

    Write-Host '========== 4. VERIFY SCANNER FAILS CLOSED =========='
    $powerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = @(& $powerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $testCopy 2>&1 |
            ForEach-Object { [string]$_ })
        $childExit = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $oldPreference }
    foreach ($line in $output) {
        if ($line -match '^(FRESHCLAM_RECOVERY_PENDING|AUTO_SCAN_FATAL|AUTO_SCAN_CYCLE|FILES_SCANNED|EVENTS_WRITTEN)=') {
            Write-Host $line
        }
    }
    $guardSeen = ($output -contains 'FRESHCLAM_RECOVERY_PENDING=YES')
    $logUntouched = ((Get-Item -LiteralPath $log).Length -eq 0)
    $stateNotCommitted = (-not (Test-Path -LiteralPath (Join-Path $LabRoot 'state\auto-scan-v1.json')))
    $failClosed = ($guardSeen -and $childExit -ne 0 -and $logUntouched -and $stateNotCommitted)
    Write-Host "LAB_WORKER_EXIT_CODE=$childExit"
    Write-Host "RECOVERY_GUARD_TRIGGERED=$guardSeen"
    Write-Host "LAB_LOG_UNCHANGED=$logUntouched"
    Write-Host "LAB_STATE_NOT_COMMITTED=$stateNotCommitted"
    Write-Host "V5_FAIL_CLOSED_LAB_PASS=$failClosed"
    if (-not $failClosed) { throw 'V5_FAIL_CLOSED_LAB_TEST_FAILED' }

    Write-Host '========== 5. PRODUCTION POSTCHECK =========='
    $v4OK = ((Get-FileHash -LiteralPath $V4 -Algorithm SHA256).Hash -eq $ExpectedV4)
    $taskAfter = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    $taskOK = ($taskAfter.Settings.Enabled -and [string]$taskAfter.Actions[0].Arguments -like '*datn_clamav_auto_v4_candidate.ps1*')
    $prodJournalAbsent = (-not (Test-Path -LiteralPath (Join-Path $Base 'state\freshclam-v3-transaction.json')))
    Write-Host "V4_INTEGRITY=$v4OK"
    Write-Host "SCHEDULED_TASK_UNCHANGED=$taskOK"
    Write-Host "PRODUCTION_JOURNAL_ABSENT=$prodJournalAbsent"
    if (-not ($v4OK -and $taskOK -and $prodJournalAbsent)) { throw 'PRODUCTION_POSTCHECK_FAILED' }
    $Pass = $true
    Write-Host 'CLAMAV_V5_RECOVERY_GUARD_CANDIDATE_LAB=PASS'
    Write-Host 'V5_PROMOTED_TO_SCHEDULED_TASK=NO'
    Write-Host 'PRODUCTION_DATABASE_MODIFIED=NO'
}
catch {
    Write-Host "TEST_ERROR=$($_.Exception.Message)"
    Write-Host 'CLAMAV_V5_RECOVERY_GUARD_CANDIDATE_LAB=REVIEW_REQUIRED'
}
finally {
    Write-Host '========== 6. CLEANUP =========='
    if ($Pass -and $LabRoot -and (Test-Path -LiteralPath $LabRoot)) {
        try {
            Remove-Item -LiteralPath $LabRoot -Recurse -Force -ErrorAction Stop
            Write-Host 'ISOLATED_LAB_CLEANUP=PASS'
        }
        catch { Write-Host "ISOLATED_LAB_CLEANUP=FAILED:$($_.Exception.Message)" }
    }
    elseif ($LabRoot -and (Test-Path -LiteralPath $LabRoot)) {
        Write-Host "ISOLATED_LAB_RETAINED=$LabRoot"
    }
    if ($CreatedV5) { Write-Host 'V5_CANDIDATE_RETAINED=YES' }
    Write-Host 'REAL_SCANNER_V4_TASK_RECONFIGURED=NO'
    Write-Host 'SERVICES_RESTARTED=NO'
}
if (-not $Pass) { exit 2 }
exit 0
