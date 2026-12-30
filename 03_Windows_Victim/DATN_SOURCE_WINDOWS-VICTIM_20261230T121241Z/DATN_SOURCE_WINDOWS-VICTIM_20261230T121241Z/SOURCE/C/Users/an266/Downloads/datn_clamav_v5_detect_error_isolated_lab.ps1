# DATN ClamAV v5: isolated DETECTED + ERROR verification.
# Windows PowerShell 5.1 Administrator. Does not alter production database,
# scheduled tasks, Defender, Wazuh, or production scan-results.json.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$V5 = Join-Path $Base 'bin\datn_clamav_auto_v5_recovery_guard_candidate.ps1'
$Db = Join-Path $Base 'database'
$StateRoot = Join-Path $Base 'state'
$Journal = Join-Path $StateRoot 'freshclam-v3-transaction.json'
$ExpectedV5 = '40E2D34FDE59C3D10D854EFFC8DA7F20C3C29D32994DB7C10724ED73A971BBB0'
$TaskName = 'DATN-ClamAV-AutoScan-v2'
$RecoveryTaskName = 'DATN-FreshClam-Recovery-v3'
$UpdaterTaskName = 'DATN-FreshClam-Update-12h'
$Lab = $null
$ErrorFile = $null
$DenyRule = $null
$Before = $null
$TasksBefore = $null
$Passed = $false
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Get-DbHashes {
    param([string]$Directory)
    $result = @{}
    $items = @(Get-ChildItem -LiteralPath $Directory -File -Force -ErrorAction Stop)
    foreach ($item in $items) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'DATABASE_REPARSE_POINT_BLOCKED'
        }
        $result[$item.Name] = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    }
    return $result
}
function Test-SameHashes {
    param([hashtable]$Left, [hashtable]$Right)
    if ($Left.Count -ne $Right.Count) { return $false }
    foreach ($name in $Left.Keys) {
        if (-not $Right.ContainsKey($name)) { return $false }
        if ($Left[$name] -ne $Right[$name]) { return $false }
    }
    return $true
}
function Get-TaskSnapshot {
    $snapshot = @{}
    foreach ($name in @($TaskName, $RecoveryTaskName)) {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction Stop
        if (@($task.Actions).Count -ne 1) { throw ('TASK_ACTION_UNEXPECTED=' + $name) }
        $snapshot[$name] = [string]$task.Settings.Enabled + '|' +
            [string]$task.Actions[0].Execute + '|' +
            [string]$task.Actions[0].Arguments + '|' +
            [string]$task.Principal.UserId
    }
    return $snapshot
}
function Invoke-IsolatedScanner {
    param([string]$FilePath)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $FilePath + '"'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        if (-not $proc.Start()) { throw 'LAB_PROCESS_START_FAILED' }
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit(240000)) {
            $proc.Kill()
            throw 'LAB_SCANNER_TIMEOUT'
        }
        $output = [string]$stdout.Result + "`n" + [string]$stderr.Result
        foreach ($line in @($output -split "`r?`n")) {
            if ($line -match '^(SCAN_RESULT|SCAN_ERROR_EVENT_WRITTEN|SCAN_ERROR_DEDUP_SUPPRESSED|SCAN_ITEM_ERROR|SCANNER_EXIT_CODE|FILES_SCANNED|EVENTS_WRITTEN|AUTO_SCAN_CYCLE|AUTO_SCAN_FATAL)=') {
                Write-Host ('V5_LAB_OUTPUT=' + $line)
            }
        }
        return [pscustomobject]@{ExitCode = $proc.ExitCode; Output = $output}
    }
    finally { $proc.Dispose() }
}
function Get-LabRecords {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'LAB_LOG_MISSING' }
    $records = @()
    foreach ($line in @(Get-Content -LiteralPath $Path -ErrorAction Stop)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $records += ConvertFrom-Json -InputObject ([string]$line) -ErrorAction Stop
    }
    return $records
}
try {
    Write-Host '========== 1. SAFE PRODUCTION PRECHECK =========='
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) { throw 'ADMIN_REQUIRED' }
    if ((Get-FileHash -LiteralPath $V5 -Algorithm SHA256).Hash -ne $ExpectedV5) {
        throw 'V5_HASH_MISMATCH'
    }
    if (Test-Path -LiteralPath $Journal) { throw 'PRODUCTION_PENDING_JOURNAL_STOP' }
    if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'DEFENDER_DISABLED_STOP' }
    if ((Get-Service -Name WazuhSvc).Status -ne 'Running') { throw 'WAZUH_NOT_RUNNING' }
    $scannerTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    if (-not $scannerTask.Settings.Enabled -or
        [string]$scannerTask.Actions[0].Arguments -notlike '*datn_clamav_auto_v5_recovery_guard_candidate.ps1*') {
        throw 'PRODUCTION_SCANNER_NOT_V5'
    }
    if (-not (Get-ScheduledTask -TaskName $RecoveryTaskName).Settings.Enabled) {
        throw 'RECOVERY_TASK_DISABLED'
    }
    if (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'ClamAV\clamscan.exe'))) {
        throw 'CLAMSCAN_MISSING'
    }
    $Before = Get-DbHashes -Directory $Db
    if ($Before.Count -ne 7) { throw 'PRODUCTION_DB_COUNT_UNEXPECTED' }
    $TasksBefore = Get-TaskSnapshot
    $dbBytes = [long]((Get-ChildItem -LiteralPath $Db -File -Force |
        Measure-Object -Property Length -Sum).Sum)
    if ([long](Get-PSDrive -Name C).Free -lt ($dbBytes + 250MB)) {
        throw 'INSUFFICIENT_LAB_SPACE'
    }
    Write-Host 'PRECHECK=PASS'
    Write-Host 'V5_INTEGRITY=PASS'
    Write-Host 'DEFENDER_REALTIME_PROTECTION=ENABLED'
    Write-Host 'PENDING_PRODUCTION_JOURNAL=NO'

    Write-Host '========== 2. ISOLATED LAB PREPARATION =========='
    $id = [Guid]::NewGuid().ToString('N')
    $Lab = Join-Path $StateRoot ('v5_detect_error_lab_' + $id)
    if (Test-Path -LiteralPath $Lab) { throw 'LAB_ALREADY_EXISTS' }
    foreach ($folder in @('database','state','watch','logs')) {
        $null = [System.IO.Directory]::CreateDirectory((Join-Path $Lab $folder))
    }
    $LabDb = Join-Path $Lab 'database'
    foreach ($f in @(Get-ChildItem -LiteralPath $Db -File -Force)) {
        Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $LabDb $f.Name) -ErrorAction Stop
    }
    $labHashes = Get-DbHashes -Directory $LabDb
    if (-not (Test-SameHashes -Left $Before -Right $labHashes)) {
        throw 'ISOLATED_DATABASE_COPY_HASH_MISMATCH'
    }
    $source = [System.IO.File]::ReadAllText($V5)
    $anchor = '$base = Join-Path $env:ProgramData "DATN-ClamAV"'
    if ([regex]::Matches($source, [regex]::Escape($anchor)).Count -ne 1) {
        throw 'V5_BASE_ANCHOR_NOT_UNIQUE'
    }
    $labScanner = Join-Path $Lab 'scanner_lab.ps1'
    $copySource = $source.Replace($anchor, ('$base = ''' + $Lab + ''''))
    [System.IO.File]::WriteAllText($labScanner, $copySource, $Utf8NoBom)
    $tokens = $null
    $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile(
        $labScanner, [ref]$tokens, [ref]$parseErrors) | Out-Null
    if (@($parseErrors).Count -ne 0) { throw 'LAB_SCANNER_SYNTAX_FAILED' }
    $LabLog = Join-Path $Lab 'logs\scan-results.json'
    [System.IO.File]::WriteAllText($LabLog, '', $Utf8NoBom)
    Write-Host 'ISOLATED_DATABASE_SHA256=PASS'
    Write-Host 'ISOLATED_V5_SCANNER_SYNTAX=PASS'
    Write-Host ('LAB_DIR=' + $Lab)

    Write-Host '========== 3. SAFE CUSTOM SIGNATURE DETECTED =========='
    $marker = 'DATN_CLAMAV_V5_SAFE_' + $id
    $hex = [BitConverter]::ToString([Text.Encoding]::ASCII.GetBytes($marker)).Replace('-', '')
    $ndbPath = Join-Path $LabDb 'datn_v5_lab_only.ndb'
    [System.IO.File]::WriteAllText($ndbPath,
        ('DATN.V5.SafeLabMarker:0:*:' + $hex + "`n"), [Text.Encoding]::ASCII)
    $positiveFile = Join-Path $Lab 'watch\datn_v5_safe_marker.txt'
    [System.IO.File]::WriteAllText($positiveFile,
        ('harmless offline signature test ' + $marker + "`n"), [Text.Encoding]::ASCII)
    $positiveSha = (Get-FileHash -LiteralPath $positiveFile -Algorithm SHA256).Hash.ToLowerInvariant()
    Start-Sleep -Seconds 3
    $detectedRun = Invoke-IsolatedScanner -FilePath $labScanner
    Write-Host ('DETECTED_RUN_EXIT_CODE=' + $detectedRun.ExitCode)
    $positiveRecords = @(Get-LabRecords -Path $LabLog | Where-Object {
        [string]$_.file_sha256 -eq $positiveSha -and
        [string]$_.result -eq 'DETECTED' -and
        [string]$_.exit_code -eq '1' -and
        [string]$_.scan_mode -eq 'AUTO_WATCH'
    })
    $detectedPass = $positiveRecords.Count -eq 1
    Write-Host ('V5_ISOLATED_DETECTED_PASS=' + $detectedPass)
    if (-not $detectedPass) {
        Write-Host ('DETECTED_RUN_DIAGNOSTIC=' + $detectedRun.Output.Substring(0, [Math]::Min(1800, $detectedRun.Output.Length)))
        throw 'V5_DETECTED_NOT_PROVEN'
    }

    Write-Host '========== 4. ISOLATED READ-ERROR FAULT INJECTION =========='
    # Only the NEW lab file gets a deny-ReadData ACE; no production ACL is touched.
    $ErrorFile = Join-Path $Lab 'watch\datn_v5_unreadable_lab_only.txt'
    [System.IO.File]::WriteAllText($ErrorFile, 'HARMLESS_READ_ERROR_LAB', [Text.Encoding]::ASCII)
    $acl = [System.IO.File]::GetAccessControl($ErrorFile)
    $DenyRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $identity.User,
        [System.Security.AccessControl.FileSystemRights]::ReadData,
        [System.Security.AccessControl.AccessControlType]::Deny)
    $acl.AddAccessRule($DenyRule)
    [System.IO.File]::SetAccessControl($ErrorFile, $acl)
    Start-Sleep -Seconds 3
    $errorRun = Invoke-IsolatedScanner -FilePath $labScanner
    Write-Host ('ERROR_RUN_EXIT_CODE=' + $errorRun.ExitCode)
    $errorRecords = @(Get-LabRecords -Path $LabLog | Where-Object {
        [string]$_.result -eq 'ERROR' -and
        [string]$_.scan_mode -eq 'AUTO_WATCH' -and
        [string]$_.error_type -eq 'SCAN_ITEM_EXCEPTION'
    })
    $errorPass = $errorRecords.Count -ge 1
    Write-Host ('V5_ISOLATED_ERROR_PASS=' + $errorPass)
    if (-not $errorPass) {
        Write-Host ('ERROR_RUN_DIAGNOSTIC=' + $errorRun.Output.Substring(0, [Math]::Min(1800, $errorRun.Output.Length)))
        throw 'V5_ERROR_NOT_PROVEN'
    }

    Write-Host '========== 5. FINAL PRODUCTION INTEGRITY =========='
    $dbUnchanged = Test-SameHashes -Left $Before -Right (Get-DbHashes -Directory $Db)
    $taskUnchanged = Test-SameHashes -Left $TasksBefore -Right (Get-TaskSnapshot)
    $v5Unchanged = ((Get-FileHash -LiteralPath $V5 -Algorithm SHA256).Hash -eq $ExpectedV5)
    $journalAbsent = -not (Test-Path -LiteralPath $Journal)
    Write-Host ('PRODUCTION_DB_UNCHANGED=' + $dbUnchanged)
    Write-Host ('SCANNER_AND_RECOVERY_TASKS_UNCHANGED=' + $taskUnchanged)
    Write-Host ('ORIGINAL_V5_UNCHANGED=' + $v5Unchanged)
    Write-Host ('PRODUCTION_JOURNAL_ABSENT=' + $journalAbsent)
    if (-not ($dbUnchanged -and $taskUnchanged -and $v5Unchanged -and $journalAbsent)) {
        throw 'PRODUCTION_POSTCHECK_REVIEW_REQUIRED'
    }
    $Passed = $true
    Write-Host 'CLAMAV_V5_ISOLATED_DETECTED_ERROR=PASS'
    Write-Host 'WAZUH_INGESTION_EXERCISED=NO'
    Write-Host 'PRODUCTION_SCHEDULED_DETECTED_ERROR_EXERCISED=NO'
}
catch {
    Write-Host ('LAB_ERROR=' + $_.Exception.GetType().Name + ':' + $_.Exception.Message)
    Write-Host 'CLAMAV_V5_ISOLATED_DETECTED_ERROR=REVIEW_REQUIRED'
}
finally {
    if ($ErrorFile -and $DenyRule -and (Test-Path -LiteralPath $ErrorFile)) {
        try {
            $aclFix = [System.IO.File]::GetAccessControl($ErrorFile)
            $null = $aclFix.RemoveAccessRuleSpecific($DenyRule)
            [System.IO.File]::SetAccessControl($ErrorFile, $aclFix)
            Write-Host 'LAB_FILE_DENY_ACE_REMOVED=YES'
        }
        catch { Write-Host ('LAB_FILE_ACL_RESTORE_ERROR=' + $_.Exception.Message) }
    }
    if ($Lab -and (Test-Path -LiteralPath $Lab)) {
        Write-Host ('LAB_EVIDENCE_RETAINED=' + $Lab)
    }
    if ($Before -and (Test-Path -LiteralPath $Db -PathType Container)) {
        try {
            $finalDbSame = Test-SameHashes -Left $Before -Right (Get-DbHashes -Directory $Db)
            Write-Host ('FINAL_PRODUCTION_DATABASE_UNCHANGED=' + $finalDbSame)
        }
        catch { Write-Host ('FINAL_PRODUCTION_DATABASE_CHECK_ERROR=' + $_.Exception.Message) }
    }
    if ($TasksBefore) {
        try {
            $finalTasksSame = Test-SameHashes -Left $TasksBefore -Right (Get-TaskSnapshot)
            Write-Host ('FINAL_SCHEDULED_TASKS_UNCHANGED=' + $finalTasksSame)
        }
        catch { Write-Host ('FINAL_TASK_CHECK_ERROR=' + $_.Exception.Message) }
    }
    Write-Host 'PRODUCTION_DB_PROMOTION_EXECUTED=NO'
    Write-Host 'DEFENDER_SETTINGS_MODIFIED=NO'
    Write-Host 'WAZUH_CONFIG_MODIFIED=NO'
    Write-Host 'SCHEDULED_TASK_MODIFIED=NO'
}
if (-not $Passed) { exit 2 }
exit 0
