# DATN Windows FreshClam Production Updater v3 Candidate
# Windows PowerShell 5.1; modes: -Audit (read-only), -RunAutomatic (live staging and conditional production promotion).
# Recovery journal: DATN_FRESHCLAM_TX_V3, deliberately matching datn_freshclam_recovery_v2_candidate.ps1.
# Never bypass the v5 scanner guard; never delete a pending journal automatically.
[CmdletBinding(DefaultParameterSetName='Audit')]
param(
    [Parameter(ParameterSetName='Audit')][switch]$Audit,
    [Parameter(ParameterSetName='Automatic',Mandatory=$true)][switch]$RunAutomatic
)
$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$State = Join-Path $Base 'state'
$Bin = Join-Path $Base 'bin'
$Logs = Join-Path $Base 'logs'
$Prod = Join-Path $Base 'database'
$Journal = Join-Path $State 'freshclam-v3-transaction.json'
$TxParent = Join-Path $State 'freshclam-transactions'
$ScannerLockFile = Join-Path $State 'auto-scan-v1.lock'
$UpdaterLockFile = Join-Path $State 'freshclam-updater-v3.lock'
$V1 = Join-Path $Bin 'datn_freshclam_worker_v1_v5_compat.ps1'
$RecoveryV2 = Join-Path $Bin 'datn_freshclam_recovery_v2_candidate.ps1'
$Gate = Join-Path $Bin 'datn_freshclam_recovery_gate_v3.ps1'
$ScannerV5 = Join-Path $Bin 'datn_clamav_auto_v6_labflag_diagnostic_candidate.ps1'
$Freshclam = 'C:\Program Files\ClamAV\freshclam.exe'
$Clamscan = 'C:\Program Files\ClamAV\clamscan.exe'
$History = Join-Path $Logs 'freshclam-updates.jsonl'
$TxAudit = Join-Path $Logs 'freshclam-production-transactions.jsonl'
$ScannerTask = 'DATN-ClamAV-AutoScan-v2'
$RecoveryTask = 'DATN-FreshClam-Recovery-v3'
$ExpectedV1 = '7A25C919826D0EA651E04743DA0B3DD27E9B4F42F3BA8A8D151F3EF09D6C6D59'
$ExpectedRecovery = 'A5A39DCB1B5CAC685326377F72F93231AE6A552D0D1FE61C016970ED1C65EFB4'
$ExpectedGate = 'BCDE9A4DE6799C07CBE688C68CA4DA007985C028FEBAB9A18DC16A890C0130F5'
$ExpectedV5 = '26FDEC858D6C3684F5D90D2F3F44CE64478581CDD66E4C3EF2D32E6DE858800B'
$Utf8 = New-Object Text.UTF8Encoding($false)
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$UpdaterLock = $null
$ScannerLock = $null
$Result = 'NOT_RUN'
$Succeeded = $false
$StageRunId = ''
$TxId = ''
$ErrorDetail = ''
$StartUtc = [DateTime]::UtcNow

function Assert-Dir([string]$Path) {
    $x = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not $x.PSIsContainer -or ($x.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw ('UNSAFE_DIRECTORY=' + $Path) }
}
function Assert-File([string]$Path) {
    $x = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($x.PSIsContainer -or ($x.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw ('UNSAFE_FILE=' + $Path) }
}
function Assert-Hash([string]$Path,[string]$Expected) {
    Assert-File $Path
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Expected) { throw ('SCRIPT_HASH_MISMATCH=' + $Path) }
}
function Get-Manifest([string]$Directory) {
    Assert-Dir $Directory
    $items = @(Get-ChildItem -LiteralPath $Directory -Force -ErrorAction Stop)
    if ($items.Count -lt 3 -or $items.Count -gt 48) { throw ('DB_MANIFEST_COUNT_INVALID=' + $Directory) }
    $map = @{}
    foreach ($item in $items) {
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.Name -cnotmatch '^[a-zA-Z0-9._-]{1,180}$') { throw ('DB_MANIFEST_UNSAFE_ITEM=' + $item.Name) }
        $map[$item.Name] = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
    }
    foreach ($name in @('main','daily','bytecode')) {
        $matches = @($map.Keys | Where-Object { $_ -match ('^' + $name + '\.(cvd|cld)$') })
        if ($matches.Count -ne 1) { throw ('CORE_SIGNATURE_INVALID=' + $name) }
    }
    return $map
}
function Assert-SameManifest([hashtable]$Expected,[hashtable]$Actual,[string]$Where) {
    if ($Expected.Count -ne $Actual.Count) { throw ('MANIFEST_COUNT_CHANGED=' + $Where) }
    foreach ($name in $Expected.Keys) {
        if (-not $Actual.ContainsKey($name) -or $Actual[$name] -ne $Expected[$name]) {
            throw ('MANIFEST_SHA_CHANGED=' + $Where + ':' + $name)
        }
    }
}
function Test-SameManifest([hashtable]$Left,[hashtable]$Right) {
    if ($Left.Count -ne $Right.Count) { return $false }
    foreach ($name in $Left.Keys) {
        if (-not $Right.ContainsKey($name) -or $Left[$name] -ne $Right[$name]) { return $false }
    }
    return $true
}
function Write-Journal([object]$Record) {
    Assert-Dir $State
    $tmp = Join-Path $State ('tx_' + [guid]::NewGuid().ToString('N') + '.tmp')
    $previous = Join-Path $State ('tx_' + [guid]::NewGuid().ToString('N') + '.previous')
    $data = ConvertTo-Json -InputObject $Record -Compress -Depth 8
    $bytes = $Utf8.GetBytes($data)
    $fd = [IO.File]::Open($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $fd.Write($bytes,0,$bytes.Length); $fd.Flush($true) }
    finally { $fd.Dispose() }
    try {
        if (Test-Path -LiteralPath $Journal -PathType Leaf) { [IO.File]::Replace($tmp,$Journal,$previous,$true) }
        else { [IO.File]::Move($tmp,$Journal) }
    }
    finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force } }
}
function Acquire-Exclusive([string]$Path,[int]$Attempts) {
    Assert-File $Path
    for ($i=0; $i -lt $Attempts; $i++) {
        try { return [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
        catch [IO.IOException] { Start-Sleep -Milliseconds 500 }
    }
    throw ('SHARED_LOCK_BUSY=' + $Path)
}
function Read-LatestStage([long]$HistorySizeBefore) {
    Assert-File $History
    $fs = [IO.File]::Open($History,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    try {
        if ($fs.Length -le $HistorySizeBefore) { throw 'NO_NEW_STAGE_AUDIT_RECORD' }
        if (($fs.Length - $HistorySizeBefore) -gt 1MB) { throw 'NEW_STAGE_AUDIT_UNEXPECTED_SIZE' }
        [void]$fs.Seek($HistorySizeBefore,[IO.SeekOrigin]::Begin)
        $count = [int]($fs.Length - $HistorySizeBefore)
        $bytes = New-Object byte[] $count
        $n = $fs.Read($bytes,0,$count)
        if ($n -ne $count) { throw 'STAGE_AUDIT_SHORT_READ' }
    }
    finally { $fs.Dispose() }
    $text = [Text.Encoding]::UTF8.GetString($bytes)
    $lines = @($text -split "`n" | Where-Object { $_.Trim() -ne '' })
    $records = @()
    foreach ($line in $lines) {
        try {
            $r = ConvertFrom-Json -InputObject ([string]$line.Trim()) -ErrorAction Stop
            if ($r.datn_freshclam -eq 'v1' -and $r.mode -eq 'STAGE_ONLY') { $records += $r }
        }
        catch { continue }
    }
    if ($records.Count -ne 1) { throw ('NEW_STAGE_HISTORY_RECORD_COUNT=' + $records.Count) }
    $record = $records[0]
    if ($record.result -ne 'PASS' -or [string]$record.freshclam_exit_code -ne '0' -or $record.promoted -ne $false) {
        throw 'STAGE_AUDIT_NOT_PASS'
    }
    $id = [string]$record.run_id
    if ($id -cnotmatch '^[a-f0-9]{32}$') { throw 'STAGE_RUN_ID_INVALID' }
    $stageRoot = Join-Path $State ('freshclam_run_' + $id)
    $stageDB = Join-Path $stageRoot 'database'
    if ([string]$record.stage_path -ine $stageRoot) { throw 'STAGE_AUDIT_PATH_MISMATCH' }
    Assert-Dir $stageRoot
    Assert-Dir $stageDB
    return [pscustomobject]@{ Id=$id; DB=$stageDB }
}
function Assert-NoBroadWrite([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $mask = [Security.AccessControl.FileSystemRights]::WriteData -bor
        [Security.AccessControl.FileSystemRights]::AppendData -bor
        [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
        [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
        [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership
    $broad = @('S-1-5-32-545','S-1-1-0','S-1-5-11','S-1-5-4')
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if ($sid -in $broad -and (($ace.FileSystemRights -band $mask) -ne 0)) {
            throw ('UNSAFE_BROAD_WRITE=' + $Path + ':' + $sid)
        }
    }
}
function Assert-Prerequisites {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'ADMINISTRATOR_OR_SYSTEM_REQUIRED' }
    foreach ($dir in @($Base,$State,$Bin,$Logs,$Prod)) { Assert-Dir $dir }
    foreach ($protected in @($Base,$State,$Bin,$Logs,$Prod,$V1,$RecoveryV2,$Gate,$ScannerV5,$ScannerLockFile)) {
        Assert-NoBroadWrite $protected
    }
    foreach ($pair in @(@($V1,$ExpectedV1),@($RecoveryV2,$ExpectedRecovery),@($Gate,$ExpectedGate),@($ScannerV5,$ExpectedV5))) {
        Assert-Hash -Path $pair[0] -Expected $pair[1]
    }
    foreach ($exe in @($Freshclam,$Clamscan,$PsExe)) { Assert-File $exe }
    Assert-File $ScannerLockFile
    Assert-File $History
    if (Test-Path -LiteralPath $Journal) { throw 'PENDING_TRANSACTION_JOURNAL_STOP' }
    $scan = Get-ScheduledTask -TaskName $ScannerTask -ErrorAction Stop
    $recover = Get-ScheduledTask -TaskName $RecoveryTask -ErrorAction Stop
    if (-not $scan.Settings.Enabled -or @($scan.Actions).Count -ne 1 -or
        [string]$scan.Actions[0].Arguments -cne '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\ProgramData\DATN-ClamAV\release-quarantine-v1\autoscan-quarantine-v2.ps1" -EnableQuarantine' -or
        [string]$scan.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')) { throw 'SCANNER_TASK_CONFIG_INVALID' }
    if ([string]$scan.Actions[0].Execute -ine $PsExe -or
        [string]$scan.Principal.RunLevel -ne 'Highest') { throw 'SCANNER_TASK_CONFIG_INVALID' }
    $ScannerV2 = Join-Path $Base 'release-quarantine-v1\autoscan-quarantine-v2.ps1'
    Assert-NoBroadWrite $ScannerV2
    Assert-Hash -Path $ScannerV2 -Expected '2EECFC21542F3B0AB8248032D8719601247FAB7AC65023F3FEDEF2AC7CA49230'
    if (-not $recover.Settings.Enabled -or @($recover.Actions).Count -ne 1 -or
        [string]$recover.Actions[0].Arguments -notlike '*datn_freshclam_recovery_gate_v3.ps1*' -or
        [string]$recover.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')) { throw 'RECOVERY_TASK_CONFIG_INVALID' }
    [xml]$taskXml = Export-ScheduledTask -TaskName $RecoveryTask -ErrorAction Stop
    if (@($taskXml.SelectNodes("//*[local-name()='BootTrigger']")).Count -ne 1 -or
        @($taskXml.SelectNodes("//*[local-name()='Interval' and text()='PT5M']")).Count -lt 1) {
        throw 'RECOVERY_TASK_TRIGGERS_INVALID'
    }
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'WAZUH_AGENT_NOT_RUNNING' }
    if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'DEFENDER_REALTIME_NOT_ENABLED' }
    if ((Get-Volume -DriveLetter C).FileSystem -ne 'NTFS') { throw 'NTFS_REQUIRED' }
    $old = Get-Manifest $Prod
    $space = [long](Get-PSDrive -Name C).Free
    $used = [long]((Get-ChildItem -LiteralPath $Prod -File -Force | Measure-Object Length -Sum).Sum)
    if ($space -lt ($used * 3 + 250MB)) { throw 'FREE_SPACE_INSUFFICIENT' }
    return $old
}
function Invoke-RecoveryNow {
    # Exclusive scanner lock must be released by caller before recovery.
    $messages = @(& $PsExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $RecoveryV2 -Recover -ApprovedForProduction 2>&1 |
        ForEach-Object { [string]$_ })
    $code = $LASTEXITCODE
    foreach ($line in $messages) {
        if ($line -match '^(PRODUCTION_RECOVERY_OUTCOME|RECOVERY_ERROR|FRESHCLAM_RECOVERY_V2_PRODUCTION|RECOVERY_AUDIT_HISTORY_WRITTEN)=') {
            Write-Host $line
        }
    }
    if ($code -ne 0) { throw ('PRODUCTION_RECOVERY_FAILED_EXIT_' + $code) }
    if (Test-Path -LiteralPath $Journal) { throw 'JOURNAL_STILL_PRESENT_AFTER_RECOVERY' }
    return $messages
}

try {
    Write-Host '========== 1. PRODUCTION PRECHECK =========='
    $oldManifest = Assert-Prerequisites
    Write-Host 'PRECHECK=PASS'
    Write-Host ('PRODUCTION_DB_FILES=' + $oldManifest.Count)
    Write-Host 'SCANNER_V5=READY'
    Write-Host 'RECOVERY_TASK_SYSTEM=READY'
    Write-Host 'RECOVERY_JOURNAL_ABSENT=YES'
    if (-not $RunAutomatic) {
        Write-Host 'FRESHCLAM_V3_PRODUCTION_AUDIT=PASS'
        Write-Host 'FRESHCLAM_EXECUTED=NO'
        Write-Host 'PRODUCTION_DATABASE_MODIFIED=NO'
        $Result='AUDIT_ONLY'
        $Succeeded=$true
    }
    else {
        Write-Host '========== 2. STAGE USING PROVEN FRESHCLAM V1 =========='
        if (Test-Path -LiteralPath $UpdaterLockFile) { Assert-File $UpdaterLockFile }
        else { [IO.File]::WriteAllText($UpdaterLockFile,'',$Utf8) }
        $UpdaterLock = Acquire-Exclusive -Path $UpdaterLockFile -Attempts 2
        if (@(Get-Process -Name freshclam -ErrorAction SilentlyContinue).Count -gt 0) { throw 'OTHER_FRESHCLAM_PROCESS_ACTIVE' }
        $historyLength = [long](Get-Item -LiteralPath $History).Length
        $v1Output = @(& $PsExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $V1 -StageOnly 2>&1 |
            ForEach-Object { [string]$_ })
        $v1Exit = $LASTEXITCODE
        foreach ($line in $v1Output) {
            if ($line -match '^(PRECHECK|FRESHCLAM_ORIGINAL_EXIT_CODE|STAGE_ONLY|STAGE_RUN_ID|DATABASE_MANIFEST|FRESHCLAM_WORKER_V1)=') { Write-Host $line }
        }
        Write-Host ('V1_STAGE_PROCESS_EXIT_CODE=' + $v1Exit)
        if ($v1Exit -ne 0) { throw 'STAGE_WORKER_V1_FAILED' }
        $stage = Read-LatestStage -HistorySizeBefore $historyLength
        $StageRunId = $stage.Id
        $stageManifest = Get-Manifest $stage.DB
        $oldRechecked = Get-Manifest $Prod
        Assert-SameManifest -Expected $oldManifest -Actual $oldRechecked -Where 'BEFORE_PROMOTION'
        Write-Host ('STAGE_RUN_ID=' + $StageRunId)
        Write-Host ('STAGE_DB_FILES=' + $stageManifest.Count)
        if (Test-SameManifest $oldManifest $stageManifest) {
            Write-Host 'SIGNATURE_DATABASE_CHANGED=False'
            Write-Host 'PRODUCTION_PROMOTION_EXECUTED=NO'
            Write-Host 'FRESHCLAM_V3_NO_UPDATE_NEEDED=PASS'
            $Result='UP_TO_DATE_NO_PROMOTION'
            $Succeeded=$true
        }
        else {
            Write-Host '========== 3. JOURNALED PRODUCTION PROMOTION =========='
            $bytes = [long]((Get-ChildItem -LiteralPath $stage.DB -File | Measure-Object Length -Sum).Sum)
            if ([long](Get-PSDrive -Name C).Free -lt ($bytes * 2 + 250MB)) { throw 'FREE_SPACE_BEFORE_PROMOTION_INSUFFICIENT' }
            Assert-Dir $State
            if (-not (Test-Path -LiteralPath $TxParent)) { [IO.Directory]::CreateDirectory($TxParent) | Out-Null }
            Assert-Dir $TxParent
            $TxId = [guid]::NewGuid().ToString('N')
            $tx = Join-Path $TxParent $TxId
            $incomingParent = Join-Path $tx 'incoming'
            $backupParent = Join-Path $tx 'backup'
            $incoming = Join-Path $incomingParent 'database'
            $backup = Join-Path $backupParent 'database'
            [IO.Directory]::CreateDirectory($incoming) | Out-Null
            [IO.Directory]::CreateDirectory($backupParent) | Out-Null
            foreach ($name in $stageManifest.Keys) {
                Copy-Item -LiteralPath (Join-Path $stage.DB $name) -Destination (Join-Path $incoming $name) -ErrorAction Stop
            }
            Assert-SameManifest -Expected $stageManifest -Actual (Get-Manifest $incoming) -Where 'INCOMING_STAGED_COPY'
            $ScannerLock = Acquire-Exclusive -Path $ScannerLockFile -Attempts 120
            try {
                if (Test-Path -LiteralPath $Journal) { throw 'JOURNAL_APPEARED_BEFORE_COMMIT' }
                Assert-SameManifest -Expected $oldManifest -Actual (Get-Manifest $Prod) -Where 'LIVE_BEFORE_RENAME'
                Assert-SameManifest -Expected $stageManifest -Actual (Get-Manifest $incoming) -Where 'STAGE_BEFORE_RENAME'
                $record = [ordered]@{
                    schema='DATN_FRESHCLAM_TX_V3'; transaction_id=$TxId; phase='PREPARED';
                    expected_old_manifest=$oldManifest; expected_new_manifest=$stageManifest;
                    created_utc=[DateTime]::UtcNow.ToString('o'); stage_run_id=$StageRunId
                }
                Write-Journal -Record $record
                [IO.Directory]::Move($Prod,$backup)
                $record.phase='OLD_MOVED'
                Write-Journal -Record $record
                [IO.Directory]::Move($incoming,$Prod)
                $record.phase='NEW_MOVED'
                Write-Journal -Record $record
                Assert-SameManifest -Expected $stageManifest -Actual (Get-Manifest $Prod) -Where 'AFTER_NEW_LIVE'
                Assert-SameManifest -Expected $oldManifest -Actual (Get-Manifest $backup) -Where 'BACKUP_OLD'
                $record.phase='COMMITTED'
                Write-Journal -Record $record
                Write-Host ('TRANSACTION_ID=' + $TxId)
                Write-Host 'PRODUCTION_PROMOTION_COMMITTED=YES'
            }
            finally {
                if ($null -ne $ScannerLock) { $ScannerLock.Dispose(); $ScannerLock=$null }
            }
            Write-Host '========== 4. COMMIT FINALIZATION VIA RECOVERY V2 =========='
            $null = Invoke-RecoveryNow
            Assert-SameManifest -Expected $stageManifest -Actual (Get-Manifest $Prod) -Where 'POST_COMMIT'
            Write-Host 'PRODUCTION_DATABASE_NEW_MANIFEST=PASS'
            Write-Host 'PRODUCTION_JOURNAL_CLEARED=YES'
            Write-Host 'FRESHCLAM_V3_PRODUCTION_PROMOTION=PASS'
            $Result='PROMOTED_AND_COMMITTED'
            $Succeeded=$true
        }
    }
}
catch {
    $ErrorDetail = $_.Exception.Message
    Write-Host ('UPDATE_ERROR=' + $ErrorDetail)
    if (Test-Path -LiteralPath $Journal) {
        # Do not remove the journal. The task or a reviewed recovery invocation must
        # complete rollback/commit; scanner v5 is fail-closed while journal exists.
        Write-Host 'RECOVERY_REQUIRED=YES'
        Write-Host 'SCANNER_V5_FAIL_CLOSED_UNTIL_RECOVERY=YES'
    }
    $Result='REVIEW_REQUIRED'
}
finally {
    if ($null -ne $ScannerLock) { $ScannerLock.Dispose(); $ScannerLock=$null }
    if ($null -ne $UpdaterLock) { $UpdaterLock.Dispose(); $UpdaterLock=$null }
    if ($RunAutomatic) {
        try {
            Assert-Dir $Logs
            $item = [ordered]@{
                datn_freshclam='production_v3'; timestamp_utc=[DateTime]::UtcNow.ToString('o');
                duration_seconds=[Math]::Round(([DateTime]::UtcNow - $StartUtc).TotalSeconds,2);
                result=$Result; success=$Succeeded; stage_run_id=$StageRunId;
                transaction_id=$TxId; error=$ErrorDetail
            }
            [IO.File]::AppendAllText($TxAudit,((ConvertTo-Json -InputObject $item -Compress -Depth 5) + "`n"),$Utf8)
            Write-Host 'PRODUCTION_UPDATE_AUDIT_WRITTEN=YES'
        }
        catch {
            Write-Host ('PRODUCTION_UPDATE_AUDIT_FAILED=' + $_.Exception.Message)
            $Succeeded=$false
        }
    }
    Write-Host ('FRESHCLAM_V3_RESULT=' + $Result)
    Write-Host ('FRESHCLAM_V3_SUCCESS=' + $Succeeded)
    Write-Host 'SCANNER_TASK_MODIFIED=NO'
    Write-Host 'RECOVERY_TASK_MODIFIED=NO'
}
if (-not $Succeeded) { exit 2 }
exit 0
