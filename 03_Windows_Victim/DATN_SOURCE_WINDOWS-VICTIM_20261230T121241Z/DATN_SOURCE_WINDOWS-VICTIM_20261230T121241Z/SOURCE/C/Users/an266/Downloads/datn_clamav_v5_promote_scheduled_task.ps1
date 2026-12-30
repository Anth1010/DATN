# DATN - Promote the stable ClamAV Scheduled Task from v4 to v5 (recovery guard).
# Windows PowerShell 5.1, Administrator. Retains the v4 script and exports the original task XML.
# No scan is triggered manually. No database, Wazuh or Defender configuration is changed.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$TaskName = 'DATN-ClamAV-AutoScan-v2'
$V4 = Join-Path $Base 'bin\datn_clamav_auto_v4_candidate.ps1'
$V5 = Join-Path $Base 'bin\datn_clamav_auto_v5_recovery_guard_candidate.ps1'
$Db = Join-Path $Base 'database'
$StateDir = Join-Path $Base 'state'
$LockFile = Join-Path $StateDir 'auto-scan-v1.lock'
$Journal = Join-Path $StateDir 'freshclam-v3-transaction.json'
$ExpectedV4 = 'BEDCF82C1306BA9DF6B89099EDD77D94170BEAA69F8C78D8D5D90E4902509E00'
$ExpectedV5 = '40E2D34FDE59C3D10D854EFFC8DA7F20C3C29D32994DB7C10724ED73A971BBB0'

$Lock = $null
$OldAction = $null
$OldArgs = $null
$OldExecute = $null
$OldWorking = $null
$OldPrincipal = $null
$OldTriggerCount = 0
$Disabled = $false
$ActionChangeAttempted = $false
$Pass = $false
$Backup = $null

function Get-TaskXmlValue {
    param([xml]$Document, [string]$LocalName)
    $node = $Document.SelectSingleNode("//*[local-name()='$LocalName']")
    if ($null -eq $node) { throw "TASK_XML_MISSING_$LocalName" }
    return [string]$node.InnerText
}

try {
    Write-Host '========== 1. SAFETY PRECHECK =========='
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'ADMIN_REQUIRED'
    }

    foreach ($path in @($V4, $V5, $Db, $StateDir)) {
        if (-not (Test-Path -LiteralPath $path)) { throw "REQUIRED_PATH_MISSING=$path" }
    }
    if ((Get-FileHash -LiteralPath $V4 -Algorithm SHA256).Hash -ne $ExpectedV4) {
        throw 'V4_HASH_MISMATCH'
    }
    if ((Get-FileHash -LiteralPath $V5 -Algorithm SHA256).Hash -ne $ExpectedV5) {
        throw 'V5_HASH_MISMATCH'
    }
    if (Test-Path -LiteralPath $Journal) { throw 'PENDING_PRODUCTION_JOURNAL_BLOCKED' }
    if ((Get-Service -Name WazuhSvc -ErrorAction Stop).Status -ne 'Running') {
        throw 'WAZUH_NOT_RUNNING'
    }
    if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) {
        throw 'DEFENDER_NOT_REALTIME'
    }

    $tokens = $null
    $parseErrors = $null
    [Management.Automation.Language.Parser]::ParseFile($V5, [ref]$tokens, [ref]$parseErrors) | Out-Null
    if (@($parseErrors).Count -ne 0) { throw 'V5_SYNTAX_INVALID' }
    $v5Source = [IO.File]::ReadAllText($V5)
    if ($v5Source -notmatch 'freshclam-v3-transaction\.json' -or
        $v5Source -notmatch 'FRESHCLAM_RECOVERY_PENDING=YES') {
        throw 'V5_GUARD_NOT_FOUND'
    }

    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    if (-not $task.Settings.Enabled) { throw 'TASK_NOT_ENABLED' }
    if ($task.State -eq 'Running') { throw 'TASK_CURRENTLY_RUNNING' }
    if (@($task.Actions).Count -ne 1) { throw 'UNEXPECTED_ACTION_COUNT' }
    $OldPrincipal = [string]$task.Principal.UserId
    if ($OldPrincipal -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')) {
        throw 'TASK_PRINCIPAL_NOT_SYSTEM'
    }
    $OldExecute = [string]$task.Actions[0].Execute
    $OldArgs = [string]$task.Actions[0].Arguments
    $OldWorking = [string]$task.Actions[0].WorkingDirectory
    if (-not $OldExecute -or -not $OldArgs) { throw 'TASK_ACTION_INCOMPLETE' }
    if ($OldArgs.IndexOf($V4, [StringComparison]::OrdinalIgnoreCase) -lt 0 -or
        $OldArgs.IndexOf($V5, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw 'TASK_NOT_USING_EXPECTED_V4'
    }
    $oldMatchCount = [regex]::Matches($OldArgs, [regex]::Escape($V4), [System.Text.RegularExpressions.RegexOptions]::IgnoreCase).Count
    if ($oldMatchCount -ne 1) { throw 'TASK_V4_PATH_OCCURRENCE_NOT_ONE' }

    $xmlBeforeText = Export-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    [xml]$xmlBefore = $xmlBeforeText
    if ((Get-TaskXmlValue -Document $xmlBefore -LocalName 'Interval') -ne 'PT2M') {
        throw 'SCHEDULE_INTERVAL_NOT_TWO_MINUTES'
    }
    if ((Get-TaskXmlValue -Document $xmlBefore -LocalName 'MultipleInstancesPolicy') -ne 'IgnoreNew') {
        throw 'TASK_INSTANCE_POLICY_NOT_IGNORENEW'
    }
    $OldTriggerCount = @($task.Triggers).Count
    if ($OldTriggerCount -lt 1) { throw 'TASK_NO_TRIGGERS' }
    $OldAction = New-ScheduledTaskAction -Execute $OldExecute -Argument $OldArgs -WorkingDirectory $OldWorking

    Write-Host 'PRECHECK=PASS'
    Write-Host 'V4_INTEGRITY=PASS'
    Write-Host 'V5_INTEGRITY=PASS'
    Write-Host 'V5_SYNTAX=PASS'
    Write-Host 'PRODUCTION_JOURNAL_ABSENT=YES'
    Write-Host "ORIGINAL_TASK_PRINCIPAL=$OldPrincipal"

    Write-Host '========== 2. BACKUP SCHEDULED TASK =========='
    $id = [guid]::NewGuid().ToString('N')
    $Backup = Join-Path $StateDir "task_before_v5_$id.xml"
    [IO.File]::WriteAllText($Backup, $xmlBeforeText, (New-Object Text.UTF8Encoding($false)))
    if ((Get-Item -LiteralPath $Backup).Length -le 100) { throw 'TASK_BACKUP_EMPTY' }
    Write-Host 'TASK_XML_BACKUP=PASS'
    Write-Host "TASK_BACKUP_PATH=$Backup"
    Write-Host "TASK_BACKUP_SHA256=$((Get-FileHash -LiteralPath $Backup -Algorithm SHA256).Hash)"

    Write-Host '========== 3. PAUSE AND ACQUIRE SCANNER LOCK =========='
    Disable-ScheduledTask -TaskName $TaskName -ErrorAction Stop | Out-Null
    $Disabled = $true

    for ($i = 0; $i -lt 30; $i++) {
        try {
            $Lock = [IO.File]::Open(
                $LockFile,
                [IO.FileMode]::OpenOrCreate,
                [IO.FileAccess]::ReadWrite,
                [IO.FileShare]::None
            )
            break
        }
        catch [IO.IOException] {
            Start-Sleep -Milliseconds 500
        }
    }
    if ($null -eq $Lock) { throw 'SCANNER_LOCK_BUSY' }
    if ((Get-ScheduledTask -TaskName $TaskName).State -eq 'Running') {
        throw 'TASK_RUNNING_DURING_PROMOTION'
    }
    Write-Host 'SCANNER_LOCK_ACQUIRED=YES'
    Write-Host 'TASK_TEMPORARILY_DISABLED=YES'

    Write-Host '========== 4. SWITCH ACTION =========='
    $newArgs = [regex]::Replace(
        $OldArgs,
        [regex]::Escape($V4),
        $V5,
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )
    if ($newArgs -eq $OldArgs -or $newArgs.IndexOf($V5, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        throw 'NEW_TASK_ARGUMENTS_INVALID'
    }
    $newAction = New-ScheduledTaskAction -Execute $OldExecute -Argument $newArgs -WorkingDirectory $OldWorking
    $ActionChangeAttempted = $true
    Set-ScheduledTask -TaskName $TaskName -Action $newAction -ErrorAction Stop | Out-Null

    $changed = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    if ([string]$changed.Actions[0].Arguments -ne $newArgs) { throw 'ACTION_NOT_UPDATED' }
    Enable-ScheduledTask -TaskName $TaskName -ErrorAction Stop | Out-Null
    $Disabled = $false

    Write-Host '========== 5. VERIFY PRESERVED SETTINGS =========='
    $after = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    [xml]$afterXml = Export-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    $actionOK = (@($after.Actions).Count -eq 1 -and
        [string]$after.Actions[0].Arguments -eq $newArgs -and
        [string]$after.Actions[0].Execute -eq $OldExecute -and
        [string]$after.Actions[0].WorkingDirectory -eq $OldWorking)
    $principalOK = ([string]$after.Principal.UserId -eq $OldPrincipal)
    $triggerOK = (@($after.Triggers).Count -eq $OldTriggerCount -and
        (Get-TaskXmlValue -Document $afterXml -LocalName 'Interval') -eq 'PT2M')
    $policyOK = ((Get-TaskXmlValue -Document $afterXml -LocalName 'MultipleInstancesPolicy') -eq 'IgnoreNew')
    $hashOK = ((Get-FileHash -LiteralPath $V4 -Algorithm SHA256).Hash -eq $ExpectedV4 -and
        (Get-FileHash -LiteralPath $V5 -Algorithm SHA256).Hash -eq $ExpectedV5)
    $dbOK = (Test-Path -LiteralPath $Db -PathType Container)
    $enabledOK = $after.Settings.Enabled

    Write-Host "TASK_ACTION_V5_MATCH=$actionOK"
    Write-Host "TASK_PRINCIPAL_PRESERVED=$principalOK"
    Write-Host "TASK_TRIGGER_2_MIN_PRESERVED=$triggerOK"
    Write-Host "TASK_IGNORE_NEW_PRESERVED=$policyOK"
    Write-Host "TASK_ENABLED=$enabledOK"
    Write-Host "BOTH_SCRIPT_HASHES_VALID=$hashOK"
    Write-Host "PRODUCTION_DATABASE_EXISTS=$dbOK"

    if (-not ($actionOK -and $principalOK -and $triggerOK -and $policyOK -and $enabledOK -and $hashOK -and $dbOK)) {
        throw 'V5_PROMOTION_POSTCHECK_FAILED'
    }
    $Pass = $true
    Write-Host '========== 6. VERDICT =========='
    Write-Host 'CLAMAV_V5_SCHEDULED_PROMOTION=PASS'
    Write-Host 'V4_SCRIPT_RETAINED=YES'
    Write-Host 'SCHEDULED_V5_RUNTIME=NOT_YET_VERIFIED'
    Write-Host 'FRESHCLAM_RECOVERY_TASK_CREATED=NO'
    Write-Host 'DATABASE_PROMOTION_EXECUTED=NO'
    Write-Host 'SERVICES_RESTARTED=NO'
}
catch {
    Write-Host "PROMOTION_ERROR=$($_.Exception.Message)"
    if (($Disabled -or $ActionChangeAttempted) -and $null -ne $OldAction) {
        $restoreOK = $false
        try {
            Disable-ScheduledTask -TaskName $TaskName -ErrorAction Stop | Out-Null
            $Disabled = $true
            Set-ScheduledTask -TaskName $TaskName -Action $OldAction -ErrorAction Stop | Out-Null
            $restored = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
            $restoreOK = (@($restored.Actions).Count -eq 1 -and
                [string]$restored.Actions[0].Arguments -eq $OldArgs -and
                [string]$restored.Actions[0].Execute -eq $OldExecute)
            if (-not $restoreOK) { throw 'ROLLBACK_ACTION_MISMATCH' }
            Enable-ScheduledTask -TaskName $TaskName -ErrorAction Stop | Out-Null
            $Disabled = $false
            Write-Host 'ROLLBACK_TO_V4=PASS'
        }
        catch {
            Write-Host "ROLLBACK_ERROR=$($_.Exception.Message)"
            Write-Host 'ROLLBACK_TO_V4=MANUAL_REVIEW_REQUIRED'
            Write-Host 'SCANNER_TASK_MAY_BE_DISABLED=YES'
        }
    }
    Write-Host 'CLAMAV_V5_SCHEDULED_PROMOTION=REVIEW_REQUIRED'
}
finally {
    if ($null -ne $Lock) {
        $Lock.Dispose()
        Write-Host 'SCANNER_LOCK_RELEASED=YES'
    }
    if (Test-Path -LiteralPath $V4 -PathType Leaf) {
        Write-Host "V4_INTEGRITY_FINAL=$((Get-FileHash -LiteralPath $V4 -Algorithm SHA256).Hash -eq $ExpectedV4)"
    }
    if (Test-Path -LiteralPath $V5 -PathType Leaf) {
        Write-Host "V5_INTEGRITY_FINAL=$((Get-FileHash -LiteralPath $V5 -Algorithm SHA256).Hash -eq $ExpectedV5)"
    }
    $taskFinal = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $taskFinal) {
        Write-Host "TASK_FINAL_STATE=$($taskFinal.State)"
        Write-Host "TASK_FINAL_ENABLED=$($taskFinal.Settings.Enabled)"
    }
    Write-Host "WAZUH_AGENT=$((Get-Service -Name WazuhSvc).Status)"
    Write-Host "DEFENDER_REALTIME=$((Get-MpComputerStatus).RealTimeProtectionEnabled)"
}
if (-not $Pass) { exit 2 }
exit 0
