# DATN Windows / FreshClam Recovery v3.1: precise ACL hardening + recovery scheduled task.
# No signature updates, no production DB swaps, no scanner-task modifications.
# Run in elevated Windows PowerShell 5.1 on Windows Agent 001.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$Bin = Join-Path $Base 'bin'
$State = Join-Path $Base 'state'
$DB = Join-Path $Base 'database'
$Journal = Join-Path $State 'freshclam-v3-transaction.json'
$Worker = Join-Path $Bin 'datn_freshclam_recovery_v2_candidate.ps1'
$V5 = Join-Path $Bin 'datn_clamav_auto_v5_recovery_guard_candidate.ps1'
$Wrapper = Join-Path $Bin 'datn_freshclam_recovery_gate_v3.ps1'
$Probe = Join-Path $State 'freshclam-recovery-smoke-once.flag'
$History = Join-Path $Base 'logs\freshclam-recovery-history.jsonl'
$ScannerTaskName = 'DATN-ClamAV-AutoScan-v2'
$RecoveryTaskName = 'DATN-FreshClam-Recovery-v3'
$WorkerSHA = 'A7DB81B0A9C394E3F51258439B829B8E6EFC5739669B753C0FA993FB29EE2B2E'
$V5SHA = '40E2D34FDE59C3D10D854EFFC8DA7F20C3C29D32994DB7C10724ED73A971BBB0'
$TaskCreated = $false
$SmokeOK = $false
$DBBefore = ''
$Result = 'NOT_RUN'

function Assert-Hash([string]$Path,[string]$Expected) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw ('MISSING=' + $Path) }
    $got = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($got -ne $Expected) { throw ('HASH_MISMATCH=' + $Path) }
}
function Get-DBManifest {
    if (-not (Test-Path -LiteralPath $DB -PathType Container)) { throw 'PRODUCTION_DB_MISSING' }
    $items = @(Get-ChildItem -LiteralPath $DB -File -Force | Sort-Object Name)
    if ($items.Count -ne 7) { throw ('PRODUCTION_DB_EXPECTED_7_ACTUAL=' + $items.Count) }
    return (@($items | ForEach-Object {
        $_.Name + ':' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }) -join "`n")
}
function Get-WriteMask {
    # Never include FullControl / Modify in an intersection mask:
    # these are COMPOSITE rights that contain read bits, which makes
    # ReadAndExecute appear writable in a naive bitwise test.
    $rights = [Security.AccessControl.FileSystemRights]::WriteData
    $rights = $rights -bor [Security.AccessControl.FileSystemRights]::AppendData
    $rights = $rights -bor [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes
    $rights = $rights -bor [Security.AccessControl.FileSystemRights]::WriteAttributes
    $rights = $rights -bor [Security.AccessControl.FileSystemRights]::Delete
    $rights = $rights -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles
    $rights = $rights -bor [Security.AccessControl.FileSystemRights]::ChangePermissions
    $rights = $rights -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
    return $rights
}
function Get-RuleSid($Ace) {
    try {
        return $Ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    }
    catch { throw ('ACL_IDENTITY_UNRESOLVED=' + $Ace.IdentityReference) }
}
function Assert-NoBroadWrite([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $broad = @('S-1-1-0','S-1-5-11','S-1-5-32-545','S-1-5-4')
    $mask = Get-WriteMask
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $sid = Get-RuleSid $ace
        if ($sid -in $broad -and (($ace.FileSystemRights -band $mask) -ne 0)) {
            throw ('UNSAFE_BROAD_WRITE_ACL=' + $Path + ':' + $sid + ':' + $ace.FileSystemRights)
        }
    }
}
function Ensure-SafeRootAcl {
    $path = $Base
    $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
    $origSddl = $acl.Sddl
    $binSddl = (Get-Acl -LiteralPath $Bin -ErrorAction Stop).Sddl
    $stateSddl = (Get-Acl -LiteralPath $State -ErrorAction Stop).Sddl
    $mask = Get-WriteMask
    $sidUsers = 'S-1-5-32-545'
    $bad = @($acl.Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and
        (Get-RuleSid $_) -eq $sidUsers -and
        (($_.FileSystemRights -band $mask) -ne 0)
    })
    if ($bad.Count -eq 0) {
        Assert-NoBroadWrite -Path $path
        Write-Host 'ROOT_ACL_ALREADY_SAFE=YES'
        return
    }
    # Only touch the single inherited BUILTIN\Users:Write ACE already
    # observed in this VM. Unexpected broad ACEs require manual review.
    if ($acl.AreAccessRulesProtected -or $bad.Count -ne 1 -or
        -not $bad[0].IsInherited -or
        $bad[0].FileSystemRights -ne [Security.AccessControl.FileSystemRights]::Write -or
        $bad[0].InheritanceFlags -ne [Security.AccessControl.InheritanceFlags]::ContainerInherit) {
        throw 'ROOT_ACL_UNEXPECTED_LAYOUT_REVIEW_REQUIRED'
    }
    # Ensure no other broad group has writable rights BEFORE modifying.
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $sid = Get-RuleSid $ace
        if ($sid -in @('S-1-1-0','S-1-5-11','S-1-5-4') -and
            (($ace.FileSystemRights -band $mask) -ne 0)) {
            throw ('OTHER_BROAD_WRITE_REVIEW_REQUIRED=' + $sid)
        }
    }
    $save = Join-Path $State ('root_acl_before_v31_' + [guid]::NewGuid().ToString('N') + '.sddl')
    [IO.File]::WriteAllText($save,$origSddl,(New-Object Text.UTF8Encoding($false)))
    Write-Host ('ROOT_ACL_BACKUP_PATH=' + $save)
    Write-Host 'ROOT_ACL_BACKUP=PASS'
    $attempted = $false
    try {
        $acl.SetAccessRuleProtection($true,$true) # preserve inherited ACEs as explicit
        $target = @($acl.Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and
            (Get-RuleSid $_) -eq $sidUsers -and
            $_.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::Write
        })
        if ($target.Count -ne 1) { throw 'ROOT_ACL_TARGET_CONVERSION_MISMATCH' }
        $acl.RemoveAccessRuleSpecific($target[0])
        $attempted = $true
        Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
        $after = Get-Acl -LiteralPath $path -ErrorAction Stop
        $fc = [Security.AccessControl.FileSystemRights]::FullControl
        $rx = [Security.AccessControl.FileSystemRights]::ReadAndExecute
        $sysOK = @($after.Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and
            (Get-RuleSid $_) -eq 'S-1-5-18' -and
            (($_.FileSystemRights -band $fc) -eq $fc)
        }).Count -gt 0
        $adminsOK = @($after.Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and
            (Get-RuleSid $_) -eq 'S-1-5-32-544' -and
            (($_.FileSystemRights -band $fc) -eq $fc)
        }).Count -gt 0
        $usersRead = @($after.Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and
            (Get-RuleSid $_) -eq $sidUsers -and
            (($_.FileSystemRights -band $rx) -eq $rx)
        }).Count -gt 0
        if (-not $after.AreAccessRulesProtected -or -not $sysOK -or -not $adminsOK -or
            -not $usersRead -or
            (Get-Acl -LiteralPath $Bin).Sddl -cne $binSddl -or
            (Get-Acl -LiteralPath $State).Sddl -cne $stateSddl) {
            throw 'ROOT_ACL_POSTCHECK_FAILED'
        }
        Assert-NoBroadWrite -Path $path
        Write-Host 'ROOT_ACL_USERS_WRITE_REMOVED=YES'
        Write-Host 'ROOT_ACL_USERS_READ_RETAINED=YES'
        Write-Host 'BIN_STATE_ACL_UNCHANGED=YES'
        Write-Host 'ROOT_ACL_HARDENING=PASS'
    }
    catch {
        Write-Host ('ROOT_ACL_ERROR=' + $_.Exception.Message)
        if ($attempted) {
            try {
                $rollback = Get-Acl -LiteralPath $path -ErrorAction Stop
                $rollback.SetSecurityDescriptorSddlForm($origSddl,[Security.AccessControl.AccessControlSections]::Access)
                Set-Acl -LiteralPath $path -AclObject $rollback -ErrorAction Stop
                Write-Host 'ROOT_ACL_ROLLBACK=PASS'
            }
            catch { Write-Host ('ROOT_ACL_ROLLBACK_ERROR=' + $_.Exception.Message) }
        }
        throw 'ROOT_ACL_HARDENING_REVIEW_REQUIRED'
    }
}

try {
    Write-Host '========== 1. SAFETY PRECHECK =========='
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'ADMINISTRATOR_REQUIRED'
    }
    if (Test-Path -LiteralPath $Journal) { throw 'PENDING_PRODUCTION_JOURNAL_MANUAL_REVIEW' }
    if (Test-Path -LiteralPath $Probe) { throw 'EXISTING_SMOKE_PROBE_REVIEW' }
    if (Get-ScheduledTask -TaskName $RecoveryTaskName -ErrorAction SilentlyContinue) {
        throw 'RECOVERY_TASK_ALREADY_EXISTS_NO_OVERWRITE'
    }
    Assert-Hash -Path $Worker -Expected $WorkerSHA
    Assert-Hash -Path $V5 -Expected $V5SHA
    $scanner = Get-ScheduledTask -TaskName $ScannerTaskName -ErrorAction Stop
    if (-not $scanner.Settings.Enabled -or
        [string]$scanner.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18') -or
        [string]$scanner.Actions[0].Arguments -notlike '*datn_clamav_auto_v5_recovery_guard_candidate.ps1*') {
        throw 'SCANNER_V5_CONFIGURATION_UNEXPECTED'
    }
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'WAZUH_AGENT_NOT_RUNNING' }
    if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'DEFENDER_DISABLED' }
    $DBBefore = Get-DBManifest
    Write-Host '========== ROOT ACL HARDENING =========='
    Ensure-SafeRootAcl
    foreach ($p in @($Base,$Bin,$State,$Worker,$V5)) { Assert-NoBroadWrite -Path $p }
    $oldHistoryCount = 0L
    if (Test-Path -LiteralPath $History -PathType Leaf) {
        $oldHistoryCount = (Get-Item -LiteralPath $History).Length
    }
    Write-Host 'PRECHECK=PASS'
    Write-Host 'RECOVERY_WORKER_V2_INTEGRITY=PASS'
    Write-Host 'SCANNER_V5_INTEGRITY=PASS'
    Write-Host 'BIN_AND_SCRIPTS_NO_BROAD_WRITE=PASS'
    Write-Host 'PRODUCTION_JOURNAL_ABSENT=YES'
    Write-Host 'PRODUCTION_DATABASE_FILES=7'
    Write-Host 'SCANNER_TASK_NOT_CHANGED=YES'

    Write-Host '========== 2. INSTALL RECOVERY GATE =========='
    # The gate normally skips without a pending transaction; it runs once during
    # installation when an administrator creates the smoke flag.
    $gate = @'
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$base='C:\ProgramData\DATN-ClamAV'
$state=Join-Path $base 'state'
$journal=Join-Path $state 'freshclam-v3-transaction.json'
$probe=Join-Path $state 'freshclam-recovery-smoke-once.flag'
$worker=Join-Path $base 'bin\datn_freshclam_recovery_v2_candidate.ps1'
$v5=Join-Path $base 'bin\datn_clamav_auto_v5_recovery_guard_candidate.ps1'
$workerSHA='A7DB81B0A9C394E3F51258439B829B8E6EFC5739669B753C0FA993FB29EE2B2E'
$v5SHA='40E2D34FDE59C3D10D854EFFC8DA7F20C3C29D32994DB7C10724ED73A971BBB0'
$log=Join-Path $base 'logs\freshclam-recovery-task-last.log'
try {
    $pending=Test-Path -LiteralPath $journal -PathType Leaf
    $smoke=Test-Path -LiteralPath $probe -PathType Leaf
    if (-not ($pending -or $smoke)) { exit 0 }
    if ((Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -ne $workerSHA) { throw 'RECOVERY_WORKER_HASH_MISMATCH' }
    if ((Get-FileHash -LiteralPath $v5 -Algorithm SHA256).Hash -ne $v5SHA) { throw 'SCANNER_V5_HASH_MISMATCH' }
    $exe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $output=@(& $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $worker -Recover -ApprovedForProduction 2>&1 | ForEach-Object { [string]$_ })
    $code=$LASTEXITCODE
    $lines=@('DATN_RECOVERY_GATE_UTC='+[datetime]::UtcNow.ToString('o'),'PENDING='+$pending,'SMOKE='+$smoke,'EXIT_CODE='+$code) + $output
    [IO.File]::WriteAllLines($log,[string[]]$lines,(New-Object Text.UTF8Encoding($false)))
    if ($code -ne 0) { exit 2 }
    if ($smoke -and (Test-Path -LiteralPath $probe)) { Remove-Item -LiteralPath $probe -Force -ErrorAction Stop }
    exit 0
}
catch {
    try { [IO.File]::AppendAllText($log,"`nRECOVERY_GATE_ERROR="+$_.Exception.Message+"`n") } catch {}
    exit 2
}
'@
    if (Test-Path -LiteralPath $Wrapper) { throw 'RECOVERY_GATE_ALREADY_EXISTS_NO_OVERWRITE' }
    $utf8 = New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($Wrapper,$gate,$utf8)
    Assert-NoBroadWrite -Path $Wrapper
    $tokens = $null; $parseErrors = $null
    [Management.Automation.Language.Parser]::ParseFile($Wrapper,[ref]$tokens,[ref]$parseErrors) | Out-Null
    if (@($parseErrors).Count -gt 0) { throw ('GATE_SYNTAX_INVALID=' + $parseErrors[0].Message) }
    Write-Host 'RECOVERY_GATE_INSTALLED=YES'
    Write-Host ('RECOVERY_GATE_SHA256=' + (Get-FileHash -LiteralPath $Wrapper -Algorithm SHA256).Hash)
    Write-Host 'RECOVERY_GATE_SYNTAX=PASS'

    Write-Host '========== 3. REGISTER TASK =========='
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arg = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $Wrapper + '"'
    $action = New-ScheduledTaskAction -Execute $exe -Argument $arg
    $atStartup = New-ScheduledTaskTrigger -AtStartup
    # Repetition without Duration means indefinite, per the Windows Task Scheduler schema.
    $recheck = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 3) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $system = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $RecoveryTaskName -Action $action -Trigger @($atStartup,$recheck) -Settings $settings -Principal $system -Description 'DATN FreshClam transaction recovery; checks on startup and every five minutes; no-op without journal.' -ErrorAction Stop | Out-Null
    $TaskCreated = $true
    $actualTask = Get-ScheduledTask -TaskName $RecoveryTaskName -ErrorAction Stop
    $taskXml = [xml](Export-ScheduledTask -TaskName $RecoveryTaskName -ErrorAction Stop)
    $triggerOK = ($taskXml.OuterXml -match '<BootTrigger>' -and $taskXml.OuterXml -match '<Interval>PT5M</Interval>')
    $principalOK = [string]$actualTask.Principal.UserId -in @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')
    $actionOK = [string]$actualTask.Actions[0].Arguments -like '*datn_freshclam_recovery_gate_v3.ps1*'
    $taskOK = $actualTask.Settings.Enabled -and $triggerOK -and $principalOK -and $actionOK
    if (-not $taskOK) { throw 'RECOVERY_TASK_REGISTRATION_MISMATCH' }
    Write-Host 'RECOVERY_TASK_REGISTERED=YES'
    Write-Host 'RECOVERY_TASK_PRINCIPAL=SYSTEM'
    Write-Host 'RECOVERY_TASK_AT_STARTUP=True'
    Write-Host 'RECOVERY_TASK_RETRY_EVERY_5_MIN=True'
    Write-Host 'RECOVERY_TASK_GATE=NOOP_WITHOUT_JOURNAL'

    Write-Host '========== 4. SYSTEM SMOKE TEST (NO JOURNAL) =========='
    [IO.File]::WriteAllText($Probe,('DATN_SAFE_SMOKE_'+[guid]::NewGuid().ToString('N')),$utf8)
    Start-ScheduledTask -TaskName $RecoveryTaskName -ErrorAction Stop
    $deadline = (Get-Date).AddSeconds(110)
    $record = $null
    $lastResult = -999
    do {
        Start-Sleep -Seconds 3
        $taskInfo = Get-ScheduledTaskInfo -TaskName $RecoveryTaskName -ErrorAction Stop
        $lastResult = [int64]$taskInfo.LastTaskResult
        if (Test-Path -LiteralPath $History -PathType Leaf) {
            $hist = Get-Item -LiteralPath $History
            if ($hist.Length -gt $oldHistoryCount) {
                try {
                    $last = Get-Content -LiteralPath $History -Tail 1 -ErrorAction Stop
                    $record = ConvertFrom-Json -InputObject ([string]$last) -ErrorAction Stop
                } catch { $record = $null }
            }
        }
        $probeCleared = -not (Test-Path -LiteralPath $Probe)
        if ($probeCleared -and $lastResult -eq 0 -and $null -ne $record -and
            $record.datn_recovery -eq 'v2' -and $record.result -eq 'NO_PENDING_JOURNAL' -and $record.success -eq $true) {
            $SmokeOK = $true
            break
        }
    } while ((Get-Date) -lt $deadline)
    Write-Host ('SYSTEM_TASK_LAST_RESULT=' + $lastResult)
    Write-Host ('SYSTEM_NO_JOURNAL_RECOVERY_LOGGED=' + ($null -ne $record -and $record.result -eq 'NO_PENDING_JOURNAL'))
    Write-Host ('RECOVERY_SMOKE_PROBE_CLEARED=' + (-not (Test-Path -LiteralPath $Probe)))
    Write-Host ('RECOVERY_SYSTEM_SMOKE_PASS=' + $SmokeOK)
    if (-not $SmokeOK) { throw 'RECOVERY_SYSTEM_SMOKE_FAILED' }

    Write-Host '========== 5. FINAL POSTCHECK =========='
    $after = Get-DBManifest
    if ($DBBefore -cne $after) { throw 'PRODUCTION_DB_CHANGED' }
    if (Test-Path -LiteralPath $Journal) { throw 'PRODUCTION_JOURNAL_UNEXPECTED' }
    Assert-Hash -Path $Worker -Expected $WorkerSHA
    Assert-Hash -Path $V5 -Expected $V5SHA
    $scanAfter = Get-ScheduledTask -TaskName $ScannerTaskName
    if (-not $scanAfter.Settings.Enabled -or [string]$scanAfter.Actions[0].Arguments -notlike '*datn_clamav_auto_v5_recovery_guard_candidate.ps1*') {
        throw 'SCANNER_TASK_CHANGED'
    }
    Write-Host 'PRODUCTION_DATABASE_UNCHANGED=True'
    Write-Host 'PRODUCTION_JOURNAL_ABSENT=True'
    Write-Host 'SCANNER_TASK_V5_UNCHANGED=True'
    Write-Host 'RECOVERY_TASK_INSTALL_AND_SYSTEM_SMOKE=PASS'
    Write-Host 'FRESHCLAM_PRODUCTION_UPDATE_ENABLED=NO'
    Write-Host 'DATABASE_PROMOTION_EXECUTED=NO'
    $Result = 'PASS'
}
catch {
    Write-Host ('INSTALL_ERROR=' + $_.Exception.Message)
    if ($TaskCreated) {
        try {
            Disable-ScheduledTask -TaskName $RecoveryTaskName -ErrorAction Stop | Out-Null
            Write-Host 'RECOVERY_TASK_DISABLED_AFTER_FAILURE=YES'
        }
        catch { Write-Host ('TASK_DISABLE_ERROR=' + $_.Exception.Message) }
    }
    Write-Host 'RECOVERY_TASK_INSTALL_AND_SYSTEM_SMOKE=REVIEW_REQUIRED'
    $Result = 'REVIEW_REQUIRED'
}
finally {
    if (Test-Path -LiteralPath $Probe) {
        try { Remove-Item -LiteralPath $Probe -Force -ErrorAction Stop } catch {}
    }
    Write-Host ('RECOVERY_TASK_INSTALL_PROCESS_RESULT=' + $Result)
}
if ($Result -ne 'PASS') { exit 2 }
exit 0
