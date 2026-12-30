# DATN FreshClam: register twice-daily production updater task and smoke-test its SYSTEM execution.
# Windows PowerShell 5.1, Administrator. This runs the live -RunAutomatic updater once.
# Does not change scanner/recovery tasks, database directly, or existing worker scripts.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$TaskName = 'DATN-FreshClam-Update-12h-v3'
$ScannerName = 'DATN-ClamAV-AutoScan-v2'
$RecoveryName = 'DATN-FreshClam-Recovery-v3'
$Bin = Join-Path $Base 'bin'
$State = Join-Path $Base 'state'
$Logs = Join-Path $Base 'logs'
$Db = Join-Path $Base 'database'
$Journal = Join-Path $State 'freshclam-v3-transaction.json'
$Audit = Join-Path $Logs 'freshclam-production-transactions.jsonl'
$Updater = Join-Path $Bin 'datn_freshclam_production_updater_v3_v5_compat.ps1'
$Worker = Join-Path $Bin 'datn_freshclam_worker_v1_v5_compat.ps1'
$ScannerScript = Join-Path $Bin 'datn_clamav_auto_v5_recovery_guard_candidate.ps1'
$RecoveryScript = Join-Path $Bin 'datn_freshclam_recovery_v2_candidate.ps1'
$Gate = Join-Path $Bin 'datn_freshclam_recovery_gate_v3.ps1'
$Expected = @{}
$Expected[$Updater] = '2E15B158E2E6742F16928018610C73D47F822618C6BF69938BDDBD5E094FC2F9'
$Expected[$Worker] = '4642DC0323C462F8DA250DFF842CE65235F0A09B592E33BEF222D385B811F27D'
$Expected[$ScannerScript] = '40E2D34FDE59C3D10D854EFFC8DA7F20C3C29D32994DB7C10724ED73A971BBB0'
$Expected[$RecoveryScript] = 'A7DB81B0A9C394E3F51258439B829B8E6EFC5739669B753C0FA993FB29EE2B2E'
$Expected[$Gate] = 'C5B5B6CF82D2FACE61F17F0B5607C8FFFA7B10D89FF9A6D31F5DF939D203B196'

$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$Created = $false
$Success = $false
$AuditBefore = 0L
$DbCountBefore = -1

function Assert-NoReparse([string]$Path,[bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ([bool]$item.PSIsContainer -ne $Directory -or
        (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw ('UNEXPECTED_PATH_TYPE=' + $Path)
    }
}
function Assert-TaskReady([string]$Name,[string]$ScriptLeaf) {
    $task = Get-ScheduledTask -TaskName $Name -ErrorAction Stop
    if (-not $task.Settings.Enabled -or @($task.Actions).Count -ne 1 -or
        [string]$task.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18') -or
        [string]$task.Actions[0].Arguments -notlike ('*' + $ScriptLeaf + '*')) {
        throw ('DEPENDENCY_TASK_INVALID=' + $Name)
    }
}
try {
    Write-Host '========== 1. PRODUCTION SAFETY PRECHECK =========='
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'ADMIN_REQUIRED' }
    foreach ($dir in @($Base,$Bin,$State,$Logs,$Db)) { Assert-NoReparse -Path $dir -Directory $true }
    foreach ($file in $Expected.Keys) {
        Assert-NoReparse -Path $file -Directory $false
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        if ($actual -ne $Expected[$file]) { throw ('SCRIPT_HASH_MISMATCH=' + $file) }
    }
    Assert-NoReparse -Path $Audit -Directory $false
    Assert-NoReparse -Path $PsExe -Directory $false
    if (Test-Path -LiteralPath $Journal) { throw 'PRODUCTION_JOURNAL_PENDING_STOP' }
    if (@(Get-Process -Name freshclam -ErrorAction SilentlyContinue).Count -gt 0) { throw 'FRESHCLAM_ALREADY_RUNNING_STOP' }
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { throw 'UPDATE_TASK_ALREADY_EXISTS_STOP' }
    Assert-TaskReady -Name $ScannerName -ScriptLeaf 'datn_clamav_auto_v5_recovery_guard_candidate.ps1'
    Assert-TaskReady -Name $RecoveryName -ScriptLeaf 'datn_freshclam_recovery_gate_v3.ps1'
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'WAZUH_AGENT_STOPPED' }
    if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'DEFENDER_DISABLED' }
    $DbCountBefore = @(Get-ChildItem -LiteralPath $Db -File -Force).Count
    if ($DbCountBefore -ne 7) { throw ('DATABASE_FILE_COUNT_UNEXPECTED=' + $DbCountBefore) }
    foreach ($core in @('main','daily','bytecode')) {
        if (@(Get-ChildItem -LiteralPath $Db -File | Where-Object { $_.Name -match ('^' + $core + '\.(cvd|cld)$') }).Count -ne 1) {
            throw ('CORE_DATABASE_MISSING=' + $core)
        }
    }
    $AuditBefore = (Get-Item -LiteralPath $Audit).Length
    Write-Host 'PRECHECK=PASS'
    Write-Host 'SCRIPT_HASHES=PASS'
    Write-Host 'SCANNER_V5_AND_RECOVERY_TASKS=READY'
    Write-Host 'PRODUCTION_JOURNAL_ABSENT=YES'

    Write-Host '========== 2. REGISTER TWO DAILY SYSTEM TRIGGERS =========='
    # Two daily wall-clock triggers avoid an ambiguous indefinite repetition duration.
    # Times are local to the Windows VM (not the Wazuh server time zone).
    $atSix = New-ScheduledTaskTrigger -Daily -At ((Get-Date).Date.AddHours(6))
    $atEighteen = New-ScheduledTaskTrigger -Daily -At ((Get-Date).Date.AddHours(18))
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $Updater + '" -RunAutomatic'
    $action = New-ScheduledTaskAction -Execute $PsExe -Argument $arguments
    $runAs = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 3)
    $null = Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($atSix,$atEighteen) -Principal $runAs -Settings $settings -Description 'DATN FreshClam staging, SHA256 verified production update with recovery journal. Windows local 06:00 and 18:00.' -ErrorAction Stop
    $Created = $true
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    [xml]$xml = Export-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    $calendarCount = @($xml.SelectNodes("//*[local-name()='CalendarTrigger']")).Count
    $startBoundaries = @($xml.SelectNodes("//*[local-name()='CalendarTrigger']/*[local-name()='StartBoundary']") | ForEach-Object { $_.InnerText })
    $principalOK = [string]$task.Principal.UserId -in @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')
    $actionOK = @($task.Actions).Count -eq 1 -and
        [string]$task.Actions[0].Arguments -eq $arguments -and
        [string]$task.Actions[0].Execute -ieq $PsExe
    $dailyOK = $calendarCount -eq 2 -and @($startBoundaries | Where-Object { $_ -match 'T06:00:00' }).Count -eq 1 -and
        @($startBoundaries | Where-Object { $_ -match 'T18:00:00' }).Count -eq 1
    $ignoreNewOK = [string]$task.Settings.MultipleInstances -eq 'IgnoreNew'
    if (-not ($task.Settings.Enabled -and $principalOK -and $actionOK -and $dailyOK -and $ignoreNewOK)) {
        throw ('REGISTERED_TASK_MISMATCH: principal=' + $principalOK + '; action=' + $actionOK + '; daily=' + $dailyOK + '; ignoreNew=' + $ignoreNewOK)
    }
    Write-Host 'UPDATE_TASK_REGISTERED=YES'
    Write-Host 'UPDATE_TASK_PRINCIPAL=SYSTEM'
    Write-Host 'UPDATE_TASK_WINDOWS_LOCAL_SCHEDULE=06:00,18:00'
    Write-Host 'UPDATE_TASK_TWICE_DAILY=PASS'
    Write-Host 'UPDATE_TASK_IGNORE_NEW=PASS'

    Write-Host '========== 3. SYSTEM TASK REAL RUN =========='
    $previous = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction Stop
    Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    $deadline = (Get-Date).AddMinutes(7)
    $observed = $false
    $auditRecord = $null
    $info = $previous
    do {
        Start-Sleep -Seconds 4
        $info = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction Stop
        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        if ($info.LastRunTime -gt $previous.LastRunTime) { $observed = $true }
        if ($observed -and $task.State -ne 'Running' -and $info.LastTaskResult -eq 0) {
            $auditLen = (Get-Item -LiteralPath $Audit).Length
            if ($auditLen -gt $AuditBefore) {
                try { $auditRecord = Get-Content -LiteralPath $Audit -Tail 1 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
                catch { $auditRecord = $null }
                if ($null -ne $auditRecord -and $auditRecord.datn_freshclam -eq 'production_v3' -and
                    $auditRecord.success -eq $true -and
                    $auditRecord.result -in @('UP_TO_DATE_NO_PROMOTION','PROMOTED_AND_COMMITTED')) {
                    break
                }
            }
        }
    } while ((Get-Date) -lt $deadline)
    $resultOk = $observed -and $info.LastTaskResult -eq 0 -and
        $null -ne $auditRecord -and $auditRecord.success -eq $true -and
        $auditRecord.result -in @('UP_TO_DATE_NO_PROMOTION','PROMOTED_AND_COMMITTED')
    Write-Host ('SYSTEM_RUN_OBSERVED=' + $observed)
    Write-Host ('SYSTEM_LAST_TASK_RESULT=' + $info.LastTaskResult)
    if ($null -ne $auditRecord) {
        Write-Host ('SYSTEM_UPDATE_RESULT=' + $auditRecord.result)
        Write-Host ('SYSTEM_UPDATE_SUCCESS=' + $auditRecord.success)
        Write-Host ('SYSTEM_STAGE_RUN_ID=' + $auditRecord.stage_run_id)
        Write-Host ('SYSTEM_TRANSACTION_ID=' + $auditRecord.transaction_id)
        Write-Host ('SYSTEM_UPDATE_ERROR=' + $auditRecord.error)
    }
    if (-not $resultOk) { throw 'SYSTEM_UPDATE_RUN_OR_AUDIT_FAILED' }

    Write-Host '========== 4. FINAL PRODUCTION POSTCHECK =========='
    if (Test-Path -LiteralPath $Journal) { throw 'PRODUCTION_JOURNAL_PENDING_AFTER_UPDATE' }
    Assert-TaskReady -Name $ScannerName -ScriptLeaf 'datn_clamav_auto_v5_recovery_guard_candidate.ps1'
    Assert-TaskReady -Name $RecoveryName -ScriptLeaf 'datn_freshclam_recovery_gate_v3.ps1'
    if (-not (Get-ScheduledTask -TaskName $TaskName).Settings.Enabled) { throw 'UPDATE_TASK_DISABLED' }
    foreach ($file in $Expected.Keys) {
        if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $Expected[$file]) { throw ('SCRIPT_CHANGED=' + $file) }
    }
    Write-Host 'PRODUCTION_JOURNAL_ABSENT=True'
    Write-Host 'SCANNER_V5_UNCHANGED=True'
    Write-Host 'RECOVERY_TASK_UNCHANGED=True'
    Write-Host 'SCRIPTS_INTEGRITY_FINAL=PASS'
    $Success = $true
}
catch {
    Write-Host ('INSTALL_OR_SMOKE_ERROR=' + $_.Exception.Message)
}
finally {
    if (-not $Success -and $Created) {
        try {
            Disable-ScheduledTask -TaskName $TaskName -ErrorAction Stop | Out-Null
            Write-Host 'NEW_UPDATE_TASK_DISABLED_AFTER_FAILURE=YES'
            Write-Host 'NOTICE=If an update is still running, disabling the task will not stop that instance. Do not forcibly stop it.'
        }
        catch { Write-Host ('TASK_DISABLE_ERROR=' + $_.Exception.Message) }
    }
    Write-Host '========== 5. VERDICT =========='
    Write-Host ('FRESHCLAM_12H_SYSTEM_E2E_PASS=' + $Success)
    Write-Host ('PRODUCTION_JOURNAL_PRESENT=' + (Test-Path -LiteralPath $Journal))
    Write-Host 'EXISTING_TASKS_MODIFIED=NO'
}
if (-not $Success) { exit 2 }
exit 0
