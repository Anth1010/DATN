# DATN - ClamAV v5 regression LAB (normal -> fail-closed -> recovered).
# Windows PowerShell 5.1, Administrator; never changes production scanner task or database.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$V4 = Join-Path $Base 'bin\datn_clamav_auto_v4_candidate.ps1'
$V5 = Join-Path $Base 'bin\datn_clamav_auto_v5_recovery_guard_candidate.ps1'
$Db = Join-Path $Base 'database'
$TaskName = 'DATN-ClamAV-AutoScan-v2'
$ExpectedV4 = 'BEDCF82C1306BA9DF6B89099EDD77D94170BEAA69F8C78D8D5D90E4902509E00'
$ExpectedV5 = '40E2D34FDE59C3D10D854EFFC8DA7F20C3C29D32994DB7C10724ED73A971BBB0'
$Lab = $null
$Passed = $false
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

function Get-DbHashes {
    param([string]$Directory)
    $result = @{}
    foreach ($file in @(Get-ChildItem -LiteralPath $Directory -File -Force -ErrorAction Stop)) {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'DATABASE_REPARSE_POINT_BLOCKED'
        }
        $result[$file.Name] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    }
    return $result
}
function Test-EqualHashes {
    param([hashtable]$A, [hashtable]$B)
    if ($A.Count -ne $B.Count) { return $false }
    foreach ($name in $A.Keys) {
        if (-not $B.ContainsKey($name) -or $A[$name] -ne $B[$name]) { return $false }
    }
    return $true
}
function Invoke-LabScanner {
    param([string]$Script, [string]$Label)
    Write-Host ('========== ' + $Label + ' ==========')
    $old = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $lines = @(& $PsExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Script 2>&1 |
            ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $old }
    foreach ($line in $lines) {
        if ($line -match '^(FRESHCLAM_RECOVERY_PENDING|AUTO_SCAN_FATAL|SCAN_RESULT|FILES_SCANNED|EVENTS_WRITTEN|AUTO_SCAN_CYCLE|SCAN_ITEM_ERROR)=') {
            Write-Host $line
        }
    }
    Write-Host ('LAB_SCANNER_EXIT_CODE=' + $code)
    return [pscustomobject]@{ ExitCode = $code; Lines = $lines }
}
function Find-CleanEvent {
    param([string]$Log, [string]$Hash)
    $found = @(
        foreach ($line in @(Get-Content -LiteralPath $Log -Tail 500 -ErrorAction Stop)) {
            try {
                $item = ConvertFrom-Json -InputObject ([string]$line) -ErrorAction Stop
                if ($item.datn_clamav -eq 'v1' -and
                    $item.scan_mode -eq 'AUTO_WATCH' -and
                    $item.result -eq 'CLEAN' -and
                    [string]$item.exit_code -eq '0' -and
                    [string]$item.file_sha256 -eq $Hash) { $item }
            }
            catch { continue }
        }
    )
    return $found.Count
}
try {
    Write-Host '========== 1. SAFETY PRECHECK =========='
    $admin = ([Security.Principal.WindowsPrincipal]::new(
        [Security.Principal.WindowsIdentity]::GetCurrent()
    )).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) { throw 'ADMIN_REQUIRED' }
    if ((Get-FileHash -LiteralPath $V4 -Algorithm SHA256).Hash -ne $ExpectedV4) { throw 'V4_HASH_MISMATCH' }
    if ((Get-FileHash -LiteralPath $V5 -Algorithm SHA256).Hash -ne $ExpectedV5) { throw 'V5_HASH_MISMATCH' }
    if (-not (Test-Path -LiteralPath $Db -PathType Container)) { throw 'DATABASE_MISSING' }
    if (Test-Path -LiteralPath (Join-Path $Base 'state\freshclam-v3-transaction.json')) {
        throw 'PRODUCTION_PENDING_JOURNAL_BLOCKED'
    }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    if (-not $task.Settings.Enabled -or @($task.Actions).Count -ne 1 -or
        [string]$task.Actions[0].Arguments -notlike '*datn_clamav_auto_v4_candidate.ps1*' -or
        [string]$task.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')) {
        throw 'STABLE_TASK_NOT_USING_V4_SYSTEM'
    }
    if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'DEFENDER_DISABLED' }
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'WAZUH_NOT_RUNNING' }
    $before = Get-DbHashes -Directory $Db
    if ($before.Count -ne 7) { throw 'PRODUCTION_DB_FILE_COUNT_UNEXPECTED' }
    $dbBytes = [long]( (Get-ChildItem -LiteralPath $Db -File -Force |
        Measure-Object -Property Length -Sum).Sum )
    if ([long](Get-PSDrive C).Free -lt ($dbBytes + 250MB)) { throw 'INSUFFICIENT_DISK_SPACE' }
    Write-Host 'PRECHECK=PASS'
    Write-Host 'V4_INTEGRITY=PASS'
    Write-Host 'V5_INTEGRITY=PASS'
    Write-Host 'SCANNER_TASK_STILL_USES_V4=YES'

    Write-Host '========== 2. PREPARE ISOLATED REAL DATABASE =========='
    $id = [guid]::NewGuid().ToString('N')
    $Lab = Join-Path $Base ('state\v5_normal_recovery_lab_' + $id)
    if (Test-Path -LiteralPath $Lab) { throw 'LAB_ALREADY_EXISTS' }
    foreach ($name in @('database','state','watch','logs')) {
        $null = [IO.Directory]::CreateDirectory((Join-Path $Lab $name))
    }
    $labDb = Join-Path $Lab 'database'
    foreach ($file in @(Get-ChildItem -LiteralPath $Db -File -Force)) {
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $labDb $file.Name) -ErrorAction Stop
    }
    $copyOK = Test-EqualHashes -A $before -B (Get-DbHashes -Directory $labDb)
    if (-not $copyOK) { throw 'DATABASE_LAB_COPY_HASH_FAILED' }
    $anchor = '$base = Join-Path $env:ProgramData "DATN-ClamAV"'
    $source = [IO.File]::ReadAllText($V5)
    if ([regex]::Matches($source, [regex]::Escape($anchor)).Count -ne 1) {
        throw 'BASE_PATCH_TARGET_NOT_UNIQUE'
    }
    if ($source -notmatch [regex]::Escape('freshclam-v3-transaction.json')) {
        throw 'RECOVERY_GUARD_NOT_FOUND_IN_SOURCE'
    }
    $labScript = Join-Path $Lab 'scanner_lab.ps1'
    $patched = $source.Replace($anchor, ('$base = ''' + $Lab + ''''))
    [IO.File]::WriteAllText($labScript, $patched, $Utf8)
    $tokens = $null
    $errors = $null
    [Management.Automation.Language.Parser]::ParseFile($labScript, [ref]$tokens, [ref]$errors) | Out-Null
    if (@($errors).Count -ne 0) { throw 'LAB_SCANNER_SYNTAX_FAILED' }
    $log = Join-Path $Lab 'logs\scan-results.json'
    $state = Join-Path $Lab 'state\auto-scan-v1.json'
    $journal = Join-Path $Lab 'state\freshclam-v3-transaction.json'
    [IO.File]::WriteAllText($log, '', $Utf8)
    Write-Host 'LAB_DATABASE_COPY_SHA_PASS=True'
    Write-Host 'LAB_SCANNER_SYNTAX=PASS'
    Write-Host 'PRODUCTION_DATABASE_USED_FOR_SCAN=NO'

    Write-Host '========== 3. NORMAL WITHOUT JOURNAL =========='
    $file1 = Join-Path $Lab 'watch\safe_normal.txt'
    [IO.File]::WriteAllText($file1, ('DATN_SAFE_NORMAL_' + $id), [Text.Encoding]::ASCII)
    $sha1 = (Get-FileHash -LiteralPath $file1 -Algorithm SHA256).Hash.ToLowerInvariant()
    Start-Sleep -Seconds 3
    $first = Invoke-LabScanner -Script $labScript -Label 'NORMAL_SCAN'
    $normalPass = ($first.ExitCode -eq 0 -and (Find-CleanEvent -Log $log -Hash $sha1) -eq 1 -and
        (Test-Path -LiteralPath $state -PathType Leaf))
    Write-Host ('V5_NORMAL_SCAN_PASS=' + $normalPass)
    if (-not $normalPass) { throw 'NORMAL_SCAN_FAILED' }

    Write-Host '========== 4. PENDING JOURNAL FAIL CLOSED =========='
    $file2 = Join-Path $Lab 'watch\safe_after_recovery.txt'
    [IO.File]::WriteAllText($file2, ('DATN_SAFE_AFTER_RECOVERY_' + $id), [Text.Encoding]::ASCII)
    $sha2 = (Get-FileHash -LiteralPath $file2 -Algorithm SHA256).Hash.ToLowerInvariant()
    Start-Sleep -Seconds 3
    [IO.File]::WriteAllText($journal, '{"schema":"DATN_TEST_ONLY","phase":"OLD_MOVED"}', $Utf8)
    $logBefore = (Get-Item -LiteralPath $log).Length
    $stateBefore = (Get-FileHash -LiteralPath $state -Algorithm SHA256).Hash
    $blocked = Invoke-LabScanner -Script $labScript -Label 'GUARD_BLOCKED_SCAN'
    $guardPass = ($blocked.ExitCode -ne 0 -and
        $blocked.Lines -contains 'FRESHCLAM_RECOVERY_PENDING=YES' -and
        (Get-Item -LiteralPath $log).Length -eq $logBefore -and
        (Get-FileHash -LiteralPath $state -Algorithm SHA256).Hash -eq $stateBefore -and
        (Find-CleanEvent -Log $log -Hash $sha2) -eq 0)
    Write-Host ('V5_FAIL_CLOSED_PASS=' + $guardPass)
    if (-not $guardPass) { throw 'GUARD_DID_NOT_FAIL_CLOSED' }

    Write-Host '========== 5. RETRY AFTER JOURNAL REMOVED =========='
    Remove-Item -LiteralPath $journal -Force -ErrorAction Stop
    $third = Invoke-LabScanner -Script $labScript -Label 'RECOVERED_SCAN'
    $recoveryPass = ($third.ExitCode -eq 0 -and (Find-CleanEvent -Log $log -Hash $sha2) -eq 1)
    Write-Host ('V5_RETRY_AFTER_RECOVERY_PASS=' + $recoveryPass)
    if (-not $recoveryPass) { throw 'RETRY_AFTER_RECOVERY_FAILED' }

    Write-Host '========== 6. PRODUCTION POSTCHECK =========='
    $prodUnchanged = Test-EqualHashes -A $before -B (Get-DbHashes -Directory $Db)
    $taskAfter = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    $taskUnchanged = ($taskAfter.Settings.Enabled -and
        [string]$taskAfter.Actions[0].Arguments -like '*datn_clamav_auto_v4_candidate.ps1*')
    $v4OK = (Get-FileHash -LiteralPath $V4 -Algorithm SHA256).Hash -eq $ExpectedV4
    $v5OK = (Get-FileHash -LiteralPath $V5 -Algorithm SHA256).Hash -eq $ExpectedV5
    Write-Host ('PRODUCTION_DB_UNCHANGED=' + $prodUnchanged)
    Write-Host ('SCHEDULED_TASK_UNCHANGED=' + $taskUnchanged)
    Write-Host ('V4_INTEGRITY=' + $v4OK)
    Write-Host ('V5_INTEGRITY=' + $v5OK)
    if (-not ($prodUnchanged -and $taskUnchanged -and $v4OK -and $v5OK)) {
        throw 'PRODUCTION_POSTCHECK_FAILED'
    }
    $Passed = $true
    Write-Host 'CLAMAV_V5_NORMAL_FAILCLOSED_RECOVERY_LAB=PASS'
    Write-Host 'PRODUCTION_JOURNAL_CREATED=NO'
    Write-Host 'PRODUCTION_TASK_MODIFIED=NO'
}
catch {
    Write-Host ('LAB_ERROR=' + $_.Exception.Message)
    Write-Host 'CLAMAV_V5_NORMAL_FAILCLOSED_RECOVERY_LAB=REVIEW_REQUIRED'
}
finally {
    Write-Host '========== 7. CLEANUP =========='
    if ($Passed -and $Lab -and (Test-Path -LiteralPath $Lab)) {
        try {
            Remove-Item -LiteralPath $Lab -Recurse -Force -ErrorAction Stop
            Write-Host 'LAB_CLEANUP=PASS'
        }
        catch { Write-Host ('LAB_CLEANUP=FAILED:' + $_.Exception.Message) }
    }
    elseif ($Lab -and (Test-Path -LiteralPath $Lab)) {
        Write-Host ('LAB_RETAINED=' + $Lab)
    }
    Write-Host 'REAL_FRESHCLAM_EXECUTED=NO'
    Write-Host 'PRODUCTION_PROMOTION_EXECUTED=NO'
}
if (-not $Passed) { exit 2 }
exit 0
