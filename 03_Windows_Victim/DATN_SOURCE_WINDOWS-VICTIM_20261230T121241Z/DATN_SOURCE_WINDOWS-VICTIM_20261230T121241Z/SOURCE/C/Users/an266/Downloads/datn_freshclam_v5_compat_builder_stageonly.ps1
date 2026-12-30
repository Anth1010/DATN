# DATN FreshClam v5 compatibility bridge.
# Makes NEW copies only; preserves verified V1 and updater V3 source files.
# Tests StageOnly and updater -Audit only. NEVER invokes -RunAutomatic.
# Windows PowerShell 5.1, elevated administrator.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$Base = 'C:\ProgramData\DATN-ClamAV'
$Bin = Join-Path $Base 'bin'
$Db = Join-Path $Base 'database'
$State = Join-Path $Base 'state'
$Journal = Join-Path $State 'freshclam-v3-transaction.json'
$V1Original = Join-Path $Bin 'datn_freshclam_worker_v1_candidate.ps1'
$V3Original = Join-Path $Bin 'datn_freshclam_production_updater_v3_candidate.ps1'
$V5 = Join-Path $Bin 'datn_clamav_auto_v5_recovery_guard_candidate.ps1'
$V1Compat = Join-Path $Bin 'datn_freshclam_worker_v1_v5_compat.ps1'
$V3Compat = Join-Path $Bin 'datn_freshclam_production_updater_v3_v5_compat.ps1'
$ExpectedV1 = 'E9776913AD64F27179262D1BFED25CAF025618448C34A840A5159EF9DA52DEE7'
$ExpectedV3 = 'BAAB03B2B1055B9896B93B04C749E3D747B473ACE5EE4531DB7285B039E4B0A6'
$ExpectedV5 = '40E2D34FDE59C3D10D854EFFC8DA7F20C3C29D32994DB7C10724ED73A971BBB0'
$ExpectedV4 = 'BEDCF82C1306BA9DF6B89099EDD77D94170BEAA69F8C78D8D5D90E4902509E00'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$DidChangeFiles = $false
$Success = $false
$DbBefore = $null

function Assert-Hash([string]$Path, [string]$Expected) {
    $obj = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($obj.PSIsContainer -or ($obj.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw ('UNSAFE_FILE=' + $Path)
    }
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($actual -ne $Expected) { throw ('SOURCE_INTEGRITY_FAILURE=' + $Path) }
}
function Assert-Parse([string]$Path) {
    $tokens = $null
    $errors = $null
    [void][Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if (@($errors).Count -ne 0) {
        foreach ($e in $errors) { Write-Host ('SYNTAX_ERROR=' + $e.Message) }
        throw ('CANDIDATE_SYNTAX_FAILURE=' + $Path)
    }
}
function Count-Literal([string]$Text, [string]$Literal) {
    return [regex]::Matches($Text, [regex]::Escape($Literal)).Count
}
function Replace-Expected([string]$InputText,[string]$Find,[string]$Replacement,[int]$Minimum,[int]$Maximum) {
    $hits = Count-Literal -Text $InputText -Literal $Find
    if ($hits -lt $Minimum -or $hits -gt $Maximum) {
        throw ("SOURCE_LAYOUT_CHANGED: {0}: count={1}" -f $Find,$hits)
    }
    return $InputText.Replace($Find,$Replacement)
}
function Get-DatabaseFingerprint {
    $items = @(Get-ChildItem -LiteralPath $Db -File -Force -ErrorAction Stop | Sort-Object Name)
    if ($items.Count -ne 7) { throw ('PRODUCTION_DB_FILE_COUNT=' + $items.Count) }
    return (@($items | ForEach-Object {
        $_.Name + ':' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }) -join "`n")
}
function Write-Candidate([string]$Path,[string]$Value) {
    if (Test-Path -LiteralPath $Path) {
        $existing = [IO.File]::ReadAllText($Path)
        if ($existing -cne $Value) { throw ('CANDIDATE_ALREADY_EXISTS_DIFFERENT=' + $Path) }
        Write-Host ('EXISTING_CANDIDATE_IDENTICAL=' + $Path)
    }
    else {
        $new = [IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {
            $bytes = $Utf8NoBom.GetBytes($Value)
            $new.Write($bytes,0,$bytes.Length)
            $new.Flush($true)
        }
        finally { $new.Dispose() }
        $script:DidChangeFiles = $true
        Write-Host ('CANDIDATE_CREATED=' + $Path)
    }
    Assert-Parse -Path $Path
}

try {
    Write-Host '========== 1. PRODUCTION SAFETY =========='
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'ADMIN_REQUIRED' }
    if (Test-Path -LiteralPath $Journal) { throw 'PENDING_PRODUCTION_JOURNAL_STOP' }
    if (@(Get-Process -Name freshclam -ErrorAction SilentlyContinue).Count -ne 0) { throw 'FRESHCLAM_ALREADY_RUNNING_STOP' }
    Assert-Hash $V1Original $ExpectedV1
    Assert-Hash $V3Original $ExpectedV3
    Assert-Hash $V5 $ExpectedV5
    $task = Get-ScheduledTask -TaskName 'DATN-ClamAV-AutoScan-v2' -ErrorAction Stop
    $recovery = Get-ScheduledTask -TaskName 'DATN-FreshClam-Recovery-v3' -ErrorAction Stop
    if (-not $task.Settings.Enabled -or @($task.Actions).Count -ne 1 -or
        [string]$task.Actions[0].Arguments -notlike '*datn_clamav_auto_v5_recovery_guard_candidate.ps1*') {
        throw 'SCANNER_NOT_USING_V5'
    }
    if (-not $recovery.Settings.Enabled -or @($recovery.Actions).Count -ne 1 -or
        [string]$recovery.Actions[0].Arguments -notlike '*datn_freshclam_recovery_gate_v3.ps1*') {
        throw 'RECOVERY_TASK_NOT_READY'
    }
    $DbBefore = Get-DatabaseFingerprint
    Write-Host 'PRECHECK=PASS'
    Write-Host 'ORIGINAL_V1_V3_AND_V5_HASH=PASS'
    Write-Host 'PRODUCTION_JOURNAL_ABSENT=YES'

    Write-Host '========== 2. COPY V1 WITH V5 TASK COMPATIBILITY =========='
    $textV1 = [IO.File]::ReadAllText($V1Original)
    # Require known V1 layout and perform only the version-related substitutions.
    $textV1 = Replace-Expected $textV1 'datn_clamav_auto_v4_candidate.ps1' 'datn_clamav_auto_v5_recovery_guard_candidate.ps1' 2 6
    $textV1 = Replace-Expected $textV1 $ExpectedV4 $ExpectedV5 1 3
    $textV1 = Replace-Expected $textV1 '$expectedV4' '$expectedV5' 2 6
    $textV1 = Replace-Expected $textV1 '$v4' '$v5' 2 12
    $textV1 = Replace-Expected $textV1 'V4_INTEGRITY_MISMATCH' 'V5_INTEGRITY_MISMATCH' 1 3
    $textV1 = Replace-Expected $textV1 'V4_TASK_UNEXPECTED' 'V5_TASK_UNEXPECTED' 1 3
    if ($textV1.Contains('datn_clamav_auto_v4_candidate.ps1') -or $textV1.Contains('$expectedV4') -or
        $textV1.Contains('V4_TASK_UNEXPECTED') -or $textV1.Contains('V4_INTEGRITY_MISMATCH')) {
        throw 'V1_LEGACY_GUARD_REMAINED'
    }
    Write-Candidate $V1Compat $textV1
    $compatHash = (Get-FileHash -LiteralPath $V1Compat -Algorithm SHA256).Hash
    Write-Host ('V1_V5_COMPAT_SHA256=' + $compatHash)
    Write-Host 'V1_V5_COMPAT_SYNTAX=PASS'

    Write-Host '========== 3. COPY UPDATER V3 WITH TRUSTED COMPAT HASH =========='
    $textV3 = [IO.File]::ReadAllText($V3Original)
    $textV3 = Replace-Expected $textV3 'datn_freshclam_worker_v1_candidate.ps1' 'datn_freshclam_worker_v1_v5_compat.ps1' 1 3
    $textV3 = Replace-Expected $textV3 $ExpectedV1 $compatHash 1 3
    Write-Candidate $V3Compat $textV3
    Write-Host ('V3_V5_COMPAT_SHA256=' + (Get-FileHash -LiteralPath $V3Compat -Algorithm SHA256).Hash)
    Write-Host 'V3_V5_COMPAT_SYNTAX=PASS'

    Write-Host '========== 4. STAGEONLY SAFE REAL TEST =========='
    & $PsExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $V1Compat -StageOnly
    $stageCode = $LASTEXITCODE
    Write-Host ('COMPAT_STAGEONLY_EXIT_CODE=' + $stageCode)
    if ($stageCode -ne 0) { throw 'V1_V5_COMPAT_STAGEONLY_FAILED' }

    Write-Host '========== 5. V3 COMPAT READ-ONLY AUDIT =========='
    & $PsExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $V3Compat -Audit
    $auditCode = $LASTEXITCODE
    Write-Host ('COMPAT_UPDATER_AUDIT_EXIT_CODE=' + $auditCode)
    if ($auditCode -ne 0) { throw 'V3_V5_COMPAT_AUDIT_FAILED' }
    if ((Get-DatabaseFingerprint) -cne $DbBefore) { throw 'PRODUCTION_DB_CHANGED' }
    if (Test-Path -LiteralPath $Journal) { throw 'PRODUCTION_JOURNAL_UNEXPECTED' }
    Assert-Hash $V1Original $ExpectedV1
    Assert-Hash $V3Original $ExpectedV3
    Assert-Hash $V5 $ExpectedV5
    $Success = $true
    Write-Host 'V5_COMPAT_BUILD_AND_STAGEONLY=PASS'
}
catch {
    Write-Host ('COMPAT_ERROR=' + $_.Exception.Message)
    Write-Host 'V5_COMPAT_BUILD_AND_STAGEONLY=REVIEW_REQUIRED'
}
finally {
    Write-Host '========== 6. SAFETY POSTCHECK =========='
    if ($null -ne $DbBefore) {
        try { Write-Host ('PRODUCTION_DATABASE_UNCHANGED=' + ((Get-DatabaseFingerprint) -ceq $DbBefore)) }
        catch { Write-Host ('PRODUCTION_DB_POSTCHECK_ERROR=' + $_.Exception.Message); $Success=$false }
    }
    Write-Host ('PRODUCTION_JOURNAL_PRESENT=' + (Test-Path -LiteralPath $Journal))
    Write-Host 'ORIGINAL_WORKERS_MODIFIED=NO'
    Write-Host 'TASKS_MODIFIED=NO'
    Write-Host 'PRODUCTION_PROMOTION_EXECUTED=NO'
    Write-Host ('COMPAT_BUILD_SUCCESS=' + $Success)
}
if (-not $Success) { exit 2 }
exit 0
