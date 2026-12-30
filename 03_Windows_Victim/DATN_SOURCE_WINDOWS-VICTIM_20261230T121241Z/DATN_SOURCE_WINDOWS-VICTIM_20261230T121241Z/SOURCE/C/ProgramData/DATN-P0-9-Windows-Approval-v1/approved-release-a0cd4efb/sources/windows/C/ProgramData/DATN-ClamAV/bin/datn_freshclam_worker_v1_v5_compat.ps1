param([switch]$StageOnly)

$ErrorActionPreference = 'Stop'
$base = 'C:\ProgramData\DATN-ClamAV'
$db = Join-Path $base 'database'
$config = Join-Path $base 'freshclam.conf'
$fresh = 'C:\Program Files\ClamAV\freshclam.exe'
$clam = 'C:\Program Files\ClamAV\clamscan.exe'
$history = Join-Path $base 'logs\freshclam-updates.jsonl'
$scannerV2 = Join-Path $base 'release-quarantine-v1\autoscan-quarantine-v2.ps1'
$expectedScannerV2 = '2EECFC21542F3B0AB8248032D8719601247FAB7AC65023F3FEDEF2AC7CA49230'
$runId = [guid]::NewGuid().ToString('N')
$stage = $null
$exitCode = $null
$changed = $false
$result = 'FAILED'
$process = $null

function Get-CoreHashes {
    param([string]$Directory)

    $values = @{}

    foreach ($name in @('main', 'daily', 'bytecode')) {
        $files = @(
            Get-ChildItem -LiteralPath $Directory -File -ErrorAction Stop |
            Where-Object { $_.Name -match ("^" + $name + "\.(cvd|cld)$") }
        )

        if ($files.Count -ne 1) {
            throw "CORE_SIGNATURE_INVALID_$name"
        }

        $values[$name] = $files[0].Name + ':' +
            (Get-FileHash -LiteralPath $files[0].FullName -Algorithm SHA256).Hash
    }

    return $values
}

try {
    Write-Host '========== FRESHCLAM WORKER PRECHECK =========='

    if (-not $StageOnly) {
        throw 'STAGE_ONLY_MODE_REQUIRED'
    }

    foreach ($path in @($db, $config, $fresh, $clam, $scannerV2)) {
        if (-not (Test-Path -LiteralPath $path)) {
            throw "MISSING_PATH=$path"
        }
    }

    if ((Get-FileHash -LiteralPath $scannerV2 -Algorithm SHA256).Hash -ne $expectedScannerV2) {
        throw 'SCANNER_V2_INTEGRITY_MISMATCH'
    }

    if (@(Get-Process -Name freshclam -ErrorAction SilentlyContinue).Count -ne 0) {
        throw 'ANOTHER_FRESHCLAM_PROCESS_RUNNING'
    }

    $task = Get-ScheduledTask -TaskName 'DATN-ClamAV-AutoScan-v2'

    if (-not $task.Settings.Enabled -or
        @($task.Actions).Count -ne 1 -or
                [string]$task.Actions[0].Arguments -cne '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\ProgramData\DATN-ClamAV\release-quarantine-v1\autoscan-quarantine-v2.ps1" -EnableQuarantine' -or
                [string]$task.Actions[0].Execute -ine (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -or
                [string]$task.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18') -or
                [string]$task.Principal.RunLevel -ne 'Highest') {
        throw 'SCANNER_TASK_CONFIG_INVALID'
    }

    $before = Get-CoreHashes -Directory $db

    $files = @(Get-ChildItem -LiteralPath $db -File -Force)
    $bytes = [long](($files | Measure-Object -Property Length -Sum).Sum)
    $free = [long](Get-PSDrive C).Free

    if ($free -lt (($bytes * 3) + 250MB)) {
        throw 'INSUFFICIENT_DISK_SPACE'
    }

    Write-Host 'PRECHECK=PASS'
    Write-Host "RUN_ID=$runId"

    Write-Host '========== CREATE STAGING =========='

    $stage = Join-Path $base "state\freshclam_run_$runId"
    $stageDb = Join-Path $stage 'database'
    $stageConfig = Join-Path $stage 'freshclam.conf'
    $freshLog = Join-Path $stage 'freshclam.log'

    New-Item -ItemType Directory -Path $stageDb -ErrorAction Stop | Out-Null

    foreach ($file in $files) {
        $target = Join-Path $stageDb $file.Name
        Copy-Item -LiteralPath $file.FullName -Destination $target -ErrorAction Stop

        $h1 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        $h2 = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash

        if ($h1 -ne $h2) {
            throw "STAGING_HASH_MISMATCH_$($file.Name)"
        }
    }

    $raw = [IO.File]::ReadAllText($config)
    $pattern = '(?m)^[ \t]*DatabaseDirectory[ \t]+[^\r\n]+'

    if ([regex]::Matches($raw, $pattern).Count -ne 1) {
        throw 'CONFIG_DATABASE_DIRECTIVE_INVALID'
    }

    $replacement = 'DatabaseDirectory "' + $stageDb + '"'
    $stageText = [regex]::Replace($raw, $pattern, $replacement)

    [IO.File]::WriteAllText(
        $stageConfig, $stageText, (New-Object Text.UTF8Encoding($false))
    )

    $stageActive = @(
        Get-Content -LiteralPath $stageConfig |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -ne '' -and -not $_.StartsWith('#') }
    )

    if ($stageActive -contains 'Example' -or
        $stageActive -notcontains $replacement) {
        throw 'STAGING_CONFIG_VALIDATION_FAILED'
    }

    Write-Host 'STAGING_SNAPSHOT=PASS'
    Write-Host 'STAGING_CONFIG=PASS'
    Write-Host "STAGING_PATH=$stage"

    Write-Host '========== RUN FRESHCLAM =========='

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $fresh
    $psi.Arguments = '--config-file="' + $stageConfig +
        '" --log="' + $freshLog + '" --stdout'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $psi

    if (-not $process.Start()) {
        throw 'PROCESS_START_FAILED'
    }

    $finished = $process.WaitForExit(600000)

    if (-not $finished) {
        $process.Kill()
        $process.WaitForExit()
        throw 'FRESHCLAM_TIMEOUT'
    }

    $exitCode = [int]$process.ExitCode

    Write-Host "FRESHCLAM_EXIT_CODE=$exitCode"

    if (Test-Path -LiteralPath $freshLog -PathType Leaf) {
        Get-Content -LiteralPath $freshLog -Tail 12 |
            ForEach-Object { Write-Host "FRESHCLAM_LOG=$_" }
    }

    if ($exitCode -ne 0) {
        throw "FRESHCLAM_EXIT_$exitCode"
    }

    Write-Host '========== VERIFY DATABASE =========='

    $after = Get-CoreHashes -Directory $stageDb

    foreach ($name in @('main', 'daily', 'bytecode')) {
        if ($before[$name] -ne $after[$name]) {
            $changed = $true
        }
    }

    $canary = Join-Path $stage 'safe_validation.txt'

    [IO.File]::WriteAllText(
        $canary,
        "DATN_SAFE_FRESHCLAM_$runId",
        [Text.Encoding]::ASCII
    )

    $oldPreference = $ErrorActionPreference

    try {
        $ErrorActionPreference = 'Continue'

        $scanOutput = @(
            & $clam "--database=$stageDb" '--no-summary' $canary 2>&1 |
            ForEach-Object { [string]$_ }
        )

        $scanExit = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $oldPreference
    }

    Write-Host "CLAMSCAN_EXIT_CODE=$scanExit"

    if ($scanExit -ne 0) {
        throw 'STAGING_DATABASE_SCAN_FAILED'
    }

    Remove-Item -LiteralPath $canary -Force -ErrorAction Stop

    $productionAfter = Get-CoreHashes -Directory $db

    foreach ($name in @('main', 'daily', 'bytecode')) {
        if ($before[$name] -ne $productionAfter[$name]) {
            throw "PRODUCTION_DB_CHANGED_DURING_TEST_$name"
        }
    }

    $result = 'PASS'

    Write-Host "CORE_SIGNATURES_CHANGED=$changed"
    Write-Host 'STAGING_DATABASE_LOAD=PASS'
    Write-Host 'PRODUCTION_CORE_DB_UNCHANGED=YES'
    Write-Host 'PROMOTION_EXECUTED=NO'
    Write-Host 'FRESHCLAM_WORKER_STAGE_ONLY=PASS'
}
catch {
    Write-Host "WORKER_ERROR=$($_.Exception.Message)"
    Write-Host 'FRESHCLAM_WORKER_STAGE_ONLY=REVIEW_REQUIRED'
}
finally {
    if ($null -ne $process) {
        $process.Dispose()
    }

    $record = [ordered]@{
        datn_freshclam = 'v1'
        run_id = $runId
        timestamp_utc = [datetime]::UtcNow.ToString('o')
        result = $result
        mode = 'STAGE_ONLY'
        freshclam_exit_code = $exitCode
        core_signatures_changed = $changed
        stage_path = $stage
        promoted = $false
    }

    try {
        $json = ConvertTo-Json -InputObject $record -Compress
        [IO.File]::AppendAllText(
            $history, $json + "`n", (New-Object Text.UTF8Encoding($false))
        )
        Write-Host 'UPDATE_HISTORY_WRITTEN=YES'
    }
    catch {
        Write-Host "HISTORY_WRITE_ERROR=$($_.Exception.Message)"
        $result = 'FAILED'
    }

    Write-Host 'PRODUCTION_DATABASE_PROMOTED=NO'
    Write-Host 'SCANNER_TASK_MODIFIED=NO'
}

if ($result -ne 'PASS') { exit 2 }
exit 0