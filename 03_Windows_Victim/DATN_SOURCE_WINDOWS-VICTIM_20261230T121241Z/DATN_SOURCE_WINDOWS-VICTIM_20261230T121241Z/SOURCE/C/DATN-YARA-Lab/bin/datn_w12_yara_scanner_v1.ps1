param(
    [ValidateSet("Validate", "Scan")]
    [string]$Mode = "Validate"
)

$ErrorActionPreference = "Stop"

$Base = "C:\DATN-YARA-Lab"
$Yara = Join-Path $Base "bin\yara64.exe"
$Rules = Join-Path $Base "rules\datn_w12_safe.yar"
$Staging = Join-Path $Base "staging"
$Log = Join-Path $Base "logs\w12_yara_results.jsonl"

$YaraHash = "1C45EB279D820ABA81FD41C22384428EBE44037CF5793BE4B52A9D3B3DF62B33"
$RuleHash = "EFD084C569245D51262C309A628AC9EC891F8C2BD517AC00AC49070E67F9A9A2"

function Write-ResultJson {
    param($Record)

    $Json = $Record | ConvertTo-Json -Compress -Depth 6
    $Bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes(
        $Json + "`n"
    )

    if (Test-Path -LiteralPath $Log) {
        $Item = Get-Item -LiteralPath $Log

        if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "UNSAFE_RESULT_LOG"
        }
    }

    $Stream = New-Object System.IO.FileStream(
        $Log,
        [IO.FileMode]::Append,
        [IO.FileAccess]::Write,
        [IO.FileShare]::Read
    )

    try {
        $Stream.Write($Bytes, 0, $Bytes.Length)
        $Stream.Flush($true)
    }
    finally {
        $Stream.Dispose()
    }
}

try {
    $Raw = [Console]::In.ReadLine()

    if ([string]::IsNullOrWhiteSpace($Raw) -or
        $Raw.Length -gt 1048576) {
        throw "INVALID_ACTIVE_RESPONSE_INPUT"
    }

    $Message = $Raw | ConvertFrom-Json -ErrorAction Stop

    if ($Message.command -ne "add") {
        Write-Output "IGNORED_NON_ADD=YES"
        exit 0
    }

    $Alert = $Message.parameters.alert

    if ($null -eq $Alert -or $null -eq $Alert.syscheck) {
        throw "MISSING_FIM_ALERT"
    }

    $Agent = [string]$Alert.agent.id
    $RuleId = [string]$Alert.rule.id
    $AlertId = [string]$Alert.id
    $Path = [string]$Alert.syscheck.path
    $Event = [string]$Alert.syscheck.event
    $ExpectedHash = [string]$Alert.syscheck.sha256_after

    if ($Agent -ne "001") {
        Write-Output "IGNORED_OTHER_AGENT=YES"
        exit 0
    }

    if ($RuleId -notin @("100660", "100661")) {
        Write-Output "IGNORED_OTHER_RULE=YES"
        exit 0
    }

    if ($Path -notmatch '(?i)^c:\\fim-lab\\yara-lab\\[^\\/:*?"<>|\r\n]+$') {
        Write-Output "IGNORED_OUTSIDE_LAB=YES"
        exit 0
    }

    if ($AlertId -notmatch '^[0-9]+\.[0-9]+$') {
        throw "INVALID_ALERT_ID"
    }

    if (($RuleId -eq "100660" -and $Event -ne "added") -or
        ($RuleId -eq "100661" -and $Event -ne "modified")) {
        throw "EVENT_RULE_MISMATCH"
    }

    if ($ExpectedHash -notmatch '^[a-fA-F0-9]{64}$') {
        throw "INVALID_FIM_SHA256"
    }

    if ($Mode -eq "Validate") {
        Write-Output "W12_PAYLOAD_VALIDATION=PASS"
        Write-Output "YARA_EXECUTED=NO"
        Write-Output "RESULT_LOG_WRITTEN=NO"
        exit 0
    }

    if ((Get-FileHash $Yara -Algorithm SHA256).Hash -ne $YaraHash) {
        throw "YARA_BINARY_CHANGED"
    }

    if ((Get-FileHash $Rules -Algorithm SHA256).Hash -ne $RuleHash) {
        throw "YARA_RULE_CHANGED"
    }

    foreach ($Dir in @("C:\FIM-Lab", "C:\FIM-Lab\YARA-Lab", $Staging)) {
        $Item = Get-Item -LiteralPath $Dir -ErrorAction Stop

        if (-not $Item.PSIsContainer -or
            ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "UNSAFE_DIRECTORY"
        }
    }

    $File = Get-Item -LiteralPath $Path -ErrorAction Stop

    if ($File.PSIsContainer -or
        ($File.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "UNSAFE_FILE"
    }

    if ($File.Length -le 0 -or $File.Length -gt 1048576) {
        throw "FILE_SIZE_OUT_OF_RANGE"
    }

    $Before = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash

    if ($Before -ne $ExpectedHash) {
        throw "FIM_SOURCE_HASH_MISMATCH"
    }

    $Snapshot = Join-Path $Staging (
        "w12_" + [guid]::NewGuid().ToString("N") + ".tmp"
    )

    try {
        [IO.File]::Copy($Path, $Snapshot, $false)

        $SnapshotHash = (
            Get-FileHash -LiteralPath $Snapshot -Algorithm SHA256
        ).Hash

        $After = (
            Get-FileHash -LiteralPath $Path -Algorithm SHA256
        ).Hash

        if ($SnapshotHash -ne $ExpectedHash -or
            $After -ne $ExpectedHash) {
            throw "SNAPSHOT_INTEGRITY_MISMATCH"
        }

        $StartInfo = New-Object System.Diagnostics.ProcessStartInfo
        $StartInfo.FileName = $Yara
        $StartInfo.Arguments = ('"{0}" "{1}"' -f $Rules, $Snapshot)
        $StartInfo.UseShellExecute = $false
        $StartInfo.CreateNoWindow = $true
        $StartInfo.RedirectStandardOutput = $true
        $StartInfo.RedirectStandardError = $true

        $Process = New-Object System.Diagnostics.Process
        $Process.StartInfo = $StartInfo

        try {
            if (-not $Process.Start()) {
                throw "YARA_PROCESS_NOT_STARTED"
            }

            $OutTask = $Process.StandardOutput.ReadToEndAsync()
            $ErrTask = $Process.StandardError.ReadToEndAsync()

            if (-not $Process.WaitForExit(15000)) {
                try { $Process.Kill() } catch {}
                throw "YARA_SCAN_TIMEOUT"
            }

            $Stdout = $OutTask.GetAwaiter().GetResult()
            $Stderr = $ErrTask.GetAwaiter().GetResult()

            if ($Process.ExitCode -ne 0 -or
                -not [string]::IsNullOrWhiteSpace($Stderr)) {
                throw "YARA_SCAN_FAILED"
            }
        }
        finally {
            $Process.Dispose()
        }

        $Matches = @(
            $Stdout -split '\r?\n' |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        )

        if ($Matches.Count -gt 1) {
            throw "UNEXPECTED_YARA_OUTPUT"
        }

        if ($Matches.Count -eq 1 -and
            $Matches[0] -notmatch '^DATN_W12_SAFE_TEST\s+') {
            throw "UNEXPECTED_YARA_RULE_MATCH"
        }

        $Status = if ($Matches.Count -eq 1) { "MATCH" } else { "CLEAN" }
        $EventName = if ($Status -eq "MATCH") { "YARA_MATCH" } else { "YARA_CLEAN" }

        $Record = [ordered]@{
            datn_w12_schema = "v1"
            datn_w12_event = $EventName
            datn_w12_status = $Status
            datn_w12_agent = $Agent
            datn_w12_trigger_rule = $RuleId
            datn_w12_alert_id = $AlertId
            datn_w12_file = $Path.ToLowerInvariant()
            datn_w12_sha256 = $SnapshotHash.ToLowerInvariant()
            datn_w12_yara_rule = if ($Status -eq "MATCH") { "DATN_W12_SAFE_TEST" } else { "NONE" }
            datn_w12_time_utc = [DateTime]::UtcNow.ToString("o")
        }

        Write-ResultJson -Record $Record

        Write-Output "W12_SCAN_STATUS=$Status"
        Write-Output "W12_SCAN_SHA256=$SnapshotHash"
        Write-Output "W12_RESULT_LOG_WRITTEN=YES"
    }
    finally {
        if (Test-Path -LiteralPath $Snapshot) {
            Remove-Item -LiteralPath $Snapshot -Force -ErrorAction SilentlyContinue
        }
    }
}
catch {
    Write-Output ("W12_SCANNER_ERROR=" + $_.Exception.Message)
    exit 5
}