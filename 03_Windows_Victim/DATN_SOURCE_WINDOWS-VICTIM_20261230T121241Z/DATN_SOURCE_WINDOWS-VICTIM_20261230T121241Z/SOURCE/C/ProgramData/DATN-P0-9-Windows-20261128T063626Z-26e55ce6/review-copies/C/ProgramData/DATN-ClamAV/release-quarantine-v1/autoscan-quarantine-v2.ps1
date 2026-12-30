param([switch]$LabMode, [switch]$EnableQuarantine)
$ErrorActionPreference = "Stop"

function Set-DatnProtectedArtifact {
    param([string]$Path)

    $systemSid = [Security.Principal.SecurityIdentifier]::new(
        "S-1-5-18"
    )
    $adminSid = [Security.Principal.SecurityIdentifier]::new(
        "S-1-5-32-544"
    )

    $security = New-Object Security.AccessControl.FileSecurity
    $security.SetAccessRuleProtection($true, $false)
    $security.SetOwner($adminSid)

    foreach ($sid in @($systemSid, $adminSid)) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.AccessControlType]::Allow
        )

        $security.AddAccessRule($rule)
    }

    Set-Acl -LiteralPath $Path -AclObject $security -ErrorAction Stop

    $actual = Get-Acl -LiteralPath $Path
    $rules = @($actual.GetAccessRules(
        $true,
        $true,
        [Security.Principal.SecurityIdentifier]
    ))

    $owner = $actual.GetOwner(
        [Security.Principal.SecurityIdentifier]
    ).Value

    $allowed = @("S-1-5-18", "S-1-5-32-544")
    $full = [int][Security.AccessControl.FileSystemRights]::FullControl

    $invalid = @($rules | Where-Object {
        $_.IdentityReference.Value -notin $allowed -or
        $_.AccessControlType -ne "Allow" -or
        (
            ([int]$_.FileSystemRights -band $full) -ne $full
        )
    })

    $present = @($rules | ForEach-Object {
        $_.IdentityReference.Value
    })

    if (
        -not $actual.AreAccessRulesProtected -or
        $owner -ne $adminSid.Value -or
        $rules.Count -ne 2 -or
        $invalid.Count -ne 0 -or
        "S-1-5-18" -notin $present -or
        "S-1-5-32-544" -notin $present
    ) {
        throw "ARTIFACT_ACL_VERIFICATION_FAILED"
    }
}

$base = Join-Path $env:ProgramData "DATN-ClamAV"

if ($LabMode) {
    throw "PRODUCTION_CANDIDATE_FORBIDS_LABMODE"
}

if (-not $EnableQuarantine) {
    throw "EXPLICIT_QUARANTINE_ENABLE_REQUIRED"
}

function Add-QuarantineAudit {
    param(
        [string]$Path,
        [string]$CaseId,
        [string]$EventName,
        [string]$Hash,
        [long]$Size,
        [string]$Previous
    )

    $entry = [ordered]@{
        case_id = $CaseId
        timestamp_utc = [datetime]::UtcNow.ToString("o")
        event = $EventName
        lab_test = $false
        file_sha256 = $Hash
        size_bytes = $Size
        previous_sha256 = $Previous
    }

    $encoding = New-Object System.Text.UTF8Encoding($false)
    $canonical = ConvertTo-Json -InputObject $entry -Compress
    $sha = [Security.Cryptography.SHA256]::Create()

    try {
        $digest = [BitConverter]::ToString(
            $sha.ComputeHash($encoding.GetBytes($canonical))
        ).Replace("-", "").ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }

    $entry["entry_sha256"] = $digest
    [IO.File]::AppendAllText(
        $Path,
        (ConvertTo-Json -InputObject $entry -Compress) + "`n",
        $encoding
    )
    return $digest
}
$watch = Join-Path $base "watch"
$stateDir = Join-Path $base "state"
$stateFile = Join-Path $stateDir "auto-scan-v1.json"
$lockFile = Join-Path $stateDir "auto-scan-v1.lock"
$logFile = Join-Path $base "logs\scan-results.json"
$db = Join-Path $base "database"
$clam = Join-Path $env:ProgramFiles "ClamAV\clamscan.exe"
$runId = [guid]::NewGuid().ToString("N")
$limit = 5
$processed = 0
$eventsWritten = 0
$lock = $null

try {
    $lock = [System.IO.File]::Open(
        $lockFile,
        [System.IO.FileMode]::OpenOrCreate,
        [System.IO.FileAccess]::ReadWrite,
        [System.IO.FileShare]::None
    )
}
catch [System.IO.IOException] {
    Write-Host "AUTO_SCAN_ALREADY_RUNNING=YES"
    exit 0
}

try {
    if (-not (Test-Path -LiteralPath $clam -PathType Leaf)) {
        throw "CLAMSCAN_MISSING"
    }

    $recoveryJournal = Join-Path $stateDir 'freshclam-v3-transaction.json'
if (Test-Path -LiteralPath $recoveryJournal) {
    Write-Host 'FRESHCLAM_RECOVERY_PENDING=YES'
    throw 'DATN_DATABASE_TRANSACTION_REQUIRES_RECOVERY'
}
if (-not (Test-Path -LiteralPath $db -PathType Container)) {
        throw "DATABASE_MISSING"
    }

    $state = @{}

    if (Test-Path -LiteralPath $stateFile -PathType Leaf) {
        $raw = [System.IO.File]::ReadAllText($stateFile)
        $saved = ConvertFrom-Json -InputObject $raw -ErrorAction Stop

        foreach ($property in $saved.PSObject.Properties) {
            $state[$property.Name] = [string]$property.Value
        }
    }

    $files = @(
        Get-ChildItem -LiteralPath $watch -File -ErrorAction Stop |
        Where-Object {
            ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0 -and
            $_.Length -le 5MB -and
            $_.LastWriteTimeUtc -lt [datetime]::UtcNow.AddSeconds(-2)
        } |
        Sort-Object LastWriteTimeUtc
    )

    foreach ($file in $files) {
        if ($processed -ge $limit) { break }

        try {
            $beforeHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
            $fingerprint = "$beforeHash|$($file.Length)|$($file.LastWriteTimeUtc.Ticks)"

            if ($state.ContainsKey($file.Name) -and
                $state[$file.Name] -eq $fingerprint) {
                continue
            }

            $processed++

            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $clam
            $psi.Arguments = '--database="' + $db +
                '" --stdout --no-summary "' + $file.FullName + '"'
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true

            $p = New-Object System.Diagnostics.Process
            $p.StartInfo = $psi

            try {
                if (-not $p.Start()) { throw "SCANNER_START_FAILED" }

                $outputTask = $p.StandardOutput.ReadToEndAsync()
                $errorTask = $p.StandardError.ReadToEndAsync()

                if (-not $p.WaitForExit(60000)) {
                    $p.Kill()
                    $p.WaitForExit()
                    throw "SCANNER_TIMEOUT"
                }

                $code = $p.ExitCode
                $output = [string]$outputTask.Result
                $errorOutput = [string]$errorTask.Result
            }
            finally {
                $p.Dispose()
            }

            $result = "ERROR"
            $signature = ""
            $errorType = ""

            if ($code -eq 0 -and $output -match '(?i): OK') {
                $result = "CLEAN"
            }
            elseif ($code -eq 1 -and $output -match '(?i)\sFOUND') {
                $result = "DETECTED"

                $match = [regex]::Match(
                    $output,
                    ':\s+([A-Za-z0-9_.-]{1,100})\s+FOUND'
                )

                if ($match.Success) {
                    $signature = $match.Groups[1].Value
                }
            }
            else {
                $errorType = "SCANNER_ERROR"
            }

            $after = Get-Item -LiteralPath $file.FullName -ErrorAction Stop
            $afterHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash

            $stable = (
                $beforeHash -eq $afterHash -and
                $after.Length -eq $file.Length -and
                $after.LastWriteTimeUtc.Ticks -eq $file.LastWriteTimeUtc.Ticks
            )

            if (-not $stable) {
                $result = "ERROR"
                $errorType = "FILE_CHANGED_DURING_SCAN"
            }

            $quarantineStatus = "NOT_APPLICABLE"
            $quarantineSha256 = ""
            $quarantineError = ""
            $evidenceSha256 = ""
            $manifestSha256 = ""
            $quarantineCaseId = ""

            if ($result -eq "DETECTED" -and $stable) {
                $quarantineStatus = "ERROR"
                $quarantineCaseId = [guid]::NewGuid().ToString("N")
                $auditPath = Join-Path (
                    Join-Path $base "audit"
                ) ($quarantineCaseId + ".jsonl")
                $previousAudit = "0" * 64

                try {
                    $sourcePath = [IO.Path]::GetFullPath($file.FullName)
                    $watchPrefix = (
                        [IO.Path]::GetFullPath($watch).TrimEnd([char]92) +
                        [char]92
                    )

                    if (-not $sourcePath.StartsWith(
                        $watchPrefix,
                        [StringComparison]::OrdinalIgnoreCase
                    )) {
                        throw "UNSAFE_SOURCE_PATH"
                    }

                    $current = Get-Item -LiteralPath $sourcePath

                    if (
                        ($current.Attributes -band
                         [IO.FileAttributes]::ReparsePoint) -ne 0
                    ) {
                        throw "SOURCE_REPARSE_POINT"
                    }

                    if (
                        $current.Length -ne $file.Length -or
                        $current.LastWriteTimeUtc.Ticks -ne
                            $file.LastWriteTimeUtc.Ticks -or
                        (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash -ne
                            $beforeHash
                    ) {
                        throw "SOURCE_CHANGED"
                    }

                    $evidenceDir = Join-Path $base "evidence"
                    $quarantineDir = Join-Path $base "quarantine"

                    if (
                        -not (Test-Path -LiteralPath $evidenceDir -PathType Container) -or
                        -not (Test-Path -LiteralPath $quarantineDir -PathType Container)
                    ) {
                        throw "QUARANTINE_DIRECTORIES_MISSING"
                    }

                    $snapshot = Join-Path $evidenceDir (
                        $quarantineCaseId + ".copy"
                    )
                    $isolated = Join-Path $quarantineDir (
                        $quarantineCaseId + ".qbin"
                    )
                    $manifestPath = Join-Path $evidenceDir (
                        $quarantineCaseId + ".manifest.json"
                    )

                    $previousAudit = Add-QuarantineAudit `
                        -Path $auditPath `
                        -CaseId $quarantineCaseId `
                        -EventName "PREPARED" `
                        -Hash $beforeHash.ToLowerInvariant() `
                        -Size $file.Length `
                        -Previous $previousAudit

                    Set-DatnProtectedArtifact -Path $auditPath

                    $previousAudit = Add-QuarantineAudit `
                        -Path $auditPath `
                        -CaseId $quarantineCaseId `
                        -EventName "CLAMAV_DETECTED" `
                        -Hash $beforeHash.ToLowerInvariant() `
                        -Size $file.Length `
                        -Previous $previousAudit

                    [IO.File]::Copy($sourcePath, $snapshot, $false)
                    Set-DatnProtectedArtifact -Path $snapshot

                    $snapshotHash = (
                        Get-FileHash -LiteralPath $snapshot -Algorithm SHA256
                    ).Hash.ToLowerInvariant()

                    if (
                        $snapshotHash -ne $beforeHash.ToLowerInvariant() -or
                        (Get-Item -LiteralPath $snapshot).Length -ne
                            $file.Length
                    ) {
                        throw "SNAPSHOT_HASH_MISMATCH"
                    }

                    $evidenceSha256 = $snapshotHash

                    $previousAudit = Add-QuarantineAudit `
                        -Path $auditPath `
                        -CaseId $quarantineCaseId `
                        -EventName "SNAPSHOT_VERIFIED" `
                        -Hash $snapshotHash `
                        -Size $file.Length `
                        -Previous $previousAudit

                    $beforeMove = Get-Item -LiteralPath $sourcePath

                    if (
                        ($beforeMove.Attributes -band
                         [IO.FileAttributes]::ReparsePoint) -ne 0 -or
                        $beforeMove.Length -ne $file.Length -or
                        $beforeMove.LastWriteTimeUtc.Ticks -ne
                            $file.LastWriteTimeUtc.Ticks -or
                        (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash -ne
                            $beforeHash
                    ) {
                        throw "SOURCE_CHANGED_BEFORE_MOVE"
                    }

                    # Create a new protected quarantine artifact.
                    # Keep the source until copy, hash and ACL are verified.
                    [IO.File]::Copy($snapshot, $isolated, $false)
                    Set-DatnProtectedArtifact -Path $isolated

                    $isolatedHash = (
                        Get-FileHash -LiteralPath $isolated -Algorithm SHA256
                    ).Hash.ToLowerInvariant()

                    if (
                        $isolatedHash -ne $snapshotHash -or
                        (Get-Item -LiteralPath $isolated).Length -ne
                            $file.Length
                    ) {
                        throw "QUARANTINE_HASH_MISMATCH"
                    }

                    $finalSource = Get-Item -LiteralPath $sourcePath

                    if (
                        ($finalSource.Attributes -band
                         [IO.FileAttributes]::ReparsePoint) -ne 0 -or
                        $finalSource.Length -ne $file.Length -or
                        $finalSource.LastWriteTimeUtc.Ticks -ne
                            $file.LastWriteTimeUtc.Ticks -or
                        (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash -ne
                            $beforeHash
                    ) {
                        throw "SOURCE_CHANGED_BEFORE_REMOVAL"
                    }

                    [IO.File]::Delete($sourcePath)

                    if (Test-Path -LiteralPath $sourcePath) {
                        throw "SOURCE_REMOVAL_FAILED"
                    }

                    $manifest = [ordered]@{
                        case_id = $quarantineCaseId
                        timestamp_utc = [datetime]::UtcNow.ToString("o")
                        scan_run_id = $runId
                        lab_test = $false
                        detection_signature = $signature
                        file_sha256 = $beforeHash.ToLowerInvariant()
                        evidence_sha256 = $snapshotHash
                        quarantine_sha256 = $isolatedHash
                        size_bytes = $file.Length
                    }

                    [IO.File]::WriteAllText(
                        $manifestPath,
                        (ConvertTo-Json -InputObject $manifest -Compress),
                        (New-Object System.Text.UTF8Encoding($false))
                    )

                    Set-DatnProtectedArtifact -Path $manifestPath

                    $manifestSha256 = (
                        Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256
                    ).Hash.ToLowerInvariant()

                    $previousAudit = Add-QuarantineAudit `
                        -Path $auditPath `
                        -CaseId $quarantineCaseId `
                        -EventName "QUARANTINE_VERIFIED" `
                        -Hash $isolatedHash `
                        -Size $file.Length `
                        -Previous $previousAudit

                    $quarantineSha256 = $isolatedHash
                    $quarantineStatus = "QUARANTINED"
                }
                catch {
                    $quarantineStatus = "ERROR"
                    $quarantineError = $_.Exception.GetType().Name
                }
            }
            $record = [ordered]@{
                datn_clamav = "v1"
                result = $result
                scan_mode = "AUTO_WATCH"
                run_id = $runId
                timestamp_utc = [datetime]::UtcNow.ToString("o")
                file_sha256 = $beforeHash.ToLowerInvariant()
                signature = $signature
                error_type = $errorType
                exit_code = $code
                lab_test = [bool]$LabMode
                quarantine_status = $quarantineStatus
                quarantine_sha256 = $quarantineSha256
                quarantine_error_type = $quarantineError
                quarantine_case_id = $quarantineCaseId
                evidence_sha256 = $evidenceSha256
                manifest_sha256 = $manifestSha256
            }

            $line = ConvertTo-Json -InputObject $record -Compress

            [System.IO.File]::AppendAllText(
                $logFile,
                $line + "`n",
                (New-Object System.Text.UTF8Encoding($false))
            )

            $eventsWritten++

            if ($stable -and $result -eq "CLEAN") {
                $state[$file.Name] = $fingerprint
            }
            elseif (
                $result -eq "DETECTED" -and
                $quarantineStatus -eq "QUARANTINED"
            ) {
                [void]$state.Remove($file.Name)
            }

            Write-Host "SCAN_RESULT=$result"
            Write-Host "SCANNER_EXIT_CODE=$code"
        }
        catch {
            Write-Host "SCAN_ITEM_ERROR=$($_.Exception.GetType().Name)"

            $recentError = $false
            $cutoffUtc = [datetime]::UtcNow.AddMinutes(-10)

            foreach ($recentLine in @(Get-Content -LiteralPath $logFile -Tail 500 -ErrorAction Stop)) {
                try {
                    $previous = ConvertFrom-Json -InputObject ([string]$recentLine) -ErrorAction Stop
                }
                catch {
                    continue
                }

                if (
                    $previous.datn_clamav -ne "v1" -or
                    $previous.result -ne "ERROR" -or
                    $previous.scan_mode -ne "AUTO_WATCH" -or
                    $previous.file_name -ne $file.Name -or
                    $previous.error_type -ne "SCAN_ITEM_EXCEPTION"
                ) {
                    continue
                }

                $parsedTime = [datetimeoffset]::MinValue

                if (
                    [datetimeoffset]::TryParse(
                        [string]$previous.timestamp_utc,
                        [ref]$parsedTime
                    ) -and
                    $parsedTime.UtcDateTime -ge $cutoffUtc
                ) {
                    $recentError = $true
                    break
                }
            }

            if (-not $recentError) {
                $errorRecord = [ordered]@{
                datn_clamav = "v1"
                result = "ERROR"
                scan_mode = "AUTO_WATCH"
                run_id = $runId
                timestamp_utc = [datetime]::UtcNow.ToString("o")
                file_name = $file.Name
                error_type = "SCAN_ITEM_EXCEPTION"
                exception_type = $_.Exception.GetType().Name
                error_line_number = [int]$_.InvocationInfo.ScriptLineNumber
                exit_code = -1
                lab_test = [bool]$LabMode
            }

            $errorJson = ConvertTo-Json -InputObject $errorRecord -Compress -Depth 5

            [System.IO.File]::AppendAllText(
                $logFile,
                $errorJson + "`n",
                (New-Object System.Text.UTF8Encoding($false))
            )

            $eventsWritten++
            Write-Host "SCAN_ERROR_EVENT_WRITTEN=YES"
            }
            else {
                Write-Host "SCAN_ERROR_DEDUP_SUPPRESSED=YES"
            }
        }
    }

    if ($processed -eq 0 -and $eventsWritten -eq 0) {
        Write-Host "AUTO_SCAN_RUN_ID=$runId"
        Write-Host "FILES_SCANNED=0"
        Write-Host "EVENTS_WRITTEN=0"
        Write-Host "AUTO_SCAN_CYCLE=COMPLETED"
        return
    }
$temp = Join-Path $stateDir ("state_" + [guid]::NewGuid().ToString("N") + ".tmp")

    try {
        $json = ConvertTo-Json -InputObject $state -Compress -Depth 4

        [System.IO.File]::WriteAllText(
            $temp,
            $json,
            (New-Object System.Text.UTF8Encoding($false))
        )

        if (Test-Path -LiteralPath $stateFile) {
            $replaceBackup = Join-Path $stateDir ("replace_backup_" + [guid]::NewGuid().ToString("N") + ".bak")
            [System.IO.File]::Replace($temp, $stateFile, $replaceBackup)
            $null = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($stateFile)) -ErrorAction Stop
            Remove-Item -LiteralPath $replaceBackup -Force -ErrorAction Stop
        }
        else {
            [System.IO.File]::Move($temp, $stateFile)
        }
    }
    finally {
        if (Test-Path -LiteralPath $temp) {
            Remove-Item -LiteralPath $temp -Force
        }
    }

    Write-Host "AUTO_SCAN_RUN_ID=$runId"
    Write-Host "FILES_SCANNED=$processed"
    Write-Host "EVENTS_WRITTEN=$eventsWritten"
    Write-Host "AUTO_SCAN_CYCLE=COMPLETED"
}
catch {
    Write-Host "AUTO_SCAN_FATAL=$($_.Exception.GetType().Name)"
    exit 2
}
finally {
    if ($lock) { $lock.Dispose() }
}