# DATN Privacy Directory Backup Uploader V4 Candidate
# Candidate only: does not replace V3 or modify the scheduled task.
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$BackupRoot = 'C:\Users\an266\AppData\Local\DATN-P15-W03-c1829d728bcc4a52867cf49373a6f222'
$SourceRoot = 'C:\Users\an266\AppData\Local\DATN-P15-W03-c1829d728bcc4a52867cf49373a6f222\source'
$StagingDir = Join-Path $BackupRoot "staging"
$StateDir = Join-Path $BackupRoot "state"
$LogDir = Join-Path $BackupRoot "logs"
$StateFile = Join-Path $StateDir "privacy_directory_v4_state.json"
$LogFile = Join-Path $LogDir "privacy_directory_v4.jsonl"
$SftpHost = "192.168.56.30"
$SftpUser = "datnbackup"
$SshKey = 'C:\Users\an266\AppData\Local\DATN-P15-W03-c1829d728bcc4a52867cf49373a6f222\dummy-key.txt'
$MaxArchiveSize = 10MB

$mutex = New-Object System.Threading.Mutex($false, "Local\DATN-P15-W03-c1829d728bcc4a52867cf49373a6f222")
$mutexAcquired = $false
$zipPath = $null
$tempState = $null
$failure = $null

function Write-DatnLog {
    param([string]$Status, [string]$Message, [hashtable]$Extra = @{})
    $r = [ordered]@{
        timestamp_utc = [DateTime]::UtcNow.ToString("o")
        computer = $env:COMPUTERNAME
        status = $Status
        message = $Message
    }
    foreach ($k in $Extra.Keys) { $r[$k] = $Extra[$k] }
    $r | ConvertTo-Json -Compress | Add-Content -LiteralPath $LogFile -Encoding UTF8
}

try {
    $mutexAcquired = $mutex.WaitOne(0)
    if (-not $mutexAcquired) { Write-Host "BACKUP_ALREADY_RUNNING"; exit 0 }

    foreach ($d in @($BackupRoot, $StagingDir, $StateDir, $LogDir)) {
        if (-not (Test-Path -LiteralPath $d -PathType Container)) { throw "DIRECTORY_MISSING: $d" }
    }
    if (-not (Test-Path -LiteralPath $SourceRoot -PathType Container)) { throw "PRIVACY_DIRECTORY_NOT_FOUND" }
    if (-not (Test-Path -LiteralPath $SshKey -PathType Leaf)) { throw "SSH_KEY_NOT_FOUND" }

    Add-Type -AssemblyName System.IO.Compression
    $root = [IO.Path]::GetFullPath($SourceRoot).TrimEnd('\') + '\'
    $files = @(Get-ChildItem -LiteralPath $SourceRoot -File -Recurse -Force | Sort-Object FullName)
    if ($files.Count -eq 0) { throw "PRIVACY_DIRECTORY_EMPTY" }

    $records = [Collections.Generic.List[object]]::new()
    foreach ($f in $files) {
        if (($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "REPARSE_POINT_REJECTED: $($f.FullName)" }
        $rel = $f.FullName.Substring($root.Length).Replace('\', '/')
        if ([string]::IsNullOrWhiteSpace($rel) -or $rel.StartsWith('/') -or ($rel.Split('/') -contains '..')) {
            throw "INVALID_RELATIVE_PATH"
        }
        $before = Get-Item -LiteralPath $f.FullName
        $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $after = Get-Item -LiteralPath $f.FullName
        if ($before.Length -ne $after.Length -or $before.LastWriteTimeUtc.Ticks -ne $after.LastWriteTimeUtc.Ticks) {
            throw "SOURCE_CHANGED_DURING_HASH: $rel"
        }
        $records.Add([pscustomobject]@{
            path = $rel
            size = [int64]$after.Length
            sha256 = $hash
            last_write_time_utc = $after.LastWriteTimeUtc.ToString("o")
        })
    }

    $manifest = $records | ConvertTo-Json -Depth 5 -Compress
    $manifestBytes = [Text.Encoding]::UTF8.GetBytes($manifest)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $treeHash = ([BitConverter]::ToString($sha.ComputeHash($manifestBytes))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }

    if (Test-Path -LiteralPath $StateFile -PathType Leaf) {
        $old = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json
        if ($old.tree_sha256 -eq $treeHash) {
            Write-Host "PRIVACY_DIRECTORY_UNCHANGED"
            Write-DatnLog "UNCHANGED" "No changes detected" @{ file_count = $records.Count; tree_sha256 = $treeHash }
            exit 0
        }
    }

    $zipPath = Join-Path $StagingDir ("Privacy_{0}.zip" -f [guid]::NewGuid().ToString("N"))
    $fs = [IO.File]::Open($zipPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $zip = [IO.Compression.ZipArchive]::new($fs, [IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            foreach ($r in $records) {
                $source = Join-Path $SourceRoot ($r.path.Replace('/', '\'))
                $entry = $zip.CreateEntry($r.path, [IO.Compression.CompressionLevel]::Optimal)
                $out = $entry.Open()
                $input = [IO.File]::OpenRead($source)
                try { $input.CopyTo($out) }
                finally { $input.Dispose(); $out.Dispose() }
            }
            $entry = $zip.CreateEntry("DATN-MANIFEST.json", [IO.Compression.CompressionLevel]::Optimal)
            $out = $entry.Open()
            try { $out.Write($manifestBytes, 0, $manifestBytes.Length) }
            finally { $out.Dispose() }
        }
        finally { $zip.Dispose() }
    }
    finally { $fs.Dispose() }

    $zipInfo = Get-Item -LiteralPath $zipPath
    if ($zipInfo.Length -le 0 -or $zipInfo.Length -gt $MaxArchiveSize) { throw "ARCHIVE_SIZE_OUT_OF_RANGE: $($zipInfo.Length)" }
    $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()

    $remoteName = "Privacy_$([guid]::NewGuid().ToString('N')).ready"
    $remoteTemp = "$remoteName.part"
    $sftpCommands = @(
        "put `"$($zipPath.Replace('\', '/'))`" $remoteTemp"
        "rename $remoteTemp $remoteName"
    )
    $mockMode = [IO.File]::ReadAllText(
        (Join-Path $BackupRoot 'mock-mode.txt')
    ).Trim()

    Add-Content -LiteralPath (Join-Path $BackupRoot 'mock-sftp-calls.txt') -Value $mockMode

    if ($mockMode -eq 'FAIL') {
        $sftpOutput = @('DATN_SIMULATED_SFTP_FAILURE')
        $LASTEXITCODE = 1
    }
    elseif ($mockMode -eq 'SUCCESS') {
        $destination = Join-Path (Join-Path $BackupRoot 'mock-received') $remoteName
        Copy-Item -LiteralPath $zipPath -Destination $destination -ErrorAction Stop
        $sftpOutput = @()
        $LASTEXITCODE = 0
    }
    else {
        throw 'INVALID_MOCK_MODE'
    }
    if ($LASTEXITCODE -ne 0) { $sftpOutput | Out-Host; throw "SFTP_UPLOAD_FAILED" }

    $state = [ordered]@{
        schema = "DATN_PRIVACY_DIRECTORY_V4"
        tree_sha256 = $treeHash
        archive_sha256 = $zipHash
        archive_size = [int64]$zipInfo.Length
        remote_name = $remoteName
        file_count = $records.Count
        uploaded_at_utc = [DateTime]::UtcNow.ToString("o")
    }
    $tempState = Join-Path $StateDir ("privacy_v4_{0}.tmp" -f [guid]::NewGuid().ToString("N"))
    $state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $tempState -Encoding UTF8
    if (Test-Path -LiteralPath $StateFile -PathType Leaf) {
        [IO.File]::Replace($tempState, $StateFile, ($StateFile + ".previous"))
    } else {
        [IO.File]::Move($tempState, $StateFile)
    }
    $tempState = $null

    Write-Host "PRIVACY_DIRECTORY_BACKUP=PASS"
    Write-Host "FILE_COUNT=$($records.Count)"
    Write-Host "TREE_SHA256=$treeHash"
    Write-Host "ARCHIVE_SHA256=$zipHash"
    Write-Host "ARCHIVE_SIZE=$($zipInfo.Length)"
    Write-Host "REMOTE_READY_FILE=$remoteName"
    Write-Host "STATE_SAVED=YES"
    Write-DatnLog "UPLOADED" "Complete Privacy directory archive uploaded" @{
        file_count = $records.Count; tree_sha256 = $treeHash; archive_sha256 = $zipHash
        archive_size = [int64]$zipInfo.Length; remote_name = $remoteName
    }
}
catch {
    $failure = $_.Exception.Message
    Write-Host "PRIVACY_DIRECTORY_BACKUP_ERROR: $failure"
    try { Write-DatnLog "FAILED" $failure } catch { Write-Host "BACKUP_LOG_ERROR" }
}
finally {
    if ($zipPath -and (Test-Path -LiteralPath $zipPath -PathType Leaf)) {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
    }
    if ($tempState -and (Test-Path -LiteralPath $tempState -PathType Leaf)) {
        Remove-Item -LiteralPath $tempState -Force -ErrorAction SilentlyContinue
    }
    if ($mutexAcquired) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
if ($failure) { exit 1 }

