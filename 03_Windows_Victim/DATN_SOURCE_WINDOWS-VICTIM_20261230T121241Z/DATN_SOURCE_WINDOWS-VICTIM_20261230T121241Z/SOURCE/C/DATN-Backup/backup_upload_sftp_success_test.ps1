# Prevent concurrent backup uploader instances
$BackupMutex = New-Object System.Threading.Mutex($false, "Local\DATN_Backup_Uploader")
$MutexAcquired = $false

try {
    $MutexAcquired = $BackupMutex.WaitOne(0)
}
catch [System.Threading.AbandonedMutexException] {
    $MutexAcquired = $true
}

if (-not $MutexAcquired) {
    $BackupMutex.Dispose()
    Write-Host "BACKUP_ALREADY_RUNNING"
    exit 0
}

Write-Host "BACKUP_MUTEX_ACQUIRED"
# DATN_MUTEX_CLEANUP_V2
function Invoke-DatnBackup {
    $SnapshotPath = $null
$ErrorActionPreference = "Stop"

# DATN - Windows SFTP Backup Uploader
$SourceFile = "C:\DATN-Backup\Privacy\KhachHang_SFTP_Test.txt"
$BackupRoot = "C:\DATN-Backup"
$StagingDir = Join-Path $BackupRoot "staging"
$StateDir = Join-Path $BackupRoot "state"
$LogDir = Join-Path $BackupRoot "logs"

$StateFile = Join-Path $StateDir "sftp_success_test_state.json"
$LogFile = Join-Path $LogDir "backup_upload.jsonl"

$SftpHost = "192.168.56.30"
$SftpUser = "datnbackup"
$SshKey = Join-Path $env:USERPROFILE ".ssh\datn_backup_ed25519"

$RemoteDir = "/var/lib/datn-backup/incoming"
$MaxFileSize = 10MB

Write-Host "DATN_BACKUP_CONFIG_LOADED"

# Validate source file and calculate SHA-256
if (-not (Test-Path -LiteralPath $SourceFile -PathType Leaf)) {
    throw "SOURCE_FILE_NOT_FOUND: $SourceFile"
}

$SourceInfo = Get-Item -LiteralPath $SourceFile

if ($SourceInfo.Length -gt $MaxFileSize) {
    throw "SOURCE_FILE_TOO_LARGE"
}

$SourceHash = (Get-FileHash -LiteralPath $SourceFile -Algorithm SHA256).Hash.ToLowerInvariant()

Write-Host "SOURCE_FILE_OK"
Write-Host "SOURCE_SIZE=$($SourceInfo.Length)"
Write-Host "SOURCE_SHA256=$SourceHash"

# Check last successfully uploaded SHA-256
$LastHash = $null

if (Test-Path -LiteralPath $StateFile -PathType Leaf) {
    $PreviousState = Get-Content -LiteralPath $StateFile -Raw |
        ConvertFrom-Json

    if ($PreviousState.sha256 -match '^[a-fA-F0-9]{64}$') {
        $LastHash = $PreviousState.sha256.ToLowerInvariant()
    }
}

if ($LastHash -eq $SourceHash) {
    Write-Host "BACKUP_ALREADY_UPLOADED"
    return
}

Write-Host "BACKUP_UPLOAD_REQUIRED"

# Create and verify a staging snapshot
$SnapshotName = "KhachHang_{0}.txt" -f ([guid]::NewGuid().ToString("N"))
$script:DatnSnapshotPath = Join-Path $StagingDir $SnapshotName
    $SnapshotPath = $script:DatnSnapshotPath

try {
    Copy-Item -LiteralPath $SourceFile -Destination $SnapshotPath -ErrorAction Stop

    $SnapshotInfo = Get-Item -LiteralPath $SnapshotPath
    $SnapshotHash = (Get-FileHash -LiteralPath $SnapshotPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $SourceHashAfter = (Get-FileHash -LiteralPath $SourceFile -Algorithm SHA256).Hash.ToLowerInvariant()

    if ($SnapshotInfo.Length -gt $MaxFileSize -or
        $SnapshotHash -ne $SourceHash -or
        $SourceHashAfter -ne $SourceHash) {
        throw "SNAPSHOT_INTEGRITY_MISMATCH"
    }

    Write-Host "SNAPSHOT_CREATED"
    Write-Host "SNAPSHOT_SIZE=$($SnapshotInfo.Length)"
    Write-Host "SNAPSHOT_SHA256=$SnapshotHash"
    Write-Host "SNAPSHOT_INTEGRITY_OK"
}
catch {
    Remove-Item -LiteralPath $SnapshotPath -Force -ErrorAction SilentlyContinue
    throw
}

# Upload snapshot using SFTP
$RemoteName = "KhachHang_{0}.ready" -f ([guid]::NewGuid().ToString("N"))
$RemoteTemp = "$RemoteName.part"

$SftpCommands = @(
    "put `"$($SnapshotPath.Replace('\', '/'))`" $RemoteTemp"
    "rename $RemoteTemp $RemoteName"
)

$SftpOutput = $SftpCommands |
    & sftp.exe -b - -o BatchMode=yes -o ConnectTimeout=10 -i $SshKey "$SftpUser@$SftpHost" 2>&1

$SftpExitCode = $LASTEXITCODE

if ($SftpExitCode -ne 0) {
    $SftpOutput | Out-Host
    throw "SFTP_UPLOAD_FAILED: ExitCode=$SftpExitCode"
}

Write-Host "SFTP_UPLOAD_SUCCESS"
Write-Host "REMOTE_BACKUP=$RemoteName"

# Persist successful upload state atomically
$NewState = @{
    sha256 = $SnapshotHash
    remote_name = $RemoteName
    uploaded_at_utc = [DateTime]::UtcNow.ToString("o")
}

$TempStateFile = Join-Path $StateDir ("state_{0}.tmp" -f [guid]::NewGuid().ToString("N"))

try {
    $NewState |
        ConvertTo-Json |
        Set-Content -LiteralPath $TempStateFile -Encoding UTF8 -ErrorAction Stop

    if (Test-Path -LiteralPath $StateFile) {
        [System.IO.File]::Replace($TempStateFile, $StateFile, $null)
    }
    else {
        [System.IO.File]::Move($TempStateFile, $StateFile)
    }

    Write-Host "BACKUP_STATE_SAVED"

    Remove-Item -LiteralPath $SnapshotPath -Force -ErrorAction Stop
    Write-Host "STAGING_SNAPSHOT_REMOVED"
}
finally {
    if (Test-Path -LiteralPath $TempStateFile) {
        Remove-Item -LiteralPath $TempStateFile -Force
    }
}


}

# DATN_SNAPSHOT_CLEANUP_V1
$script:DatnSnapshotPath = $null
# DATN_LOGGING_V2
$BackupFailed = $false
$BackupError = $null

try {
    Invoke-DatnBackup
}
catch {
    $BackupFailed = $true
    $BackupError = $_.Exception.Message
    Write-Host "BACKUP_ERROR: $BackupError"
}
finally {
    try {
        if ($script:DatnSnapshotPath -and
            (Test-Path -LiteralPath $script:DatnSnapshotPath -PathType Leaf)) {
            Remove-Item -LiteralPath $script:DatnSnapshotPath -Force -ErrorAction Stop
            Write-Host "STAGING_SNAPSHOT_CLEANED"
        }
    }
    catch {
        $BackupFailed = $true
        $BackupError = "SNAPSHOT_CLEANUP_FAILED: $($_.Exception.Message)"
        Write-Host "BACKUP_ERROR: $BackupError"
    }

    try {
        $LogEntry = [ordered]@{
            timestamp_utc = [DateTime]::UtcNow.ToString("o")
            computer = $env:COMPUTERNAME
            status = $(if ($BackupFailed) { "FAILED" } else { "COMPLETED" })
            error = $BackupError
        }

        $LogEntry |
            ConvertTo-Json -Compress |
            Add-Content -LiteralPath "C:\DATN-Backup\logs\backup_upload.jsonl" -Encoding UTF8 -ErrorAction Stop

        Write-Host "BACKUP_LOG_WRITTEN"
    }
    catch {
        $BackupFailed = $true
        Write-Host "BACKUP_LOG_ERROR: $($_.Exception.Message)"
    }

    if ($MutexAcquired) {
        $BackupMutex.ReleaseMutex()
    }
    $BackupMutex.Dispose()
    Write-Host "BACKUP_MUTEX_RELEASED"
}

if ($BackupFailed) {
    exit 1
}


