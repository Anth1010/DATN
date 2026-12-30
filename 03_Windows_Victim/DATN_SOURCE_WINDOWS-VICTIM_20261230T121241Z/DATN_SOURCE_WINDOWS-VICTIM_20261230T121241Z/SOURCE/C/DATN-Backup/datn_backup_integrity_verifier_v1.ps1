param(
    [string]$ArchivePath = "",
    [string]$StatePath = "C:\DATN-Backup\state\privacy_directory_v4_state.json"
)

$ErrorActionPreference = "Stop"

function Write-Result {
    param([string]$Result, [string]$Code)

    [ordered]@{
        component = "datn_backup_integrity"
        result = $Result
        code = $Code
        timestamp_utc = [DateTime]::UtcNow.ToString("o")
        verification_source = "local_archive"
    } | ConvertTo-Json -Compress
}

try {
    if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) {
        Write-Result "ERROR" "BASELINE_STATE_MISSING"
        exit 3
    }

    $state = Get-Content -LiteralPath $StatePath -Raw |
        ConvertFrom-Json

    $expectedHash = [string]$state.archive_sha256
    $expectedTree = [string]$state.tree_sha256
    $expectedSize = [long]$state.archive_size

    if (
        $expectedHash -cnotmatch '^[a-f0-9]{64}$' -or
        $expectedTree -cnotmatch '^[a-f0-9]{64}$' -or
        $expectedSize -le 0
    ) {
        Write-Result "ERROR" "INVALID_BASELINE_METADATA"
        exit 3
    }

    if ([string]::IsNullOrWhiteSpace($ArchivePath)) {
        $remoteName = ([string]$state.remote_name -replace '\\','/').Split('/')[-1]

        if (
            [string]::IsNullOrWhiteSpace($remoteName) -or
            $remoteName -in @(".", "..")
        ) {
            Write-Result "ERROR" "INVALID_ARCHIVE_NAME"
            exit 3
        }

        $folders = @(
            "C:\DATN-Backup\Privacy",
            "C:\DATN-Backup\staging",
            "C:\DATN-Backup\Restore-Test",
            "C:\DATN-Backup"
        )

        foreach ($folder in $folders) {
            $candidate = Join-Path $folder $remoteName

            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                $ArchivePath = $candidate
                break
            }
        }
    }

    if (
        [string]::IsNullOrWhiteSpace($ArchivePath) -or
        -not (Test-Path -LiteralPath $ArchivePath -PathType Leaf)
    ) {
        Write-Result "ERROR" "ARCHIVE_COPY_NOT_AVAILABLE"
        exit 3
    }

    $archiveInfo = Get-Item -LiteralPath $ArchivePath

    if ($archiveInfo.Length -ne $expectedSize) {
        Write-Result "FAIL" "ARCHIVE_SIZE_MISMATCH"
        exit 2
    }

    $actualHash = (
        Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256
    ).Hash.ToLowerInvariant()

    if ($actualHash -cne $expectedHash) {
        Write-Result "FAIL" "ARCHIVE_SHA256_MISMATCH"
        exit 2
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem

    $zip = [IO.Compression.ZipFile]::OpenRead($ArchivePath)

    try {
        $entries = @(
            $zip.Entries | Where-Object {
                $_.FullName -ceq "DATN-MANIFEST.json"
            }
        )

        if ($entries.Count -ne 1) {
            Write-Result "FAIL" "MANIFEST_MISSING_OR_DUPLICATED"
            exit 2
        }

        if ($entries[0].Length -gt 10485760) {
            Write-Result "ERROR" "MANIFEST_TOO_LARGE"
            exit 3
        }

        $hashAlgorithm = [Security.Cryptography.SHA256]::Create()
        $stream = $entries[0].Open()

        try {
            $manifestHash = (
                [BitConverter]::ToString(
                    $hashAlgorithm.ComputeHash($stream)
                )
            ).Replace("-", "").ToLowerInvariant()
        }
        finally {
            $stream.Dispose()
            $hashAlgorithm.Dispose()
        }

        if ($manifestHash -cne $expectedTree) {
            Write-Result "FAIL" "MANIFEST_SHA256_MISMATCH"
            exit 2
        }

        Write-Result "PASS" "ARCHIVE_AND_MANIFEST_VERIFIED"
        exit 0
    }
    finally {
        $zip.Dispose()
    }
}
catch {
    Write-Result "ERROR" "VERIFICATION_EXCEPTION"
    exit 3
}