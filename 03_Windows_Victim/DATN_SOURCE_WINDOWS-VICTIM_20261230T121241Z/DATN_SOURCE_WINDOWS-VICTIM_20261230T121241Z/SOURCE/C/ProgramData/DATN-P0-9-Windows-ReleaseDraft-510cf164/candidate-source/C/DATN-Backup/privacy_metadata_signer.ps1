function New-DatnSignedMetadata {
    param(
        [Parameter(Mandatory=$true)]
        [string]$RemoteName,

        [Parameter(Mandatory=$true)]
        [string]$Sha256,

        [Parameter(Mandatory=$true)]
        [long]$Size
    )

    $ErrorActionPreference = "Stop"

    $KeyPath = "C:\ProgramData\DATN-Privacy\Secrets\backup-hmac.key"

    if ($RemoteName -cnotmatch '^KhachHang_[a-f0-9]{32}\.ready$') {
        throw "INVALID_REMOTE_NAME"
    }

    if ($Sha256 -cnotmatch '^[a-f0-9]{64}$') {
        throw "INVALID_SHA256"
    }

    if ($Size -lt 0 -or $Size -gt 10MB) {
        throw "INVALID_SIZE"
    }

    $Metadata = [ordered]@{
        schema_version = 1
        agent_id = "001"
        source_path = "c:\fim-lab\privacy\khachhang.txt"
        remote_name = $RemoteName
        sha256 = $Sha256
        size = $Size
        created_at_utc = [DateTime]::UtcNow.ToString(
            "yyyy-MM-ddTHH:mm:ssZ",
            [System.Globalization.CultureInfo]::InvariantCulture
        )
    }

    $Canonical = (
        @(
            [string]$Metadata.schema_version
            $Metadata.agent_id
            $Metadata.source_path
            $Metadata.remote_name
            $Metadata.sha256
            [string]$Metadata.size
            $Metadata.created_at_utc
        ) -join "`n"
    ) + "`n"

    $Key = $null
    $Hmac = $null

    try {
        $Key = [System.IO.File]::ReadAllBytes($KeyPath)

        if ($Key.Length -ne 32) {
            throw "INVALID_HMAC_KEY_LENGTH"
        }

        $Hmac = New-Object System.Security.Cryptography.HMACSHA256(
            ,$Key
        )

        $Payload = [System.Text.Encoding]::UTF8.GetBytes($Canonical)
        $Digest = $Hmac.ComputeHash($Payload)

        $Metadata["hmac_sha256"] = (
            [BitConverter]::ToString($Digest)
        ).Replace("-", "").ToLowerInvariant()
    }
    finally {
        if ($null -ne $Hmac) {
            $Hmac.Dispose()
        }

        if ($null -ne $Key) {
            [Array]::Clear($Key, 0, $Key.Length)
        }
    }

    return ($Metadata | ConvertTo-Json -Compress)
}