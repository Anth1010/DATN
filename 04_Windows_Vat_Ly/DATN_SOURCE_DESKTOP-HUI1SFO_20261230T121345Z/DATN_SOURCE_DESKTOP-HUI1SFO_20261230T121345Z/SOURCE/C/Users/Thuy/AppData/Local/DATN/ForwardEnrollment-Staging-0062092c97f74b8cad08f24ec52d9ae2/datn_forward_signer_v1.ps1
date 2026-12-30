param(
    [Parameter(Mandatory=$true)]
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'

function Assert-True {
    param([bool]$Condition,[string]$Reason)

    if (!$Condition) {
        throw $Reason
    }
}

function Get-Sha256 {
    param([byte[]]$Bytes)

    $H = [System.Security.Cryptography.SHA256]::Create()

    try {
        return [BitConverter]::ToString(
            $H.ComputeHash($Bytes)
        ).Replace('-','').ToLowerInvariant()
    }
    finally {
        $H.Dispose()
    }
}

function Join-Bundle {
    param(
        [byte[]]$Certificate,
        [byte[]]$Signature,
        [byte[]]$Payload
    )

    $Stream = New-Object System.IO.MemoryStream

    try {
        $Stream.Write($Certificate,0,$Certificate.Length)
        $Stream.Write($Signature,0,$Signature.Length)
        $Stream.Write($Payload,0,$Payload.Length)

        return ,($Stream.ToArray())
    }
    finally {
        $Stream.Dispose()
    }
}

Assert-True ($env:COMPUTERNAME -eq 'DESKTOP-HUI1SFO') 'WRONG_COMPUTER'
Assert-True ($env:USERNAME -eq 'Thuy') 'WRONG_USER'

$Thumb = '04E9A70804873F0C18CCD35850F90578002C5B0A'

$Cert = Get-Item "Cert:\CurrentUser\My\$Thumb"

$CertPin = '967503a2559165063f34c67332c39d5e1a7a99094639cca1f447c080cc4e4d3d'

Assert-True ((Get-Sha256 $Cert.RawData) -eq $CertPin) 'CERTIFICATE_PIN'

Assert-True ($Cert.HasPrivateKey) 'PRIVATE_KEY_MISSING'

Assert-True (
    (Get-Date) -ge $Cert.NotBefore -and
    (Get-Date) -lt $Cert.NotAfter
) 'CERTIFICATE_EXPIRED'

$Public = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert)

$Private = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)

$Algorithm = [System.Security.Cryptography.HashAlgorithmName]::SHA256

$Padding = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1

$Utf8 = New-Object System.Text.UTF8Encoding($false,$true)

try {

    Assert-True ($Public.KeySize -eq 3072) 'RSA_KEY_SIZE'

    Write-Host 'CERTIFICATE_PIN=PASS'
    Write-Host 'RSA_KEY_SIZE=3072'

    $Checkpoint = 'C:\Users\Thuy\Downloads\DATN_FORWARD005_495ce5cc6b444b178cd1f4cd7bc1ed19\forward-state.bundle'

    $StatePin = '2e09d3869546b31e78a5d3cb6c369a29a672ec2d6726d56d27afbd4d768799a7'

    [byte[]]$OldBundle = [System.IO.File]::ReadAllBytes($Checkpoint)

    Assert-True ((Get-Sha256 $OldBundle) -eq $StatePin) 'CHECKPOINT_PIN'

    $CertSize = $Cert.RawData.Length
    $SigSize = 384
    $Offset = $CertSize + $SigSize

    Assert-True ($OldBundle.Length -gt $Offset) 'STATE_BUNDLE_SIZE'

    [byte[]]$OldCert = $OldBundle[0..($CertSize-1)]

    [byte[]]$OldSig = $OldBundle[$CertSize..($Offset-1)]

    [byte[]]$OldPayload = $OldBundle[$Offset..($OldBundle.Length-1)]

    Assert-True ((Get-Sha256 $OldCert) -eq $CertPin) 'STATE_CERTIFICATE'

    Assert-True (
        $Public.VerifyData(
            $OldPayload,$OldSig,$Algorithm,$Padding
        )
    ) 'STATE_SIGNATURE_INVALID'

    $OldState = $Utf8.GetString($OldPayload) |
        ConvertFrom-Json

    Assert-True ($OldState.schema -ceq 'DATN_FORWARD_STATE_V1') 'STATE_SCHEMA'
    Assert-True ($OldState.sequence -eq 5) 'STATE_SEQUENCE'
    Assert-True ($OldState.trusted_reference_count -eq 120) 'STATE_REFERENCE_COUNT'
    Assert-True (@($OldState.bundle_inventory).Count -eq 5) 'STATE_INVENTORY'

    Assert-True (
        $OldState.head_sha256 -ceq
        '7fe5d6f2193fd29366f33b49639009c5efcc407bd52d03f94df416fba6c1cce9'
    ) 'STATE_HEAD'

    Write-Host 'EXTERNAL_CHECKPOINT_PIN=PASS'
    Write-Host 'EXTERNAL_CHECKPOINT_SIGNATURE=PASS'

    $Key = Join-Path $env:USERPROFILE '.ssh\id_ed25519_datn_forward'

    $Sftp = (Get-Command sftp.exe).Source

    $BatchFile = Join-Path $OutputDirectory 'download.batch'

    'get /outbox/pending-forward.json pending-forward.json' |
        Set-Content $BatchFile -Encoding ASCII

    Push-Location $OutputDirectory

    try {

        & $Sftp `
            -i $Key `
            -o BatchMode=yes `
            -o IdentitiesOnly=yes `
            -o StrictHostKeyChecking=yes `
            -o ConnectTimeout=10 `
            -b $BatchFile `
            'datn-forward@192.168.56.30'

        Assert-True ($LASTEXITCODE -eq 0) 'SFTP_DOWNLOAD_FAILED'
    }
    finally {
        Pop-Location
    }

    $Pending = Join-Path $OutputDirectory 'pending-forward.json'

    [byte[]]$Raw = [System.IO.File]::ReadAllBytes($Pending)

    $PendingPin = '146aa2a683f93605a29abf99410345a0b0f85f6be6cf658e609eac7204759733'

    Assert-True ((Get-Sha256 $Raw) -eq $PendingPin) 'PENDING_PIN'

    $Batch = $Utf8.GetString($Raw) |
        ConvertFrom-Json

    Assert-True (
        $Batch.schema -ceq 'DATN_EVIDENCE_FORWARD_V1'
    ) 'BATCH_SCHEMA'

    Assert-True (
        $Batch.scope -ceq 'PRODUCTION_FORWARD_ENROLLMENT'
    ) 'BATCH_SCOPE'

    Assert-True (
        $Batch.signing_policy -ceq 'AUTOMATED_POLICY_VALIDATED'
    ) 'SIGNING_POLICY'

    Assert-True (
        $Batch.historical_integrity_claim -eq $false
    ) 'HISTORICAL_CLAIM'

    Assert-True (
        $Batch.sequence -eq ($OldState.sequence + 1)
    ) 'BATCH_SEQUENCE'

    Assert-True (
        $Batch.previous_bundle_sha256 -ceq $OldState.head_sha256
    ) 'PREVIOUS_HEAD'

    Assert-True (
        $Batch.entry_count -eq @($Batch.entries).Count
    ) 'ENTRY_COUNT'

    Assert-True ($Batch.entry_count -eq 1) 'STAGING_ENTRY_COUNT'

    foreach ($Entry in $Batch.entries) {

        Assert-True (
            $Entry.case_id -ceq 'KB13_20261219T112807Z_c93f247f'
        ) 'STAGING_CASE_ID'

        Assert-True (
            $Entry.enrollment_type -ceq 'FORWARD_AUTO'
        ) 'ENROLLMENT_TYPE'

        Assert-True (
            $Entry.agent_id -ceq '002' -and
            $Entry.rule_id -ceq '100300'
        ) 'AGENT_RULE'

        Assert-True (
            $Entry.source_match -ceq
            'EXACT_COMPOSITE_UNIQUE_IN_SCANNED_SCOPE'
        ) 'SOURCE_MATCH'
    }

    Write-Host 'PENDING_PACKAGE_PIN=PASS'
    Write-Host 'BATCH_POLICY=PASS'
    Write-Host 'CHAIN_CONTINUITY=PASS'

    [byte[]]$Signature = $Private.SignData(
        $Raw,$Algorithm,$Padding
    )

    Assert-True ($Signature.Length -eq 384) 'SIGNATURE_SIZE'

    Assert-True (
        $Public.VerifyData(
            $Raw,$Signature,$Algorithm,$Padding
        )
    ) 'FORWARD_SIGNATURE_INVALID'

    [byte[]]$ForwardBundle = Join-Bundle `
        -Certificate $Cert.RawData `
        -Signature $Signature `
        -Payload $Raw

    $NewHead = Get-Sha256 $ForwardBundle

    $BundleName = "$NewHead.bundle"

    $Inventory = @(
        @($OldState.bundle_inventory) + $BundleName |
            Sort-Object -Unique
    )

    Assert-True (
        $Inventory.Count -eq 6
    ) 'NEW_INVENTORY_COUNT'

    $NewState = [ordered]@{
        schema = 'DATN_FORWARD_STATE_V1'
        sequence = 6
        head_sha256 = $NewHead
        trusted_reference_count = 121
        bundle_inventory = $Inventory
        created_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
    }

    [byte[]]$NewPayload = $Utf8.GetBytes(
        ($NewState | ConvertTo-Json -Depth 8 -Compress)
    )

    [byte[]]$StateSignature = $Private.SignData(
        $NewPayload,$Algorithm,$Padding
    )

    Assert-True (
        $Public.VerifyData(
            $NewPayload,$StateSignature,$Algorithm,$Padding
        )
    ) 'NEW_STATE_SIGNATURE_INVALID'

    [byte[]]$NewStateBundle = Join-Bundle `
        -Certificate $Cert.RawData `
        -Signature $StateSignature `
        -Payload $NewPayload

    $ForwardPath = Join-Path $OutputDirectory $BundleName

    $StatePath = Join-Path $OutputDirectory 'forward-state.bundle'

    Assert-True (!(Test-Path $ForwardPath)) 'FORWARD_OUTPUT_EXISTS'
    Assert-True (!(Test-Path $StatePath)) 'STATE_OUTPUT_EXISTS'

    [System.IO.File]::WriteAllBytes(
        $ForwardPath,$ForwardBundle
    )

    [System.IO.File]::WriteAllBytes(
        $StatePath,$NewStateBundle
    )

    [System.IO.File]::WriteAllBytes(
        (Join-Path $OutputDirectory 'forward-state.json'),
        $NewPayload
    )

    # Negative signature test on memory only.

    [byte[]]$Modified = $Raw.Clone()

    $Modified[0] = $Modified[0] -bxor 1

    Assert-True (
        !$Public.VerifyData(
            $Modified,$Signature,$Algorithm,$Padding
        )
    ) 'TAMPER_NOT_REJECTED'

    Assert-True (
        (Get-Sha256 ([System.IO.File]::ReadAllBytes($Checkpoint))) -eq $StatePin
    ) 'OLD_CHECKPOINT_CHANGED'

    Write-Host 'FORWARD_SIGNATURE=PASS'
    Write-Host 'NEW_STATE_SIGNATURE=PASS'
    Write-Host 'TAMPERED_PAYLOAD_REJECTED=PASS'
    Write-Host 'OLD_CHECKPOINT_UNCHANGED=YES'
    Write-Host "NEW_HEAD=$NewHead"
    Write-Host "FORWARD_BUNDLE_PATH=$ForwardPath"
    Write-Host "FORWARD_BUNDLE_SIZE=$($ForwardBundle.Length)"
    Write-Host "NEW_STATE_PATH=$StatePath"
    Write-Host "NEW_STATE_SHA256=$(Get-Sha256 $NewStateBundle)"
    Write-Host 'NEW_SEQUENCE=6'
    Write-Host 'NEW_REFERENCE_COUNT=121'
    Write-Host 'MANUAL_APPROVAL_REQUIRED=NO'
    Write-Host 'AUTOMATIC_SIGNING_TEST=PASS'
}
finally {
    $Public.Dispose()
    $Private.Dispose()
}