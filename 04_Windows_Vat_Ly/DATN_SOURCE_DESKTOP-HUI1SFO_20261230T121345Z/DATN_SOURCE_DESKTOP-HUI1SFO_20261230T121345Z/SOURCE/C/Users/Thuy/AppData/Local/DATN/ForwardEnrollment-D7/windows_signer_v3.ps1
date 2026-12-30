param(
    [ValidateSet('SelfTest','Cycle')][string]$Mode = 'SelfTest'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Need([bool]$ok,[string]$reason) {
    if (!$ok) { throw $reason }
}
$Utf8 = New-Object System.Text.UTF8Encoding($false,$true)
$Algorithm = [System.Security.Cryptography.HashAlgorithmName]::SHA256
$Padding = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
$CertPin = '967503a2559165063f34c67332c39d5e1a7a99094639cca1f447c080cc4e4d3d'
$Bootstrap = Join-Path $env:LOCALAPPDATA 'DATN\ForwardBootstrap006-0e0c71e8e7f148b98cad379a6dfe90d9'
$StatePin = 'fd8cf2454dff95161162a0e5546b6c3c2cee233786599cea96fe3ab13f63d765'
$LedgerPin = '4a75f4cdf8428899b50fb172cf805eda794ad4f8a0343f979a5e81b862268fd9'
$Journal = Join-Path $env:LOCALAPPDATA 'DATN\ForwardSignerV3-Staging'
$Activation = [DateTimeOffset]::Parse('2026-12-19T11:25:37.604104+00:00')
$Public = $null
$Private = $null
$Lock = $null

function Sha([byte[]]$raw) {
    $h = [System.Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($h.ComputeHash($raw)).Replace('-','').ToLowerInvariant() }
    finally { $h.Dispose() }
}
function Read-Safe([string]$path,[int]$limit) {
    $f = Get-Item -LiteralPath $path -Force
    Need (!$f.PSIsContainer -and !(($f.Attributes -band [IO.FileAttributes]::ReparsePoint))) 'UNSAFE_FILE'
    Need ($f.Length -gt 0 -and $f.Length -le $limit) 'FILE_SIZE'
    [byte[]]$b = [IO.File]::ReadAllBytes($f.FullName)
    Need ($b.Length -gt 0 -and $b.Length -le $limit) 'FILE_SIZE'
    return ,$b
}
function Parse-Json([byte[]]$raw) {
    $s = $Utf8.GetString($raw)
    # Protocol payloads contain only ASCII and no escaped strings.
    Need ($s -cmatch '^[\x09\x0a\x0d\x20-\x7e]+$' -and !$s.Contains('\')) 'JSON_WIRE_FORMAT'
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    foreach ($m in [regex]::Matches($s,'"[^\"\\]*"\s*:|"[^\"\\]*"|[{}]')) {
        $v = $m.Value
        if ($v -eq '{') {
            $stack.Push((New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)))
        } elseif ($v -eq '}') {
            Need ($stack.Count -gt 0) 'JSON_BRACES'
            [void]$stack.Pop()
        } elseif ($v.EndsWith(':')) {
            Need ($stack.Count -gt 0) 'JSON_KEY'
            $key = [regex]::Match($v,'^"([^"]+)"').Groups[1].Value
            Need ($key.Length -gt 0 -and $stack.Peek().Add($key)) 'DUPLICATE_JSON_KEY'
        }
    }
    Need ($stack.Count -eq 0) 'JSON_BRACES'
    $obj = ConvertFrom-Json -InputObject $s
    Need ($obj -is [PSCustomObject]) 'JSON_OBJECT_REQUIRED'
    return $obj
}
function Keys($obj,[string[]]$expected) {
    Need ($obj -is [PSCustomObject]) 'JSON_OBJECT_REQUIRED'
    $actual = @($obj.PSObject.Properties.Name)
    Need ($actual.Count -eq $expected.Count) 'UNEXPECTED_FIELDS'
    foreach ($k in $expected) { Need ($actual -ccontains $k) 'UNEXPECTED_FIELDS' }
}
function Is-Integer($v) { return ($v -is [int] -or $v -is [long]) }
function Is-Sha($v) { return ($v -is [string] -and $v -cmatch '^[a-f0-9]{64}$') }
function Utc($v) {
    Need ($v -is [string] -and $v -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|\+00:?00)$') 'UTC_FORMAT'
    if ($v.EndsWith('+0000')) { $v = $v.Substring(0,$v.Length-5) + '+00:00' }
    return [DateTimeOffset]::Parse($v,[Globalization.CultureInfo]::InvariantCulture)
}
function Unique-Set([object[]]$ids) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($id in $ids) {
        Need ($id -is [string] -and $id -cmatch '^KB13_[A-Za-z0-9_.-]{1,180}$' -and $set.Add($id)) 'LEDGER_ID_OR_DUPLICATE'
    }
    return ,$set
}
function Open-Bundle([byte[]]$raw) {
    Need ($raw.Length -gt 1457) 'BUNDLE_SIZE'
    [byte[]]$c = $raw[0..1072]
    [byte[]]$s = $raw[1073..1456]
    [byte[]]$p = $raw[1457..($raw.Length-1)]
    Need ((Sha $c) -ceq $CertPin) 'CERTIFICATE_PIN'
    Need ($Public.VerifyData($p,$s,$Algorithm,$Padding)) 'SIGNATURE_INVALID'
    return (Parse-Json $p)
}
function Sign-Bundle([byte[]]$raw) {
    [byte[]]$sig = $Private.SignData($raw,$Algorithm,$Padding)
    Need ($sig.Length -eq 384 -and $Public.VerifyData($raw,$sig,$Algorithm,$Padding)) 'SIGNATURE_SELF_CHECK'
    return ,([byte[]]($Cert.RawData + $sig + $raw))
}
function Json-Bytes($obj) {
    return ,($Utf8.GetBytes(($obj | ConvertTo-Json -Depth 12 -Compress)))
}
function Save-New([string]$path,[byte[]]$raw) {
    $stream = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($raw,0,$raw.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
}
function Validate-Batch([byte[]]$raw,$state,$known,[DateTimeOffset]$now) {
    Need ($raw.Length -le 1048576) 'PACKAGE_SIZE'
    $b = Parse-Json $raw
    Keys $b @('schema','scope','sequence','previous_bundle_sha256','created_at_utc','signing_policy','historical_integrity_claim','entry_count','entries')
    Need ($b.schema -ceq 'DATN_EVIDENCE_FORWARD_V1' -and $b.scope -ceq 'PRODUCTION_FORWARD_ENROLLMENT') 'BATCH_SCHEMA'
    Need ($b.signing_policy -ceq 'AUTOMATED_POLICY_VALIDATED') 'BATCH_POLICY'
    Need ($b.historical_integrity_claim -is [bool] -and !$b.historical_integrity_claim) 'HISTORICAL_CLAIM'
    Need ((Is-Integer $b.sequence) -and $b.sequence -eq ($state.sequence+1)) 'BATCH_SEQUENCE'
    Need ((Is-Sha $b.previous_bundle_sha256) -and $b.previous_bundle_sha256 -ceq $state.head_sha256) 'PREVIOUS_HEAD'
    Need ((Is-Integer $b.entry_count) -and $b.entries -is [array] -and $b.entry_count -eq $b.entries.Count -and $b.entry_count -ge 1 -and $b.entry_count -le 20) 'ENTRY_COUNT'
    $created = Utc $b.created_at_utc
    Need ($created -ge $Activation -and $created -le $now.AddMinutes(5) -and $created -ge $now.AddHours(-24)) 'BATCH_TIME'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $alerts = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($e in $b.entries) {
        Keys $e @('agent_id','rule_id','case_id','alert_id','alert_timestamp','enrollment_type','evidence_sha256','evidence_size','manifest_sha256','source_canonical_sha256','source_file','source_line','source_match','source_record_sha256')
        Need ($e.case_id -is [string] -and $e.case_id -cmatch '^KB13_(\d{8}T\d{6}Z)_[a-f0-9]{8}$') 'CASE_FORMAT'
        $caseTime = [DateTimeOffset]::ParseExact($Matches[1],"yyyyMMdd'T'HHmmss'Z'",[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal)
        Need (!$known.Contains($e.case_id) -and $seen.Add($e.case_id)) 'CASE_ALREADY_ENROLLED_OR_DUPLICATE'
        Need ($caseTime -ge $Activation -and $caseTime -le $created.AddMinutes(5)) 'CASE_TIME'
        Need ($e.enrollment_type -ceq 'FORWARD_AUTO' -and $e.agent_id -ceq '002' -and @('100201','100300') -ccontains $e.rule_id -and $e.agent_id -is [string] -and $e.rule_id -is [string]) 'ENTRY_POLICY'
        Need ($e.alert_id -is [string] -and $e.alert_id -cmatch '^\d+\.\d+$' -and $alerts.Add($e.alert_id)) 'ALERT_ID'
        $alertTime = Utc $e.alert_timestamp
        Need ($alertTime -ge $Activation -and [math]::Abs(($caseTime-$alertTime).TotalSeconds) -le 300) 'ALERT_TIME'
        foreach ($k in @('evidence_sha256','manifest_sha256','source_canonical_sha256','source_record_sha256')) { Need (Is-Sha $e.$k) 'ENTRY_HASH' }
        Need ((Is-Integer $e.evidence_size) -and $e.evidence_size -gt 0 -and $e.evidence_size -le 1048576) 'EVIDENCE_SIZE'
        $daily = $alertTime.UtcDateTime.ToString('yyyy/MMM/',$([Globalization.CultureInfo]::InvariantCulture)).Replace('\','/') + 'ossec-alerts-' + $alertTime.UtcDateTime.ToString('dd') + '.json'
        Need ($e.source_file -is [string] -and @($daily,($daily+'.gz')) -ccontains $e.source_file) 'SOURCE_FILE'
        Need ((Is-Integer $e.source_line) -and $e.source_line -gt 0) 'SOURCE_LINE'
        Need ($e.source_match -ceq 'EXACT_COMPOSITE_UNIQUE_IN_SCANNED_SCOPE') 'SOURCE_MATCH'
    }
    return $b
}
function Expect-Reject([string]$name,[scriptblock]$action,[string]$reason) {
    $actual = ''
    try { & $action | Out-Null } catch { $actual = $_.Exception.Message }
    Need ($actual -eq $reason) "$name WRONG_RESULT=$actual EXPECTED=$reason"
    Write-Host "$name=PASS"
}

try {
    Need ($env:COMPUTERNAME -eq 'DESKTOP-HUI1SFO' -and $env:USERNAME -eq 'Thuy') 'WRONG_HOST_OR_USER'
    $Cert = Get-Item 'Cert:\CurrentUser\My\04E9A70804873F0C18CCD35850F90578002C5B0A'
    Need ((Sha $Cert.RawData) -ceq $CertPin -and $Cert.RawData.Length -eq 1073) 'CERTIFICATE_PIN'
    Need ((Get-Date) -ge $Cert.NotBefore -and (Get-Date) -lt $Cert.NotAfter) 'CERTIFICATE_EXPIRED'
    $Public = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert)
    Need ($null -ne $Public -and $Public.KeySize -eq 3072) 'RSA_KEY_SIZE'
    [byte[]]$oldRaw = Read-Safe (Join-Path $Bootstrap 'forward-state.bundle') 1048576
    [byte[]]$ledgerRaw = Read-Safe (Join-Path $Bootstrap 'verified-ledger-006.json') 1048576
    Need ((Sha $oldRaw) -ceq $StatePin -and (Sha $ledgerRaw) -ceq $LedgerPin) 'BOOTSTRAP_PIN'
    $state = Open-Bundle $oldRaw
    $ledger = Parse-Json $ledgerRaw
    Need ($state.schema -ceq 'DATN_FORWARD_STATE_V1' -and $state.sequence -eq 6 -and $state.trusted_reference_count -eq 121) 'BOOTSTRAP_STATE'
    Need ($ledger.sequence -eq $state.sequence -and $ledger.head_sha256 -ceq $state.head_sha256 -and $ledger.signed_state_sha256 -ceq $StatePin -and $ledger.trusted_reference_count -eq 121 -and $ledger.base_reference_count -eq 101 -and $ledger.forward_reference_count -eq 20) 'LEDGER_STATE_MISMATCH'
    $known = Unique-Set @($ledger.case_ids)
    Need ($known.Count -eq 121 -and $state.bundle_inventory.Count -eq 6 -and @($state.bundle_inventory) -ccontains ($state.head_sha256+'.bundle')) 'BOOTSTRAP_INVENTORY'
    Need (!$known.Contains('KB13_20261203T023546Z_c6da4967') -and !$known.Contains('KB13_HT23C_TEST_20261030T070323Z')) 'LEDGER_EXCLUSION'
    Write-Host 'BOOTSTRAP_PINS=2/2'
    Write-Host 'CHECKPOINT_SIGNATURE=PASS'
    Write-Host "CURRENT_SEQUENCE=$($state.sequence)"
    Write-Host "KNOWN_CASES=$($known.Count)"

    if ($Mode -eq 'SelfTest') {
        $now = [DateTimeOffset]::UtcNow
        Need ($now -gt $Activation.AddSeconds(3)) 'CLOCK_BEFORE_ACTIVATION'
        $t = $now.AddSeconds(-2)
        $date = $t.UtcDateTime.ToString('yyyy/MMM/',[Globalization.CultureInfo]::InvariantCulture) + 'ossec-alerts-' + $t.UtcDateTime.ToString('dd') + '.json'
        $e = [ordered]@{agent_id='002';rule_id='100300';case_id=('KB13_'+$t.UtcDateTime.ToString("yyyyMMdd'T'HHmmss'Z'")+'_00000000');alert_id='9999999999.12345';alert_timestamp=$t.ToString('o');enrollment_type='FORWARD_AUTO';evidence_sha256=('a'*64);evidence_size=1416;manifest_sha256=('b'*64);source_canonical_sha256=('c'*64);source_file=$date;source_line=1;source_match='EXACT_COMPOSITE_UNIQUE_IN_SCANNED_SCOPE';source_record_sha256=('d'*64)}
        $fixture = [ordered]@{schema='DATN_EVIDENCE_FORWARD_V1';scope='PRODUCTION_FORWARD_ENROLLMENT';sequence=7;previous_bundle_sha256=$state.head_sha256;created_at_utc=$now.ToString('o');signing_policy='AUTOMATED_POLICY_VALIDATED';historical_integrity_claim=$false;entry_count=1;entries=@($e)}
        [byte[]]$valid = Json-Bytes $fixture
        [void](Validate-Batch $valid $state $known $now)
        Write-Host 'T01_VALID_SCHEMA_ONLY=PASS'
        $fixture.sequence=6
        Expect-Reject 'T02_STALE_SEQUENCE' { Validate-Batch (Json-Bytes $fixture) $state $known $now } 'BATCH_SEQUENCE'
        $fixture.sequence=7; $fixture.previous_bundle_sha256='e'*64
        Expect-Reject 'T03_WRONG_HEAD' { Validate-Batch (Json-Bytes $fixture) $state $known $now } 'PREVIOUS_HEAD'
        $fixture.previous_bundle_sha256=$state.head_sha256; $fixture.signing_policy='MANUAL_APPROVAL_REQUIRED'
        Expect-Reject 'T04_WRONG_POLICY' { Validate-Batch (Json-Bytes $fixture) $state $known $now } 'BATCH_POLICY'
        $fixture.signing_policy='AUTOMATED_POLICY_VALIDATED'; $fixture.historical_integrity_claim=$true
        Expect-Reject 'T05_HISTORICAL_CLAIM' { Validate-Batch (Json-Bytes $fixture) $state $known $now } 'HISTORICAL_CLAIM'
        $fixture.historical_integrity_claim=$false; $e.rule_id='100999'
        Expect-Reject 'T06_WRONG_RULE' { Validate-Batch (Json-Bytes $fixture) $state $known $now } 'ENTRY_POLICY'
        $e.rule_id='100300'; $prev=$e.case_id; $e.case_id='KB13_20261219T112807Z_c93f247f'
        Expect-Reject 'T07_ALREADY_ENROLLED' { Validate-Batch (Json-Bytes $fixture) $state $known $now } 'CASE_ALREADY_ENROLLED_OR_DUPLICATE'
        $e.case_id=$prev; $fixture.entries=@($e,$e); $fixture.entry_count=2
        Expect-Reject 'T08_DUPLICATE_CASE' { Validate-Batch (Json-Bytes $fixture) $state $known $now } 'CASE_ALREADY_ENROLLED_OR_DUPLICATE'
        $fixture.entries=@($e); $fixture.entry_count=1; $old=$e.source_file; $e.source_file='/var/log/alerts.json'
        Expect-Reject 'T09_WRONG_SOURCE_PATH' { Validate-Batch (Json-Bytes $fixture) $state $known $now } 'SOURCE_FILE'
        $e.source_file=$old
        Expect-Reject 'T10_DUPLICATE_JSON_KEY' { Parse-Json ($Utf8.GetBytes('{"sequence":7,"sequence":8}')) } 'DUPLICATE_JSON_KEY'
        Write-Host 'TESTS_PASSED=10/10'
        Write-Host 'NEW_SIGNATURE_CREATED=NO'
        Write-Host 'PRIVATE_KEY_OPENED=NO'
        Write-Host 'PRODUCTION_MODIFIED=NO'
        Write-Host 'FWD09G_SELFTEST_COMPLETE=YES'
        return
    }

    # All operations below are confined to the dedicated staging transport.
    [void][IO.Directory]::CreateDirectory($Journal)
    Need (!((Get-Item -LiteralPath $Journal).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'UNSAFE_JOURNAL'
    $Lock = [IO.File]::Open((Join-Path $Journal 'signer.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $Key = Join-Path $env:USERPROFILE '.ssh\id_ed25519_datn_forward'
    $Sftp = (Get-Command sftp.exe -CommandType Application).Source
    $RemoteOut = '/outbox/fwd09g-stage-v1'
    $RemoteIn = '/inbox/fwd09g-stage-v1'
    $Transfer = Join-Path $Journal ('transfer-'+[Guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($Transfer)

    function Atomic-New([string]$path,[byte[]]$raw) {
        if (Test-Path -LiteralPath $path) {
            Need ((Sha (Read-Safe $path 2097152)) -ceq (Sha $raw)) 'RESERVED_FILE_CONFLICT'
            return
        }
        $tmp = $path+'.'+[Guid]::NewGuid().ToString('N')+'.part'
        Save-New $tmp $raw
        [IO.File]::Move($tmp,$path)
    }
    function Sftp-Run([string[]]$commands,[string]$folder) {
        $batchfile = Join-Path $folder ('sftp-'+[Guid]::NewGuid().ToString('N')+'.txt')
        [IO.File]::WriteAllLines($batchfile,$commands,[Text.Encoding]::ASCII)
        Push-Location -LiteralPath $folder
        try {
            & $Sftp -i $Key -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -b $batchfile 'datn-forward@192.168.56.30' | Out-Host
            Need ($LASTEXITCODE -eq 0) 'SFTP_TRANSFER_FAILED'
        } finally { Pop-Location }
    }
    function Read-Transaction([string]$folder,$previous,$knownCases,[byte[]]$previousRaw) {
        Need (!((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'TRANSACTION_REPARSE'
        [byte[]]$pending = Read-Safe (Join-Path $folder 'pending-forward.json') 1048576
        $p = Parse-Json $pending
        # Historical replay verifies the exact persisted package, not its present age.
        $batch = Validate-Batch $pending $previous $knownCases (Utc $p.created_at_utc)
        [byte[]]$signed = Read-Safe (Join-Path $folder 'forward-state.bundle') 1048576
        $next = Open-Bundle $signed
        Need ((Is-Sha $next.head_sha256) -and $next.schema -ceq 'DATN_FORWARD_STATE_V1') 'STATE_FORMAT'
        [byte[]]$forward = Read-Safe (Join-Path $folder ($next.head_sha256+'.bundle')) 1050033
        [void](Open-Bundle $forward)
        Need ((Sha $forward) -ceq $next.head_sha256 -and (Sha ([byte[]]$forward[1457..($forward.Length-1)])) -ceq (Sha $pending)) 'TRANSACTION_BINDING'
        Need ($next.sequence -eq $previous.sequence+1 -and $next.trusted_reference_count -eq $previous.trusted_reference_count+$batch.entry_count) 'STATE_EXTENSION'
        $expected = @(@($previous.bundle_inventory)+($next.head_sha256+'.bundle') | Sort-Object)
        Need (($expected -join ',') -ceq (@($next.bundle_inventory) -join ',')) 'STATE_INVENTORY'
        $receipt = Parse-Json (Read-Safe (Join-Path $folder 'ready.json') 65536)
        Need ($receipt.schema -ceq 'DATN_FORWARD_TRANSPORT_V1' -and $receipt.staging_only -is [bool] -and $receipt.staging_only -and $receipt.sequence -eq $next.sequence -and $receipt.previous_sequence -eq $previous.sequence -and $receipt.previous_state_sha256 -ceq (Sha $previousRaw) -and $receipt.pending_sha256 -ceq (Sha $pending) -and $receipt.forward_bundle_sha256 -ceq $next.head_sha256 -and $receipt.forward_bundle -ceq ($next.head_sha256+'.bundle') -and $receipt.forward_bundle_size -eq $forward.Length -and $receipt.state_bundle -ceq ('forward-state-{0:D3}.bundle' -f $next.sequence) -and $receipt.state_bundle_sha256 -ceq (Sha $signed) -and $receipt.state_bundle_size -eq $signed.Length -and $receipt.trusted_reference_count -eq $next.trusted_reference_count) 'TRANSPORT_RECEIPT_BINDING'
        return [PSCustomObject]@{State=$next; Raw=$signed; Batch=$batch; Receipt=$receipt}
    }
    try {
        # Reconstruct independent ledger from immutable local signed generations.
        foreach ($d in @(Get-ChildItem -LiteralPath $Journal -Directory -Filter 'committed-*' | Sort-Object Name)) {
            Need ($d.Name -ceq ('committed-{0:D6}' -f ($state.sequence+1))) 'LOCAL_LEDGER_GAP'
            $tx=Read-Transaction $d.FullName $state $known $oldRaw
            foreach ($e in $tx.Batch.entries) { Need ($known.Add($e.case_id)) 'LOCAL_LEDGER_DUPLICATE' }
            $state=$tx.State; [byte[]]$oldRaw=$tx.Raw
        }
        Sftp-Run @("get $RemoteOut/current-state.bundle remote-state.bundle") $Transfer
        [byte[]]$remote = Read-Safe (Join-Path $Transfer 'remote-state.bundle') 1048576
        $rs = Open-Bundle $remote
        $nextSeq=$state.sequence+1
        $prepared=Join-Path $Journal ('prepared-{0:D6}' -f $nextSeq)
        $reserve=Join-Path $Journal ('reserved-{0:D6}' -f $nextSeq)
        foreach ($d in @(Get-ChildItem -LiteralPath $Journal -Directory | Where-Object { $_.Name -match '^(reserved|prepared)-' })) {
            Need ($d.FullName -ceq $prepared -or $d.FullName -ceq $reserve) 'UNEXPECTED_TRANSACTION_SEQUENCE'
        }
        Need (!( (Test-Path -LiteralPath $prepared) -and (Test-Path -LiteralPath $reserve) )) 'DOUBLE_TRANSACTION'

        # A signed response matching the exact local prepared bundle is the staging ACK.
        # A different signed state is never adopted from the server.
        if ((Sha $remote) -cne (Sha $oldRaw)) {
            Need (Test-Path -LiteralPath $prepared -PathType Container) 'REMOTE_ROLLBACK_OR_FORK'
            $tx=Read-Transaction $prepared $state $known $oldRaw
            Need ((Sha $remote) -ceq (Sha $tx.Raw)) 'REMOTE_ROLLBACK_OR_FORK'
            $committed=Join-Path $Journal ('committed-{0:D6}' -f $nextSeq)
            [IO.Directory]::Move($prepared,$committed)
            foreach ($e in $tx.Batch.entries) { Need ($known.Add($e.case_id)) 'LOCAL_LEDGER_DUPLICATE' }
            Write-Host "CHECKPOINT_ADVANCED=$nextSeq"
            Write-Host "KNOWN_CASES=$($known.Count)"
            Write-Host 'FWD09G_WINDOWS_CYCLE_COMPLETE=YES'
            return
        }
        Need ($rs.sequence -eq $state.sequence) 'REMOTE_SEQUENCE'
        Write-Host "CHECKPOINT_MATCH=$($state.sequence)"
        # Resume only the already reserved exact package. Never choose a new fork.
        if (Test-Path -LiteralPath $prepared -PathType Container) {
            $tx=Read-Transaction $prepared $state $known $oldRaw
        } else {
            if (!(Test-Path -LiteralPath $reserve)) {
                Sftp-Run @("get $RemoteOut/pending-status.json pending-status.json") $Transfer
                $status=Parse-Json (Read-Safe (Join-Path $Transfer 'pending-status.json') 65536)
                Keys $status @('schema','sequence','head_sha256','pending_sha256','staging_only')
                Need ($status.schema -ceq 'DATN_FWD09G_STAGE_STATUS_V1' -and $status.staging_only -is [bool] -and $status.staging_only) 'STAGING_STATUS'
                Need ($status.sequence -eq $state.sequence -and $status.head_sha256 -ceq $state.head_sha256) 'STATUS_CHANGED_RETRY'
                if ($null -eq $status.pending_sha256) {
                    Write-Host 'NO_PENDING_BATCH=YES'
                    Write-Host 'NEW_SIGNATURE_CREATED=NO'
                    Write-Host 'FWD09G_WINDOWS_CYCLE_COMPLETE=YES'
                    return
                }
                Need (Is-Sha $status.pending_sha256) 'STATUS_HASH'
                Sftp-Run @("get $RemoteOut/pending-forward.json pending-forward.json") $Transfer
                [byte[]]$pending=Read-Safe (Join-Path $Transfer 'pending-forward.json') 1048576
                Need ((Sha $pending) -ceq $status.pending_sha256) 'PENDING_CHANGED_RETRY' 
                $batch=Validate-Batch $pending $state $known ([DateTimeOffset]::UtcNow)
                $scratch=Join-Path $Journal ('reservation-'+[Guid]::NewGuid().ToString('N')+'.preparing')
                [void][IO.Directory]::CreateDirectory($scratch)
                Save-New (Join-Path $scratch 'pending-forward.json') $pending
                # Fixed creation time makes retries produce identical signed state bytes.
                Save-New (Join-Path $scratch 'created.txt') ($Utf8.GetBytes([DateTimeOffset]::UtcNow.ToString('o')))
                [IO.Directory]::Move($scratch,$reserve)
            }
            Need (!((Get-Item -LiteralPath $reserve).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'RESERVATION_REPARSE'
            [byte[]]$pending=Read-Safe (Join-Path $reserve 'pending-forward.json') 1048576
            $p=Parse-Json $pending
            $batch=Validate-Batch $pending $state $known (Utc $p.created_at_utc)
            $created=$Utf8.GetString((Read-Safe (Join-Path $reserve 'created.txt') 128))
            [void](Utc $created)
            # Confirm server still offers this exact pending before opening the key.
            Sftp-Run @("get $RemoteOut/pending-forward.json confirmed-pending.json") $Transfer
            Need ((Sha (Read-Safe (Join-Path $Transfer 'confirmed-pending.json') 1048576)) -ceq (Sha $pending)) 'RESERVATION_PENDING_CHANGED'
            Need ($Cert.HasPrivateKey) 'PRIVATE_KEY_MISSING'
            $Private=[System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
            [byte[]]$forward=Sign-Bundle $pending
            $head=Sha $forward
            $newState=[ordered]@{schema='DATN_FORWARD_STATE_V1';sequence=$nextSeq;head_sha256=$head;trusted_reference_count=($state.trusted_reference_count+$batch.entry_count);bundle_inventory=@(@($state.bundle_inventory)+($head+'.bundle') | Sort-Object);created_at_utc=$created}
            [byte[]]$signed=Sign-Bundle (Json-Bytes $newState)
            $receipt=[ordered]@{schema='DATN_FORWARD_TRANSPORT_V1';sequence=$nextSeq;previous_sequence=$state.sequence;pending_sha256=(Sha $pending);previous_state_sha256=(Sha $oldRaw);forward_bundle=($head+'.bundle');forward_bundle_sha256=$head;forward_bundle_size=$forward.Length;state_bundle=('forward-state-{0:D3}.bundle' -f $nextSeq);state_bundle_sha256=(Sha $signed);state_bundle_size=$signed.Length;trusted_reference_count=$newState.trusted_reference_count;created_at_utc=$created;staging_only=$true}
            Atomic-New (Join-Path $reserve ($head+'.bundle')) $forward
            Atomic-New (Join-Path $reserve 'forward-state.bundle') $signed
            Atomic-New (Join-Path $reserve 'ready.json') (Json-Bytes $receipt)
            $tx=Read-Transaction $reserve $state $known $oldRaw
            [IO.Directory]::Move($reserve,$prepared)
        }
        # Upload via .part then publish ready last. A retry sends identical bytes.
        $r=$tx.Receipt
        $name=$r.forward_bundle; $stateName=$r.state_bundle
        $readyName='ready-{0:D3}.json' -f $nextSeq
        function Publish-One([string]$localName,[string]$remoteName) {
            $probe='probe-'+[Guid]::NewGuid().ToString('N')
            $found=$false
            try {
                Sftp-Run @("get $RemoteIn/$remoteName $probe") $Transfer
                $found=$true
            } catch { Write-Host "REMOTE_PROBE_UNAVAILABLE=$remoteName" }
            [byte[]]$local=Read-Safe (Join-Path $prepared $localName) 2097152
            if ($found) {
                Need ((Sha (Read-Safe (Join-Path $Transfer $probe) 2097152)) -ceq (Sha $local)) 'REMOTE_TRANSACTION_CONFLICT'
                return
            }
            Sftp-Run @(
                "put $localName $RemoteIn/$remoteName.part",
                "rename $RemoteIn/$remoteName.part $RemoteIn/$remoteName"
            ) $prepared
        }
        Publish-One $name $name
        Publish-One 'forward-state.bundle' $stateName
        Publish-One 'ready.json' $readyName

        Write-Host "SIGNED_SEQUENCE_UPLOADED=$nextSeq"
        Write-Host 'CHECKPOINT_ADVANCE_PENDING=YES'
        Write-Host 'PRIVATE_KEY_EXPORTED=NO'
        Write-Host 'PRODUCTION_MODIFIED=NO'
        Write-Host 'FWD09G_WINDOWS_CYCLE_COMPLETE=YES'
    } finally {
        # Only remove our own transfer scratch; never remove transaction history.
        Remove-Item -LiteralPath $Transfer -Recurse -Force
    }
}

finally {
    if ($null -ne $Lock) { $Lock.Dispose() }
    if ($null -ne $Private) { $Private.Dispose() }
    if ($null -ne $Public) { $Public.Dispose() }
}
