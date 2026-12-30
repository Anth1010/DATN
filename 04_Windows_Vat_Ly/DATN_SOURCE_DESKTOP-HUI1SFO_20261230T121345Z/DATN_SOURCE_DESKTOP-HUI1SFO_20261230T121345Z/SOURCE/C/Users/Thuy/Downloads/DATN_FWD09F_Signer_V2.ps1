param(
    [ValidateSet('SelfTest','Prepare')][string]$Mode = 'SelfTest',
    [string]$PendingPath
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
$Journal = Join-Path $env:LOCALAPPDATA 'DATN\ForwardSignerV2-Staging'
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
        Write-Host 'FWD09F_SELFTEST_COMPLETE=YES'
        return
    }

    # Local staging only; the next deployment step must implement importer
    # acknowledgement, checkpoint advancement, and automatic transport.
    Need (![string]::IsNullOrWhiteSpace($PendingPath)) 'PENDING_PATH_REQUIRED'
    [byte[]]$raw = Read-Safe $PendingPath 1048576
    $batch = Validate-Batch $raw $state $known ([DateTimeOffset]::UtcNow)
    $pendingHash = Sha $raw
    [void][IO.Directory]::CreateDirectory($Journal)
    Need (!((Get-Item -LiteralPath $Journal).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'UNSAFE_JOURNAL'
    $Lock = [IO.File]::Open((Join-Path $Journal 'signer.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $dest = Join-Path $Journal ('sequence-{0:D6}' -f $batch.sequence)
    if ([IO.Directory]::Exists($dest)) {
        $oldPending = Read-Safe (Join-Path $dest 'pending-forward.json') 1048576
        Need ((Sha $oldPending) -ceq $pendingHash) 'SEQUENCE_ALREADY_RESERVED_DIFFERENT_PACKAGE'
        $receipt = Parse-Json (Read-Safe (Join-Path $dest 'local-receipt.json') 16384)
        [byte[]]$fb = Read-Safe (Join-Path $dest ($receipt.head_sha256+'.bundle')) 1050033
        [byte[]]$sb = Read-Safe (Join-Path $dest 'forward-state.bundle') 1048576
        Need ((Sha $fb) -ceq $receipt.head_sha256 -and (Sha $sb) -ceq $receipt.state_sha256) 'JOURNAL_PIN'
        [void](Open-Bundle $fb); $new = Open-Bundle $sb
        Need ($new.sequence -eq $batch.sequence -and $new.head_sha256 -ceq $receipt.head_sha256 -and (Sha ([byte[]]$fb[1457..($fb.Length-1)])) -ceq $pendingHash) 'JOURNAL_BINDING'
        Write-Host "PREPARED_DIRECTORY=$dest"
        Write-Host 'REUSED_EXISTING_TRANSACTION=YES'
        Write-Host 'NEW_SIGNATURE_CREATED=NO'
        Write-Host 'FWD09F_PREPARE_COMPLETE=YES'
        return
    }
    # An interrupted preparation is not silently discarded.
    Need (@(Get-ChildItem -LiteralPath $Journal -Directory -Filter '*.preparing').Count -eq 0) 'UNFINISHED_TRANSACTION_REVIEW_REQUIRED'
    $tmp = Join-Path $Journal (([Guid]::NewGuid().ToString('N'))+'.preparing')
    [void][IO.Directory]::CreateDirectory($tmp)
    Save-New (Join-Path $tmp 'pending-forward.json') $raw
    Need ($Cert.HasPrivateKey) 'PRIVATE_KEY_MISSING'
    $Private = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
    [byte[]]$forward = Sign-Bundle $raw
    $head = Sha $forward
    $inventory = @(@($state.bundle_inventory) + ($head+'.bundle') | Sort-Object -Unique)
    Need ($inventory.Count -eq $batch.sequence) 'NEW_INVENTORY'
    $newState = [ordered]@{schema='DATN_FORWARD_STATE_V1';sequence=$batch.sequence;head_sha256=$head;trusted_reference_count=($state.trusted_reference_count+$batch.entry_count);bundle_inventory=$inventory;created_at_utc=[DateTimeOffset]::UtcNow.ToString('o')}
    [byte[]]$signedState = Sign-Bundle (Json-Bytes $newState)
    Save-New (Join-Path $tmp ($head+'.bundle')) $forward
    Save-New (Join-Path $tmp 'forward-state.bundle') $signedState
    $receipt = [ordered]@{sequence=$batch.sequence;pending_sha256=$pendingHash;head_sha256=$head;state_sha256=(Sha $signedState);previous_head_sha256=$state.head_sha256;entry_count=$batch.entry_count;status='PREPARED_NOT_UPLOADED'}
    Save-New (Join-Path $tmp 'local-receipt.json') (Json-Bytes $receipt)
    Need ((Sha (Read-Safe (Join-Path $Bootstrap 'forward-state.bundle') 1048576)) -ceq $StatePin -and (Sha (Read-Safe (Join-Path $Bootstrap 'verified-ledger-006.json') 1048576)) -ceq $LedgerPin) 'BOOTSTRAP_CHANGED'
    [IO.Directory]::Move($tmp,$dest)
    Write-Host "PREPARED_DIRECTORY=$dest"
    Write-Host "NEW_SEQUENCE=$($batch.sequence)"
    Write-Host "NEW_HEAD=$head"
    Write-Host "NEW_STATE_SHA256=$(Sha $signedState)"
    Write-Host 'SIGNED_BUNDLE_UPLOADED=NO'
    Write-Host 'PRIVATE_KEY_EXPORTED=NO'
    Write-Host 'PRODUCTION_MODIFIED=NO'
    Write-Host 'FWD09F_PREPARE_COMPLETE=YES'
}
finally {
    if ($null -ne $Lock) { $Lock.Dispose() }
    if ($null -ne $Private) { $Private.Dispose() }
    if ($null -ne $Public) { $Public.Dispose() }
}
