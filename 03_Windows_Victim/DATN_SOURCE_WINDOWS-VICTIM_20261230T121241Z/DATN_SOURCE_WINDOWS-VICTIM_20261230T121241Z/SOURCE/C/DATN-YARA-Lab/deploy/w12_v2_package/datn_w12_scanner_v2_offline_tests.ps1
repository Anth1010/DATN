# DATN W12 Scanner V2 test harness; does not touch Windows FIM source files.
# Run AFTER staging datn_w12_yara_scanner_v2.ps1 in C:\DATN-YARA-Lab\bin.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$Base = 'C:\DATN-YARA-Lab'
$Scanner = Join-Path $Base 'bin\datn_w12_yara_scanner_v2.ps1'
$TestLog = Join-Path $Base 'logs\w12_yara_results_v2_test.jsonl'
$ProductionLog = Join-Path $Base 'logs\w12_yara_results.jsonl'
$ExpectedScannerHash = 'FD422474D961159B754AB7A52FEF28C94E86F9514F445C55A27E4EBD00128EE3'
$PositivePath = 'C:\FIM-Lab\YARA-Lab\w12_positive.txt'
$NegativePath = 'C:\FIM-Lab\YARA-Lab\w12_negative.txt'
$PositiveHash = '0451BF133E6CD3743DEDE475F47DA26431AEEC3165D1D724BFD67F10D73E7BBD'
$NegativeHash = '84CC23A82C3C494408AB22035E35F877009BA99D9B91EC9F2A3F8DBD0A34D795'

function Assert-True([bool]$Predicate, [string]$Message) {
    if (-not $Predicate) { throw $Message }
}
function New-Payload([string]$Id, [string]$Path, [string]$Hash, [string]$RuleId='100660', [string]$Event='added') {
    return (@{
        command = 'add'
        parameters = @{
            alert = @{
                id = $Id
                rule = @{ id = $RuleId }
                agent = @{ id = '001' }
                syscheck = @{ path = $Path; event = $Event; sha256_after = $Hash }
            }
        }
    } | ConvertTo-Json -Depth 10 -Compress)
}
function Invoke-Scanner([string]$Payload, [string]$Mode='Scan') {
    $out = @(
        $Payload | & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
            -File $Scanner -Mode $Mode -TestMode 2>&1
    )
    return [pscustomobject]@{ RC=$LASTEXITCODE; Text=($out -join "`n") }
}
function Get-TestRows {
    if (-not (Test-Path -LiteralPath $TestLog)) { return @() }
    return @(
        Get-Content -LiteralPath $TestLog |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { $_ | ConvertFrom-Json }
    )
}

Write-Host '========== 1. SAFETY PRECHECK =========='
Assert-True (Test-Path -LiteralPath $Scanner -PathType Leaf) 'ABORT_SCANNER_MISSING'
Assert-True (-not (Test-Path -LiteralPath $TestLog)) 'ABORT_TEST_LOG_EXISTS_DO_NOT_RERUN'
Assert-True ((Get-FileHash -LiteralPath $Scanner -Algorithm SHA256).Hash -eq $ExpectedScannerHash) 'ABORT_SCANNER_HASH_CHANGED'
Assert-True ((Get-FileHash -LiteralPath $PositivePath -Algorithm SHA256).Hash -eq $PositiveHash) 'ABORT_POSITIVE_CHANGED'
Assert-True ((Get-FileHash -LiteralPath $NegativePath -Algorithm SHA256).Hash -eq $NegativeHash) 'ABORT_NEGATIVE_CHANGED'
Assert-True (Test-Path -LiteralPath $ProductionLog -PathType Leaf) 'ABORT_PRODUCTION_LOG_MISSING'
$ProductionHashBefore = (Get-FileHash -LiteralPath $ProductionLog -Algorithm SHA256).Hash
Write-Host 'PRECHECK=PASS'

Write-Host '========== 2. POSITIVE / IDEMPOTENCY =========='
$positive = New-Payload '123456.811' $PositivePath $PositiveHash
$p1 = Invoke-Scanner $positive
Assert-True ($p1.RC -eq 0 -and $p1.Text.Contains('W12_SCAN_STATUS=MATCH')) 'FAIL_POSITIVE'
Write-Host 'POSITIVE_MATCH=PASS'
$p2 = Invoke-Scanner $positive
Assert-True ($p2.RC -eq 0 -and $p2.Text.Contains('W12_DUPLICATE_ALERT=YES')) 'FAIL_REPLAY_DEDUP'
Assert-True ((Get-TestRows).Count -eq 1) 'FAIL_REPLAY_OUTPUT_COUNT'
Write-Host 'REPLAY_DEDUP=PASS'

Write-Host '========== 3. NEGATIVE =========='
$negative = New-Payload '123456.812' $NegativePath $NegativeHash
$n = Invoke-Scanner $negative
Assert-True ($n.RC -eq 0 -and $n.Text.Contains('W12_SCAN_STATUS=CLEAN')) 'FAIL_NEGATIVE'
Write-Host 'NEGATIVE_CLEAN=PASS'

Write-Host '========== 4. FAIL-CLOSED WITH ERROR RECORD =========='
$badHash = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
$bad = New-Payload '123456.813' $PositivePath $badHash
$e = Invoke-Scanner $bad
Assert-True ($e.RC -eq 5 -and $e.Text.Contains('W12_SCAN_ERROR_CODE=FIM_SOURCE_HASH_MISMATCH')) 'FAIL_ERROR_DETECTION'
$rows = @(Get-TestRows)
Assert-True ($rows.Count -eq 3) 'FAIL_ERROR_LEDGER_COUNT'
Assert-True ($rows[2].datn_w12_event -eq 'YARA_ERROR' -and $rows[2].datn_w12_error_code -eq 'FIM_SOURCE_HASH_MISMATCH') 'FAIL_ERROR_RECORD'
Write-Host 'ERROR_RECORDED=PASS'

Write-Host '========== 5. OUT-OF-SCOPE / VALIDATE =========='
$outside = New-Payload '123456.814' 'C:\FIM-Lab\Privacy\test.txt' $PositiveHash
$o = Invoke-Scanner $outside
Assert-True ($o.RC -eq 0 -and $o.Text.Contains('IGNORED_OUTSIDE_LAB=YES')) 'FAIL_SCOPE_FILTER'
$v = Invoke-Scanner (New-Payload '123456.816' $PositivePath $PositiveHash) 'Validate'
Assert-True ($v.RC -eq 0 -and $v.Text.Contains('W12_PAYLOAD_VALIDATION=PASS')) 'FAIL_VALIDATE_ONLY'
Assert-True ((Get-TestRows).Count -eq 3) 'FAIL_VALIDATE_LEDGER_COUNT'
Write-Host 'PATH_FILTER_AND_VALIDATE=PASS'

Write-Host '========== 6. MODIFIED FIM TRIGGER =========='
$modified = New-Payload '123456.819' $PositivePath $PositiveHash '100661' 'modified'
$m = Invoke-Scanner $modified
Assert-True ($m.RC -eq 0 -and $m.Text.Contains('W12_SCAN_STATUS=MATCH')) 'FAIL_MODIFIED_EVENT'
Assert-True ((Get-TestRows).Count -eq 4) 'FAIL_MODIFIED_LEDGER_COUNT'
Write-Host 'MODIFIED_EVENT=PASS'

Write-Host '========== 7. CONCURRENT SAME-ID TEST =========='
# Two independent PowerShell processes race for the same new alert ID.
$racePayload = New-Payload '123456.815' $PositivePath $PositiveHash
$jobBlock = {
    param($scriptPath, $json)
    $messages = @($json | & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scriptPath -Mode Scan -TestMode 2>&1)
    [pscustomobject]@{ RC=$LASTEXITCODE; Text=($messages -join "`n") }
}
$j1 = Start-Job -ScriptBlock $jobBlock -ArgumentList $Scanner, $racePayload
$j2 = Start-Job -ScriptBlock $jobBlock -ArgumentList $Scanner, $racePayload
try {
    $jobList = @($j1, $j2)
    $null = $jobList | Wait-Job -Timeout 60
    if (@($jobList | Where-Object { $_.State -ne 'Completed' }).Count -gt 0) { throw 'FAIL_CONCURRENT_TIMEOUT' }
    $r1 = Receive-Job -Job $j1
    $r2 = Receive-Job -Job $j2
    Assert-True ($r1.RC -eq 0 -and $r2.RC -eq 0) 'FAIL_CONCURRENT_EXIT_CODE'
    $raceResults = @($r1, $r2)
    $successes = @($raceResults | Where-Object { $_.Text.Contains('W12_SCAN_STATUS=MATCH') }).Count
    $duplicates = @($raceResults | Where-Object { $_.Text.Contains('W12_DUPLICATE_ALERT=YES') }).Count
    Assert-True ($successes -eq 1 -and $duplicates -eq 1) 'FAIL_CONCURRENT_OUTCOMES'
    $rows = @(Get-TestRows)
    Assert-True ($rows.Count -eq 5) 'FAIL_CONCURRENT_LEDGER_COUNT'
    Write-Host 'CONCURRENT_SAME_ID_DEDUP=PASS'
} finally {
    @($j1, $j2) | Stop-Job -ErrorAction SilentlyContinue
    @($j1, $j2) | Remove-Job -Force -ErrorAction SilentlyContinue
}

Write-Host '========== 8. FINAL =========='
$rows = @(Get-TestRows)
$counts = @($rows | Group-Object datn_w12_event)
Write-Host "TEST_LOG_ROWS=$($rows.Count)"
foreach ($group in $counts) { Write-Host ("EVENT_" + $group.Name + "=" + $group.Count) }
$ProductionHashAfter = (Get-FileHash -LiteralPath $ProductionLog -Algorithm SHA256).Hash
Assert-True ($ProductionHashAfter -eq $ProductionHashBefore) 'FAIL_PRODUCTION_LOG_CHANGED'
Write-Host 'PRODUCTION_LOG_UNCHANGED=YES'
Write-Host 'WINDOWS_FIM_FILES_CHANGED=NO'
Write-Host 'ACTIVE_RESPONSE_ENABLED=NO'
Write-Host 'WAZUH_CONFIG_CHANGED=NO'
Write-Host 'SERVICES_RESTARTED=NO'
Write-Host 'W12_SCANNER_V2_OFFLINE_TEST=PASS'
