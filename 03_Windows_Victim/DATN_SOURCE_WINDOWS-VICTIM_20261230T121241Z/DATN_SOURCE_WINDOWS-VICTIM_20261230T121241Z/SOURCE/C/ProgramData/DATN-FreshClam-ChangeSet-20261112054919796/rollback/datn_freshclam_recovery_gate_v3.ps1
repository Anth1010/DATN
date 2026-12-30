[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$base='C:\ProgramData\DATN-ClamAV'
$state=Join-Path $base 'state'
$journal=Join-Path $state 'freshclam-v3-transaction.json'
$probe=Join-Path $state 'freshclam-recovery-smoke-once.flag'
$worker=Join-Path $base 'bin\datn_freshclam_recovery_v2_candidate.ps1'
$v5=Join-Path $base 'bin\datn_clamav_auto_v5_recovery_guard_candidate.ps1'
$workerSHA='A7DB81B0A9C394E3F51258439B829B8E6EFC5739669B753C0FA993FB29EE2B2E'
$v5SHA='40E2D34FDE59C3D10D854EFFC8DA7F20C3C29D32994DB7C10724ED73A971BBB0'
$log=Join-Path $base 'logs\freshclam-recovery-task-last.log'
try {
    $pending=Test-Path -LiteralPath $journal -PathType Leaf
    $smoke=Test-Path -LiteralPath $probe -PathType Leaf
    if (-not ($pending -or $smoke)) { exit 0 }
    if ((Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -ne $workerSHA) { throw 'RECOVERY_WORKER_HASH_MISMATCH' }
    if ((Get-FileHash -LiteralPath $v5 -Algorithm SHA256).Hash -ne $v5SHA) { throw 'SCANNER_V5_HASH_MISMATCH' }
    $exe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $output=@(& $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $worker -Recover -ApprovedForProduction 2>&1 | ForEach-Object { [string]$_ })
    $code=$LASTEXITCODE
    $lines=@('DATN_RECOVERY_GATE_UTC='+[datetime]::UtcNow.ToString('o'),'PENDING='+$pending,'SMOKE='+$smoke,'EXIT_CODE='+$code) + $output
    [IO.File]::WriteAllLines($log,[string[]]$lines,(New-Object Text.UTF8Encoding($false)))
    if ($code -ne 0) { exit 2 }
    if ($smoke -and (Test-Path -LiteralPath $probe)) { Remove-Item -LiteralPath $probe -Force -ErrorAction Stop }
    exit 0
}
catch {
    try { [IO.File]::AppendAllText($log,"`nRECOVERY_GATE_ERROR="+$_.Exception.Message+"`n") } catch {}
    exit 2
}