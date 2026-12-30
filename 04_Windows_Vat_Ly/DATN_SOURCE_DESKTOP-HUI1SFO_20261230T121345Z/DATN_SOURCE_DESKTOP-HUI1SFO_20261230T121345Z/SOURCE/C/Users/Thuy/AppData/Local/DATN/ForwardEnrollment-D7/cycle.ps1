$ErrorActionPreference='Stop'
$P=Join-Path $PSScriptRoot 'windows_signer_v3.ps1'
if ((Get-FileHash -LiteralPath $P -Algorithm SHA256).Hash.ToLowerInvariant() -ne '8e48b3588f1f082b1f310a0dff7e590ccbf5dfc001376683d19ffa38bf4ec069') { throw 'SIGNER_PIN' }
$Log=Join-Path $PSScriptRoot 'last-cycle.log'
Start-Transcript -Path $Log -Force | Out-Null
try { & $P -Mode Cycle } finally { Stop-Transcript | Out-Null }
