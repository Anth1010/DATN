# DATN local file viewer; compatible syntax with Windows PowerShell 5.1.
param([switch]$List,[string]$Find='')
$ErrorActionPreference='Stop'
$Role='Windows Agent'
$Catalog=@'
{
  "01 Wazuh Agent": [
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\ossec.conf",
      "desc": "Cau hinh thu log, FIM"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\shared\\agent.conf",
      "desc": "Cau hinh tap trung"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\shared\\ar.conf",
      "desc": "Cau hinh AR"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\local_internal_options.conf",
      "desc": "Tham so noi bo"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\ossec.log",
      "desc": "Log Agent"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\active-response\\active-responses.log",
      "desc": "Log AR (neu co)"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\active-responses.log",
      "desc": "Log AR (neu co)"
    }
  ],
  "02 SSH": [
    {
      "path": "C:\\ProgramData\\ssh\\sshd_config",
      "desc": "Cau hinh OpenSSH"
    },
    {
      "path": "C:\\ProgramData\\ssh\\logs\\sshd.log",
      "desc": "Log SSH"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\active-response\\bin\\block-ssh-attacker.cmd",
      "desc": "Wrapper AR"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\active-response\\bin\\block-ssh-attacker.ps1",
      "desc": "Chan/go IP"
    }
  ],
  "03 FIM Privacy / Backup": [
    {
      "path": "C:\\DATN-Backup\\datn_privacy_backup_gate_hidden_v1.vbs",
      "desc": "Gate launcher"
    },
    {
      "path": "C:\\DATN-Backup\\datn_privacy_backup_gate_v2.exe",
      "desc": "Gate binary, metadata"
    },
    {
      "path": "C:\\DATN-Backup\\datn_privacy_backup_coordinator_v1.ps1",
      "desc": "Dieu phoi backup"
    },
    {
      "path": "C:\\DATN-Backup\\datn_privacy_backup_wakeup_v1.ps1",
      "desc": "Wakeup V1"
    },
    {
      "path": "C:\\DATN-Backup\\datn_privacy_backup_wakeup_v2.cs",
      "desc": "Wakeup V2 source neu co"
    },
    {
      "path": "C:\\DATN-Backup\\backup_upload_v4_candidate.ps1",
      "desc": "Backup V4"
    },
    {
      "path": "C:\\DATN-Backup\\privacy_metadata_signer.ps1",
      "desc": "Ky metadata"
    },
    {
      "path": "C:\\DATN-Backup\\datn_backup_integrity_verifier_v1.ps1",
      "desc": "Kiem chung"
    },
    {
      "path": "C:\\DATN-Backup\\privacy_backup_clock_v1.json",
      "desc": "Dong ho backup"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\active-response\\bin\\datn_privacy_backup_wakeup.cmd",
      "desc": "AR wakeup"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\active-response\\bin\\datn_privacy_backup_wakeup_v2.exe",
      "desc": "Binary wakeup neu co"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\active-response\\bin\\datn_privacy_backup_wakeup_v2.cs",
      "desc": "Source wakeup neu co"
    }
  ],
  "04 YARA": [
    {
      "path": "C:\\DATN-YARA-Lab\\bin\\datn_w12_yara_scanner_v2.ps1",
      "desc": "Scanner"
    },
    {
      "path": "C:\\DATN-YARA-Lab\\rules\\datn_w12_safe.yar",
      "desc": "Luat YARA"
    },
    {
      "path": "C:\\DATN-YARA-Lab\\bin\\yara64.exe",
      "desc": "Binary metadata"
    },
    {
      "path": "C:\\Program Files (x86)\\ossec-agent\\active-response\\bin\\datn-w12-yara.cmd",
      "desc": "Wrapper AR YARA"
    }
  ],
  "05 ClamAV": [
    {
      "path": "C:\\ProgramData\\DATN-ClamAV\\release-quarantine-v1\\autoscan-quarantine-v2.ps1",
      "desc": "AutoScan va cach ly"
    },
    {
      "path": "C:\\ProgramData\\DATN-ClamAV\\freshclam.conf",
      "desc": "Cau hinh cap nhat"
    },
    {
      "path": "C:\\ProgramData\\DATN-ClamAV\\bin\\datn_freshclam*.ps1",
      "desc": "Cac module FreshClam"
    },
    {
      "path": "C:\\ProgramData\\DATN-ClamAV\\logs\\*.log",
      "desc": "Log ClamAV"
    },
    {
      "path": "C:\\ProgramData\\DATN-ClamAV\\logs\\*.jsonl",
      "desc": "Ket qua JSONL"
    }
  ],
  "06 Sysmon / PowerShell / Registry / Task": [
    {
      "path": "C:\\DATN\\Configs\\sysmon-datn*.xml",
      "desc": "Cau hinh Sysmon, co the gom ban cu"
    }
  ],
  "07 IIS Web": [
    {
      "path": "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config",
      "desc": "Cau hinh IIS"
    },
    {
      "path": "C:\\inetpub\\logs\\LogFiles\\W3SVC*\\u_ex*.log",
      "desc": "Log IIS"
    }
  ]
}
'@ | ConvertFrom-Json
$MaxBytes=8MB
function Expand-Root([string]$Path) { [Environment]::ExpandEnvironmentVariables($Path) }
function Safe-File([string]$Path) {
    if ($Path -match '(?i)(?:^|[\\/])(?:\.ssh|\.gnupg|client\.keys|authorized_keys|known_hosts|[^\\/]*\.(?:key|pem|pfx|p12|bin)|id_(?:rsa|ed25519)[^\\/]*|\.env)(?:$|[\\/])') { return $false }
    try {
        $f=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($f.PSIsContainer) { return $false }
        if (($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        $parent=$f.Directory
        while ($null -ne $parent) {
            if (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
            $parent=$parent.Parent
        }
        return $true
    } catch { return $false }
}
function Protect-Text([string]$Text) {
    $Text=[regex]::Replace($Text,'(?is)-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?-----END [^-\r\n]*PRIVATE KEY-----','[PRIVATE KEY REDACTED]')
    $Text=[regex]::Replace($Text,'(?is)<(password|api_key|auth|token|secret|private_key|key)\b[^>]*>.*?</\1\s*>','<redacted/>')
    $Text=[regex]::Replace($Text,'(?im)^.*(?:password|passwd|api[_-]?key|app[_-]?password|smtp[_-]?(?:pass|secret)|client[_-]?secret|authorization|private[_-]?key|access[_-]?token|secret[_-]?key|hmac[_-]?key)["'']?\s*[:=].*$','[REDACTED: possible credential]')
    $Text=[regex]::Replace($Text,'(?im)^.*(?:Bearer\s+\S+|AIza[0-9A-Za-z_-]{20,}|-----BEGIN .*PRIVATE KEY-----).*$','[REDACTED: possible credential]')
    return [regex]::Replace($Text,'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]','?')
}
function Get-CatalogItems([string]$Group,[string]$Query) {
    $seen=@{}; $result=@()
    foreach ($g in $Catalog.PSObject.Properties) {
        if ($Group -and $g.Name -ne $Group) { continue }
        foreach ($row in $g.Value) {
            $pat=Expand-Root $row.path
            $hits=@(Get-Item -Path $pat -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | Sort-Object FullName)
            if ($hits.Count -eq 0) { $paths=@($pat) } else { $paths=@($hits | ForEach-Object {$_.FullName}) }
            foreach ($p in $paths) {
                if ($seen.ContainsKey($p) -or ($Query -and ($p+' '+$row.desc+' '+$g.Name).IndexOf($Query,[StringComparison]::OrdinalIgnoreCase) -lt 0)) { continue }
                $seen[$p]=$true
                $result+= [pscustomobject]@{Path=$p;Desc=$row.desc;OK=(Safe-File $p)}
            }
        }
    }
    return $result
}
function Show-Items($Items) {
    $i=0
    foreach ($item in $Items) {
        $i++; $status='MISSING/BLOCKED'; if ($item.OK) {$status='OK'}
        Write-Host ("{0,3} [{1}] {2}" -f $i,$status,$item.Desc)
        Write-Host ('    '+$item.Path)
    }
    Write-Host ('Tong: '+@($Items).Count)
}
function Show-Paged([string[]]$Lines) {
    for ($i=0;$i -lt $Lines.Count;$i++) {
        Write-Host $Lines[$i]
        if (($i+1)%40 -eq 0 -and $i+1 -lt $Lines.Count) {
            if ((Read-Host 'Enter: tiep | q: dung') -eq 'q') { break }
        }
    }
}
function Read-View([string]$Path) {
    if (-not (Safe-File $Path)) { throw 'FILE_NOT_ALLOWED_OR_MISSING' }
    $f=Get-Item -LiteralPath $Path
    Write-Host ('PATH='+$f.FullName)
    Write-Host ('SIZE='+$f.Length)
    Write-Host ('MTIME_UTC='+$f.LastWriteTimeUtc.ToString('o'))
    if ($f.Length -le $MaxBytes) {
        Write-Host ('SHA256='+(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash)
    }
    if ($f.Extension -in '.exe','.dll','.bundle','.evtx','.zip','.cld','.cvd') { Write-Host 'Binary: metadata only.';return }
    $mode=Read-Host '1 Doc file | 2 200 dong cuoi | 3 Tim chu | 0 Quay lai'
    if ($mode -eq '0' -or -not $mode) { return }
    if ($mode -eq '2') {
        # Get-Content -Tail reads text only, does not execute it.
        $raw=(Get-Content -LiteralPath $Path -Tail 200) -join "`n"
        Show-Paged ((Protect-Text $raw) -split "`r?`n")
        return
    }
    if ($f.Length -gt $MaxBytes) {Write-Host 'File qua lon; dung mode 2.';return}
    $raw=[IO.File]::ReadAllText($Path)
    if ($raw.IndexOf([char]0) -ge 0) {Write-Host 'Binary: metadata only.';return}
    $lines=(Protect-Text $raw) -split "`r?`n"
    $q=''; if ($mode -eq '3') {$q=Read-Host 'Tu khoa';if (-not $q){return}}
    if ($mode -notin '1','3') {return}
    $output=@()
    for ($i=0;$i -lt $lines.Count;$i++) {
        if ($mode -eq '1' -or $lines[$i].IndexOf($q,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $output+=('{0,5} {1}' -f ($i+1),$lines[$i])
        }
    }
    Show-Paged $output
}
function File-Menu($Items) {
    Show-Items $Items
    while ($true) {
        $v=Read-Host 'So file (0 quay lai)'
        if ($v -eq '0' -or -not $v) {return}
        $n=0
        if (-not [int]::TryParse($v,[ref]$n) -or $n -lt 1 -or $n -gt @($Items).Count) {continue}
        $it=@($Items)[$n-1]
        if (-not $it.OK) {Write-Host 'Khong ton tai hoac bi chan.';continue}
        try {Read-View $it.Path} catch {Write-Host ('Loi doc: '+$_.Exception.Message)}
    }
}
function Event-Menu {
    $channels=@('Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational','OpenSSH/Operational','Security','System')
    for ($i=0;$i -lt $channels.Count;$i++) {Write-Host ("{0} {1}" -f ($i+1),$channels[$i])}
    $v=Read-Host 'Kenh log'; $n=0
    if (-not [int]::TryParse($v,[ref]$n) -or $n -lt 1 -or $n -gt $channels.Count) {return}
    $ch=$channels[$n-1]
    $f=@{LogName=$ch};$id=Read-Host 'Event ID (Enter tat ca)';$num=0
    if ($id) {if (-not [int]::TryParse($id,[ref]$num) -or $num -lt 0){return};$f.Id=$num}
    $v=Read-Host 'So ket qua moi nhat (Enter 20, 1..1000)';$limit=20
    if ($v -and (-not [int]::TryParse($v,[ref]$limit) -or $limit -lt 1 -or $limit -gt 1000)){return}
    try {
        $info=Get-WinEvent -ListLog $ch
        Write-Host ('CHANNEL='+$ch);Write-Host ('EVTX_PATH='+(Expand-Root $info.LogFilePath))
        $events=@(Get-WinEvent -FilterHashtable $f -MaxEvents $limit -ErrorAction Stop)
        foreach ($e in $events) {
            Write-Host ("EVENT_ID={0} RECORD_ID={1} TIME={2} CHANNEL={3}" -f $e.Id,$e.RecordId,$e.TimeCreated,$ch)
            Write-Host (Protect-Text ([string]$e.Message))
        }
        Write-Host ('SHOWN='+$events.Count)
    } catch {Write-Host ('Loi hoac khong co event: '+$_.Exception.Message)}
}
if ($List -or $Find) {Show-Items @(Get-CatalogItems '' $Find);return}
$groups=@($Catalog.PSObject.Properties | ForEach-Object {$_.Name})
while ($true) {
    Write-Host ("`n=== DATN CHI DOC — "+$Role+' ===')
    for ($i=0;$i -lt $groups.Count;$i++) {Write-Host ("{0,2} {1}" -f ($i+1),$groups[$i])}
    Write-Host 'F Tim file | 0 Thoat'
    if ($Role -eq 'Windows Agent') {Write-Host 'E Tra cuu Windows Event Log'}
    $v=Read-Host 'Chon'
    if ($v -eq '0') {break}
    if ($v -eq 'f') {File-Menu @(Get-CatalogItems '' (Read-Host 'Ten file/tu khoa'));continue}
    if ($v -eq 'e' -and $Role -eq 'Windows Agent') {Event-Menu;continue}
    $n=0
    if ([int]::TryParse($v,[ref]$n) -and $n -ge 1 -and $n -le $groups.Count) {
        File-Menu @(Get-CatalogItems $groups[$n-1] '')
    }
}
