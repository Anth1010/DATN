function Invoke-DatnAR {
    param(
        [string]$Line,
        [string[]]$AllowedIPs,
        [hashtable]$Ops
    )

    $ErrorActionPreference = 'Stop'
    $IP = ''
    $Name = ''
    $CreatedAttempt = $false
    $Phase = 'INPUT'

    try {
        if ([string]::IsNullOrWhiteSpace($Line)) {
            throw 'EMPTY_INPUT'
        }

        $Data = $Line | ConvertFrom-Json
        $Command = $Data.command
        $RawIP = $Data.parameters.alert.data.srcip

        if ($Command -isnot [string]) {
            throw 'INVALID_COMMAND_TYPE'
        }

        if ($Command -cnotin @('add','delete')) {
            throw 'UNSUPPORTED_COMMAND'
        }

        if ($RawIP -isnot [string]) {
            throw 'INVALID_SRCIP_TYPE'
        }

        $Parsed = $null

        if (-not [Net.IPAddress]::TryParse($RawIP,[ref]$Parsed)) {
            throw 'INVALID_SRCIP'
        }

        if ($Parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
            throw 'IPV4_REQUIRED'
        }

        if ($Parsed.ToString() -cne $RawIP) {
            throw 'NON_CANONICAL_SRCIP'
        }

        $IP = $Parsed.ToString()

        if ($IP -notin $AllowedIPs) {
            & ($Ops.Log) "POLICY_DENIED IP=$IP"
            return 0
        }

        $Name = "DATN-WinSSH-AR-$IP"
        $Display = "Wazuh-Block-$IP"

        if ($Command -ceq 'add') {

            $Phase = 'CHECK_KEYS'

            $Message = @{
                version = 1
                origin = @{
                    name = 'block-ssh-attacker'
                    module = 'active-response'
                }
                command = 'check_keys'
                parameters = @{
                    keys = @($IP)
                }
            } | ConvertTo-Json -Compress -Depth 5

            & ($Ops.Send) $Message

            $Reply = & ($Ops.Read)

            if ([string]::IsNullOrWhiteSpace($Reply)) {
                throw 'NO_EXEC_RESPONSE'
            }

            $Response = $Reply | ConvertFrom-Json

            if ($Response.command -ceq 'abort') {
                & ($Ops.Log) "ABORTED IP=$IP"
                return 0
            }

            if ($Response.command -cne 'continue') {
                throw 'UNEXPECTED_RESPONSE'
            }

            $Phase = 'LOOKUP'

            $Existing = & ($Ops.Get) $Name

            if ($null -ne $Existing) {

                if (-not $Existing.Owned) {
                    throw 'RULE_OWNERSHIP_CONFLICT'
                }

                $Phase = 'EXISTING_VERIFY'

                if (-not (& ($Ops.Verify) $Name $IP)) {
                    throw 'EXISTING_RULE_INVALID'
                }

                & ($Ops.Log) "ALREADY_BLOCKED IP=$IP RULE=$Display"
                return 0
            }

            $Phase = 'CREATE'
            $CreatedAttempt = $true

            & ($Ops.Create) $Name $Display $IP

            $Phase = 'VERIFY'

            if (-not (& ($Ops.Verify) $Name $IP)) {
                throw 'FIREWALL_BLOCK_VERIFICATION_FAILED'
            }

            $Phase = 'LOG'

            & ($Ops.Log) "BLOCKED IP=$IP RULE=$Display"

            $CreatedAttempt = $false

            return 0
        }

        $Phase = 'DELETE_LOOKUP'

        $Existing = & ($Ops.Get) $Name

        if ($null -eq $Existing) {
            & ($Ops.Log) "ALREADY_UNBLOCKED IP=$IP RULE=$Display"
            return 0
        }

        if (-not $Existing.Owned) {
            throw 'RULE_OWNERSHIP_CONFLICT'
        }

        $Phase = 'DELETE'

        & ($Ops.Remove) $Name

        if ($null -ne (& ($Ops.Get) $Name)) {
            throw 'FIREWALL_UNBLOCK_VERIFICATION_FAILED'
        }

        & ($Ops.Log) "UNBLOCKED IP=$IP RULE=$Display"

        return 0
    }
    catch {

        $Rollback = 'NOT_REQUIRED'

        if ($CreatedAttempt) {

            try {
                $Current = & ($Ops.Get) $Name

                if ($null -ne $Current) {

                    if (-not $Current.Owned) {
                        throw 'ROLLBACK_OWNERSHIP_CONFLICT'
                    }

                    & ($Ops.Remove) $Name
                }

                if ($null -ne (& ($Ops.Get) $Name)) {
                    throw 'ROLLBACK_RULE_REMAINING'
                }

                $Rollback = 'PASS'
            }
            catch {
                $Rollback = 'FAIL'
            }
        }

        try {
            & ($Ops.Log) "ERROR PHASE=$Phase IP=$IP ROLLBACK=$Rollback"
        }
        catch {}

        return 1
    }
}

$ErrorActionPreference = 'Stop'

$AllowedIPs = @('192.168.56.10')

$LogFile = 'C:\Program Files (x86)\ossec-agent\active-response\block-ssh-attacker.log'

$OwnerMarker = 'DATN-WINSSH-AR-V2'

function Get-DatnRule {
    param(
        [string]$Name,
        [string]$Store = 'PersistentStore'
    )

    try {
        $Rules = @(
            Get-NetFirewallRule `
                -Name $Name `
                -PolicyStore $Store `
                -ErrorAction Stop |
            Where-Object { $_.Name -ceq $Name }
        )
    }
    catch {
        if (
            $_.CategoryInfo.Category -eq
                [System.Management.Automation.ErrorCategory]::ObjectNotFound -and
            $_.FullyQualifiedErrorId -cin @(
                'CmdletizationQuery_NotFound_Name,Get-NetFirewallRule',
                'CmdletizationQuery_NotFound_InstanceID,Get-NetFirewallRule'
            )
        ) {
            $Rules = @()
        }
        else {
            throw
        }
    }

    if ($Rules.Count -gt 1) {
        throw 'AMBIGUOUS_FIREWALL_RULE'
    }

    if ($Rules.Count -eq 1) {
        return $Rules[0]
    }
}

$Ops = @{
    Send = {
        param($Message)
        [Console]::Out.WriteLine($Message)
        [Console]::Out.Flush()
    }

    Read = {
        [Console]::In.ReadLine()
    }

    Log = {
        param($Message)
        $Time = Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'
        Add-Content -LiteralPath $LogFile -Value "$Time | $Message"
    }

    Get = {
        param($Name)

        $R = Get-DatnRule -Name $Name

        if ($null -ne $R) {
            [pscustomobject]@{
                Owned = ($R.Description -ceq $OwnerMarker)
            }
        }
        else {
            $Active = Get-DatnRule -Name $Name -Store 'ActiveStore'

            if ($null -ne $Active) {
                throw 'ACTIVE_STORE_ONLY_RULE_CONFLICT'
            }
        }
    }

    Create = {
        param($Name,$Display,$IP)

        New-NetFirewallRule `
            -Name $Name `
            -DisplayName $Display `
            -Description $OwnerMarker `
            -Direction Inbound `
            -Action Block `
            -Enabled True `
            -RemoteAddress $IP `
            -Protocol TCP `
            -LocalPort 22 `
            -Profile Any `
            -PolicyStore PersistentStore `
            -ErrorAction Stop | Out-Null
    }

    Verify = {
        param($Name,$IP)

        foreach ($Store in @('PersistentStore','ActiveStore')) {

            $R = Get-DatnRule -Name $Name -Store $Store

            if ($null -eq $R) {
                return $false
            }

            if (
                $R.Description -cne $OwnerMarker -or
                [string]$R.Enabled -ne 'True' -or
                [string]$R.Direction -ne 'Inbound' -or
                [string]$R.Action -ne 'Block' -or
                [string]$R.Profile -ne 'Any'
            ) {
                return $false
            }

            $PortFilter = @(
                $R | Get-NetFirewallPortFilter -ErrorAction Stop
            )

            if ($PortFilter.Count -ne 1) {
                return $false
            }

            if ([string]$PortFilter[0].Protocol -notin @('TCP','6')) {
                return $false
            }

            $LocalPorts = @($PortFilter[0].LocalPort)

            if (
                $LocalPorts.Count -ne 1 -or
                [string]$LocalPorts[0] -ne '22'
            ) {
                return $false
            }

            $Filter = @(
                $R | Get-NetFirewallAddressFilter -ErrorAction Stop
            )

            if ($Filter.Count -ne 1) {
                return $false
            }

            $Remote = @($Filter[0].RemoteAddress)

            if ($Remote.Count -ne 1) {
                return $false
            }

            if ($Remote[0] -notin @($IP,"$IP/32")) {
                return $false
            }
        }

        return $true
    }

    Remove = {
        param($Name)

        $R = Get-DatnRule -Name $Name

        if ($null -eq $R) {
            return
        }

        if ($R.Description -cne $OwnerMarker) {
            throw 'REMOVE_OWNERSHIP_CONFLICT'
        }

        Remove-NetFirewallRule `
            -Name $Name `
            -PolicyStore PersistentStore `
            -ErrorAction Stop

        $Absent = $false

        for ($Attempt = 0; $Attempt -lt 5; $Attempt++) {
            $Persistent = Get-DatnRule -Name $Name -Store 'PersistentStore'
            $Active = Get-DatnRule -Name $Name -Store 'ActiveStore'

            if ($null -eq $Persistent -and $null -eq $Active) {
                $Absent = $true
                break
            }

            Start-Sleep -Milliseconds 200
        }

        if (-not $Absent) {
            throw 'FIREWALL_REMOVE_POSTCHECK_FAILED'
        }
    }
}

$Mutex = $null
$Locked = $false
$RC = 1

try {
    $Line = [Console]::In.ReadLine()

    $Mutex = New-Object System.Threading.Mutex(
        $false,
        'Global\DATN-WinSSH-AR-V2'
    )

    try {
        $Locked = $Mutex.WaitOne(3000)
    }
    catch [System.Threading.AbandonedMutexException] {
        $Locked = $true
    }

    if (-not $Locked) {
        throw 'AR_LOCK_TIMEOUT'
    }

    $RC = Invoke-DatnAR `
        -Line $Line `
        -AllowedIPs $AllowedIPs `
        -Ops $Ops
}
catch {
    try {
        & ($Ops.Log) 'ERROR PHASE=ENTRY'
    }
    catch {}

    $RC = 1
}
finally {
    if ($Locked -and $null -ne $Mutex) {
        $Mutex.ReleaseMutex()
    }

    if ($null -ne $Mutex) {
        $Mutex.Dispose()
    }
}

exit $RC
