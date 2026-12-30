function Test-DatnRule {
    param($Rule,[string]$Name,[string]$IP)

    return (
        $null -ne $Rule -and
        $Rule.Name -ceq $Name -and
        $Rule.Group -ceq 'DATN-WinSSH-AR-v2' -and
        $Rule.DisplayName -ceq "Wazuh-Block-$IP" -and
        $Rule.RemoteAddress -ceq $IP -and
        $Rule.Direction -eq 'Inbound' -and
        $Rule.Action -eq 'Block' -and
        $Rule.Protocol -eq 'TCP' -and
        $Rule.LocalPort -eq '22' -and
        $Rule.Enabled -eq $true -and
        $Rule.Profile -eq 'Any'
    )
}

function Invoke-DatnAR {
    param(
        [string]$InputLine,
        [hashtable]$Ops,
        [string[]]$ProtectedIPs
    )

    $ErrorActionPreference = 'Stop'

    try {
        if ([string]::IsNullOrWhiteSpace($InputLine)) {
            throw 'EMPTY_INPUT'
        }

        $D = $InputLine | ConvertFrom-Json -ErrorAction Stop

        if ($D.version -ne 1) {
            throw 'INVALID_VERSION'
        }

        $Command = $D.command

        if ($Command -isnot [string] -or
            $Command -cnotin @('add','delete')) {
            throw 'UNSUPPORTED_COMMAND'
        }

        if ([string]$D.parameters.alert.rule.id -ne '100103') {
            throw 'WRONG_RULE_ID'
        }

        if ([string]$D.parameters.alert.agent.id -ne '001') {
            throw 'WRONG_AGENT_ID'
        }

        $IP = $D.parameters.alert.data.srcip

        if ($IP -isnot [string]) {
            throw 'INVALID_SRCIP_TYPE'
        }

        if ($IP -cnotmatch '^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$') {
            throw 'INVALID_IPV4_FORMAT'
        }

        $Octets = @($IP.Split('.') | ForEach-Object { [int]$_ })

        if (@($Octets | Where-Object { $_ -gt 255 }).Count -gt 0) {
            throw 'INVALID_IPV4_OCTET'
        }

        $Parsed = $null

        if (-not [Net.IPAddress]::TryParse($IP,[ref]$Parsed)) {
            throw 'INVALID_SRCIP'
        }

        if ($Parsed.ToString() -cne $IP) {
            throw 'NONCANONICAL_SRCIP'
        }

        if (
            $Octets[0] -eq 0 -or
            $Octets[0] -eq 127 -or
            $Octets[0] -ge 224 -or
            ($Octets[0] -eq 169 -and $Octets[1] -eq 254)
        ) {
            throw 'SPECIAL_ADDRESS_REJECTED'
        }

        if ($IP -in $ProtectedIPs) {
            throw 'PROTECTED_IP'
        }

        $Name = "DATN-WinSSH-$IP"

        if ($Command -eq 'add') {

            $Request = @{
                version = 1
                origin = @{
                    name = 'block-ssh-attacker'
                    module = 'active-response'
                }
                command = 'check_keys'
                parameters = @{ keys = @($IP) }
            } | ConvertTo-Json -Compress -Depth 5

            $null = & ($Ops.Handshake) $Request

            $ResponseLine = & ($Ops.Response)

            if ([string]::IsNullOrWhiteSpace($ResponseLine)) {
                throw 'NO_EXEC_RESPONSE'
            }

            $Response = $ResponseLine | ConvertFrom-Json

            if ($Response.version -ne 1) {
                throw 'INVALID_RESPONSE_VERSION'
            }

            if ($Response.command -ceq 'abort') {
                return [pscustomobject]@{
                    Exit=0
                    Reason='ABORTED'
                }
            }

            if ($Response.command -cne 'continue') {
                throw 'UNEXPECTED_RESPONSE'
            }
        }

        $Existing = & ($Ops.Read) $Name

        if ($null -ne $Existing) {

            if (-not (Test-DatnRule $Existing $Name $IP)) {
                throw 'EXISTING_RULE_CONFLICT'
            }

            if ($Command -eq 'add') {
                return [pscustomobject]@{
                    Exit=0
                    Reason='ALREADY_BLOCKED'
                }
            }

            $null = & ($Ops.RemoveOwned) $Name $IP

            $Remaining = & ($Ops.Read) $Name

            if ($null -ne $Remaining) {
                throw 'UNBLOCK_VERIFICATION_FAILED'
            }

            return [pscustomobject]@{
                Exit=0
                Reason='UNBLOCKED'
            }
        }

        if ($Command -eq 'delete') {
            return [pscustomobject]@{
                Exit=0
                Reason='ALREADY_UNBLOCKED'
            }
        }

        try {
            $null = & ($Ops.Create) $Name $IP

            $Created = & ($Ops.Read) $Name

            if (-not (Test-DatnRule $Created $Name $IP)) {
                throw 'BLOCK_VERIFICATION_FAILED'
            }
        }
        catch {
            $Cause = $_.Exception.Message

            try {
                $null = & ($Ops.RemoveOwned) $Name $IP

                if ($null -ne (& ($Ops.Read) $Name)) {
                    throw 'ROLLBACK_RULE_REMAINS'
                }
            }
            catch {
                throw "ROLLBACK_FAILED:$Cause"
            }

            throw "CREATE_ROLLED_BACK:$Cause"
        }

        return [pscustomobject]@{
            Exit=0
            Reason='BLOCKED'
        }
    }
    catch {
        return [pscustomobject]@{
            Exit=1
            Reason=$_.Exception.Message
        }
    }
}