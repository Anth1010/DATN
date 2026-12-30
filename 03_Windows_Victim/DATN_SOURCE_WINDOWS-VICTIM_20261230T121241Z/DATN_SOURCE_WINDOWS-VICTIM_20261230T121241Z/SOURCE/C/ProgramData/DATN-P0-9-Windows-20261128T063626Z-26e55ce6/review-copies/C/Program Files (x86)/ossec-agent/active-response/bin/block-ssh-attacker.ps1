$ErrorActionPreference = "Stop"

$LogFile = "C:\Program Files (x86)\ossec-agent\active-response\block-ssh-attacker.log"

function Write-ARLog {
    param([string]$Message)

    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"
    Add-Content -LiteralPath $LogFile -Value "$Timestamp | $Message"
}

try {
    $InputJson = [Console]::In.ReadLine()

    if ([string]::IsNullOrWhiteSpace($InputJson)) {
        throw "EMPTY_INPUT"
    }

    $Data = $InputJson | ConvertFrom-Json
    $Command = $Data.command
    $SrcIP = $Data.parameters.alert.data.srcip

    if ([string]::IsNullOrWhiteSpace($SrcIP)) {
        throw "SRCIP_MISSING"
    }

    $ParsedIP = $null

    if (-not [System.Net.IPAddress]::TryParse(
        $SrcIP,
        [ref]$ParsedIP
    )) {
        throw "INVALID_SRCIP"
    }

    $RuleName = "Wazuh-Block-$SrcIP"

    if ($Command -eq "add") {

        $CheckKeys = @{
            version = 1
            origin = @{
                name = "block-ssh-attacker"
                module = "active-response"
            }
            command = "check_keys"
            parameters = @{
                keys = @($SrcIP)
            }
        } | ConvertTo-Json -Compress -Depth 5

        [Console]::Out.WriteLine($CheckKeys)
        [Console]::Out.Flush()

        $ResponseJson = [Console]::In.ReadLine()

        if ([string]::IsNullOrWhiteSpace($ResponseJson)) {
            throw "NO_EXEC_RESPONSE"
        }

        $Response = $ResponseJson | ConvertFrom-Json

        if ($Response.command -eq "abort") {
            Write-ARLog "ABORTED IP=$SrcIP"
            exit 0
        }

        if ($Response.command -ne "continue") {
            throw "UNEXPECTED_RESPONSE"
        }

        Remove-NetFirewallRule `
            -DisplayName $RuleName `
            -ErrorAction SilentlyContinue

        New-NetFirewallRule `
            -DisplayName $RuleName `
            -Direction Inbound `
            -Action Block `
            -RemoteAddress $SrcIP `
            -Profile Any `
            -ErrorAction Stop | Out-Null

        $Rule = Get-NetFirewallRule `
            -DisplayName $RuleName `
            -ErrorAction Stop

        if (-not $Rule) {
            throw "FIREWALL_BLOCK_VERIFICATION_FAILED"
        }

        Write-ARLog "BLOCKED IP=$SrcIP RULE=$RuleName"
    }
    elseif ($Command -eq "delete") {

        Remove-NetFirewallRule `
            -DisplayName $RuleName `
            -ErrorAction Stop

        $Remaining = Get-NetFirewallRule `
            -DisplayName $RuleName `
            -ErrorAction SilentlyContinue

        if ($Remaining) {
            throw "FIREWALL_UNBLOCK_VERIFICATION_FAILED"
        }

        Write-ARLog "UNBLOCKED IP=$SrcIP RULE=$RuleName"
    }
    else {
        throw "UNSUPPORTED_COMMAND=$Command"
    }
}
catch {
    Write-ARLog "ERROR=$($_.Exception.Message)"
    exit 1
}
