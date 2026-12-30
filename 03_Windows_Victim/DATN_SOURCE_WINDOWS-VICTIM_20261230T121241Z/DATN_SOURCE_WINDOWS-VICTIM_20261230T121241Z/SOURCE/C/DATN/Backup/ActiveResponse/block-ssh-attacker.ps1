$logFile = "C:\Program Files (x86)\ossec-agent\active-response\block-ssh-attacker.log"

try {
    # Nhận JSON đầu tiên từ Wazuh
    $inputJson = [Console]::In.ReadLine()

    if ([string]::IsNullOrWhiteSpace($inputJson)) {
        exit 1
    }

    $data = $inputJson | ConvertFrom-Json
    $command = $data.command
    $srcip = $data.parameters.alert.data.srcip

    if ([string]::IsNullOrWhiteSpace($srcip)) {
        Add-Content $logFile "Custom AR: srcip missing"
        exit 1
    }

    $ruleName = "Wazuh-Block-$srcip"

    if ($command -eq "add") {

        # Stateful AR protocol: gửi key cho wazuh-execd
        $checkKeys = @{
            version = 1
            origin = @{
                name   = "block-ssh-attacker"
                module = "active-response"
            }
            command = "check_keys"
            parameters = @{
                keys = @($srcip)
            }
        } | ConvertTo-Json -Compress -Depth 5

        [Console]::Out.WriteLine($checkKeys)
        [Console]::Out.Flush()

        # Chờ wazuh-execd trả continue hoặc abort
        $responseJson = [Console]::In.ReadLine()

        if ([string]::IsNullOrWhiteSpace($responseJson)) {
            Add-Content $logFile "Custom AR ERROR: No response from wazuh-execd"
            exit 1
        }

        $response = $responseJson | ConvertFrom-Json

        if ($response.command -eq "abort") {
            Add-Content $logFile "Custom AR: ABORTED $srcip"
            exit 0
        }

        if ($response.command -ne "continue") {
            Add-Content $logFile "Custom AR ERROR: Unexpected response $($response.command)"
            exit 1
        }

        Remove-NetFirewallRule `
            -DisplayName $ruleName `
            -ErrorAction SilentlyContinue

        New-NetFirewallRule `
            -DisplayName $ruleName `
            -Direction Inbound `
            -Action Block `
            -RemoteAddress $srcip `
            -Profile Any | Out-Null

        Add-Content $logFile "Custom AR: BLOCKED $srcip"
    }
    elseif ($command -eq "delete") {

        Remove-NetFirewallRule `
            -DisplayName $ruleName `
            -ErrorAction SilentlyContinue

        Add-Content $logFile "Custom AR: UNBLOCKED $srcip"
    }
}
catch {
    Add-Content $logFile "Custom AR ERROR: $($_.Exception.Message)"
    exit 1
}