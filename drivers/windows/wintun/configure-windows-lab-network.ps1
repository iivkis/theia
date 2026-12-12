# Configure only the two owned NICs inside a verified private Hyper-V guest.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][switch]$IsolatedVm,
    [Parameter(Mandatory=$true)][string]$Infrastructure,
    [Parameter(Mandatory=$true)][PSCredential]$GuestAdmin,
    [Parameter(Mandatory=$true)][string[]]$Source4,
    [Parameter(Mandatory=$true)][string[]]$Source6,
    [ValidateRange(1,32)][int]$Prefix4=24,
    [ValidateRange(1,128)][int]$Prefix6=64,
    [string[]]$Dns4,
    [string[]]$Dns6,
    [Parameter(Mandatory=$true)][string]$EvidencePath
)
$ErrorActionPreference='Stop'
if (!$IsolatedVm -or $env:GITHUB_ACTIONS -eq 'true') { throw 'Isolated disposable lab only.' }
if ($Source4.Count -ne 2 -or $Source6.Count -ne 2 -or
    @($Source4 | Sort-Object -Unique).Count -ne 2 -or @($Source6 | Sort-Object -Unique).Count -ne 2 -or
    ([bool]$Dns4 -ne [bool]$Dns6) -or ($Dns4 -and ($Dns4.Count -ne 2 -or $Dns6.Count -ne 2))) {
    throw 'Two distinct dual-stack sources and either zero or two DNS pairs required.'
}
function Assert-Address($Value,$Family) {
    $ip=[Net.IPAddress]::Parse($Value)
    if ($ip.AddressFamily.ToString() -ne $Family -or [Net.IPAddress]::IsLoopback($ip) -or
        $ip.IsIPv6LinkLocal -or $ip.IsIPv6Multicast -or $ip.IsIPv4MappedToIPv6 -or
        $ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any) -or
        ($Family -eq 'InterNetwork' -and ($ip.GetAddressBytes()[0] -ge 224 -or $ip.GetAddressBytes()[0] -eq 0))) {
        throw 'Invalid fixture address.'
    }
}
foreach ($ip in @($Source4)+@($Dns4)) { if ($ip) { Assert-Address $ip 'InterNetwork' } }
foreach ($ip in @($Source6)+@($Dns6)) { if ($ip) { Assert-Address $ip 'InterNetworkV6' } }
$manifest=Get-Content -LiteralPath $Infrastructure -Raw | ConvertFrom-Json
if ($manifest.schema -ne 1 -or $manifest.result -ne 'windows-boot-verified' -or
    $manifest.topology_verified -ne $true -or $manifest.powershell_direct_verified -ne $true -or
    @($manifest.macs).Count -ne 4 -or @($manifest.macs | Sort-Object -Unique).Count -ne 4) {
    throw 'Verified lab infrastructure manifest required.'
}
$vm=Get-VM -Id ([Guid]$manifest.windows_vm)
$observer=Get-VM -Id ([Guid]$manifest.observer_vm)
$switch=Get-VMSwitch -Id ([Guid]$manifest.switch)
$guestNics=@(Get-VMNetworkAdapter -VM $vm)
$observerNics=@(Get-VMNetworkAdapter -VM $observer)
$all=@((Get-VM | Get-VMNetworkAdapter) | Where-Object SwitchId -eq $switch.Id)
if ($switch.SwitchType -ne 'Private' -or $vm.Id -eq $observer.Id -or $vm.State -ne 'Running' -or
    $observer.State -ne 'Running' -or $guestNics.Count -ne 2 -or $observerNics.Count -ne 2 -or $all.Count -ne 4 -or
    @((Get-VMNetworkAdapter -ManagementOS) | Where-Object SwitchId -eq $switch.Id).Count -or
    @($all | Where-Object { $_.VMId -notin @($vm.Id,$observer.Id) -or $_.MacAddressSpoofing -ne 'Off' -or !$_.Connected -or $_.DynamicMacAddressEnabled }).Count -or
    @(Compare-Object @($manifest.macs | Sort-Object) @($all.MacAddress | Sort-Object)).Count -or
    @($guestNics | Where-Object { $_.SwitchId -ne $switch.Id -or $_.PortMirroringMode -ne 'Source' -or $_.MacAddress -notin @($manifest.macs[0],$manifest.macs[1]) }).Count -or
    @($observerNics | Where-Object { $_.SwitchId -ne $switch.Id -or $_.MacAddress -notin @($manifest.macs[2],$manifest.macs[3]) }).Count -or
    @($observerNics | Where-Object PortMirroringMode -eq 'Destination').Count -ne 1 -or
    @($observerNics | Where-Object PortMirroringMode -eq 'None').Count -ne 1) {
    throw 'Private lab topology changed.'
}
$EvidencePath=[IO.Path]::GetFullPath($EvidencePath)
if (Test-Path -LiteralPath $EvidencePath) { throw 'Fresh evidence file required.' }
$options=@{macs=@($manifest.macs[0],$manifest.macs[1]);boot=$manifest.windows_boot
    source4=$Source4;source6=$Source6;prefix4=$Prefix4;prefix6=$Prefix6;dns4=$Dns4;dns6=$Dns6}
$reply=Invoke-Command -VMId $vm.Id -Credential $GuestAdmin -ArgumentList $options -ScriptBlock {
    param($o)
    $ErrorActionPreference='Stop'
    if ((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks.ToString() -ne $o.boot) {
        throw 'Guest boot identity changed.'
    }
    $owner=Get-Service -Name TheiaAntiDpiOwner -ErrorAction SilentlyContinue
    if (($owner -and $owner.Status -ne 'Stopped') -or
        $null -ne (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\TheiaAntiDpiMachineGuardV1' -Name RecoveryV1 -ErrorAction SilentlyContinue)) {
        throw 'Active owner or recovery state; no guest changes.'
    }
    if (@(Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0')).Count) {
        throw 'Default route present; requires a clean isolated guest.'
    }
    $adapters=@(Get-NetAdapter)
    $selected=@()
    foreach ($mac in $o.macs) {
        $matches=@($adapters | Where-Object { ($_.MacAddress -replace '-','') -eq $mac })
        if ($matches.Count -ne 1 -or $matches[0].Status -ne 'Up') { throw 'Exact connected NIC not found.' }
        $adapter=$matches[0]
        if (@(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex | Where-Object {
            $_.IPAddress -notmatch '^(169\.254\.|fe80:)' }).Count) {
            throw 'Unexpected assigned address; refusing to overwrite.'
        }
        $selected+=$adapter
    }
    if ($adapters.Count -ne 2) { throw 'Unexpected guest NIC inventory.' }
    $rows=@()
    for ($i=0;$i -lt 2;$i++) {
        $index=$selected[$i].ifIndex
        Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Disabled
        Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6 -Dhcp Disabled -RouterDiscovery Disabled
        New-NetIPAddress -InterfaceIndex $index -IPAddress $o.source4[$i] -PrefixLength $o.prefix4 | Out-Null
        New-NetIPAddress -InterfaceIndex $index -IPAddress $o.source6[$i] -PrefixLength $o.prefix6 | Out-Null
        if ($o.dns4) {
            Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses @($o.dns4[$i],$o.dns6[$i])
        }
        $deadline=[DateTime]::UtcNow.AddSeconds(15)
        do {
            $assigned=@(Get-NetIPAddress -InterfaceIndex $index | Where-Object AddressState -eq 'Preferred')
            $v4=@($assigned | Where-Object { $_.IPAddress -eq $o.source4[$i] -and $_.PrefixLength -eq $o.prefix4 })
            $v6=@($assigned | Where-Object { [Net.IPAddress]::Parse($_.IPAddress).Equals([Net.IPAddress]::Parse($o.source6[$i])) -and $_.PrefixLength -eq $o.prefix6 })
            if ($v4.Count -eq 1 -and $v6.Count -eq 1) { break }
            Start-Sleep -Milliseconds 250
        } while ([DateTime]::UtcNow -lt $deadline)
        if ($v4.Count -ne 1 -or $v6.Count -ne 1) { throw 'Static IP readback failed.' }
        if ($o.dns4) {
            $actual4=@((Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4).ServerAddresses)
            $actual6=@((Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv6).ServerAddresses)
            if ($actual4.Count -ne 1 -or $actual6.Count -ne 1 -or
                !([Net.IPAddress]::Parse($actual4[0]).Equals([Net.IPAddress]::Parse($o.dns4[$i]))) -or
                !([Net.IPAddress]::Parse($actual6[0]).Equals([Net.IPAddress]::Parse($o.dns6[$i])))) { throw 'DNS readback failed.' }
        }
        $rows+=@{index=$index;mac=$o.macs[$i];source4=$o.source4[$i];source6=$o.source6[$i]}
    }
    if (@(Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0')).Count) {
        throw 'Unexpected default route after configuration.'
    }
    [pscustomobject]@{boot=$o.boot;interfaces=$rows}
}
if ($reply.boot -ne $manifest.windows_boot -or @($reply.interfaces).Count -ne 2) { throw 'Incomplete guest readback.' }
$report=@{schema=1;run=$manifest.run;vm=$manifest.windows_vm;boot=$reply.boot
    interfaces=$reply.interfaces;native_tested=$false}
[IO.File]::WriteAllText($EvidencePath,($report | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
Write-Host 'Guest network configured; reachability and native tests are not established.'
