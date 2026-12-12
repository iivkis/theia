# Offline disposable fixture infrastructure. Does not install or run Theia.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][switch]$IsolatedVm,
    [Parameter(Mandatory=$true)][string]$WindowsTemplate,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$WindowsSha256,
    [Parameter(Mandatory=$true)][string]$ObserverTemplate,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$ObserverSha256,
    [Parameter(Mandatory=$true)][string]$LabDirectory,
    [Parameter(Mandatory=$true)][string[]]$MacAddresses,
    [switch]$StartGuests,
    [PSCredential]$GuestAdmin,
    [string]$NetworkPlan,
    [ValidateRange(60,600)][int]$BootSeconds=240,
    [ValidateRange(4,32)][int]$WindowsMemoryGiB=4,
    [ValidateRange(2,16)][int]$ObserverMemoryGiB=2
)
$ErrorActionPreference='Stop'
if (!$IsolatedVm -or $env:GITHUB_ACTIONS -eq 'true') { throw 'Disposable offline Hyper-V lab only.' }
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated Hyper-V controller required.' }
if ([bool]$StartGuests -ne [bool]$GuestAdmin) { throw 'Supply a guest admin credential only with StartGuests.' }
if ($NetworkPlan -and !$StartGuests) { throw 'NetworkPlan requires StartGuests.' }
$network=$null
$networkHash=$null
if ($NetworkPlan) {
    $networkFile=Get-Item -LiteralPath $NetworkPlan
    if ($networkFile.PSIsContainer -or $networkFile.Length -gt 16384) { throw 'Bounded network plan required.' }
    $networkBytes=[IO.File]::ReadAllBytes($networkFile.FullName)
    $hasher=[Security.Cryptography.SHA256]::Create()
    try { $networkHash=[BitConverter]::ToString($hasher.ComputeHash($networkBytes)).Replace('-','').ToLowerInvariant() }
    finally { $hasher.Dispose() }
    $network=[Text.Encoding]::UTF8.GetString($networkBytes) | ConvertFrom-Json
    if ($network.schema -ne 1 -or @($network.source4).Count -ne 2 -or @($network.source6).Count -ne 2 -or
        @($network.observer_addresses).Count -lt 2 -or @($network.observer_addresses).Count -gt 16 -or
        $network.prefix4 -notin (1..32) -or $network.prefix6 -notin (1..128) -or
        (@($network.dns4).Count -notin @(0,2)) -or (@($network.dns6).Count -ne @($network.dns4).Count)) {
        throw 'Invalid dual-stack network plan.'
    }
    $used=@{}
    foreach ($pair in @(@{values=$network.source4;family='InterNetwork'},@{values=$network.source6;family='InterNetworkV6'})) {
        foreach ($value in $pair.values) {
            $address=[Net.IPAddress]::Parse([string]$value)
            if ($address.AddressFamily.ToString() -ne $pair.family -or $used.ContainsKey($address.ToString())) {
                throw 'Duplicate or wrong-family Windows address.'
            }
            $used[$address.ToString()]='windows'
        }
    }
    foreach ($value in $network.observer_addresses) {
        $parts=([string]$value).Split('/')
        if ($parts.Count -ne 2 -or $parts[1] -notmatch '^[0-9]{1,3}$') { throw 'Invalid observer CIDR.' }
        $address=[Net.IPAddress]::Parse($parts[0])
        $prefix=[int]$parts[1]
        $expected=if ($address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { [int]$network.prefix4 } else { [int]$network.prefix6 }
        if ($prefix -ne $expected -or $used.ContainsKey($address.ToString())) { throw 'Duplicate address or prefix mismatch.' }
        $used[$address.ToString()]='observer'
    }
    foreach ($pair in @(@{values=$network.dns4;family='InterNetwork'},@{values=$network.dns6;family='InterNetworkV6'})) {
        foreach ($value in $pair.values) {
            if ($null -eq $value) { continue }
            $address=[Net.IPAddress]::Parse([string]$value)
            if ($address.AddressFamily.ToString() -ne $pair.family -or $used[$address.ToString()] -ne 'observer') {
                throw 'DNS must be assigned to the isolated observer.'
            }
        }
    }
}
if ((Get-Service vmms).Status -ne 'Running') { throw 'Hyper-V unavailable.' }
if ($MacAddresses.Count -ne 4 -or @($MacAddresses | Sort-Object -Unique).Count -ne 4 -or
    @($MacAddresses | Where-Object { $_ -cnotmatch '^00155D[0-9A-F]{6}$' }).Count) {
    throw 'Four distinct static Hyper-V MACs required: Windows 0/1, observer data/mirror.'
}
$existing=@(Get-VM | Get-VMNetworkAdapter) + @(Get-VMNetworkAdapter -ManagementOS)
if (@($existing | Where-Object { $_.MacAddress -in $MacAddresses }).Count) { throw 'MAC already in use.' }
function Check-Template([string]$Path,[string]$Digest) {
    $file=Get-Item -LiteralPath $Path
    if ($file.PSIsContainer -or $file.Extension -ne '.vhdx' -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Standalone VHDX file required.' }
    $disk=Get-VHD -Path $file.FullName
    if ($disk.Attached -or $disk.ParentPath -or $disk.VhdType -eq 'Differencing') { throw 'Detached standalone template required.' }
    if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Digest) {
        throw 'Template SHA-256 mismatch.'
    }
    $file.FullName
}
$winSource=Check-Template $WindowsTemplate $WindowsSha256
$obsSource=Check-Template $ObserverTemplate $ObserverSha256
if ($winSource -eq $obsSource) { throw 'Distinct Windows and observer templates required.' }
$LabDirectory=[IO.Path]::GetFullPath($LabDirectory)
if (Test-Path -LiteralPath $LabDirectory) { throw 'Fresh lab directory required.' }
$parent=Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($LabDirectory))
if (!$parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Existing local lab parent required.' }
$run=[Guid]::NewGuid().ToString('N')
$name="TheiaFixture-$run"
$winName="$name-Windows"
$obsName="$name-Observer"
if (@(Get-VM | Where-Object Name -in @($winName,$obsName)).Count -or
    @(Get-VMSwitch | Where-Object Name -eq $name).Count) { throw 'Resource collision.' }
New-Item -ItemType Directory -Path $LabDirectory | Out-Null
$winDisk=Join-Path $LabDirectory 'windows.vhdx'
$obsDisk=Join-Path $LabDirectory 'observer.vhdx'
$reportPath=Join-Path $LabDirectory 'infrastructure.json'
$report=[ordered]@{
    schema=1; run=$run; result='incomplete'; stage='copy'; switch=$null
    windows_vm=$null; observer_vm=$null; windows_sha256=$WindowsSha256
    observer_sha256=$ObserverSha256; macs=$MacAddresses; topology_verified=$false
    guest_boot_verified=$false; powershell_direct_verified=$false; observer_running=$false
    windows_build=$null; windows_boot=$null; native_tested=$false
    network_plan_sha256=$networkHash
}
function Save-Report {
    $temp="$reportPath.tmp"
    [IO.File]::WriteAllText($temp,($report | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $reportPath) { [IO.File]::Replace($temp,$reportPath,$null) }
    else { [IO.File]::Move($temp,$reportPath) }
}
function Add-LabNic($Vm,[string]$NicName,[string]$Mac,[string]$Mirror) {
    Add-VMNetworkAdapter -VM $Vm -Name $NicName -StaticMacAddress $Mac
    $nic=Get-VMNetworkAdapter -VM $Vm -Name $NicName
    $nic | Set-VMNetworkAdapter -PortMirroring $Mirror -MacAddressSpoofing Off
    $nic | Connect-VMNetworkAdapter -SwitchName $name
}
$job=$null
try {
    Save-Report
    Copy-Item -LiteralPath $winSource -Destination $winDisk
    Copy-Item -LiteralPath $obsSource -Destination $obsDisk
    $null=Check-Template $winDisk $WindowsSha256
    $null=Check-Template $obsDisk $ObserverSha256
    $report.stage='switch'
    $switch=New-VMSwitch -Name $name -SwitchType Private
    $report.switch=$switch.Id.ToString()
    Save-Report
    $report.stage='windows'
    $win=New-VM -Name $winName -Generation 2 -MemoryStartupBytes ($WindowsMemoryGiB * 1GB) -VHDPath $winDisk -Path $LabDirectory
    $report.windows_vm=$win.Id.ToString()
    Save-Report
    $report.stage='observer'
    $obs=New-VM -Name $obsName -Generation 2 -MemoryStartupBytes ($ObserverMemoryGiB * 1GB) -VHDPath $obsDisk -Path $LabDirectory
    $report.observer_vm=$obs.Id.ToString()
    Save-Report
    foreach ($vm in @($win,$obs)) {
        Set-VM -VM $vm -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled
        Set-VMProcessor -VM $vm -Count 2
        $drives=@(Get-VMHardDiskDrive -VM $vm)
        $expectedDisk=if ($vm.Id -eq $win.Id) { $winDisk } else { $obsDisk }
        if ($drives.Count -ne 1 -or $drives[0].Path -ne $expectedDisk) { throw 'Unexpected guest disk attachment.' }
        # Both new VMs must be off and have no attached network before adding the owned NICs.
        if ($vm.State -ne 'Off') { throw 'Unexpected VM state.' }
        $default=@(Get-VMNetworkAdapter -VM $vm)
        if (@($default | Where-Object Connected).Count) { throw 'Unexpected default connected NIC.' }
        $default | Remove-VMNetworkAdapter
    }
    Set-VMFirmware -VM $win -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
    Set-VMFirmware -VM $obs -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority
    $report.stage='topology'
    Add-LabNic $win 'fixture-0' $MacAddresses[0] 'Source'
    Add-LabNic $win 'fixture-1' $MacAddresses[1] 'Source'
    Add-LabNic $obs 'fixture-data' $MacAddresses[2] 'None'
    Add-LabNic $obs 'fixture-mirror' $MacAddresses[3] 'Destination'
    $switch=Get-VMSwitch -Id $switch.Id
    $all=@((Get-VM | Get-VMNetworkAdapter) | Where-Object SwitchId -eq $switch.Id)
    if ($switch.SwitchType -ne 'Private' -or
        @((Get-VMNetworkAdapter -ManagementOS) | Where-Object SwitchId -eq $switch.Id).Count -or
        $all.Count -ne 4 -or @($all | Where-Object { $_.VMId -notin @($win.Id,$obs.Id) }).Count) {
        throw 'Unexpected private switch inventory.'
    }
    $expected=@(
        @{vm=$win;name='fixture-0';mac=$MacAddresses[0];mirror='Source'},
        @{vm=$win;name='fixture-1';mac=$MacAddresses[1];mirror='Source'},
        @{vm=$obs;name='fixture-data';mac=$MacAddresses[2];mirror='None'},
        @{vm=$obs;name='fixture-mirror';mac=$MacAddresses[3];mirror='Destination'}
    )
    foreach ($entry in $expected) {
        $nics=@(Get-VMNetworkAdapter -VM $entry.vm)
        $nic=@($nics | Where-Object Name -ceq $entry.name)
        if ($nics.Count -ne 2 -or $nic.Count -ne 1 -or !$nic[0].Connected -or
            $nic[0].SwitchId -ne $switch.Id -or $nic[0].MacAddress -cne $entry.mac -or
            $nic[0].PortMirroringMode -ne $entry.mirror -or $nic[0].MacAddressSpoofing -ne 'Off' -or
            $nic[0].DynamicMacAddressEnabled) { throw 'Adapter identity readback mismatch.' }
    }
    $report.topology_verified=$true
    $report.stage='complete'
    $report.result='provisioned-offline'
    Save-Report
    if ($StartGuests) {
        $report.stage='boot'
        $report.result='incomplete'
        Save-Report
        Start-VM -VM $obs
        Start-VM -VM $win
        $nonce=[Guid]::NewGuid().ToString('N')
        $job=Start-Job -ArgumentList $win.Id,$GuestAdmin,$nonce,$BootSeconds -ScriptBlock {
            param($id,$credential,$challenge,$seconds)
            $ErrorActionPreference='Stop'
            $clock=[Diagnostics.Stopwatch]::StartNew()
            do {
                try {
                    Invoke-Command -VMId $id -Credential $credential -ArgumentList $challenge -ScriptBlock {
                        param($value)
                        $os=Get-CimInstance Win32_OperatingSystem
                        [pscustomobject]@{
                            nonce=$value; build=$os.BuildNumber; product_type=$os.ProductType
                            architecture=$os.OSArchitecture; boot=$os.LastBootUpTime.ToUniversalTime().Ticks.ToString()
                        }
                    } -ErrorAction Stop
                    return
                } catch { Start-Sleep -Seconds 3 }
            } while ($clock.Elapsed.TotalSeconds -lt $seconds)
            throw 'PowerShell Direct readiness expired.'
        }
        if (!(Wait-Job -Job $job -Timeout ($BootSeconds+10)) -or $job.State -ne 'Completed') {
            throw 'Guest boot/PowerShell Direct deadline exceeded.'
        }
        $reply=@(Receive-Job -Job $job -ErrorAction Stop)
        if ($reply.Count -ne 1 -or $reply[0].nonce -cne $nonce -or
            $reply[0].product_type -ne 1 -or $reply[0].architecture -ne '64-bit' -or
            [int]$reply[0].build -lt 10240 -or $reply[0].boot -notmatch '^[0-9]{17,19}$' -or
            (Get-VM -Id $win.Id).State -ne 'Running' -or (Get-VM -Id $obs.Id).State -ne 'Running') {
            throw 'Guest identity or VM state mismatch.'
        }
        $report.guest_boot_verified=$true
        $report.powershell_direct_verified=$true
        $report.observer_running=$true
        $report.windows_build=$reply[0].build
        $report.windows_boot=$reply[0].boot
        $report.stage='complete'
        $report.result='windows-boot-verified'
        Save-Report
    }
} catch {
    $report.result='failed'
    Save-Report
    # Preserve exact resource IDs for inspection. Never remove by a wildcard or reset a guest.
    throw
} finally {
    if ($job) {
        if ($job.State -in @('Running','NotStarted')) { Stop-Job -Job $job -ErrorAction SilentlyContinue }
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
}
if ($StartGuests) { Write-Host 'Windows boot and PowerShell Direct verified. Observer process readiness and native tests are not established.' }
else { Write-Host 'Offline lab created; both guests remain OFF. No guest boot or native test claimed.' }
Write-Host "Infrastructure manifest: $reportPath"
if ($network) {
    # Preserve the boot result even if network configuration fails. No automatic
    # retry or recovery against a partially configured guest.
    $networkEvidence=Join-Path $LabDirectory 'windows-network.json'
    $handoffPath=Join-Path $LabDirectory 'observer-handoff.json'
    $networkArgs=@{
        IsolatedVm=$true; Infrastructure=$reportPath; GuestAdmin=$GuestAdmin
        Source4=[string[]]$network.source4; Source6=[string[]]$network.source6
        Prefix4=[int]$network.prefix4; Prefix6=[int]$network.prefix6; EvidencePath=$networkEvidence
    }
    if (@($network.dns4).Count -eq 2) {
        $networkArgs.Dns4=[string[]]$network.dns4
        $networkArgs.Dns6=[string[]]$network.dns6
    }
    & (Join-Path $PSScriptRoot 'configure-windows-lab-network.ps1') @networkArgs
    $readback=Get-Content -LiteralPath $networkEvidence -Raw | ConvertFrom-Json
    if ($readback.schema -ne 1 -or $readback.run -cne $run -or
        $readback.vm -cne $report.windows_vm -or $readback.boot -cne $report.windows_boot -or
        @($readback.interfaces).Count -ne 2 -or $readback.native_tested -ne $false) {
        throw 'Unexpected Windows network evidence.'
    }
    $handoff=[ordered]@{
        schema=1; run=$run; network_plan_sha256=$networkHash
        infrastructure_sha256=(Get-FileHash -LiteralPath $reportPath -Algorithm SHA256).Hash.ToLowerInvariant()
        windows_network_sha256=(Get-FileHash -LiteralPath $networkEvidence -Algorithm SHA256).Hash.ToLowerInvariant()
        observer_vm=$report.observer_vm; data_mac=$MacAddresses[2]; mirror_mac=$MacAddresses[3]
        addresses=$network.observer_addresses; native_tested=$false
    }
    $temp="$handoffPath.pending"
    [IO.File]::WriteAllText($temp,($handoff | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
    [IO.File]::Move($temp,$handoffPath)
    Write-Host "Transfer observer-handoff.json by offline console/media. SHA256=$((Get-FileHash -LiteralPath $handoffPath -Algorithm SHA256).Hash.ToLowerInvariant())"
}
