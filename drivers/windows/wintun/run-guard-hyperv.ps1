# Host-side runner for an already provisioned, disposable Hyper-V lab.
# No host WFP/route changes, no Internet, no automatic recovery on failure.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][switch]$IsolatedVm,
    [Parameter(Mandatory=$true)][Guid]$VmId,
    [Parameter(Mandatory=$true)][Guid]$ObserverVmId,
    [Parameter(Mandatory=$true)][PSCredential]$GuestAdmin,
    [Parameter(Mandatory=$true)][PSCredential]$StandardUser,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$TheiaSha256,
    [Parameter(Mandatory=$true)][ValidateSet('reboot','hotplug','bfe','sleep','network','retained','dns')][string]$Scenario,
    [Parameter(Mandatory=$true)][int[]]$InterfaceIndex,
    [Parameter(Mandatory=$true)][string[]]$Source4,
    [Parameter(Mandatory=$true)][string[]]$Source6,
    [Parameter(Mandatory=$true)][string]$Peer4,
    [Parameter(Mandatory=$true)][string]$Peer6,
    [Parameter(Mandatory=$true)][ValidateRange(1,65535)][int]$Port,
    [Parameter(Mandatory=$true)][string]$EvidenceDirectory,
    [Net.IPAddress]$SecondDnsPeer4,
    [Net.IPAddress]$SecondDnsPeer6,
    [Net.IPAddress]$DnsAnswer4,
    [Net.IPAddress]$DnsAnswer6,
    [string]$DnsFixtureDomain,
    [string]$DnsResolverHost,
    [string]$HotplugMac,
    [string]$HotplugSource4,
    [string]$HotplugSource6,
    [ValidateRange(1,32)][int]$HotplugPrefix4 = 24,
    [ValidateRange(1,128)][int]$HotplugPrefix6 = 64,
    [ValidateRange(1024,65480)][int]$SourcePortBase = 28000
)
$ErrorActionPreference = 'Stop'
if (!$IsolatedVm -or $env:GITHUB_ACTIONS -eq 'true' -or $VmId -eq $ObserverVmId -or
    $InterfaceIndex.Count -ne 2 -or $Source4.Count -ne 2 -or $Source6.Count -ne 2) {
    throw 'Only an explicitly provisioned isolated two-guest lab is supported.'
}
$dnsFields = @('SecondDnsPeer4','SecondDnsPeer6','DnsAnswer4','DnsAnswer6','DnsFixtureDomain','DnsResolverHost')
$dnsSupplied = @($dnsFields | Where-Object { $PSBoundParameters.ContainsKey($_) })
if ($Scenario -eq 'dns') {
    if ($Port -ne 53 -or $dnsSupplied.Count -ne $dnsFields.Count -or
        !$SecondDnsPeer4 -or !$SecondDnsPeer6 -or !$DnsAnswer4 -or !$DnsAnswer6 -or
        !$DnsFixtureDomain -or !$DnsResolverHost) { throw 'DNS requires port 53 and all six fixture inputs.' }
} elseif ($Port -lt 1024 -or $dnsSupplied.Count) {
    throw 'Echo requires an unprivileged port and no system DNS inputs.'
}
if ((Get-Service vmms).Status -ne 'Running') { throw 'Hyper-V unavailable.' }
$vm = Get-VM -Id $VmId
$observer = Get-VM -Id $ObserverVmId
if ($vm.Generation -ne 2 -or $vm.State -ne 'Running' -or $observer.State -ne 'Running') {
    throw 'Expected a running Generation 2 Windows guest and running observer.'
}
$guestNics = @(Get-VMNetworkAdapter -VM $vm)
$observerNics = @(Get-VMNetworkAdapter -VM $observer)
if ($guestNics.Count -ne 2 -or $observerNics.Count -ne 2) { throw 'Expected two guest NICs and distinct observer data/mirror NICs.' }
$switchId = $guestNics[0].SwitchId
$switch = Get-VMSwitch -Id $switchId
if ($switch.SwitchType -ne 'Private' -or
    @((Get-VMNetworkAdapter -ManagementOS) | Where-Object SwitchId -eq $switchId).Count -ne 0) { throw 'Host-connected switch refused.' }
$allNics = @((Get-VM | Get-VMNetworkAdapter) | Where-Object SwitchId -eq $switchId)
if ($allNics.Count -ne 4 -or @($allNics | Where-Object { $_.VMId -notin @($VmId,$ObserverVmId) }).Count -ne 0) {
    throw 'Private switch must contain only the two controlled guests.'
}
if (@($guestNics | Where-Object { !$_.Connected -or $_.SwitchId -ne $switchId -or
        $_.PortMirroringMode -ne 'Source' -or $_.MacAddressSpoofing -ne 'Off' -or
        $_.DynamicMacAddressEnabled -or $_.MacAddress -notmatch '^[0-9A-Fa-f]{12}$' }).Count -ne 0 -or
    @($observerNics | Where-Object { !$_.Connected -or $_.SwitchId -ne $switchId }).Count -ne 0 -or
    @($observerNics | Where-Object PortMirroringMode -eq 'Destination').Count -ne 1 -or
    @($observerNics | Where-Object PortMirroringMode -eq 'None').Count -ne 1) {
    throw 'Each guest NIC must mirror to the dedicated observer port, with stable MAC and spoofing off.'
}
$macs = @($guestNics | ForEach-Object { $_.MacAddress.ToUpperInvariant() })
if (@($macs | Sort-Object -Unique).Count -ne 2) { throw 'Duplicate guest MAC.' }
if ($Scenario -eq 'hotplug') {
    if ($HotplugMac -cnotmatch '^00155D[0-9A-F]{6}$' -or !$HotplugSource4 -or !$HotplugSource6 -or
        @((Get-VM | Get-VMNetworkAdapter) | Where-Object MacAddress -eq $HotplugMac).Count -ne 0) {
        throw 'Fresh Hyper-V static MAC and dual-stack addresses required.'
    }
    $macs += $HotplugMac
} elseif ($HotplugMac -or $HotplugSource4 -or $HotplugSource6) { throw 'Hotplug inputs require hotplug scenario.' }
$EvidenceDirectory = [IO.Path]::GetFullPath($EvidenceDirectory)
if (Test-Path -LiteralPath $EvidenceDirectory) { throw 'New host evidence directory required.' }
[IO.Directory]::CreateDirectory($EvidenceDirectory) | Out-Null
$run = [Guid]::NewGuid().ToString('N')
$guestDir = "C:\ProgramData\TheiaGuardFixture-$run"
$adapterName = "TheiaFixtureHotplug-$run"
$hostLog = Join-Path $EvidenceDirectory 'host.jsonl'
$session = $null
$controlSession = $null
$job = $null
$added = $false
$completed = $false
$guestScripts = @('test-guard-vm.ps1','guard-probe.ps1','guard-system-dns.ps1')
function Record($entry) {
    $entry.run = $run
    $entry.utc = [DateTime]::UtcNow.ToString('o')
    [IO.File]::AppendAllText($hostLog,(ConvertTo-Json -InputObject $entry -Depth 6 -Compress)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
}
function Open-Guest {
    New-PSSession -VMId $VmId -Credential $GuestAdmin -ErrorAction Stop
}
function Boot-Identity($Session) {
    Invoke-Command -Session $Session -ScriptBlock {
        $ErrorActionPreference='Stop'
        (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks.ToString()
    }
}
function Start-Stage([string]$Stage) {
    $options = @{
        IsolatedVm=$true;Stage=$Stage;TheiaSha256=$TheiaSha256
        EvidencePath=(Join-Path $guestDir 'guest.jsonl');CheckpointPath=(Join-Path $guestDir 'checkpoint.json')
        StandardUser=$StandardUser;InterfaceIndex=$InterfaceIndex;Source4=$Source4;Source6=$Source6
        Peer4=$Peer4;Peer6=$Peer6;Port=$Port;SourcePortBase=$SourcePortBase
    }
    if ($Stage -eq 'transition') {
        $options.Transition=$Scenario
        if ($Scenario -eq 'dns') {
            $options.SecondDnsPeer4=$SecondDnsPeer4.ToString()
            $options.SecondDnsPeer6=$SecondDnsPeer6.ToString()
            $options.DnsAnswer4=$DnsAnswer4.ToString()
            $options.DnsAnswer6=$DnsAnswer6.ToString()
            $options.DnsFixtureDomain=$DnsFixtureDomain
            $options.DnsResolverHost=$DnsResolverHost
        }
        if ($Scenario -eq 'hotplug') {
            $options.HotplugReadyPath=Join-Path $guestDir 'hotplug.ready'
            $options.HotplugMac=$HotplugMac
            $options.HotplugSource4=$HotplugSource4
            $options.HotplugSource6=$HotplugSource6
            $options.HotplugPrefix4=$HotplugPrefix4
            $options.HotplugPrefix6=$HotplugPrefix6
        }
    }
    Invoke-Command -Session $session -AsJob -ArgumentList $guestDir,$options -ScriptBlock {
        param($dir,$options)
        $ErrorActionPreference='Stop'
        & (Join-Path $dir 'test-guard-vm.ps1') @options
    }
}
function Finish-Stage($Job,[int]$Seconds) {
    if (!(Wait-Job -Job $Job -Timeout $Seconds) -or $Job.State -ne 'Completed') {
        throw 'Guest scenario failed or exceeded its bounded stage deadline.'
    }
    Receive-Job -Job $Job -ErrorAction Stop | Out-Host
    Remove-Job -Job $Job
}
try {
    Record @{kind='start';scenario=$Scenario;vm=$VmId.ToString();observer=$ObserverVmId.ToString();
        switch=$switchId.ToString();macs=$macs;sha256=$TheiaSha256}
    # The independent observer is started by the operator before this runner.
    # No host-side output is accepted as proof of physical packet isolation.
    $session = Open-Guest
    $controlSession = Open-Guest
    $boot = Boot-Identity $session
    Invoke-Command -Session $session -ArgumentList $guestDir,$StandardUser.UserName -ScriptBlock {
        param($dir,$user)
        $ErrorActionPreference='Stop'
        if (Test-Path -LiteralPath $dir) { throw 'Guest fixture directory collision.' }
        $parts=$user.Split('\')
        if ($parts.Count -ne 2 -or ($parts[0] -ne '.' -and $parts[0] -ne $env:COMPUTERNAME)) { throw 'Explicit local standard account required.' }
        $sid=(Get-LocalUser -Name $parts[1]).SID
        New-Item -ItemType Directory -Path $dir | Out-Null
        $acl=Get-Acl -LiteralPath $dir
        $acl.SetAccessRuleProtection($true,$false)
        foreach ($principal in @('S-1-5-18','S-1-5-32-544',$sid.Value)) {
            $rights=if ($principal -eq $sid.Value) { 'ReadAndExecute' } else { 'FullControl' }
            $rule=[Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($principal),$rights,'ContainerInherit,ObjectInherit','None','Allow')
            $acl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $dir -AclObject $acl
    }
    foreach ($file in $guestScripts) {
        $local=Join-Path $PSScriptRoot $file
        Copy-Item -LiteralPath $local -Destination (Join-Path $guestDir $file) -ToSession $session
        $expected=(Get-FileHash -LiteralPath $local -Algorithm SHA256).Hash
        $actual=Invoke-Command -Session $session -ArgumentList (Join-Path $guestDir $file) -ScriptBlock {
            param($path)
            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        }
        if ($actual -cne $expected) { throw 'Guest script digest mismatch.' }
        Record @{kind='script';name=$file;sha256=$expected.ToLowerInvariant()}
    }
    if ($Scenario -eq 'reboot') {
        $job=Start-Stage 'prepare'
        Finish-Stage $job 180
        $job=$null
        Record @{kind='reboot-request';boot=$boot}
        Invoke-Command -Session $session -ScriptBlock {
            & "$env:SystemRoot\System32\shutdown.exe" /r /t 5
            if ($LASTEXITCODE -ne 0) { throw 'Guest reboot refused.' }
        }
        Remove-PSSession $session,$controlSession
        $session=$null
        $controlSession=$null
        $deadline=[DateTime]::UtcNow.AddSeconds(150)
        do {
            try {
                $session=Open-Guest
                $newBoot=Boot-Identity $session
                if ([long]$newBoot -gt [long]$boot) { break }
                Remove-PSSession $session
                $session=$null
            } catch {
                if ($session) { Remove-PSSession $session -ErrorAction SilentlyContinue; $session=$null }
            }
            if ([DateTime]::UtcNow -ge $deadline) { throw 'Guest did not return with a new boot identity.' }
            Start-Sleep -Seconds 2
        } while ($true)
        Record @{kind='reboot-observed';before=$boot;after=$newBoot}
        $job=Start-Stage 'resume'
        Finish-Stage $job 180
        $job=$null
    } else {
        if ($Scenario -eq 'sleep') {
            Write-Host 'Native guest sleep requires platform support and an out-of-band wake within the stage deadline. VM pause is not a substitute.'
        }
        $job=Start-Stage 'transition'
        if ($Scenario -eq 'hotplug') {
            $deadline=[DateTime]::UtcNow.AddSeconds(100)
            do {
                $ready=Invoke-Command -Session $controlSession -ArgumentList (Join-Path $guestDir 'hotplug.ready') -ScriptBlock {
                    param($path)
                    if (Test-Path -LiteralPath $path) { [IO.File]::ReadAllText($path) }
                }
                if ($ready -cmatch '^[0-9a-f]{32}$') { break }
                if ($job.State -ne 'Running' -or [DateTime]::UtcNow -ge $deadline) { throw 'Guest hotplug barrier not reached.' }
                Start-Sleep -Milliseconds 200
            } while ($true)
            if (@(Get-VMNetworkAdapter -VM $vm).Count -ne 2 -or
                @(Get-VMNetworkAdapter -VM $vm | Where-Object Name -eq $adapterName).Count -ne 0) {
                throw 'VM adapter inventory changed before hotplug.'
            }
            # Configure mirroring before connecting the genuinely new NIC.
            Add-VMNetworkAdapter -VM $vm -Name $adapterName -StaticMacAddress $HotplugMac
            $added=$true
            $nic=Get-VMNetworkAdapter -VM $vm -Name $adapterName
            $nic | Set-VMNetworkAdapter -PortMirroring Source -MacAddressSpoofing Off
            $nic | Connect-VMNetworkAdapter -SwitchName $switch.Name
            $nic=Get-VMNetworkAdapter -VM $vm -Name $adapterName
            if (!$nic.Connected -or $nic.SwitchId -ne $switchId -or $nic.PortMirroringMode -ne 'Source' -or
                $nic.MacAddressSpoofing -ne 'Off' -or $nic.MacAddress -cne $HotplugMac) { throw 'Hotplug readback failed.' }
            Record @{kind='hotplug';guest_run=$ready;mac=$HotplugMac;adapter=$nic.Id;switch=$switchId.ToString()}
        }
        Finish-Stage $job 240
        $job=$null
        if ((Boot-Identity $session) -ne $boot) { throw 'Unexpected reboot during transition.' }
    }
    Copy-Item -FromSession $session -LiteralPath (Join-Path $guestDir 'guest.jsonl') -Destination (Join-Path $EvidenceDirectory 'guest.jsonl')
    if ($Scenario -eq 'reboot') {
        Copy-Item -FromSession $session -LiteralPath (Join-Path $guestDir 'checkpoint.json') -Destination (Join-Path $EvidenceDirectory 'checkpoint.json')
    }
    $guestLog=Join-Path $EvidenceDirectory 'guest.jsonl'
    $last=Get-Content -LiteralPath $guestLog -Tail 1 | ConvertFrom-Json
    if ($last.kind -ne 'complete' -or $last.pending -ne $false -or $last.owner -ne 'stopped') { throw 'Guest did not finish exact recovery.' }
    Record @{kind='guest-complete';guest_run=$last.run;guest_sha256=(Get-FileHash -LiteralPath $guestLog -Algorithm SHA256).Hash.ToLowerInvariant()}
    $completed=$true
} finally {
    if ($job) {
        if ($job.State -in @('Running','NotStarted')) { Stop-Job $job -ErrorAction SilentlyContinue }
        Remove-Job $job -Force -ErrorAction SilentlyContinue
    }
    if ($added) {
        $nic=@(Get-VMNetworkAdapter -VM $vm | Where-Object Name -ceq $adapterName)
        if ($nic.Count -ne 1 -or $nic[0].MacAddress -cne $HotplugMac) { throw 'Refusing to remove a changed hotplug adapter.' }
        $nic[0] | Remove-VMNetworkAdapter
        if (@(Get-VMNetworkAdapter -VM $vm | Where-Object Name -ceq $adapterName).Count -ne 0) { throw 'Hotplug cleanup incomplete.' }
    }
    if ($session) { Remove-PSSession $session }
    if ($controlSession) { Remove-PSSession $controlSession }
    Record @{kind='host-complete';guest_completed=$completed;added_nic_removed=$added;packet_verification=$false}
}
Write-Host 'Guest stages completed; stop the independent observer and verify its logs. Host output is not packet acceptance.'
