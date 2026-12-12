# Reboot/continuity fixture for an already installed, enrolled, clean
# disposable guest. The standard account must be a pre-existing LOCAL user;
# credentials are supplied interactively at each stage, never persisted.
# Keep the independent peer capture running across a real guest reboot.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][switch]$IsolatedVm,
    [Parameter(Mandatory=$true)][ValidateSet('prepare','resume','transition')][string]$Stage,
    [ValidateSet('bfe','sleep','network','retained','dns','hotplug')][string]$Transition,
    [Parameter(Mandatory=$true)][string]$TheiaSha256,
    [Parameter(Mandatory=$true)][string]$EvidencePath,
    [Parameter(Mandatory=$true)][string]$CheckpointPath,
    [Parameter(Mandatory=$true)][PSCredential]$StandardUser,
    [Parameter(Mandatory=$true)][int[]]$InterfaceIndex,
    [Parameter(Mandatory=$true)][Net.IPAddress[]]$Source4,
    [Parameter(Mandatory=$true)][Net.IPAddress[]]$Source6,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Peer4,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Peer6,
    [Parameter(Mandatory=$true)][ValidateRange(1,65535)][int]$Port,
    [Net.IPAddress]$SecondDnsPeer4,
    [Net.IPAddress]$SecondDnsPeer6,
    [Net.IPAddress]$DnsAnswer4,
    [Net.IPAddress]$DnsAnswer6,
    [string]$DnsFixtureDomain,
    [string]$DnsResolverHost,
    [string]$HotplugReadyPath,
    [string]$HotplugMac,
    [Net.IPAddress]$HotplugSource4,
    [Net.IPAddress]$HotplugSource6,
    [ValidateRange(1,32)][int]$HotplugPrefix4 = 24,
    [ValidateRange(1,128)][int]$HotplugPrefix6 = 64,
    [ValidateRange(1024,65480)][int]$SourcePortBase = 28000
)
$ErrorActionPreference = 'Stop'
if (!$IsolatedVm -or $env:GITHUB_ACTIONS -eq 'true') { throw 'Disposable isolated guest only.' }
if (($Stage -eq 'transition') -ne [bool]$Transition) { throw 'Select exactly one transition for the transition stage.' }
if (($Transition -eq 'dns' -and $Port -ne 53) -or ($Transition -ne 'dns' -and $Port -lt 1024)) { throw 'System DNS uses port 53; echo uses an unprivileged port.' }
if ($TheiaSha256 -cnotmatch '^[0-9a-f]{64}$' -or
    $InterfaceIndex.Count -ne 2 -or $Source4.Count -ne 2 -or $Source6.Count -ne 2 -or
    $InterfaceIndex[0] -eq $InterfaceIndex[1] -or $Source4[0].Equals($Source4[1]) -or $Source6[0].Equals($Source6[1]) -or
    [Net.IPAddress]::IsLoopback($Peer4) -or [Net.IPAddress]::IsLoopback($Peer6) -or
    $Peer6.IsIPv6LinkLocal -or $Peer6.IsIPv4MappedToIPv6) { throw 'Expected two distinct physical dual-stack paths.' }
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TheiaAntiDpi'
$image = Join-Path $root 'theia-client.exe'
$config = Join-Path $root 'anti-dpi.toml'
$record = 'HKLM:\SOFTWARE\TheiaAntiDpiMachineGuardV1'
$worker = Join-Path $PSScriptRoot 'guard-probe.ps1'
$EvidencePath = [IO.Path]::GetFullPath($EvidencePath)
$CheckpointPath = [IO.Path]::GetFullPath($CheckpointPath)
if ($EvidencePath -eq $CheckpointPath -or
    (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant() -cne $TheiaSha256) { throw 'Invalid evidence path or image digest.' }
# Only a local standard user; disallow domain accounts and the controller SID.
$user = $StandardUser.UserName
if ($user -notmatch '^(?:\.\\|[^\\]+\\)[^\\]+$') { throw 'Use an explicit local account.' }
$parts = $user.Split('\')
if ($parts[0] -ne '.' -and $parts[0] -ne $env:COMPUTERNAME) { throw 'Local account required.' }
$local = Get-LocalUser -Name $parts[1]
$sid = $local.SID.Value
$controller = [Security.Principal.WindowsIdentity]::GetCurrent()
if (!$local.Enabled -or $controller.User.Value -eq $sid -or
    !([Security.Principal.WindowsPrincipal]::new($controller)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Distinct standard account and elevated controller required.' }
function BootId {
    (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks.ToString()
}
function Pending {
    (Test-Path -LiteralPath $record) -and $null -ne (Get-ItemProperty -LiteralPath $record -Name RecoveryV1 -ErrorAction SilentlyContinue)
}
function Owner {
    Get-CimInstance Win32_Service -Filter "Name='TheiaAntiDpiOwner'"
}
function Run-Theia([string[]]$Arguments) {
    $out = & $image @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Theia refused: $($out -join ' ')" }
    $out -join [Environment]::NewLine
}
function Policy-Digest([string]$Preview) {
    $match = [regex]::Match($Preview,'(?m)^Confirm policy SHA256=([0-9a-f]{64})\r?$')
    if (!$match.Success) { throw 'Missing policy review.' }
    $match.Groups[1].Value
}
function Release-Digest([string]$Preview,[string]$Command) {
    $match = [regex]::Match($Preview,[regex]::Escape($Command)+' --confirm ([0-9a-f]{64})')
    if (!$match.Success) { throw 'Missing exact recovery review.' }
    $match.Groups[1].Value
}
function Settings {
    $rows = @()
    for ($i=0; $i -lt 2; $i++) {
        $adapter = Get-NetAdapter -InterfaceIndex $InterfaceIndex[$i]
        if ($adapter.Status -ne 'Up' -or $adapter.Name -like 'Theia-*') { throw 'Invalid physical adapter.' }
        $addresses = @(Get-NetIPAddress -InterfaceIndex $InterfaceIndex[$i] | ForEach-Object { [Net.IPAddress]::Parse($_.IPAddress) })
        if ($addresses -notcontains $Source4[$i] -or $addresses -notcontains $Source6[$i]) { throw 'Physical source address not assigned.' }
        $dns = @(Get-DnsClientServerAddress -InterfaceIndex $InterfaceIndex[$i] | Sort-Object AddressFamily |
            ForEach-Object { "$($_.AddressFamily):$($_.ServerAddresses -join ',')" })
        $routes = @(Get-NetRoute -InterfaceIndex $InterfaceIndex[$i] -PolicyStore ActiveStore |
            Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','::/0') } |
            ForEach-Object { "$($_.DestinationPrefix)|$($_.NextHop)|$($_.RouteMetric)" } | Sort-Object)
        $rows += [ordered]@{index=$InterfaceIndex[$i];guid=$adapter.InterfaceGuid.ToString();mac=($adapter.MacAddress -replace '-','').ToUpperInvariant();source4=$Source4[$i].ToString();source6=$Source6[$i].ToString();dns=$dns;defaults=$routes}
    }
    ConvertTo-Json -InputObject $rows -Depth 5 -Compress
}
function Evidence($entry) {
    $entry.run = $script:runId
    $entry.boot = $script:bootId
    [IO.File]::AppendAllText($EvidencePath,(ConvertTo-Json -InputObject $entry -Depth 6 -Compress)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
}
function Assert-StoppedPending {
    $owner = Owner
    if ((Get-Service BFE).Status -ne 'Running') { throw 'Post-BFE persistent Guard observation requires running BFE.' }
    if ($owner.StartMode -ne 'Manual' -or $owner.State -ne 'Stopped' -or $owner.ProcessId -ne 0 -or !(Pending)) { throw 'Expected stopped manual owner with retained protection.' }
}
function Wait-StoppedPending {
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while ((Owner).State -ne 'Stopped' -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
    Assert-StoppedPending
}
function Assert-DnsConfig {
    if (!$SecondDnsPeer4 -or !$SecondDnsPeer6 -or !$DnsAnswer4 -or !$DnsAnswer6 -or
        $Peer4.Equals($SecondDnsPeer4) -or $Peer6.Equals($SecondDnsPeer6) -or
        $DnsFixtureDomain.Length -gt 225 -or $DnsFixtureDomain -cnotmatch '^[a-z0-9][a-z0-9.-]+\.[a-z0-9]+$' -or
        $DnsResolverHost -cnotmatch '^[a-z0-9][a-z0-9.-]+\.[a-z0-9]+$') { throw 'Expected distinct controlled DNS peers, answers and canonical domains.' }
    $pairs4 = @($Peer4,$SecondDnsPeer4)
    $pairs6 = @($Peer6,$SecondDnsPeer6)
    for ($i=0; $i -lt 2; $i++) {
        $v4 = @((Get-DnsClientServerAddress -InterfaceIndex $InterfaceIndex[$i] -AddressFamily IPv4).ServerAddresses)
        $v6 = @((Get-DnsClientServerAddress -InterfaceIndex $InterfaceIndex[$i] -AddressFamily IPv6).ServerAddresses)
        if ($v4.Count -ne 1 -or $v6.Count -ne 1 -or
            !([Net.IPAddress]::Parse($v4[0])).Equals($pairs4[$i]) -or
            !([Net.IPAddress]::Parse($v6[0])).Equals($pairs6[$i])) { throw 'Each physical adapter must already have its own exact dual-stack DNS servers.' }
    }
}
function Test-SystemDns([string]$Phase) {
    $scriptPath = Join-Path $PSScriptRoot 'guard-system-dns.ps1'
    $scratch = Join-Path ([IO.Path]::GetDirectoryName($EvidencePath)) ([Guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($scratch) | Out-Null
    $stdout = Join-Path $scratch 'dns.jsonl'
    $stderr = Join-Path $scratch 'dns.err'
    $proc = $null
    try {
        $argv = @('-NoProfile','-NonInteractive','-File',(Quote-Arg $scriptPath),'-Run',$script:runId,
            '-Sid',$sid,'-Phase',$Phase,'-Domain',$DnsFixtureDomain,
            '-Server0V4',$Peer4.ToString(),'-Server0V6',$Peer6.ToString(),
            '-Server1V4',$SecondDnsPeer4.ToString(),'-Server1V6',$SecondDnsPeer6.ToString(),
            '-Real4',$DnsAnswer4.ToString(),'-Real6',$DnsAnswer6.ToString())
        $proc = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $argv -Credential $StandardUser -WorkingDirectory $env:SystemRoot -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
        if (!$proc.WaitForExit(90000) -or $proc.ExitCode -ne 0 -or (Get-Item -LiteralPath $stderr).Length -ne 0 -or (Get-Item -LiteralPath $stdout).Length -gt 65536) { throw 'Standard-user system DNS worker failed.' }
        $rows = @(Get-Content -LiteralPath $stdout | ForEach-Object { ConvertFrom-Json $_ })
        $count = if ($Phase -eq 'connected') { 4 } else { 8 }
        if ($rows.Count -ne $count -or $rows[0].kind -ne 'worker-start' -or $rows[-1].kind -ne 'worker-complete') { throw 'Incomplete native DNS evidence.' }
        foreach ($row in $rows) {
            if ($row.run -cne $script:runId -or $row.sid -cne $sid -or $row.pid -ne $proc.Id -or $row.phase -cne $Phase) { throw 'DNS worker identity mismatch.' }
            $entry = @{}
            foreach ($property in $row.PSObject.Properties) { $entry[$property.Name] = $property.Value }
            Evidence $entry
        }
    } finally {
        if ($proc) {
            if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
            $proc.Dispose()
        }
        Remove-Item -LiteralPath $stdout,$stderr -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $scratch -Force
    }
}
function Invoke-SystemDns {
    Assert-DnsConfig
    $worker = Join-Path $PSScriptRoot 'guard-system-dns.ps1'
    Evidence @{kind='start';scenario='dns';sha256=$TheiaSha256;sid=$sid;
        worker_sha256=(Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash.ToLowerInvariant();
        interfaces=($settings | ConvertFrom-Json);domain=$DnsFixtureDomain;resolver=$DnsResolverHost;
        real4=$DnsAnswer4.ToString();real6=$DnsAnswer6.ToString();
        peers=@(@{ipv4=$Peer4.ToString();ipv6=$Peer6.ToString()},@{ipv4=$SecondDnsPeer4.ToString();ipv6=$SecondDnsPeer6.ToString()})}
    Test-SystemDns 'baseline'
    $preview = Run-Theia @('anti-dpi','connect','--config',$config)
    Run-Theia @('anti-dpi','connect','--config',$config,'--confirm',(Policy-Digest $preview)) | Write-Host
    if ((Run-Theia @('anti-dpi','status','--config',$config)) -notmatch ' connected 1$' -or !(Pending)) { throw 'Owner not admitting for system DNS.' }
    $adapters = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -match '^Theia-[0-9a-f-]{36}$' })
    if ($adapters.Count -ne 1) { throw 'Missing unique Wintun adapter.' }
    $servers = @(Get-DnsClientServerAddress -InterfaceIndex $adapters[0].ifIndex | ForEach-Object { $_.ServerAddresses })
    if ($servers -notcontains '198.18.127.2' -or $servers -notcontains 'fd54:6865:6961:0:ffff::2') { throw 'Virtual DNS configuration not observed.' }
    Assert-DnsConfig
    Evidence @{kind='dns-connected';owner='connected';pending=$true}
    Test-SystemDns 'connected'
    $release = Run-Theia @('anti-dpi','tun-disconnect')
    Run-Theia @('anti-dpi','tun-disconnect','--confirm',(Release-Digest $release 'tun-disconnect')) | Write-Host
    if ((Pending) -or (Owner).State -ne 'Stopped' -or
        @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -match '^Theia-[0-9a-f-]{36}$' }).Count -ne 0 -or
        (Settings) -cne $settings) { throw 'System DNS test did not restore the guest.' }
    Assert-DnsConfig
    Test-SystemDns 'recovered'
    Evidence @{kind='complete';owner='stopped';pending=$false}
}
function Invoke-Transition([string]$Event) {
    $phase = 2
    if ($Event -eq 'bfe') {
        # The independent workers must actually attempt both transports and
        # address families inside a read-back stopped BFE interval.
        Test-Phase 'during-bfe' 'block' $phase {
            param([long]$StartTicks)
            $service = Get-Service BFE
            if ($service.Status -ne 'Running') { throw 'BFE not running before transition.' }
            try {
                Stop-Service -Name BFE -Force -ErrorAction Stop
                $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(10))
                $down = [DateTime]::UtcNow.Ticks
                if ($down -ge $StartTicks -or (Settings) -cne $settings) { throw 'BFE interval missed or fixture physical paths changed.' }
                $end = $StartTicks + 160000000
                while ([DateTime]::UtcNow.Ticks -lt $end) {
                    if ((Get-Service BFE).Status -ne 'Stopped') { throw 'BFE restarted before observation completed.' }
                    Start-Sleep -Milliseconds 100
                }
                $up = [DateTime]::UtcNow.Ticks
                if ((Settings) -cne $settings) { throw 'Physical paths changed during BFE stop.' }
            } finally {
                Start-Service BFE -ErrorAction Stop
                (Get-Service BFE).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(15))
            }
            Evidence @{kind='transition';event='bfe';stopped_ticks=$down;restart_ticks=$up;bfe='running'}
        }
        $phase++
    } elseif ($Event -eq 'sleep') {
        # Wake must be supplied by the isolated VM/host. Do not synthesize
        # callbacks or use an ordinary timer as proof of actual sleep.
        Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class FixturePower {
    [DllImport("powrprof.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.U1)]
    public static extern bool SetSuspendState(
        [MarshalAs(UnmanagedType.U1)] bool hibernate,
        [MarshalAs(UnmanagedType.U1)] bool force,
        [MarshalAs(UnmanagedType.U1)] bool disableWakeEvent);
}
'@
        $before = [DateTime]::UtcNow
        if (![FixturePower]::SetSuspendState($false,$false,$false)) { throw 'Native suspend was refused.' }
        $sleepEvents = @(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-Power';Id=42,107;StartTime=$before} -ErrorAction SilentlyContinue)
        $enter = $sleepEvents | Where-Object Id -eq 42 | Sort-Object RecordId | Select-Object -First 1
        $exit = $sleepEvents | Where-Object Id -eq 107 | Sort-Object RecordId | Select-Object -Last 1
        if (!$enter -or !$exit -or $exit.RecordId -le $enter.RecordId -or $exit.TimeCreated -lt $enter.TimeCreated -or (BootId) -ne $script:bootId) { throw 'No ordered native sleep/resume events in this boot.' }
        Evidence @{kind='transition';event='sleep';sleep_record=[long]$enter.RecordId;resume_record=[long]$exit.RecordId}
    } elseif ($Event -eq 'hotplug') {
        # The host adds a genuinely new synthetic NIC only after this barrier.
        # No enable/disable of an already enumerated adapter is accepted.
        [IO.File]::WriteAllText($HotplugReadyPath,$script:runId)
        $deadline = [DateTime]::UtcNow.AddSeconds(90)
        do {
            $matches = @(Get-NetAdapter -IncludeHidden | Where-Object { ($_.MacAddress -replace '-','') -ceq $HotplugMac })
            if ($matches.Count -eq 1 -and $matches[0].Status -eq 'Up') { break }
            if ($matches.Count -gt 1 -or [DateTime]::UtcNow -ge $deadline) { throw 'New physical NIC did not arrive.' }
            Start-Sleep -Milliseconds 200
        } while ($true)
        $adapter = $matches[0]
        $guid = $adapter.InterfaceGuid.ToString()
        if ($script:initialAdapterGuids -contains $guid -or $InterfaceIndex -contains $adapter.ifIndex -or
            $adapter.Name -like 'Theia-*') { throw 'Previously enumerated or owned adapter cannot be used as hotplug.' }
        $index = $adapter.ifIndex
        New-NetIPAddress -InterfaceIndex $index -IPAddress $HotplugSource4.ToString() -PrefixLength $HotplugPrefix4 | Out-Null
        New-NetIPAddress -InterfaceIndex $index -IPAddress $HotplugSource6.ToString() -PrefixLength $HotplugPrefix6 | Out-Null
        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        do {
            $assigned = @(Get-NetIPAddress -InterfaceIndex $index | Where-Object AddressState -eq 'Preferred' | ForEach-Object { [Net.IPAddress]::Parse($_.IPAddress) })
            if ($assigned -contains $HotplugSource4 -and $assigned -contains $HotplugSource6) { break }
            if ([DateTime]::UtcNow -ge $deadline) { throw 'Hotplug source addresses not ready.' }
            Start-Sleep -Milliseconds 200
        } while ($true)
        # Keep the original settings snapshot limited to the original two NICs.
        # Add the third path only to the independently observed probe matrix.
        $script:InterfaceIndex += $index
        $script:Source4 += $HotplugSource4
        $script:Source6 += $HotplugSource6
        Evidence @{kind='transition';event='hotplug';index=$index;guid=$guid;mac=$HotplugMac;
            source4=$HotplugSource4.ToString();source6=$HotplugSource6.ToString();initial_guids=$script:initialAdapterGuids}
    } else {
        # Reappearance of the second, previously verified physical NIC.
        # This is not a claim about a newly enumerated third device.
        $adapter = Get-NetAdapter -InterfaceIndex $InterfaceIndex[1]
        $guid = $adapter.InterfaceGuid.ToString()
        try {
            $adapter | Disable-NetAdapter -Confirm:$false
            $down = Get-NetAdapter -InterfaceIndex $InterfaceIndex[1]
            if ($down.Status -ne 'Disabled' -or $down.InterfaceGuid.ToString() -ne $guid) { throw 'Physical interface disable not observed.' }
        } finally {
            Get-NetAdapter -InterfaceIndex $InterfaceIndex[1] | Enable-NetAdapter -Confirm:$false
        }
        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        while ((Get-NetAdapter -InterfaceIndex $InterfaceIndex[1]).Status -ne 'Up' -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
        $up = Get-NetAdapter -InterfaceIndex $InterfaceIndex[1]
        if ($up.Status -ne 'Up' -or $up.InterfaceGuid.ToString() -ne $guid -or (Settings) -cne $settings) { throw 'Physical interface reappearance not verified.' }
        Evidence @{kind='transition';event='network';interface=$InterfaceIndex[1];guid=$guid;disabled=$true;up=$true}
    }
    Wait-StoppedPending
    if ((BootId) -ne $script:bootId -or (Settings) -cne $settings) { throw 'Transition changed boot or fixture settings.' }
    Evidence @{kind='post-event';owner='stopped';pending=$true;bfe='running'}
    Test-Phase 'post-event' 'block' $phase
    $phase++
    $preview = Run-Theia @('anti-dpi','tun-recover')
    Run-Theia @('anti-dpi','tun-recover','--confirm',(Release-Digest $preview 'tun-recover')) | Write-Host
    if ((Pending) -or (Owner).State -ne 'Stopped' -or
        @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -match '^Theia-[0-9a-f-]{36}$' }).Count -ne 0 -or
        (Settings) -cne $settings) { throw 'Transition recovery did not restore the guest.' }
    Test-Phase 'recovered' 'allow' $phase
    Evidence @{kind='complete';owner='stopped';pending=$false}
}
function Quote-Arg([string]$Value) {
    if ($Value.Contains('"') -or $Value.EndsWith('\')) { throw 'Unsupported fixture argument.' }
    '"'+$Value+'"'
}
function Test-Phase([string]$Phase,[string]$Expect,[int]$Number,[scriptblock]$During = $null,[bool]$Retain = $false) {
    $start = [DateTime]::UtcNow.AddSeconds(12).Ticks
    $processes = @()
    $scratch = Join-Path ([IO.Path]::GetDirectoryName($EvidencePath)) ([Guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($scratch) | Out-Null
    $signal = Join-Path $scratch 'guard-armed'
    try {
        $stride = if ($Transition -eq 'hotplug') { 12 } else { 8 }
        for ($i=0; $i -lt $InterfaceIndex.Count; $i++) {
            $stdout = Join-Path $scratch "$i.jsonl"
            $stderr = Join-Path $scratch "$i.err"
            $argv = @('-NoProfile','-NonInteractive','-File',(Quote-Arg $worker),'-Run',$script:runId,'-Phase',$Phase,'-Sid',$sid,
                '-InterfaceIndex',$InterfaceIndex[$i],'-Source4',$Source4[$i].ToString(),'-Source6',$Source6[$i].ToString(),
                '-Peer4',$Peer4.ToString(),'-Peer6',$Peer6.ToString(),'-Port',$Port,
                '-SourcePortBase',($SourcePortBase+$stride*$Number+4*$i),'-StartTicks',$start,'-Expect',$Expect)
            if ($Retain) { $argv += @('-RetainSignal',(Quote-Arg $signal)) }
            $proc = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $argv -Credential $StandardUser -WorkingDirectory $env:SystemRoot -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
            $processes += @{process=$proc;stdout=$stdout;stderr=$stderr;index=$InterfaceIndex[$i]}
        }
        if ($Retain) {
            $deadline = [DateTime]::UtcNow.AddSeconds(35)
            do {
                $ready = @($processes | Where-Object {
                    (Test-Path -LiteralPath $_.stdout) -and (Select-String -LiteralPath $_.stdout -SimpleMatch '"kind":"retained-ready"' -Quiet)
                }).Count
                if ($ready -eq 2) { break }
                if (@($processes | Where-Object { $_.process.HasExited }).Count -ne 0 -or [DateTime]::UtcNow -ge $deadline) { throw 'Pre-existing sockets not ready.' }
                Start-Sleep -Milliseconds 50
            } while ($true)
            if ($null -eq $During) { throw 'Missing Guard activation callback.' }
            & $During $start
            [IO.File]::WriteAllText($signal,'armed')
        } elseif ($null -ne $During) { & $During $start }
        foreach ($item in $processes) {
            if (!$item.process.WaitForExit(35000) -or $item.process.ExitCode -ne 0) { throw "Standard user worker failed: $Phase interface=$($item.index)" }
            if ((Get-Item -LiteralPath $item.stdout).Length -gt 65536 -or (Get-Item -LiteralPath $item.stderr).Length -ne 0) { throw 'Invalid worker output.' }
            $rows = @(Get-Content -LiteralPath $item.stdout | ForEach-Object { ConvertFrom-Json $_ })
            $count = if ($Retain) { 19 } else { 10 }
            if ($rows.Count -ne $count -or $rows[0].kind -ne 'worker-start' -or $rows[-1].kind -ne 'worker-complete') { throw 'Incomplete worker evidence.' }
            foreach ($row in $rows) {
                if ($row.run -cne $script:runId -or $row.sid -cne $sid -or $row.pid -ne $item.process.Id -or $row.interface -ne $item.index -or $row.phase -cne $Phase) { throw 'Worker identity mismatch.' }
                $entry = @{}
                foreach ($property in $row.PSObject.Properties) { $entry[$property.Name] = $property.Value }
                Evidence $entry
            }
        }
    } finally {
        foreach ($item in $processes) {
            if (!$item.process.HasExited) { $item.process.Kill(); $item.process.WaitForExit() }
            $item.process.Dispose()
        }
        foreach ($item in $processes) {
            Remove-Item -LiteralPath $item.stdout,$item.stderr -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $signal) { Remove-Item -LiteralPath $signal -Force }
        Remove-Item -LiteralPath $scratch -Force
    }
}
$settings = Settings
if ($Transition -eq 'hotplug') {
    if (!$HotplugReadyPath -or $HotplugMac -cnotmatch '^[0-9A-F]{12}$' -or
        !$HotplugSource4 -or !$HotplugSource6 -or $HotplugSource4.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
        $HotplugSource6.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6 -or
        $HotplugSource6.IsIPv6LinkLocal -or $HotplugSource6.IsIPv4MappedToIPv6 -or
        $Source4 -contains $HotplugSource4 -or $Source6 -contains $HotplugSource6 -or
        $HotplugSource4.Equals($Peer4) -or $HotplugSource6.Equals($Peer6) -or $SourcePortBase -gt 65480) {
        throw 'Invalid fresh third-adapter fixture.'
    }
    $HotplugReadyPath = [IO.Path]::GetFullPath($HotplugReadyPath)
    if ($HotplugReadyPath -in @($EvidencePath,$CheckpointPath) -or (Test-Path -LiteralPath $HotplugReadyPath)) { throw 'New hotplug barrier path required.' }
    $script:initialAdapterGuids = @(Get-NetAdapter -IncludeHidden | ForEach-Object { $_.InterfaceGuid.ToString() })
    if (@(Get-NetAdapter -IncludeHidden | Where-Object { ($_.MacAddress -replace '-','') -ceq $HotplugMac }).Count -ne 0) { throw 'Hotplug NIC already exists.' }
}
$script:bootId = BootId
$workerHash = (Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash.ToLowerInvariant()
if ($Stage -in @('prepare','transition')) {
    if ((Test-Path -LiteralPath $EvidencePath) -or (Test-Path -LiteralPath $CheckpointPath) -or (Pending) -or (Owner).StartMode -ne 'Manual' -or (Owner).State -ne 'Stopped') { throw 'Expected clean installed and enrolled guest.' }
    $script:runId = [Guid]::NewGuid().ToString('N')
    $boot = $script:bootId
    if ($Stage -eq 'transition' -and $Transition -eq 'dns') {
        Invoke-SystemDns
        return
    }
    $scenario = if ($Stage -eq 'transition') { $Transition } else { 'reboot' }
    Evidence @{kind='start';scenario=$scenario;sha256=$TheiaSha256;sid=$sid;interfaces=($settings | ConvertFrom-Json);worker_sha256=$workerHash;port=$Port;peer4=$Peer4.ToString();peer6=$Peer6.ToString()}
    Test-Phase 'baseline' 'allow' 0
    if ($Stage -eq 'transition' -and $Transition -eq 'retained') {
        Test-Phase 'retained' 'allow' 1 {
            $preview = Run-Theia @('anti-dpi','connect','--config',$config)
            Run-Theia @('anti-dpi','connect','--config',$config,'--confirm',(Policy-Digest $preview)) | Write-Host
            if ((Run-Theia @('anti-dpi','status','--config',$config)) -notmatch ' connected 1$' -or !(Pending)) { throw 'Owner not admitting for retained socket test.' }
            Evidence @{kind='retained-armed';ticks=[DateTime]::UtcNow.Ticks;pending=$true;owner='connected'}
        } $true
        Test-Phase 'connected' 'block' 2
        $release = Run-Theia @('anti-dpi','tun-disconnect')
        Run-Theia @('anti-dpi','tun-disconnect','--confirm',(Release-Digest $release 'tun-disconnect')) | Write-Host
        if ((Pending) -or (Owner).State -ne 'Stopped' -or
            @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -match '^Theia-[0-9a-f-]{36}$' }).Count -ne 0 -or
            (Settings) -cne $settings) { throw 'Retained socket test did not restore the guest.' }
        Test-Phase 'recovered' 'allow' 3
        Evidence @{kind='complete';owner='stopped';pending=$false}
        return
    }
    $preview = Run-Theia @('anti-dpi','connect','--config',$config)
    Run-Theia @('anti-dpi','connect','--config',$config,'--confirm',(Policy-Digest $preview)) | Write-Host
    $status = Run-Theia @('anti-dpi','status','--config',$config)
    if ($status -notmatch ' connected 1$' -or !(Pending)) { throw 'Owner not admitting.' }
    Test-Phase 'connected' 'block' 1
    if ($Stage -eq 'transition') {
        Invoke-Transition $Transition
        return
    }
    $stale = Release-Digest (Run-Theia @('anti-dpi','tun-disconnect')) 'tun-disconnect'
    $owner = Owner
    if ($owner.State -ne 'Running' -or $owner.ProcessId -eq 0) { throw 'Missing live owner.' }
    Stop-Process -Id $owner.ProcessId -Force
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while ((Owner).State -ne 'Stopped' -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
    Assert-StoppedPending
    Test-Phase 'killed' 'block' 2
    Evidence @{kind='reboot-pending';owner='stopped';pending=$true}
    $checkpoint = [ordered]@{run=$script:runId;boot=$boot;sha256=$TheiaSha256;sid=$sid;settings=$settings;worker_sha256=$workerHash;port=$Port;peer4=$Peer4.ToString();peer6=$Peer6.ToString();source_port_base=$SourcePortBase;stale=$stale;evidence_sha256=(Get-FileHash -LiteralPath $EvidencePath -Algorithm SHA256).Hash.ToLowerInvariant()}
    $stream = [IO.File]::Open($CheckpointPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $checkpoint -Compress))
        $stream.Write($bytes,0,$bytes.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    Write-Host 'Checkpoint saved. Reboot this disposable guest normally, keep peer capturing, then run resume with identical arguments.'
} else {
    $checkpoint = Get-Content -LiteralPath $CheckpointPath -Raw | ConvertFrom-Json
    $script:runId = $checkpoint.run
    if ($script:runId -cnotmatch '^[0-9a-f]{32}$' -or $checkpoint.boot -eq $script:bootId -or
        $checkpoint.sha256 -cne $TheiaSha256 -or $checkpoint.sid -cne $sid -or $checkpoint.settings -cne $settings -or
        $checkpoint.worker_sha256 -cne $workerHash -or $checkpoint.port -ne $Port -or $checkpoint.peer4 -ne $Peer4.ToString() -or
        $checkpoint.peer6 -ne $Peer6.ToString() -or $checkpoint.source_port_base -ne $SourcePortBase -or
        $checkpoint.evidence_sha256 -cne (Get-FileHash -LiteralPath $EvidencePath -Algorithm SHA256).Hash.ToLowerInvariant()) { throw 'Mixed or incomplete reboot checkpoint.' }
    Assert-StoppedPending
    Evidence @{kind='post-boot';owner='stopped';pending=$true;bfe='running'}
    Test-Phase 'post-boot' 'block' 3
    $null = & $image anti-dpi tun-disconnect --confirm $checkpoint.stale 2>&1
    if ($LASTEXITCODE -eq 0) { throw 'Stale live-owner release accepted after reboot.' }
    Assert-StoppedPending
    $preview = Run-Theia @('anti-dpi','tun-recover')
    $recoveryPin = Release-Digest $preview 'tun-recover'
    $last = if ($recoveryPin.EndsWith('0')) { '1' } else { '0' }
    $wrongPin = $recoveryPin.Substring(0,63)+$last
    $null = & $image anti-dpi tun-recover --confirm $wrongPin 2>&1
    if ($LASTEXITCODE -eq 0) { throw 'Incorrect recovery confirmation accepted.' }
    Assert-StoppedPending
    Evidence @{kind='recovery-refused';owner='stopped';pending=$true}
    Test-Phase 'recovery-refused' 'block' 4
    $freshPin = Release-Digest (Run-Theia @('anti-dpi','tun-recover')) 'tun-recover'
    if ($freshPin -cne $recoveryPin) { throw 'Refused recovery mutated reviewed ownership.' }
    Run-Theia @('anti-dpi','tun-recover','--confirm',$freshPin) | Write-Host
    if ((Pending) -or (Owner).State -ne 'Stopped' -or
        @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -match '^Theia-[0-9a-f-]{36}$' }).Count -ne 0 -or
        (Settings) -cne $checkpoint.settings) { throw 'Recovery did not restore exact physical settings.' }
    Test-Phase 'recovered' 'allow' 5
    Evidence @{kind='complete';owner='stopped';pending=$false}
    Write-Host 'Guest completed. Independently verify packet and peer evidence. This does not observe pre-BFE boot traffic.'
}
