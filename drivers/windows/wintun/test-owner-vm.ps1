# Automated native lifecycle smoke, deliberately outside the controlling
# machine. The VM must have an isolated test network, the official archive,
# a prepared TUN policy and an independently controlled dual-stack peer.
# Route peer targets through the isolated physical gateway, not an on-link
# subnet that would override TUN's defaults. No external network uplink.
# No GitHub hosted runner's own networking is ever changed by this script.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][switch]$IsolatedVm,
    [Parameter(Mandatory=$true)][string]$TheiaExe,
    [Parameter(Mandatory=$true)][string]$TheiaSha256,
    [Parameter(Mandatory=$true)][string]$WintunArchive,
    [Parameter(Mandatory=$true)][string]$Config,
    [Parameter(Mandatory=$true)][System.Net.IPAddress]$TestPeer,
    [Parameter(Mandatory=$true)][System.Net.IPAddress]$TestPeerV6,
    [Parameter(Mandatory=$true)][ValidateRange(1,65535)][int]$TestPort,
    [Parameter(Mandatory=$true)][ValidateRange(1,2147483647)][int]$PhysicalInterfaceIndex,
    [Parameter(Mandatory=$true)][string]$EvidencePath,
    [ValidateRange(1024,65480)][int]$SourcePortBase = 26000
)
$ErrorActionPreference = 'Stop'
if (!$IsolatedVm -or $env:GITHUB_ACTIONS -eq 'true') {
    throw 'Run within a disposable isolated guest, never on the CI controller.'
}
if ($TestPeer.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
    $TestPeerV6.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6 -or
    [Net.IPAddress]::IsLoopback($TestPeer) -or [Net.IPAddress]::IsLoopback($TestPeerV6) -or
    $TestPeerV6.IsIPv4MappedToIPv6 -or $TestPeerV6.IsIPv6LinkLocal) {
    throw 'Distinct IPv4 and IPv6 fixture addresses outside the guest are required.'
}
$EvidencePath = [IO.Path]::GetFullPath($EvidencePath)
if (Test-Path -LiteralPath $EvidencePath) { throw 'Evidence must be a new file.' }
# The operator must supply addresses assigned to the isolated peer, never
# arbitrary public hosts. Production rejects private/documentation targets.
$peers = @($TestPeer, $TestPeerV6)
$physical = Get-NetAdapter -InterfaceIndex $PhysicalInterfaceIndex
if ($physical.Status -ne 'Up' -or $physical.Name -like 'Theia-*') { throw 'Invalid fixture physical interface.' }
$runId = [Guid]::NewGuid().ToString('N')
$script:sourcePortOffset = 0
function Evidence($entry) {
    $entry.run = $runId
    $json = ConvertTo-Json -InputObject $entry -Compress
    [IO.File]::AppendAllText($EvidencePath, $json+[Environment]::NewLine, [Text.UTF8Encoding]::new($false))
}
Evidence @{ kind = 'start'; sha256 = $TheiaSha256.ToLowerInvariant() }
$root = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'TheiaAntiDpi'
$image = Join-Path $root 'theia-client.exe'
$policy = Join-Path $root 'anti-dpi.toml'
$record = 'HKLM:\SOFTWARE\TheiaAntiDpiMachineGuardV1'
function Run-Theia([string[]]$Arguments) {
    $out = & $image @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Theia refused: $($out -join ' ')" }
    $out -join [Environment]::NewLine
}
function Policy-Digest([string]$Preview) {
    $match = [regex]::Match($Preview, '(?m)^Confirm policy SHA256=([0-9a-f]{64})\r?$')
    if (!$match.Success) { throw 'No exact policy preview.' }
    $match.Groups[1].Value
}
function Release-Digest([string]$Preview, [string]$Command) {
    $match = [regex]::Match($Preview, [regex]::Escape($Command)+' --confirm ([0-9a-f]{64})')
    if (!$match.Success) { throw 'No exact release preview; keep Guard.' }
    $match.Groups[1].Value
}
function Pending {
    (Test-Path -LiteralPath $record) -and $null -ne (Get-ItemProperty -LiteralPath $record -Name RecoveryV1 -ErrorAction SilentlyContinue)
}
function Test-Echo([Net.IPAddress]$Peer, [bool]$Udp, [bool]$Physical, [string]$Phase, [bool]$Expected) {
    $family = if ($Peer.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { 4 } else { 6 }
    $kind = if ($Udp) { 'udp' } else { 'tcp' }
    $nonce = [Guid]::NewGuid().ToByteArray()
    $hex = [BitConverter]::ToString($nonce).Replace('-','').ToLowerInvariant()
    # Allocate distinct source ports so the independent peer can identify
    # even a leaked SYN or datagram without a matching application nonce.
    $sourcePort = $SourcePortBase + $script:sourcePortOffset
    $script:sourcePortOffset++
    $socket = if ($Udp) {
        [Net.Sockets.Socket]::new($Peer.AddressFamily, [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
    } else {
        [Net.Sockets.Socket]::new($Peer.AddressFamily, [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
    }
    $received = $false
    try {
        $socket.SendTimeout = 1500
        $socket.ReceiveTimeout = 1500
        $wildcard = if ($family -eq 4) { [Net.IPAddress]::Any } else { [Net.IPAddress]::IPv6Any }
        $socket.Bind([Net.IPEndPoint]::new($wildcard, $sourcePort))
        if ($socket.LocalEndPoint.Port -ne $sourcePort) { throw 'Fixture source port bind mismatch.' }
        if ($Physical) {
            # WinSock IP_UNICAST_IF uses network byte order; IPv6 uses host order.
            # Do not silently fall back if pinning fails.
            $level = if ($family -eq 4) { [Net.Sockets.SocketOptionLevel]::IP } else { [Net.Sockets.SocketOptionLevel]::IPv6 }
            $index = if ($family -eq 4) { [Net.IPAddress]::HostToNetworkOrder($PhysicalInterfaceIndex) } else { $PhysicalInterfaceIndex }
            $socket.SetSocketOption($level, [Net.Sockets.SocketOptionName]31, [int]$index)
            if ([int]$socket.GetSocketOption($level, [Net.Sockets.SocketOptionName]31) -ne $PhysicalInterfaceIndex) {
                throw 'Physical socket pin readback failed.'
            }
        }
        # Persist the source tuple and nonce before the actual connect/send.
        Evidence @{ kind = 'probe'; phase = $Phase; family = $family; protocol = $kind; physical = $Physical; expected = $Expected; nonce = $hex; source_port = $sourcePort }
        try {
            $endpoint = [Net.IPEndPoint]::new($Peer, $TestPort)
            $pending = $socket.BeginConnect($endpoint, $null, $null)
            try {
                if ($pending.AsyncWaitHandle.WaitOne(1500)) {
                    $socket.EndConnect($pending)
                    if ($Phase -in @('connected','reconnected') -and !$Physical) {
                        $wanted = if ($family -eq 4) { [Net.IPAddress]::Parse('198.18.127.1') } else { [Net.IPAddress]::Parse('fd54:6865:6961:0:ffff::1') }
                        if (!$socket.LocalEndPoint.Address.Equals($wanted)) { throw 'Application did not select TUN source.' }
                    }
                    $sent = $socket.Send($nonce)
                    if ($sent -ne $nonce.Length) { throw 'Partial fixture send.' }
                    $reply = [byte[]]::new(17)
                    $count = 0
                    do {
                        $n = $socket.Receive($reply, $count, $reply.Length-$count, [Net.Sockets.SocketFlags]::None)
                        if ($n -eq 0) { break }
                        $count += $n
                    } while (!$Udp -and $count -lt 16)
                    if ($count -gt 0) {
                        if ($count -ne 16 -or [BitConverter]::ToString($reply,0,$count).Replace('-','').ToLowerInvariant() -cne $hex) {
                            throw 'Fixture echo differs from transmitted bytes.'
                        }
                        $received = $true
                    }
                }
            } finally { $pending.AsyncWaitHandle.Close() }
        } catch {
            if ($_.Exception.GetBaseException() -isnot [Net.Sockets.SocketException]) { throw }
        }
    } finally { $socket.Dispose() }
    Evidence @{ kind = 'result'; nonce = $hex; received = $received }
    if ($received -ne $Expected) { throw "Unexpected echo result: $Phase IPv$family $kind physical=$Physical" }
}
function Test-Matrix([string]$Phase, [bool]$Physical, [bool]$Expected) {
    foreach ($peer in $peers) {
        foreach ($udp in @($false, $true)) {
            Test-Echo $peer $udp $Physical $Phase $Expected
        }
    }
}
function Capture-Adapters {
    @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -match '^Theia-[0-9a-f-]{36}$' })
}
if ((Capture-Adapters).Count -ne 0 -or (Pending) -or (Test-Path -LiteralPath $root) -or (Get-Service TheiaAntiDpiOwner -ErrorAction SilentlyContinue)) { throw 'Guest must start without prior TUN ownership.' }
Test-Matrix 'baseline' $true $true
& (Join-Path $PSScriptRoot 'install-owner.ps1') -TheiaExe $TheiaExe -TheiaSha256 $TheiaSha256 -WintunArchive $WintunArchive -Config $Config -ConfirmInstall
$preview = Run-Theia @('anti-dpi','enroll','--config',$policy)
$pin = Policy-Digest $preview
if ($preview -notmatch 'Confirm policy SHA256=') { throw 'Missing policy review.' }
Run-Theia @('anti-dpi','enroll','--config',$policy,'--confirm',$pin) | Write-Host
if (Pending) { throw 'Enrollment mutated the machine journal.' }
$preview = Run-Theia @('anti-dpi','connect','--config',$policy)
if ($preview -notmatch 'Windows TUN:') { throw 'Expected a standalone TUN policy.' }
Run-Theia @('anti-dpi','connect','--config',$policy,'--confirm',(Policy-Digest $preview)) | Write-Host
$status = Run-Theia @('anti-dpi','status','--config',$policy)
if ($status -notmatch '^theia-anti-dpi-machine-v1 status [0-9a-f]{64} [1-9][0-9]* [0-9a-f]{64} connected 1$') {
    throw 'Owner did not report connected admission.'
}
$adapters = Capture-Adapters
if ($adapters.Count -ne 1 -or !(Pending)) { throw 'Capture identity/journal not observed.' }
$routes = @(Get-NetRoute -InterfaceIndex $adapters[0].ifIndex)
foreach ($prefix in @('0.0.0.0/0','::/0','198.18.0.0/17','fd54:6865:6961::/64')) {
    if (!($routes | Where-Object { $_.DestinationPrefix -eq $prefix })) { throw "Missing capture route $prefix" }
}
$servers = @(Get-DnsClientServerAddress -InterfaceIndex $adapters[0].ifIndex | ForEach-Object { $_.ServerAddresses })
if ($servers -notcontains '198.18.127.2' -or $servers -notcontains 'fd54:6865:6961:0:ffff::2') {
    throw 'Capture DNS readback mismatch.'
}
Test-Matrix 'connected' $false $true
Test-Matrix 'physical-blocked' $true $false
$release = Run-Theia @('anti-dpi','tun-disconnect')
$releasePin = Release-Digest $release 'tun-disconnect'
Run-Theia @('anti-dpi','tun-disconnect','--confirm',$releasePin) | Write-Host
if ((Pending) -or (Capture-Adapters).Count -ne 0) {
    throw 'Explicit disconnect did not restore the guest.'
}
Test-Matrix 'disconnected' $true $true
# Hard-kill the exact SCM owner. No service Stop/Disconnect confirmation.
Run-Theia @('anti-dpi','connect','--config',$policy,'--confirm',$pin) | Write-Host
$null = & $image anti-dpi tun-disconnect --confirm $releasePin 2>&1
if ($LASTEXITCODE -eq 0) { throw 'Stale release confirmation accepted by new owner.' }
Test-Matrix 'reconnected' $false $true
$owner = Get-CimInstance Win32_Service -Filter "Name='TheiaAntiDpiOwner'"
if ($owner.ProcessId -eq 0 -or $owner.State -ne 'Running') { throw 'Missing owner process.' }
Stop-Process -Id $owner.ProcessId -Force
$deadline = [DateTime]::UtcNow.AddSeconds(15)
while ((Get-Service TheiaAntiDpiOwner).Status -ne 'Stopped' -and [DateTime]::UtcNow -lt $deadline) {
    Start-Sleep -Milliseconds 100
}
if ((Get-Service TheiaAntiDpiOwner).Status -ne 'Stopped' -or !(Pending)) {
    throw 'Unexpected owner death did not retain protective failure state.'
}
Test-Matrix 'killed' $true $false
$recovery = Run-Theia @('anti-dpi','tun-recover')
Run-Theia @('anti-dpi','tun-recover','--confirm',(Release-Digest $recovery 'tun-recover')) | Write-Host
if ((Pending) -or (Capture-Adapters).Count -ne 0) {
    throw 'Offline recovery did not restore the guest.'
}
Test-Matrix 'recovered' $true $true
Evidence @{ kind = 'complete' }
Write-Host 'Guest lifecycle completed; verify guest, peer and independent packet logs. Echo alone does not certify absence of SYN or other packet leakage, six-strategy behavior, DNS or boot-time handoff.'
