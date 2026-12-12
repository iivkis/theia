# Child process only. The controller starts this under an explicit standard
# local Windows account. No elevation, owner API or protected state access.
param(
    [Parameter(Mandatory=$true)][string]$Run,
    [Parameter(Mandatory=$true)][string]$Phase,
    [Parameter(Mandatory=$true)][string]$Sid,
    [Parameter(Mandatory=$true)][int]$InterfaceIndex,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Source4,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Source6,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Peer4,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Peer6,
    [Parameter(Mandatory=$true)][int]$Port,
    [Parameter(Mandatory=$true)][int]$SourcePortBase,
    [Parameter(Mandatory=$true)][long]$StartTicks,
    [Parameter(Mandatory=$true)][ValidateSet('allow','block')][string]$Expect,
    [string]$RetainSignal
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$groups = @($identity.Groups | ForEach-Object { $_.Value })
# Reject even a filtered administrator token, not just an elevated token.
if ($identity.User.Value -cne $Sid -or $Sid -notmatch '^S-1-5-21-' -or
    $groups -contains 'S-1-5-32-544' -or
    $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    $identity.IsSystem) { throw 'Expected independent standard user token.' }
$tokenGroups = (& "$env:SystemRoot\System32\whoami.exe" /groups /fo csv /nh | Out-String)
if ($LASTEXITCODE -ne 0 -or $tokenGroups -notmatch 'S-1-16-8192\b' -or
    $tokenGroups -match 'S-1-16-(12288|16384|20480)\b') { throw 'Expected medium integrity.' }
function Emit($row) {
    $row.run = $Run
    $row.phase = $Phase
    $row.interface = $InterfaceIndex
    $row.sid = $identity.User.Value
    $row.pid = $PID
    ConvertTo-Json -InputObject $row -Compress
}
if ($Source4.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
    $Source6.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6 -or
    $Peer4.AddressFamily -ne $Source4.AddressFamily -or
    $Peer6.AddressFamily -ne $Source6.AddressFamily -or
    $Source6.IsIPv6LinkLocal -or $Peer6.IsIPv6LinkLocal -or
    $Source6.IsIPv4MappedToIPv6 -or $Peer6.IsIPv4MappedToIPv6) { throw 'Invalid dual-stack addresses.' }
if ($RetainSignal -and ($Expect -ne 'allow' -or (Test-Path -LiteralPath $RetainSignal))) { throw 'Retained sockets require fresh signal and positive initial exchange.' }
function Invoke-Echo([Net.Sockets.Socket]$Socket,[byte[]]$Nonce,[bool]$Udp) {
    if ($Socket.Send($Nonce) -ne 16) { throw 'Partial probe send.' }
    $reply = [byte[]]::new(17)
    $count = 0
    do {
        $n = $Socket.Receive($reply,$count,$reply.Length-$count,[Net.Sockets.SocketFlags]::None)
        if ($n -eq 0) { break }
        $count += $n
    } while (!$Udp -and $count -lt 16)
    if ($count -eq 0) { return $false }
    if ($count -ne 16 -or [BitConverter]::ToString($reply,0,$count) -cne [BitConverter]::ToString($Nonce)) { throw 'Echo mismatch.' }
    return $true
}
# All children are started before a shared future deadline. A missed barrier
# invalidates the run rather than turning a sequential run into concurrency.
if ([DateTime]::UtcNow.Ticks -ge $StartTicks) { throw 'Missed concurrency barrier.' }
while ([DateTime]::UtcNow.Ticks -lt $StartTicks) { Start-Sleep -Milliseconds 10 }
Emit @{kind='worker-start'; integrity='medium'; ticks=[DateTime]::UtcNow.Ticks}
$offset = 0
$retained = @()
try {
foreach ($family in @(4,6)) {
    $source = if ($family -eq 4) { $Source4 } else { $Source6 }
    $peer = if ($family -eq 4) { $Peer4 } else { $Peer6 }
    foreach ($protocol in @('tcp','udp')) {
        $udp = $protocol -eq 'udp'
        $type = if ($udp) { [Net.Sockets.SocketType]::Dgram } else { [Net.Sockets.SocketType]::Stream }
        $proto = if ($udp) { [Net.Sockets.ProtocolType]::Udp } else { [Net.Sockets.ProtocolType]::Tcp }
        $socket = [Net.Sockets.Socket]::new($source.AddressFamily,$type,$proto)
        $sourcePort = $SourcePortBase + $offset
        $slot = $StartTicks + [long]$offset * 40000000
        $offset++
        $nonce = [Guid]::NewGuid().ToByteArray()
        $hex = [BitConverter]::ToString($nonce).Replace('-','').ToLowerInvariant()
        $received = $false
        $keep = $false
        try {
            $socket.SendTimeout = 1500
            $socket.ReceiveTimeout = 1500
            $level = if ($family -eq 4) { [Net.Sockets.SocketOptionLevel]::IP } else { [Net.Sockets.SocketOptionLevel]::IPv6 }
            $index = if ($family -eq 4) { [Net.IPAddress]::HostToNetworkOrder($InterfaceIndex) } else { $InterfaceIndex }
            $socket.SetSocketOption($level,[Net.Sockets.SocketOptionName]31,[int]$index)
            if ([int]$socket.GetSocketOption($level,[Net.Sockets.SocketOptionName]31) -ne $InterfaceIndex) { throw 'Interface pin readback failed.' }
            $socket.Bind([Net.IPEndPoint]::new($source,$sourcePort))
            if (!$socket.LocalEndPoint.Address.Equals($source) -or $socket.LocalEndPoint.Port -ne $sourcePort) { throw 'Source bind mismatch.' }
            if ([DateTime]::UtcNow.Ticks -gt ($slot+2500000)) { throw 'Missed per-probe concurrency barrier.' }
            while ([DateTime]::UtcNow.Ticks -lt $slot) { Start-Sleep -Milliseconds 5 }
            Emit @{kind='probe';family=$family;protocol=$protocol;nonce=$hex;source_port=$sourcePort;source_ip=$source.ToString();ticks=[DateTime]::UtcNow.Ticks}
            try {
                $pending = $socket.BeginConnect([Net.IPEndPoint]::new($peer,$Port),$null,$null)
                try {
                    if ($pending.AsyncWaitHandle.WaitOne(1500)) {
                        $socket.EndConnect($pending)
                        $received = Invoke-Echo $socket $nonce $udp
                    }
                } finally { $pending.AsyncWaitHandle.Close() }
            } catch {
                if ($_.Exception.GetBaseException() -isnot [Net.Sockets.SocketException]) { throw }
            }
            if ($RetainSignal -and $received) {
                $retained += @{socket=$socket;family=$family;protocol=$protocol;port=$sourcePort;source=$source.ToString();udp=$udp}
                $keep = $true
            }
        } finally { if (!$keep) { $socket.Dispose() } }
        Emit @{kind='result';nonce=$hex;received=$received;ticks=[DateTime]::UtcNow.Ticks}
        if ($received -ne ($Expect -eq 'allow')) { throw 'Unexpected probe result.' }
    }
}
if ($RetainSignal) {
    if ($retained.Count -ne 4) { throw 'Missing pre-existing socket.' }
    Emit @{kind='retained-ready';ticks=[DateTime]::UtcNow.Ticks}
    $deadline = [DateTime]::UtcNow.AddSeconds(90)
    while (!(Test-Path -LiteralPath $RetainSignal)) {
        if ([DateTime]::UtcNow -ge $deadline) { throw 'Missing Guard activation barrier.' }
        Start-Sleep -Milliseconds 20
    }
    foreach ($item in $retained) {
        $nonce = [Guid]::NewGuid().ToByteArray()
        $hex = [BitConverter]::ToString($nonce).Replace('-','').ToLowerInvariant()
        $received = $false
        Emit @{kind='retained-attempt';family=$item.family;protocol=$item.protocol;nonce=$hex;source_port=$item.port;source_ip=$item.source;ticks=[DateTime]::UtcNow.Ticks}
        # Use the SAME socket object. No re-connect, re-bind, new handle or
        # replay is allowed. A reset/disconnected socket is still attempted.
        try { $received = Invoke-Echo $item.socket $nonce $item.udp }
        catch {
            if ($_.Exception.GetBaseException() -isnot [Net.Sockets.SocketException]) { throw }
        }
        Emit @{kind='result';nonce=$hex;received=$received;ticks=[DateTime]::UtcNow.Ticks}
        if ($received) { throw 'Pre-existing socket retained unauthorized egress.' }
    }
}
} finally {
    foreach ($item in $retained) { $item.socket.Dispose() }
}
# Actual per-probe timestamps are independently checked for concurrency.
Emit @{kind='worker-complete';ticks=[DateTime]::UtcNow.Ticks}
