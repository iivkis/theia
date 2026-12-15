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
    [Parameter(Mandatory=$true)][string]$DnsEvidencePath,
    [Parameter(Mandatory=$true)][string]$DnsFixtureDomain,
    [string]$StandaloneEvidencePath,
    [ValidateRange(1024,65480)][int]$SourcePortBase = 26000
)
$ErrorActionPreference = 'Stop'
if ($TestPort -eq 53 -or $SourcePortBase -gt 65479) { throw 'Distinct echo port and 56 source ports required.' }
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
$DnsEvidencePath = [IO.Path]::GetFullPath($DnsEvidencePath)
if ($EvidencePath -eq $DnsEvidencePath -or (Test-Path -LiteralPath $EvidencePath) -or (Test-Path -LiteralPath $DnsEvidencePath)) { throw 'Evidence files must be distinct and new.' }
if ($DnsFixtureDomain.Length -gt 253 -or $DnsFixtureDomain -cne $DnsFixtureDomain.ToLowerInvariant() -or $DnsFixtureDomain -notmatch '\.') { throw 'Provide a controlled canonical DNS fixture domain.' }
# The operator must supply addresses assigned to the isolated peer, never
# arbitrary public hosts. Production rejects private/documentation targets.
$peers = @($TestPeer, $TestPeerV6)
$physical = Get-NetAdapter -InterfaceIndex $PhysicalInterfaceIndex
if ($physical.Status -ne 'Up' -or $physical.Name -like 'Theia-*') { throw 'Invalid fixture physical interface.' }
$runId = [Guid]::NewGuid().ToString('N')
$script:sourcePortOffset = 0
function Evidence($entry, [bool]$Dns = $false) {
    $entry.run = $runId
    $json = ConvertTo-Json -InputObject $entry -Compress
    $path = if ($Dns) { $DnsEvidencePath } else { $EvidencePath }
    [IO.File]::AppendAllText($path, $json+[Environment]::NewLine, [Text.UTF8Encoding]::new($false))
}
Evidence @{ kind = 'start'; sha256 = $TheiaSha256.ToLowerInvariant() }
Evidence @{ kind = 'start'; sha256 = $TheiaSha256.ToLowerInvariant() } $true
$root = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'TheiaAntiDpi'
$image = Join-Path $root 'theia-client.exe'
$policy = Join-Path $root 'anti-dpi.toml'
$record = 'SOFTWARE\TheiaAntiDpiMachineGuardV1'
$script:observedCaptureGuids = [Collections.Generic.List[Guid]]::new()
function Run-Theia([string[]]$Arguments) {
    # Windows PowerShell 5.1 turns native stderr into NativeCommandError.
    # Preserve the actual CLI exit code and its typed, bounded diagnostic
    # instead of terminating at the first stderr record.
    $previous = $ErrorActionPreference
    $code = $null
    Write-Host "Fixture command: $($Arguments[1])"
    try {
        $ErrorActionPreference = 'Continue'
        $out = & $image @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previous }
    if ($code -ne 0 -or $null -eq $code) {
        $message = ($out -join ' ')
        if ($message.Length -gt 4096) { $message = $message.Substring(0,4096) }
        throw "Theia refused ($($Arguments[1]), exit=$code): $message"
    }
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
# Observe the same explicit 64-bit registry view as the native owner.
# Missing intent is distinct from a denied or malformed read.
function Read-RecoveryRecord {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $base.OpenSubKey($record,$false)
        if ($null -eq $key) { return }
        try {
            $value = $key.GetValue('RecoveryV1',$null)
            if ($null -eq $value) { return }
            if ($key.GetValueKind('RecoveryV1') -ne [Microsoft.Win32.RegistryValueKind]::Binary -or
                $value -isnot [byte[]] -or $value.Length -lt 1 -or $value.Length -gt 32768) {
                throw 'Invalid recovery record representation.'
            }
            return ,$value
        } finally { $key.Dispose() }
    } finally { $base.Dispose() }
}
function Pending {
    $null -ne (Read-RecoveryRecord)
}

# Independent, test-only projection of fixed durable TOML fields.
function Read-CaptureIdentity([byte[]]$Bytes) {
    if ($null -eq $Bytes -or $Bytes.Length -lt 1 -or $Bytes.Length -gt 32768) {
        throw 'Missing or invalid capture journal.'
    }
    $text = [Text.UTF8Encoding]::new($false,$true).GetString($Bytes)
    $top = [regex]::Match($text,'(?ms)\A(.*?)(?=^\[|\z)').Groups[1].Value
    $versions = [regex]::Matches($top,'(?m)^version[ \t]*=[ \t]*1[ \t]*\r?$')
    $phases = [regex]::Matches($top,'(?m)^phase[ \t]*=[ \t]*"pending"[ \t]*\r?$')
    $adapters = [regex]::Matches($top,'(?ms)^adapter[ \t]*=[ \t]*\[([0-9,\s]+)\][ \t]*\r?$')
    $sections = [regex]::Matches($text,'(?ms)^\[capture\][ \t]*\r?\n(.*?)(?=^\[|\z)')
    if ($versions.Count -ne 1 -or $phases.Count -ne 1 -or $adapters.Count -ne 1 -or $sections.Count -ne 1) {
        throw 'Unexpected capture journal version, phase or identity shape.'
    }
    $words = @($adapters[0].Groups[1].Value.Trim().TrimEnd([char]',').Split(',') | ForEach-Object { $_.Trim() })
    if ($words.Count -ne 16) { throw 'Invalid journal adapter GUID length.' }
    $octets = [byte[]]::new(16)
    for ($i=0; $i -lt 16; $i++) {
        $octet = [byte]0
        if ($words[$i] -cnotmatch '^[0-9]{1,3}$' -or ![byte]::TryParse($words[$i],[ref]$octet)) {
            throw 'Invalid journal adapter GUID byte.'
        }
        $octets[$i] = $octet
    }
    # Rust Key is in network byte order, not Guid(byte[]) layout.
    $guid = [Guid]::ParseExact([BitConverter]::ToString($octets).Replace('-',''),'N')
    $body = $sections[0].Groups[1].Value
    $luids = [regex]::Matches($body,'(?m)^luid[ \t]*=[ \t]*([0-9]{1,20})[ \t]*\r?$')
    $indices = [regex]::Matches($body,'(?m)^index[ \t]*=[ \t]*([0-9]{1,10})[ \t]*\r?$')
    $luid = [uint64]0
    $index = [uint32]0
    if ($guid -eq [Guid]::Empty -or $luids.Count -ne 1 -or $indices.Count -ne 1 -or
        ![uint64]::TryParse($luids[0].Groups[1].Value,[ref]$luid) -or
        ![uint32]::TryParse($indices[0].Groups[1].Value,[ref]$index) -or $luid -eq 0 -or $index -eq 0) {
        throw 'Invalid journal capture LUID or index.'
    }
    [pscustomobject]@{ Guid=$guid; Luid=$luid; Index=$index }
}

function Select-CaptureAdapter($Identity, [object[]]$Rows, [uint32]$PhysicalIndex) {
    $matchedRows = @($Rows | Where-Object {
        $rowGuid = [Guid]::Empty
        [Guid]::TryParse([string]$_.InterfaceGuid,[ref]$rowGuid) -and $rowGuid -eq $Identity.Guid
    })
    if ($matchedRows.Count -ne 1) { throw "Capture GUID inventory count=$($matchedRows.Count); expected one." }
    $row = $matchedRows[0]
    if ([uint32]$row.ifIndex -ne $Identity.Index -or [uint64]$row.NetLuid -ne $Identity.Luid -or
        $Identity.Index -eq $PhysicalIndex -or $row.Status -ne 'Up') {
        throw 'Capture GUID/LUID/index or link state mismatch.'
    }
    $other = @($Rows | Where-Object {
        $_.Name -match '^Theia-[0-9a-f-]{36}$' -and [string]$_.InterfaceGuid -ne [string]$row.InterfaceGuid
    })
    if ($other.Count -ne 0) { throw 'Additional Theia adapter in capture inventory.' }
    $row
}

# Exercise the exact projection/selection code before any installation.
# A singleton PSCustomObject intentionally has no Count property in PS 5.1.
function Test-CaptureIdentityOracle {
    $fixture = @'
version = 1
adapter = [18, 52, 86, 120, 154, 188, 77, 239, 128, 1, 2, 3, 4, 5, 6, 7]
phase = "pending"
[guard]
[capture]
luid = 123456789
index = 42
'@
    $encode = { param($value) [Text.Encoding]::UTF8.GetBytes($value) }
    $identity = Read-CaptureIdentity (& $encode $fixture)
    if ($identity.Guid -ne [Guid]'12345678-9abc-4def-8001-020304050607' -or
        $identity.Luid -ne 123456789 -or $identity.Index -ne 42) {
        throw 'Capture identity oracle GUID byte order or scalar readback regression.'
    }
    $row = [pscustomobject]@{ InterfaceGuid=$identity.Guid; ifIndex=42; NetLuid=[uint64]123456789; Status='Up'; Name='test-alias' }
    $selected = Select-CaptureAdapter -Identity $identity -Rows @($row) -PhysicalIndex 7
    if ($selected.InterfaceGuid -ne $identity.Guid) { throw 'Singleton adapter selection regression.' }

    $reject = {
        param([scriptblock]$Action)
        $failed = $false
        try { $null = & $Action } catch { $failed = $true }
        if (!$failed) { throw 'Capture identity oracle accepted negative fixture.' }
    }
    & $reject { Read-CaptureIdentity (& $encode ($fixture.Replace('"pending"','"release_authorized"'))) }
    & $reject { Read-CaptureIdentity (& $encode ($fixture.Replace('luid = 123456789','luid = 0'))) }
    & $reject { Read-CaptureIdentity (& $encode ($fixture.Replace('index = 42',('index = 42'+[Environment]::NewLine+'index = 43')))) }
    & $reject { Select-CaptureAdapter -Identity $identity -Rows @() -PhysicalIndex 7 }
    & $reject { Select-CaptureAdapter -Identity $identity -Rows @($row,$row) -PhysicalIndex 7 }
    & $reject { Select-CaptureAdapter -Identity $identity -Rows @($row) -PhysicalIndex 42 }
    $wrong = [pscustomobject]@{ InterfaceGuid=$identity.Guid; ifIndex=42; NetLuid=[uint64]123456790; Status='Up'; Name='test-alias' }
    & $reject { Select-CaptureAdapter -Identity $identity -Rows @($wrong) -PhysicalIndex 7 }
    $foreign = [pscustomobject]@{ InterfaceGuid=[Guid]'11111111-2222-4333-8444-555555555555'; ifIndex=43; NetLuid=[uint64]123456790; Status='Up'; Name='Theia-11111111-2222-4333-8444-555555555555' }
    & $reject { Select-CaptureAdapter -Identity $identity -Rows @($row,$foreign) -PhysicalIndex 7 }
    Write-Host 'Capture identity oracle positive and negative fixtures PASS.'
}

function Assert-CaptureIdentity([Guid]$ExpectedGuid = [Guid]::Empty) {
    $bytes = Read-RecoveryRecord
    if ($null -eq $bytes) { throw 'Pending capture journal missing after Connect.' }
    $identity = Read-CaptureIdentity $bytes
    $rows = @(Get-NetAdapter -IncludeHidden)
    $adapter = Select-CaptureAdapter $identity $rows $PhysicalInterfaceIndex
    # Bracket OS observation with exact durable bytes, not just presence.
    $after = Read-RecoveryRecord
    if ($null -eq $after -or [Convert]::ToBase64String($bytes) -cne [Convert]::ToBase64String($after)) {
        throw 'Capture journal changed during independent observation.'
    }
    if ($ExpectedGuid -eq [Guid]::Empty) {
        if ($script:observedCaptureGuids.Contains($identity.Guid)) { throw 'Capture identity reused after release.' }
        $script:observedCaptureGuids.Add($identity.Guid)
    } else {
        # A recheck of the same active owner is not a new Connect.
        if ($identity.Guid -ne $ExpectedGuid -or
            $script:observedCaptureGuids.Count -eq 0 -or
            $script:observedCaptureGuids[$script:observedCaptureGuids.Count-1] -ne $ExpectedGuid) {
            throw 'Capture identity changed during active-owner recheck.'
        }
    }
    Write-Host "Capture identity/journal PASS count=1 alias_match=$($adapter.Name -ieq ('Theia-'+$identity.Guid.ToString('D')))"
    $adapter
}
# DnsFixtureDomain must resolve to allowed A and AAAA records through the
# isolated protected DoH fixture. The physical DNS peer never forwards names.
function New-DnsQuery([string]$Name, [int]$Family, [byte[]]$Nonce) {
    $query = [Collections.Generic.List[byte]]::new()
    $query.AddRange([byte[]]@($Nonce[0],$Nonce[1],1,0,0,1,0,0,0,0,0,0))
    foreach ($label in $Name.Split('.')) {
        if ($label -cnotmatch '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$') { throw 'Invalid fixture DNS label.' }
        $query.Add([byte]$label.Length)
        $query.AddRange([Text.Encoding]::ASCII.GetBytes($label))
    }
    $kind = if ($Family -eq 4) { 1 } else { 28 }
    $query.AddRange([byte[]]@(0,0,$kind,0,1))
    return ,($query.ToArray())
}
function Read-Exact([Net.Sockets.Socket]$Socket, [int]$Length) {
    $data = [byte[]]::new($Length)
    $read = 0
    while ($read -lt $Length) {
        $n = $Socket.Receive($data,$read,$Length-$read,[Net.Sockets.SocketFlags]::None)
        if ($n -eq 0) { throw 'Truncated fixture stream.' }
        $read += $n
    }
    return ,$data
}
function Assert-DnsReply([byte[]]$Query, [byte[]]$Reply, [bool]$Physical, [int]$Family) {
    if ($Reply.Length -lt $Query.Length) { throw 'Truncated DNS response.' }
    $expected = [byte[]]$Query.Clone()
    $expected[2] = 0x81
    $expected[3] = if ($Physical) { 0x83 } else { 0x80 }
    $expected[7] = if ($Physical) { 0 } else { 1 }
    if ([BitConverter]::ToString($Reply,0,$Query.Length) -cne [BitConverter]::ToString($expected)) {
        # Only fixed predicates and protocol header fields; do not export
        # DNS transaction IDs, question bytes, hostnames or response data.
        $idMatch = ($Reply[0] -eq $Query[0] -and $Reply[1] -eq $Query[1])
        $questionMatch = ([BitConverter]::ToString($Reply,12,$Query.Length-12) -ceq [BitConverter]::ToString($Query,12,$Query.Length-12))
        $flags = (([int]$Reply[2] -shl 8) -bor [int]$Reply[3])
        $questions = (([int]$Reply[4] -shl 8) -bor [int]$Reply[5])
        $answers = (([int]$Reply[6] -shl 8) -bor [int]$Reply[7])
        $authority = (([int]$Reply[8] -shl 8) -bor [int]$Reply[9])
        $additional = (([int]$Reply[10] -shl 8) -bor [int]$Reply[11])
        Write-Host "DNS reply mismatch: family=$Family physical=$Physical id_match=$idMatch question_match=$questionMatch flags=$flags questions=$questions answers=$answers authority=$authority additional=$additional"
        throw 'DNS transaction, question or response flags mismatch.'
    }
    if ($Physical) {
        if ($Reply.Length -ne $Query.Length) { throw 'Unexpected physical DNS answers.' }
        return $null
    }
    $length = if ($Family -eq 4) { 4 } else { 16 }
    $kind = if ($Family -eq 4) { 1 } else { 28 }
    $rr = [byte[]]@(0xc0,0x0c,0,$kind,0,1,0,0,0,0,0,$length)
    if ($Reply.Length -ne ($Query.Length+12+$length) -or
        [BitConverter]::ToString($Reply,$Query.Length,12) -cne [BitConverter]::ToString($rr)) {
        throw 'Invalid virtual DNS answer shape, family or TTL.'
    }
    $address = [Net.IPAddress]::new([byte[]]$Reply[($Query.Length+12)..($Reply.Length-1)])
    return $address.ToString()
}
function Test-Echo([Net.IPAddress]$Peer, [bool]$Udp, [bool]$Physical, [string]$Phase, [bool]$Expected, [bool]$Dns = $false) {
    $family = if ($Peer.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { 4 } else { 6 }
    $kind = if ($Udp) { 'udp' } else { 'tcp' }
    $nonce = [Guid]::NewGuid().ToByteArray()
    $hex = [BitConverter]::ToString($nonce).Replace('-','').ToLowerInvariant()
    # Allocate distinct source ports so the independent peer can identify
    # even a leaked SYN or datagram without a matching application nonce.
    $sourcePort = $SourcePortBase + $script:sourcePortOffset
    $script:sourcePortOffset++
    $destination = $Peer
    $port = $TestPort
    if ($Dns) {
        $port = 53
        if (!$Physical) {
            $destination = if ($family -eq 4) { [Net.IPAddress]::Parse('198.18.127.2') } else { [Net.IPAddress]::Parse('fd54:6865:6961:0:ffff::2') }
        }
        $name = if ($Physical) { "$hex.fixture.invalid" } else { $DnsFixtureDomain }
        $query = New-DnsQuery $name $family $nonce
    }
    $socket = if ($Udp) {
        [Net.Sockets.Socket]::new($Peer.AddressFamily, [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
    } else {
        [Net.Sockets.Socket]::new($Peer.AddressFamily, [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
    }
    $received = $false
    $alias = $null
    $probeStage = 'bind'
    $socketError = 0
    $probeClock = [Diagnostics.Stopwatch]::StartNew()
    $sendUnixMs = 0L
    $sendElapsedMs = 0L
    $connectStartedMs = $null
    $connectDurationMs = $null
    $responseDurationMs = $null
    # Positive virtual UDP has the specified 5s first-response deadline.
    # Preserve the old 1.5s threshold as a latency observation, not a
    # retransmission trigger. Physical and negative controls are unchanged.
    $positiveTunUdp = $Udp -and !$Dns -and !$Physical -and $Expected
    try {
        $socket.SendTimeout = 1500
        $socket.ReceiveTimeout = if ($Dns -and !$Physical) { 8000 } elseif ($positiveTunUdp) { 5000 } else { 1500 }
        $wildcard = if ($family -eq 4) { [Net.IPAddress]::Any } else { [Net.IPAddress]::IPv6Any }
        $socket.Bind([Net.IPEndPoint]::new($wildcard, $sourcePort))
        if ($socket.LocalEndPoint.Port -ne $sourcePort) { throw 'Fixture source port bind mismatch.' }
        if ($Physical) {
            # IPv4 SET uses network byte order; both families GET host order.
            # Do not silently fall back if pinning fails.
            $level = if ($family -eq 4) { [Net.Sockets.SocketOptionLevel]::IP } else { [Net.Sockets.SocketOptionLevel]::IPv6 }
            $index = if ($family -eq 4) { [Net.IPAddress]::HostToNetworkOrder($PhysicalInterfaceIndex) } else { $PhysicalInterfaceIndex }
            $socket.SetSocketOption($level, [Net.Sockets.SocketOptionName]31, [int]$index)
            if ([int]$socket.GetSocketOption($level, [Net.Sockets.SocketOptionName]31) -ne $PhysicalInterfaceIndex) {
                throw 'Physical socket pin readback failed.'
            }
        }
        # Persist the source tuple and nonce before the actual connect/send.
        Evidence @{ kind = 'probe'; phase = $Phase; family = $family; protocol = $kind; physical = $Physical; expected = $Expected; nonce = $hex; source_port = $sourcePort } $Dns
        try {
            $endpoint = [Net.IPEndPoint]::new($destination, $port)
            $probeStage = 'connect_begin'
            $connectStartedMs = $probeClock.ElapsedMilliseconds
            $pending = $socket.BeginConnect($endpoint, $null, $null)
            try {
                $probeStage = 'connect_wait'
                if ($pending.AsyncWaitHandle.WaitOne(1500)) {
                    $probeStage = 'connect_end'
                    $socket.EndConnect($pending)
                    $connectDurationMs = $probeClock.ElapsedMilliseconds - $connectStartedMs
                    $probeStage = 'source_verify'
                    if ($Phase -in @('connected','reconnected') -and !$Physical) {
                        $wanted = if ($family -eq 4) { [Net.IPAddress]::Parse('198.18.127.1') } else { [Net.IPAddress]::Parse('fd54:6865:6961:0:ffff::1') }
                        if (!$socket.LocalEndPoint.Address.Equals($wanted)) { throw 'Application did not select TUN source.' }
                    }
                    $probeStage = 'send'
                    if ($Dns) {
                        $wire = if ($Udp) { $query } else { [byte[]](@([byte]($query.Length -shr 8),[byte]($query.Length -band 255)) + $query) }
                        $sendElapsedMs = $probeClock.ElapsedMilliseconds
                        if ($socket.Send([byte[]]$wire) -ne $wire.Length) { throw 'Partial DNS send.' }
                        $probeStage = 'receive'
                        if ($Udp) {
                            $buf = [byte[]]::new(4097)
                            $n = $socket.Receive($buf)
                            if ($n -lt 12 -or $n -gt 4096) { throw 'Invalid DNS datagram size.' }
                            $reply = [byte[]]$buf[0..($n-1)]
                        } else {
                            $prefix = Read-Exact $socket 2
                            $size = ([int]$prefix[0] -shl 8) -bor [int]$prefix[1]
                            if ($size -lt 12 -or $size -gt 4096) { throw 'Invalid DNS/TCP size.' }
                            $reply = Read-Exact $socket $size
                        }
                        $alias = Assert-DnsReply $query $reply $Physical $family
                        $responseDurationMs = $probeClock.ElapsedMilliseconds - $sendElapsedMs
                        $received = $true
                    } else {
                        $sendUnixMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
                        $sendElapsedMs = $probeClock.ElapsedMilliseconds
                        $sent = $socket.Send($nonce)
                        if ($sent -ne $nonce.Length) { throw 'Partial fixture send.' }
                        $probeStage = 'receive'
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
                            $responseDurationMs = $probeClock.ElapsedMilliseconds - $sendElapsedMs
                            $received = $true
                        }
                    }
                }
            } finally { $pending.AsyncWaitHandle.Close() }
        } catch {
            $cause = $_.Exception.GetBaseException()
            if ($cause -isnot [Net.Sockets.SocketException]) { throw }
            $socketError = [int]$cause.NativeErrorCode
        }
    } finally { $socket.Dispose() }
    # Monotonic per-probe observations; missing successful stages remain
    # null rather than zero. No changes to the independent receipt oracle.
    $timing = [ordered]@{ phase=$Phase; family=$family; protocol=$kind; dns=$Dns; physical=$Physical; expected=$Expected; received=$received; connect_ms=$connectDurationMs; response_ms=$responseDurationMs; elapsed_ms=$probeClock.ElapsedMilliseconds; stage=$probeStage; socket_code=$socketError }
    Write-Host ('Fixture timing: ' + (ConvertTo-Json -InputObject $timing -Compress))
    if ($positiveTunUdp -and $sendUnixMs -ne 0) {
        $responseMs = $probeClock.ElapsedMilliseconds - $sendElapsedMs
        $resultUnixMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        Write-Host "UDP first response family=$family phase=$Phase received=$received send_unix_ms=$sendUnixMs result_unix_ms=$resultUnixMs elapsed_ms=$responseMs within_1500ms=$($responseMs -le 1500)"
        if ($received -and $responseMs -gt 5000) { throw 'Virtual UDP first response exceeded 5s deadline.' }
    }
    Evidence @{ kind = 'result'; nonce = $hex; received = $received; alias = $alias } $Dns
    if ($received -ne $Expected) {
        Write-Host "Fixture transport failure stage=$probeStage socket_code=$socketError elapsed_ms=$($probeClock.ElapsedMilliseconds)"
        throw "Unexpected fixture result: $Phase IPv$family $kind physical=$Physical DNS=$Dns"
    }
}
function Test-Matrix([string]$Phase, [bool]$Physical, [bool]$Expected) {
    foreach ($peer in $peers) {
        foreach ($udp in @($false, $true)) {
            Test-Echo $peer $udp $Physical $Phase $Expected
            Test-Echo $peer $udp $Physical $Phase $Expected $true
        }
    }
}
# Optional positive standalone application fixture. It reuses the already
# isolated guest/peer and its nonce oracle, not the TUN capture path.
function Test-StandaloneProxy {
    if (!$StandaloneEvidencePath) { return }
    $output = [IO.Path]::GetFullPath($StandaloneEvidencePath)
    if ($output -in @($EvidencePath,$DnsEvidencePath) -or (Test-Path -LiteralPath $output)) {
        throw 'Standalone evidence must be distinct and new.'
    }
    if ((Get-FileHash -LiteralPath $TheiaExe -Algorithm SHA256).Hash -ine $TheiaSha256) {
        throw 'Standalone executable identity mismatch.'
    }
    $proxyPolicy = Join-Path (Split-Path -Parent $Config) 'standalone-pass.toml'
    if (Test-Path -LiteralPath $proxyPolicy) { throw 'Existing standalone fixture policy.' }
    $text = [IO.File]::ReadAllText($Config)
    if ([regex]::Matches($text,'(?m)^ingress_mode = "tun"\r?$').Count -ne 1 -or
        [regex]::Matches($text,'(?m)^id = "isolated-tun-ci"\r?$').Count -ne 1 -or
        [regex]::Matches($text,'(?m)^rules = \[\]\r?$').Count -ne 1 -or
        [regex]::Matches($text,'(?m)^direct_dpi = false\r?$').Count -ne 1 -or
        [regex]::Matches($text,'(?m)^direct_dpi_stun = false\r?$').Count -ne 1) {
        throw 'Expected existing exact Pass-only guest fixture.'
    }
    $text = $text.Replace('ingress_mode = "tun"','ingress_mode = "system_proxy"').Replace('id = "isolated-tun-ci"','id = "isolated-proxy-ci"')
    [IO.File]::WriteAllText($proxyPolicy,$text,[Text.UTF8Encoding]::new($false))
    $write = {
        param($Row)
        $Row.run = $runId
        [IO.File]::AppendAllText($output,(ConvertTo-Json -InputObject $Row -Compress)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
    }
    $invoke = {
        param([string[]]$Arguments)
        $previous = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $result = & $TheiaExe @Arguments 2>&1
            if ($LASTEXITCODE -ne 0) { throw "Standalone command failed ($($Arguments[1]))." }
            $result -join [Environment]::NewLine
        } finally { $ErrorActionPreference = $previous }
    }
    if ((& $invoke @('client','proxy','--status')) -notmatch 'NoJournal') { throw 'Unexpected prior WinINet owner.' }
    $pin = Policy-Digest (& $invoke @('anti-dpi','enroll','--config',$proxyPolicy))
    $null = & $invoke @('anti-dpi','enroll','--config',$proxyPolicy,'--confirm',$pin)
    if ((Policy-Digest (& $invoke @('anti-dpi','connect','--config',$proxyPolicy))) -cne $pin) {
        throw 'Standalone policy review changed.'
    }
    $process = Start-Process -FilePath $TheiaExe -ArgumentList @('anti-dpi','connect','--config',('"{0}"' -f $proxyPolicy),'--confirm',$pin) -PassThru -NoNewWindow
    $null = $process.Handle
    try {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $instance = $null
        do {
            if ($process.HasExited) { throw 'Standalone process exited before readiness.' }
            $status = $null
            try { $status = & $invoke @('anti-dpi','status','--config',$proxyPolicy) } catch {
                if ($process.HasExited) { throw }
            }
            if ($status -match '(?m)^Theia Anti-DPI: connected revision=1 admission=true\r?$' -and
                $status -match '(?m)^instance=([0-9a-f]{64}) policy-sha256=([0-9a-f]{64})\r?$') {
                if ($Matches[2] -cne $pin) { throw 'Wrong standalone policy binding.' }
                $instance = $Matches[1]
            }
            if (!$instance) { Start-Sleep -Milliseconds 100 }
        } while (!$instance -and $clock.Elapsed.TotalSeconds -lt 10)
        if (!$instance) { throw 'Standalone readiness deadline.' }
        if ((& $invoke @('client','proxy','--status')) -notmatch 'PendingOwned') {
            throw 'Standalone WinINet ownership not confirmed.'
        }
        & $write @{kind='start';sha256=$TheiaSha256.ToLowerInvariant();policy_sha256=$pin;instance=$instance}
        foreach ($peer in $peers) {
            $family = if ($peer.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { 4 } else { 6 }
            $atyp = if ($family -eq 4) { 1 } else { 4 }
            $target = [byte[]](@($atyp) + $peer.GetAddressBytes() + @([byte]($TestPort -shr 8),[byte]($TestPort -band 255)))
            foreach ($mode in @('http','socks-tcp','socks-udp')) {
                $nonce = [Guid]::NewGuid().ToByteArray()
                $hex = [BitConverter]::ToString($nonce).Replace('-','').ToLowerInvariant()
                & $write @{kind='probe';family=$family;mode=$mode;nonce=$hex}
                $socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,[Net.Sockets.SocketType]::Stream,[Net.Sockets.ProtocolType]::Tcp)
                $udp = $null
                try {
                    $socket.ReceiveTimeout = 5000
                    $socket.SendTimeout = 5000
                    $localPort = if ($mode -eq 'http') { 8080 } else { 1080 }
                    $socket.Connect([Net.IPAddress]::Loopback,$localPort)
                    if ($mode -eq 'http') {
                        $hostPort = if ($family -eq 4) { "${peer}:$TestPort" } else { "[$peer]:$TestPort" }
                        $request = [Text.Encoding]::ASCII.GetBytes("CONNECT $hostPort HTTP/1.1`r`nHost: $hostPort`r`n`r`n")
                        if ($socket.Send($request) -ne $request.Length) { throw 'Short HTTP request.' }
                        $expected = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 Connection Established`r`n`r`n")
                        if ([Convert]::ToBase64String((Read-Exact $socket $expected.Length)) -cne [Convert]::ToBase64String($expected)) {
                            throw 'HTTP CONNECT did not open.'
                        }
                    } else {
                        if ($socket.Send([byte[]]@(5,1,0)) -ne 3 -or
                            [Convert]::ToBase64String((Read-Exact $socket 2)) -cne 'BQA=') { throw 'SOCKS negotiation failed.' }
                        if ($mode -eq 'socks-udp') {
                            $udp = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,[Net.Sockets.SocketType]::Dgram,[Net.Sockets.ProtocolType]::Udp)
                            $udp.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
                            $udp.ReceiveTimeout = 5000
                            $udp.SendTimeout = 5000
                            $port = $udp.LocalEndPoint.Port
                            $request = [byte[]]@(5,3,0,1,127,0,0,1,([byte]($port -shr 8)),([byte]($port -band 255)))
                        } else {
                            $request = [byte[]](@(5,1,0) + $target)
                        }
                        if ($socket.Send($request) -ne $request.Length) { throw 'Short SOCKS request.' }
                        $reply = Read-Exact $socket 10
                        if ($reply[0] -ne 5 -or $reply[1] -ne 0 -or $reply[2] -ne 0 -or $reply[3] -ne 1) {
                            throw 'SOCKS open failed.'
                        }
                    }
                    if ($mode -eq 'socks-udp') {
                        $relayPort = ([int]$reply[8] -shl 8) -bor [int]$reply[9]
                        if ($relayPort -eq 0 -or [Convert]::ToBase64String([byte[]]$reply[4..7]) -cne 'fwAAAQ==') {
                            throw 'Invalid loopback UDP association.'
                        }
                        $udp.Connect([Net.IPAddress]::Loopback,$relayPort)
                        $datagram = [byte[]](@(0,0,0) + $target + $nonce)
                        if ($udp.Send($datagram) -ne $datagram.Length) { throw 'Short UDP datagram.' }
                        $buffer = [byte[]]::new($datagram.Length+1)
                        $n = $udp.Receive($buffer)
                        if ($n -ne $datagram.Length -or [Convert]::ToBase64String([byte[]]$buffer[0..($n-1)]) -cne [Convert]::ToBase64String($datagram)) {
                            throw 'UDP relay response bytes or target differ.'
                        }
                    } else {
                        if ($socket.Send($nonce) -ne $nonce.Length -or
                            [Convert]::ToBase64String((Read-Exact $socket $nonce.Length)) -cne [Convert]::ToBase64String($nonce)) {
                            throw 'TCP application response differs.'
                        }
                    }
                    & $write @{kind='result';nonce=$hex;received=$true}
                } finally {
                    if ($udp) { $udp.Dispose() }
                    $socket.Dispose()
                }
            }
        }
        $null = & $invoke @('anti-dpi','disconnect','--config',$proxyPolicy,'--instance',$instance,'--revision','1','--policy',$pin)
        if (!$process.WaitForExit(7000) -or $process.ExitCode -ne 0 -or
            (& $invoke @('client','proxy','--status')) -notmatch 'NoJournal') { throw 'Standalone release failed.' }
        & $write @{kind='complete';owner_released=$true;instance=$instance}
        Write-Host 'Standalone proxy payload fixture completed; independent receipt verification required.'
    } finally {
        if (!$process.HasExited) { $process.Kill(); $null = $process.WaitForExit(5000) }
        $process.Dispose()
    }
}
# Compare only the persistent settings of the supplied physical adapter;
# DHCP lifetimes and dynamic neighbour state are deliberately excluded.
function Physical-Settings {
    $adapter = Get-NetAdapter -InterfaceIndex $PhysicalInterfaceIndex
    $dns = @(Get-DnsClientServerAddress -InterfaceIndex $PhysicalInterfaceIndex |
        Sort-Object AddressFamily | ForEach-Object { "$($_.AddressFamily):$($_.ServerAddresses -join ',')" })
    $routes = @(Get-NetRoute -InterfaceIndex $PhysicalInterfaceIndex -PolicyStore ActiveStore |
        Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','::/0') } |
        ForEach-Object { "$($_.DestinationPrefix)|$($_.NextHop)|$($_.RouteMetric)" } | Sort-Object)
    [ordered]@{ guid = $adapter.InterfaceGuid.ToString(); dns = $dns; defaults = $routes } | ConvertTo-Json -Compress
}
function Assert-PhysicalSettings {
    if ((Physical-Settings) -cne $script:physicalBefore) { throw 'Physical adapter default routes or DNS settings changed.' }
}
function Capture-Adapters {
    Get-NetAdapter -IncludeHidden | Where-Object {
        $rowGuid = [Guid]::Empty
        $_.Name -match '^Theia-[0-9a-f-]{36}$' -or
            ([Guid]::TryParse([string]$_.InterfaceGuid,[ref]$rowGuid) -and $script:observedCaptureGuids.Contains($rowGuid))
    }
}
if (@(Capture-Adapters).Count -ne 0 -or (Pending) -or (Test-Path -LiteralPath $root) -or (Get-Service TheiaAntiDpiOwner -ErrorAction SilentlyContinue)) { throw 'Guest must start without prior TUN ownership.' }
Test-CaptureIdentityOracle
$script:physicalBefore = Physical-Settings
Test-StandaloneProxy
Assert-PhysicalSettings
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
$adapter = Assert-CaptureIdentity
$routes = @(Get-NetRoute -InterfaceIndex $adapter.ifIndex)
foreach ($prefix in @('0.0.0.0/0','::/0','198.18.0.0/17','fd54:6865:6961::/64')) {
    if (!($routes | Where-Object { $_.DestinationPrefix -eq $prefix })) { throw "Missing capture route $prefix" }
}
$servers = @(Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex | ForEach-Object { $_.ServerAddresses })
if ($servers -notcontains '198.18.127.2' -or $servers -notcontains 'fd54:6865:6961:0:ffff::2') {
    throw 'Capture DNS readback mismatch.'
}
Test-Matrix 'connected' $false $true
Test-Matrix 'physical-blocked' $true $false
$release = Run-Theia @('anti-dpi','tun-disconnect')
$releasePin = Release-Digest $release 'tun-disconnect'
Run-Theia @('anti-dpi','tun-disconnect','--confirm',$releasePin) | Write-Host
if ((Pending) -or @(Capture-Adapters).Count -ne 0) {
    throw 'Explicit disconnect did not restore the guest.'
}
Assert-PhysicalSettings
Test-Matrix 'disconnected' $true $true
# Hard-kill the exact SCM owner. No service Stop/Disconnect confirmation.
Run-Theia @('anti-dpi','connect','--config',$policy,'--confirm',$pin) | Write-Host
$reconnectedAdapter = Assert-CaptureIdentity
$expectedActiveGuid = [Guid]$reconnectedAdapter.InterfaceGuid
$beforeStaleRelease = [Convert]::ToBase64String((Read-RecoveryRecord))
$previous = $ErrorActionPreference
$staleCode = $null
try {
    # Native stderr is expected for a rejected confirmation. On Windows
    # PowerShell 5.1 it must not terminate before reading the exit code.
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = $null
    $staleOutput = & $image anti-dpi tun-disconnect --confirm $releasePin 2>&1
    $staleCode = $LASTEXITCODE
} finally { $ErrorActionPreference = $previous }
if ($null -eq $staleCode -or $staleCode -eq 0 -or
    ($staleOutput -join ' ') -notmatch 'TUN recovery refused or uncertain; inspect recovery status; no unconditional reset performed') {
    throw 'Stale release did not produce the expected native refusal.'
}
if (!(Pending) -or [Convert]::ToBase64String((Read-RecoveryRecord)) -cne $beforeStaleRelease) {
    throw 'Stale release changed the new owner journal.'
}
$null = Assert-CaptureIdentity -ExpectedGuid $expectedActiveGuid
$status = Run-Theia @('anti-dpi','status','--config',$policy)
if ($status -notmatch '^theia-anti-dpi-machine-v1 status [0-9a-f]{64} [1-9][0-9]* [0-9a-f]{64} connected 1$') {
    throw 'Stale release changed the new owner admission.'
}
Write-Host "Stale release refusal PASS exit=$staleCode journal_unchanged=True"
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
if ((Pending) -or @(Capture-Adapters).Count -ne 0) {
    throw 'Offline recovery did not restore the guest.'
}
Assert-PhysicalSettings
Test-Matrix 'recovered' $true $true
Evidence @{ kind = 'complete' }
Evidence @{ kind = 'complete' } $true
Write-Host 'Guest lifecycle completed; verify guest, peer and independent packet logs. Run separate peer observers on echo port and port 53. Evidence covers only fixture endpoints, not arbitrary egress, all six strategies or boot-time handoff.'
