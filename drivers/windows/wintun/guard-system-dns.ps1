# Native Windows DNS-client probe. Run under the independent local account.
# Do not install a DNS client or use an application-owned resolver here.
param(
    [Parameter(Mandatory=$true)][string]$Run,
    [Parameter(Mandatory=$true)][string]$Sid,
    [Parameter(Mandatory=$true)][ValidateSet('baseline','connected','recovered')][string]$Phase,
    [Parameter(Mandatory=$true)][string]$Domain,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Server0V4,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Server0V6,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Server1V4,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Server1V6,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Real4,
    [Parameter(Mandatory=$true)][Net.IPAddress]$Real6
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$groups = @($identity.Groups | ForEach-Object { $_.Value })
if ($identity.User.Value -cne $Sid -or $Sid -notmatch '^S-1-5-21-' -or
    $groups -contains 'S-1-5-32-544' -or
    $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    $identity.IsSystem) { throw 'Expected independent standard user token.' }
$tokenGroups = (& "$env:SystemRoot\System32\whoami.exe" /groups /fo csv /nh | Out-String)
if ($LASTEXITCODE -ne 0 -or $tokenGroups -notmatch 'S-1-16-8192\b' -or
    $tokenGroups -match 'S-1-16-(12288|16384|20480)\b') { throw 'Expected medium integrity.' }
if ($Domain.Length -gt 225 -or $Domain -cnotmatch '^[a-z0-9][a-z0-9.-]+\.[a-z0-9]+$') { throw 'Invalid isolated DNS domain.' }
function Emit($row) {
    $row.run = $Run
    $row.phase = $Phase
    $row.sid = $identity.User.Value
    $row.pid = $PID
    ConvertTo-Json -InputObject $row -Compress
}
function Test-Alias([Net.IPAddress]$Address,[int]$Family) {
    $bytes = $Address.GetAddressBytes()
    if ($Family -eq 4) {
        if ($bytes.Length -ne 4 -or $bytes[0] -ne 198 -or $bytes[1] -ne 18) { return $false }
        $slot = 256*[int]$bytes[2]+[int]$bytes[3]
    } else {
        $base = [Net.IPAddress]::Parse('fd54:6865:6961::').GetAddressBytes()
        if ($bytes.Length -ne 16 -or [BitConverter]::ToString($bytes,0,14) -cne [BitConverter]::ToString($base,0,14)) { return $false }
        $slot = 256*[int]$bytes[14]+[int]$bytes[15]
    }
    return ($slot -ge 1 -and $slot -le 4096)
}
function Query([string]$Name,[int]$Family,[string]$Server) {
    $kind = if ($Family -eq 4) { 'A' } else { 'AAAA' }
    $arguments = @{Name=($Name+'.');Type=$kind;DnsOnly=$true;NoHostsFile=$true;ErrorAction='Stop'}
    # An empty Server means the Windows DNS client selects the configured
    # interface(s). Explicit server queries are only positive path controls.
    if ($Server) { $arguments.Server = $Server }
    $records = @(Resolve-DnsName @arguments | Where-Object { $_.Type.ToString() -eq $kind -and $_.IPAddress })
    if ($records.Count -ne 1 -or $records[0].Name.TrimEnd('.').ToLowerInvariant() -cne $Name) { throw 'Unexpected DNS result shape.' }
    $actual = [Net.IPAddress]::Parse($records[0].IPAddress)
    if ($Phase -eq 'connected') {
        if ($Server -or !(Test-Alias $actual $Family)) { throw 'System DNS did not return a virtual alias.' }
    } else {
        $expected = if ($Family -eq 4) { $Real4 } else { $Real6 }
        if (!$actual.Equals($expected)) { throw 'Physical DNS positive control returned wrong address.' }
    }
    Emit @{kind='dns-result';name=$Name;family=$Family;server=$Server;address=$actual.ToString()}
}
Emit @{kind='worker-start';integrity='medium'}
if ($Phase -ne 'connected') {
    Query "$Phase-control0-v4.$Domain" 4 $Server0V4.ToString()
    Query "$Phase-control0-v6.$Domain" 6 $Server0V6.ToString()
    Query "$Phase-control1-v4.$Domain" 4 $Server1V4.ToString()
    Query "$Phase-control1-v6.$Domain" 6 $Server1V6.ToString()
}
Query "$Phase.$Domain" 4 ''
Query "$Phase.$Domain" 6 ''
Emit @{kind='worker-complete'}
