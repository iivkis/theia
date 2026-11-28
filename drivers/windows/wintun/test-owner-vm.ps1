# Automated native lifecycle smoke, deliberately outside the controlling
# machine. The VM must have an isolated test network, the official archive,
# a prepared TUN policy and an independently controlled TCP peer.
# No GitHub hosted runner's own networking is ever changed by this script.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][switch]$IsolatedVm,
    [Parameter(Mandatory=$true)][string]$TheiaExe,
    [Parameter(Mandatory=$true)][string]$TheiaSha256,
    [Parameter(Mandatory=$true)][string]$WintunArchive,
    [Parameter(Mandatory=$true)][string]$Config,
    [Parameter(Mandatory=$true)][System.Net.IPAddress]$TestPeer,
    [Parameter(Mandatory=$true)][ValidateRange(1,65535)][int]$TestPort
)
$ErrorActionPreference = 'Stop'
if (!$IsolatedVm -or $env:GITHUB_ACTIONS -eq 'true') {
    throw 'Run within a disposable isolated guest, never on the CI controller.'
}
if ([Net.IPAddress]::IsLoopback($TestPeer)) { throw 'Fixture peer must be outside the guest.' }
$root = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'TheiaF20'
$image = Join-Path $root 'theia.exe'
$policy = Join-Path $root 'anti-dpi.toml'
$record = 'HKLM:\SOFTWARE\TheiaF20MachineGuardV1'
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
function Can-ConnectPeer {
    $client = [Net.Sockets.TcpClient]::new($TestPeer.AddressFamily)
    try {
        $task = $client.ConnectAsync($TestPeer, $TestPort)
        if (!$task.Wait(3000)) { return $false }
        $client.Connected
    } catch { $false }
    finally { $client.Dispose() }
}
function Capture-Adapters {
    @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -match '^Theia-[0-9a-f-]{36}$' })
}
if (!(Can-ConnectPeer)) { throw 'Controlled peer must be reachable before capture.' }
if ((Capture-Adapters).Count -ne 0 -or (Pending)) { throw 'Guest must start without prior TUN ownership.' }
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
if ($status -notmatch '^theia-f20-machine-v1 status [0-9a-f]{64} [1-9][0-9]* [0-9a-f]{64} connected 1$') {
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
if (!(Can-ConnectPeer)) { throw 'Controlled TCP fixture could not traverse TUN.' }
$release = Run-Theia @('anti-dpi','tun-disconnect')
Run-Theia @('anti-dpi','tun-disconnect','--confirm',(Release-Digest $release 'tun-disconnect')) | Write-Host
if ((Pending) -or (Capture-Adapters).Count -ne 0 -or !(Can-ConnectPeer)) {
    throw 'Explicit disconnect did not restore the guest.'
}
# Hard-kill the exact SCM owner. No service Stop/Disconnect confirmation.
Run-Theia @('anti-dpi','connect','--config',$policy,'--confirm',$pin) | Write-Host
$owner = Get-CimInstance Win32_Service -Filter "Name='TheiaF20Owner'"
if ($owner.ProcessId -eq 0 -or $owner.State -ne 'Running') { throw 'Missing owner process.' }
Stop-Process -Id $owner.ProcessId -Force
$deadline = [DateTime]::UtcNow.AddSeconds(15)
while ((Get-Service TheiaF20Owner).Status -ne 'Stopped' -and [DateTime]::UtcNow -lt $deadline) {
    Start-Sleep -Milliseconds 100
}
if ((Get-Service TheiaF20Owner).Status -ne 'Stopped' -or !(Pending) -or (Can-ConnectPeer)) {
    throw 'Unexpected owner death did not retain protective failure state.'
}
$recovery = Run-Theia @('anti-dpi','tun-recover')
Run-Theia @('anti-dpi','tun-recover','--confirm',(Release-Digest $recovery 'tun-recover')) | Write-Host
if ((Pending) -or (Capture-Adapters).Count -ne 0 -or !(Can-ConnectPeer)) {
    throw 'Offline recovery did not restore the guest.'
}
Write-Host 'Native lifecycle smoke completed. This does not certify six-strategy packet behavior or boot-time handoff.'
