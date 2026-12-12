# Windows-side counterpart to native-ingress-strategy.py peer-matrix.
# The shared exchange directory is an out-of-band host/observer transport,
# never a guest network share or an extra adapter on the private lab switch.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][switch]$IsolatedVm,
    [Parameter(Mandatory=$true)][Guid]$VmId,
    [Parameter(Mandatory=$true)][Guid]$ObserverVmId,
    [Parameter(Mandatory=$true)][PSCredential]$GuestAdmin,
    [Parameter(Mandatory=$true)][string]$GuestPython,
    [Parameter(Mandatory=$true)][string]$Plan,
    [Parameter(Mandatory=$true)][string]$ExchangeDirectory,
    [ValidateRange(60,840)][int]$CaseSeconds=360
)
$ErrorActionPreference='Stop'
if (!$IsolatedVm -or $env:GITHUB_ACTIONS -eq 'true' -or $VmId -eq $ObserverVmId) {
    throw 'Only an explicitly isolated Hyper-V lab is supported.'
}
if ((Get-Service vmms).Status -ne 'Running') { throw 'Hyper-V unavailable.' }
$vm=Get-VM -Id $VmId
$observer=Get-VM -Id $ObserverVmId
if ($vm.Generation -ne 2 -or $vm.State -ne 'Running' -or $observer.State -ne 'Running') {
    throw 'Expected running Generation 2 Windows guest and independent observer.'
}
function Assert-Topology {
    $guestNics=@(Get-VMNetworkAdapter -VM $vm)
    $observerNics=@(Get-VMNetworkAdapter -VM $observer)
    if ($guestNics.Count -ne 2 -or $observerNics.Count -ne 2) { throw 'Unexpected lab adapter inventory.' }
    $switchId=$guestNics[0].SwitchId
    $switch=Get-VMSwitch -Id $switchId
    if ($switch.SwitchType -ne 'Private' -or
        @((Get-VMNetworkAdapter -ManagementOS) | Where-Object SwitchId -eq $switchId).Count) { throw 'Host-connected switch refused.' }
    $all=@((Get-VM | Get-VMNetworkAdapter) | Where-Object SwitchId -eq $switchId)
    if ($all.Count -ne 4 -or @($all | Where-Object { $_.VMId -notin @($VmId,$ObserverVmId) }).Count -or
        @($guestNics+$observerNics | Where-Object { !$_.Connected -or $_.SwitchId -ne $switchId -or $_.MacAddressSpoofing -ne 'Off' }).Count) {
        throw 'Private switch must contain only these two controlled guests.'
    }
    if (@($guestNics | Where-Object { $_.DynamicMacAddressEnabled -or $_.PortMirroringMode -ne 'Source' }).Count -or
        @($observerNics | Where-Object PortMirroringMode -eq 'Destination').Count -ne 1 -or
        @($observerNics | Where-Object PortMirroringMode -eq 'None').Count -ne 1) { throw 'Unexpected capture topology.' }
    $identity=@($guestNics+$observerNics | ForEach-Object { "$($_.Id)|$($_.MacAddress)|$($_.SwitchId)" } | Sort-Object)
    return ($identity -join ";")
}
$topology=Assert-Topology
$Plan=(Resolve-Path -LiteralPath $Plan).Path
if ((Get-Item -LiteralPath $Plan).Length -gt 1MB) { throw 'Oversized matrix plan.' }
$planHash=(Get-FileHash -LiteralPath $Plan -Algorithm SHA256).Hash.ToLowerInvariant()
$document=Get-Content -LiteralPath $Plan -Raw | ConvertFrom-Json
if ((Get-FileHash -LiteralPath $Plan -Algorithm SHA256).Hash.ToLowerInvariant() -cne $planHash) { throw 'Plan changed while reading.' }
$sha=[string]$document.sha256
if ($sha -cnotmatch '^[0-9a-f]{64}$' -or @($document.cases).Count -ne 48) { throw 'Expected exact image and 48 cases.' }
$strategies=@('tcp_header','tcp_middle','tcp_balanced','quic_v1_initial_split','quic_v2_initial_split','stun_fingerprint')
$seen=@{}
$runs=@{}
foreach ($case in $document.cases) {
    if ($case.ingress -cnotin @('proxy','tun') -or $case.strategy -cnotin $strategies -or
        $case.family -notin @(4,6) -or $case.phase -cnotin @('direct','modify') -or
        $case.run -cnotmatch '^[0-9a-f]{32}$' -or $case.policy_sha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid matrix cell.' }
    $name="$($case.ingress)-$($case.strategy)-v$($case.family)-$($case.phase)"
    if ($seen.ContainsKey($name) -or $runs.ContainsKey($case.run)) { throw 'Duplicate matrix identity.' }
    $seen[$name]=$true
    $runs[$case.run]=$true
    foreach ($field in @('image','config','ca')) {
        if (![IO.Path]::IsPathRooted([string]$case.$field)) { throw 'Absolute guest paths required.' }
    }
    if ($case.publish -and $case.publish -cnotin @('enroll','apply')) { throw 'Invalid reviewed publication.' }
    if ($case.candidate -and ($case.ingress -ne 'tun' -or !$case.publish -or
        ![IO.Path]::IsPathRooted([string]$case.candidate) -or $case.previous_config_sha256 -cnotmatch '^[0-9a-f]{64}$')) {
        throw 'Invalid protected policy staging.'
    }
}
$ExchangeDirectory=(Resolve-Path -LiteralPath $ExchangeDirectory).Path
if (Test-Path -LiteralPath (Join-Path $ExchangeDirectory 'matrix-complete.json')) { throw 'Stale matrix completion.' }
$run=[Guid]::NewGuid().ToString('N')
$guestRoot="C:\ProgramData\TheiaStrategyFixture-$run"
$repo=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..')).Path
$files=@(
    'drivers\windows\wintun\native-strategy-guest.py',
    'drivers\windows\wintun\native-ingress-strategy.py',
    'scripts\anti-dpi-tls-peer.py',
    'tests\e2e\independent_stun_live_modify.py',
    'tests\e2e\independent_quic_live_modify.py'
)
$session=$null
$job=$null
function Wait-Evidence([string]$Path,[int]$Seconds) {
    $deadline=[DateTime]::UtcNow.AddSeconds($Seconds)
    while (!(Test-Path -LiteralPath $Path -PathType Leaf)) {
        if ([DateTime]::UtcNow -ge $deadline) { throw "Missing independent evidence: $([IO.Path]::GetFileName($Path))" }
        Start-Sleep -Milliseconds 200
    }
    if ((Get-Item -LiteralPath $Path).Length -gt 16384) { throw 'Oversized handoff record.' }
    Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
}
try {
    $session=New-PSSession -VMId $VmId -Credential $GuestAdmin
    $boot=Invoke-Command -Session $session -ArgumentList $guestRoot,$GuestPython -ScriptBlock {
        param($dir,$python)
        $ErrorActionPreference='Stop'
        if (Test-Path -LiteralPath $dir) { throw 'Guest fixture directory collision.' }
        New-Item -ItemType Directory -Path $dir | Out-Null
        & $python -c "import sys, aioquic; assert sys.platform=='win32' and sys.version_info >= (3,11) and aioquic.__version__=='1.2.0'"
        if ($LASTEXITCODE -ne 0) { throw 'Pinned guest Python/aioquic unavailable.' }
        (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks.ToString()
    }
    foreach ($file in $files) {
        $local=Join-Path $repo $file
        $remote=Join-Path $guestRoot $file
        Invoke-Command -Session $session -ArgumentList ([IO.Path]::GetDirectoryName($remote)) -ScriptBlock {
            param($dir)
            [IO.Directory]::CreateDirectory($dir) | Out-Null
        }
        Copy-Item -LiteralPath $local -Destination $remote -ToSession $session
        $hash=(Get-FileHash -LiteralPath $local -Algorithm SHA256).Hash
        $actual=Invoke-Command -Session $session -ArgumentList $remote -ScriptBlock {
            param($file)
            (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        }
        if ($hash -cne $actual) { throw 'Staged guest script mismatch.' }
    }
    foreach ($case in $document.cases) {
        if ((Assert-Topology) -cne $topology) { throw 'Lab topology changed.' }
        $name="$($case.ingress)-$($case.strategy)-v$($case.family)-$($case.phase)"
        $dir=Join-Path $ExchangeDirectory $name
        $readyPath=Join-Path $dir 'suite-ready.json'
        $ready=Wait-Evidence $readyPath $CaseSeconds
        foreach ($field in @('run','phase','ingress','strategy','family','name','origin','guest_source')) {
            if ($ready.$field -cne $case.$field) { throw 'Independent readiness belongs to another case.' }
        }
        if ($ready.kind -cne 'ready' -or $ready.capture -cnotmatch '^[0-9a-f]{32}$' -or
            $ready.sha256 -cne $sha -or $ready.resolver -cne $case.resolver -or
            [Net.IPAddress]::Parse($ready.resolver_bootstrap) -ne [Net.IPAddress]::Parse($case.resolver_bind) -or
            (Test-Path -LiteralPath (Join-Path $dir 'app.json')) -or
            (Test-Path -LiteralPath (Join-Path $dir 'suite-complete.json'))) { throw 'Stale independent evidence.' }
        $guestReady=Join-Path $guestRoot "$($case.run).ready.json"
        $guestResult=Join-Path $guestRoot $case.run
        Copy-Item -LiteralPath $readyPath -Destination $guestReady -ToSession $session
        $argv=@((Join-Path $guestRoot 'drivers\windows\wintun\native-strategy-guest.py'),'--isolated-fixture',
            '--sha256',$sha,'--ready',$guestReady,'--directory',$guestResult)
        foreach ($field in @('run','phase','ingress','strategy','family','name','origin','guest_source',
            'image','config','policy_sha256','ca','publish','candidate','previous_config_sha256','http_port','socks_port')) {
            if ($null -ne $case.$field -and [string]$case.$field -ne '') {
                $argv+=@('--'+$field.Replace('_','-'),[string]$case.$field)
            }
        }
        $options=@{python=$GuestPython;argv=$argv;boot=$boot}
        $job=Invoke-Command -Session $session -AsJob -ArgumentList $options -ScriptBlock {
            param($options)
            $ErrorActionPreference='Stop'
            if ((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks.ToString() -ne $options.boot) {
                throw 'Unexpected guest reboot.'
            }
            $arguments=[string[]]$options.argv
            & $options.python @arguments
            if ($LASTEXITCODE -ne 0) { throw 'Native guest case failed; preserve recovery state.' }
        }
        if (!(Wait-Job -Job $job -Timeout $CaseSeconds) -or $job.State -ne 'Completed') {
            throw 'Windows case failed or exceeded its bounded deadline.'
        }
        Receive-Job -Job $job -ErrorAction Stop | Out-Host
        Remove-Job -Job $job
        $job=$null
        if ((Assert-Topology) -cne $topology) { throw 'Lab topology changed during case.' }
        # The observer watches only the atomic final app.json, never an
        # incomplete copy or guest stdout.
        $temp=Join-Path $dir 'app.transfer'
        if (Test-Path -LiteralPath $temp) { throw 'Stale transfer.' }
        Copy-Item -FromSession $session -LiteralPath (Join-Path $guestResult 'app.json') -Destination $temp
        $app=Get-Content -LiteralPath $temp -Raw | ConvertFrom-Json
        if ($app.run -cne $case.run -or $app.sha256 -cne $sha -or $app.policy_sha256 -cne $case.policy_sha256 -or
            $app.peer_capture -cne $ready.capture -or $app.owner_released -ne $true) { throw 'Wrong Windows release evidence.' }
        $hash=(Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash.ToLowerInvariant()
        [IO.File]::Move($temp,(Join-Path $dir 'app.json'))
        $done=Wait-Evidence (Join-Path $dir 'suite-complete.json') 60
        if ($done.run -cne $case.run -or $done.capture -cne $ready.capture -or $done.sha256 -cne $sha -or
            $done.app_sha256 -cne $hash -or $done.verified -ne $true) { throw 'Independent case verifier did not accept exact evidence.' }
        Write-Host "Verified native case $name"
    }
    $matrix=Wait-Evidence (Join-Path $ExchangeDirectory 'matrix-complete.json') 60
    if ($matrix.sha256 -cne $sha -or $matrix.plan_sha256 -cne $planHash -or $matrix.cases -ne 48) {
        throw 'Independent combined matrix verifier did not accept the exact plan.'
    }
    Write-Host 'All 48 native case handoffs and independent matrix verified.'
} finally {
    if ($job) {
        # No automatic Guard release, recovery, foreign process kill or retry.
        # On timeout preserve the lab and investigate its actual owner state.
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
    if ($session) { Remove-PSSession $session }
}
