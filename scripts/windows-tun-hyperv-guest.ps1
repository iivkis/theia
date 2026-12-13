# Disposable guest controller. Lifecycle runs only in the isolated guests.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$EvidencePath,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$TestedSha,
    [string]$LifecycleEvidence
)
$ErrorActionPreference = 'Stop'
if ($env:CI -ne 'true' -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REF -ne 'refs/heads/main' -or
    $env:GITHUB_EVENT_NAME -notin @('workflow_dispatch','push')) {
    throw 'Guest probe requires a disposable hosted main runner.'
}
if ($TestedSha -cne $env:GITHUB_SHA) { throw 'Incorrect tested SHA.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Guest probe requires administrator rights.'
}
# Keep the read-only workflow token out of every VM/fixture child process.
# Reintroduce it only for the local exact-attempt artifact receiver.
$lifecycle = [bool]$LifecycleEvidence
$clientToken = $env:GH_TOKEN
Remove-Item Env:\GH_TOKEN -ErrorAction SilentlyContinue
if ($lifecycle) {
    if ([string]::IsNullOrWhiteSpace($clientToken)) { throw 'Missing native client handoff token.' }
    $LifecycleEvidence = [IO.Path]::GetFullPath($LifecycleEvidence)
    if (Test-Path -LiteralPath $LifecycleEvidence) { throw 'Lifecycle evidence already exists.' }
    . (Join-Path $PSScriptRoot 'windows-tun-hyperv-lifecycle.ps1')
}
$EvidencePath = [IO.Path]::GetFullPath($EvidencePath)
if (Test-Path -LiteralPath $EvidencePath) { throw 'Evidence must be a new file.' }
# The separately prepared OS cache is verified again before creating children.
$name = 'theia-ci-guest-'+[Guid]::NewGuid().ToString('N')
$peerName = $name+'-peer'
$work = Join-Path $env:RUNNER_TEMP $name
$bundle = Join-Path $work 'handoff'
$vhd = Join-Path $env:RUNNER_TEMP 'theia-clean-base-v1\base.vhdx'
$mountedChild = $null
$report = [ordered]@{
    schema = 1; tested_sha = $TestedSha; run_id = $env:GITHUB_RUN_ID
    scope = $(if ($lifecycle) { 'isolated-windows-tun-lifecycle-payload' } else { 'isolated-windows-guest-infrastructure-only' })
    stage = 'preflight'; result = 'failed'; image_sha256 = $null
    base_sha256 = $null; base_cache_hit = ($env:THEIA_GUEST_BASE_CACHE_HIT -eq 'true'); stage_seconds = @{}
    private_switch_verified = $false; windows_guest_booted = $false
    powershell_direct_verified = $false; guest_build = $null
    direct_probe = $null
    tun_tested = $false; payload_verified = $false; client_sha256 = $null
    peer_guest_booted = $false; packet_capture_verified = $false; interactive_uac_verified = $false
    cleanup_complete = $false; cleanup_errors = @()
}
$primaryError = $null
$vm = $null
$peerVm = $null
$switch = $null
$workCreated = $false
$job = $null
$stageClock = [Diagnostics.Stopwatch]::StartNew()
function Stage([string]$Next) {
    $report.stage_seconds[$report.stage] = [math]::Round($stageClock.Elapsed.TotalSeconds,2)
    Write-Host "Guest stage: $Next (previous=$($report.stage), seconds=$($report.stage_seconds[$report.stage]))"
    $report.stage = $Next
    $stageClock.Restart()
}
try {
    if ((Get-Service vmms).Status -ne 'Running') { throw 'Hyper-V unavailable.' }
    if ((Get-VM | Where-Object { $_.Name -cin @($name,$peerName) }) -or
        (Get-VMSwitch | Where-Object Name -ceq $name) -or
        (Test-Path -LiteralPath $work)) { throw 'Resource collision.' }
    [void][IO.Directory]::CreateDirectory($work)
    $workCreated = $true
    Stage 'verify_clean_base'
    $baseIdentity = & (Join-Path $PSScriptRoot 'windows-tun-hyperv-base.ps1') -VerifyOnly
    $report.image_sha256 = $baseIdentity.iso_sha256
    $report.base_sha256 = $baseIdentity.base_sha256
    Stage 'prepare_children'
    $clientDisk = Join-Path $work 'client-child.vhdx'
    $null = New-VHD -Path $clientDisk -ParentPath $vhd -Differencing
    $children = @($clientDisk)
    if ($lifecycle) {
        $peerDisk = Join-Path $work 'peer-child.vhdx'
        $null = New-VHD -Path $peerDisk -ParentPath $vhd -Differencing
        $children += $peerDisk
    }
    # Ephemeral local administrator for offline OOBE; never published or reused.
    $password = 'Aa1!'+[Guid]::NewGuid().ToString('N')
    $account = 'TheiaProbe'
    $unattend = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE><HideEULAPage>true</HideEULAPage><HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE><ProtectYourPC>3</ProtectYourPC></OOBE>
      <UserAccounts><LocalAccounts><LocalAccount wcm:action="add"><Name>$account</Name><Group>Administrators</Group><Password><Value>$password</Value><PlainText>true</PlainText></Password></LocalAccount></LocalAccounts></UserAccounts>
    </component>
  </settings>
</unattend>
"@
    foreach ($child in $children) {
        # Only the disposable differencing disk receives a fresh account.
        $metadata = Get-VHD -Path $child
        if ($metadata.VhdType -ne 'Differencing' -or $metadata.ParentPath -ine $vhd -or $metadata.Attached) { throw 'Unexpected child identity.' }
        $attached = Mount-VHD -Path $child -Passthru
        $mountedChild = $child
        try {
            $disks = @($attached | Get-Disk)
            if ($disks.Count -ne 1 -or $disks[0].IsBoot -or $disks[0].IsSystem -or
                $disks[0].PartitionStyle -ne 'GPT' -or $disks[0].Size -ne 64GB) { throw 'Unexpected child disk.' }
            $parts = @(Get-Partition -DiskNumber $disks[0].Number | Where-Object GptType -eq '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}')
            if ($parts.Count -ne 1) { throw 'Unexpected child OS partition.' }
            $part = $parts[0]
            if (!$part.DriveLetter) {
                Add-PartitionAccessPath -DiskNumber $part.DiskNumber -PartitionNumber $part.PartitionNumber -AssignDriveLetter
                $part = Get-Partition -DiskNumber $part.DiskNumber -PartitionNumber $part.PartitionNumber
            }
            if (!$part.DriveLetter) { throw 'Missing child OS drive letter.' }
            $osRoot = $part.DriveLetter + ':\'
            $windows = Get-Item -LiteralPath (Join-Path $osRoot 'Windows') -Force
            if (!$windows.PSIsContainer -or ($windows.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected Windows directory.' }
            $panther = Join-Path $osRoot 'Windows\Panther'
            $null = New-Item -ItemType Directory -Path $panther -Force
            $item = Get-Item -LiteralPath $panther -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected Panther directory.' }
            $answer = Join-Path $panther 'unattend.xml'
            if (Test-Path -LiteralPath $answer) { throw 'Base already contains an answer file.' }
            [IO.File]::WriteAllText($answer, $unattend, [Text.UTF8Encoding]::new($false))
        } finally {
            Dismount-VHD -Path $child
            $mountedChild = $null
        }
    }
    $credential = [PSCredential]::new($account, (ConvertTo-SecureString $password -AsPlainText -Force))
    $password = $null
    $unattend = $null
    Stage 'private_switch'
    $switch = New-VMSwitch -Name $name -SwitchType Private
    if ($switch.SwitchType -ne 'Private' -or
        @(Get-VMNetworkAdapter -ManagementOS | Where-Object SwitchName -eq $name).Count -ne 0) {
        throw 'Guest switch is not private.'
    }
    function New-IsolatedGuest([string]$VmName,[string]$DiskPath) {
        $created = New-VM -Name $VmName -Generation 2 -MemoryStartupBytes 4GB -VHDPath $DiskPath -SwitchName $name -Path $work
        Set-VM -VM $created -ProcessorCount 2 -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled
        Set-VMFirmware -VM $created -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
        Set-VMKeyProtector -VMName $VmName -NewLocalKeyProtector
        Enable-VMTPM -VMName $VmName
        $adapters = @(Get-VMNetworkAdapter -VM $created)
        $drives = @(Get-VMHardDiskDrive -VM $created)
        if ($adapters.Count -ne 1 -or $adapters[0].SwitchName -ne $name -or
            $drives.Count -ne 1 -or $drives[0].Path -ne $DiskPath) { throw 'Unexpected guest attachments.' }
        return $created
    }
    $vm = New-IsolatedGuest $name $clientDisk
    if ($lifecycle) { $peerVm = New-IsolatedGuest $peerName $peerDisk }
    $report.private_switch_verified = $true
    Stage 'powershell_direct'
    Start-VM -VM $vm
    # Avoid simultaneous first-boot OOBE disk/CPU contention. Start the
    # peer after the client challenge passes, overlapping the native handoff.
    $nonce = [Guid]::NewGuid().ToString('N')
    $job = Start-Job -ArgumentList $vm.Id, $credential, $nonce -ScriptBlock {
        param($id, $cred, $challenge)
        $ErrorActionPreference = 'Stop'
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $attempts = 0
        $category = $null
        $hresult = $null
        do {
            $attempts++
            try {
                $answer = @(Invoke-Command -VMId $id -Credential $cred -ArgumentList $challenge -ScriptBlock {
                    param($value)
                    $os = Get-CimInstance Win32_OperatingSystem
                    [pscustomobject]@{ nonce = $value; build = $os.BuildNumber; product_type = $os.ProductType; architecture = $os.OSArchitecture }
                } -ErrorAction Stop)
                [pscustomobject]@{
                    ready = $true; attempts = $attempts
                    last_error_category = $category; last_hresult = $hresult
                    answer = $answer
                }
                return
            } catch {
                # Numeric diagnostics only: never serialize the exception,
                # credentials, VM identity, or arbitrary remote error text.
                $category = [int]$_.CategoryInfo.Category
                $hresult = [int]$_.Exception.HResult
                Start-Sleep -Seconds 5
            }
        } while ($clock.Elapsed.TotalSeconds -lt 600)
        [pscustomobject]@{
            ready = $false; attempts = $attempts
            last_error_category = $category; last_hresult = $hresult
            answer = @()
        }
    }
    # The exact client is being compiled on another runner. Prepare the
    # independent peer, pinned Wintun and ephemeral CA while OOBE runs.
    if ($lifecycle) {
        Stage 'prepare_lifecycle_bundle'
        New-TheiaLifecycleBundle $bundle (Split-Path -Parent $PSScriptRoot) | Out-Null
        Stage 'powershell_direct_ready'
    }
    if (!(Wait-Job -Job $job -Timeout 660)) { throw 'PowerShell Direct deadline exceeded.' }
    if ($job.State -ne 'Completed') { throw 'PowerShell Direct job failed.' }
    $probe = @(Receive-Job -Job $job -ErrorAction Stop)
    if ($probe.Count -ne 1 -or $probe[0].attempts -lt 1) { throw 'Invalid PowerShell Direct probe evidence.' }
    $report.direct_probe = [ordered]@{
        attempts = [int]$probe[0].attempts
        last_error_category = $probe[0].last_error_category
        last_hresult = $probe[0].last_hresult
    }
    if ($probe[0].ready -ne $true) { throw 'PowerShell Direct readiness expired.' }
    $reply = @($probe[0].answer)
    if ($reply.Count -ne 1 -or $reply[0].nonce -cne $nonce -or
        $reply[0].product_type -ne 1 -or $reply[0].architecture -ne '64-bit' -or
        [int]$reply[0].build -lt 22000) { throw 'Guest identity or challenge mismatch.' }
    $report.windows_guest_booted = $true
    $report.powershell_direct_verified = $true
    $report.guest_build = $reply[0].build
    if ($lifecycle) {
        Stage 'start_peer_guest'
        Start-VM -VM $peerVm
        # Only join the producer after pristine-image validation and guest
        # readiness, without executing an unverified client or using a cache.
        Stage 'receive_native_client'
        $clientHandoff = Join-Path $work 'native-client'
        $receiver = Join-Path $PSScriptRoot 'ci-tun-client-artifact.py'
        try {
            $env:GH_TOKEN = $clientToken
            & python $receiver receive --output $clientHandoff
            if ($LASTEXITCODE -ne 0) { throw 'Native client handoff rejected.' }
        } finally {
            Remove-Item Env:\GH_TOKEN -ErrorAction SilentlyContinue
            $clientToken = $null
        }
        $LifecycleClient = Join-Path $clientHandoff 'theia-client.exe'
        & python (Join-Path $PSScriptRoot 'check-windows-release-imports.py') $LifecycleClient
        if ($LASTEXITCODE -ne 0) { throw 'Windows portable import contract failed.' }
        $sourceSha = (Get-FileHash -LiteralPath $LifecycleClient -Algorithm SHA256).Hash.ToLowerInvariant()
        $bundleClient = Join-Path $bundle 'client\theia-client.exe'
        if (Test-Path -LiteralPath $bundleClient) { throw 'Unexpected client bundle file.' }
        Copy-Item -LiteralPath $LifecycleClient -Destination $bundleClient
        $report.client_sha256 = (Get-FileHash -LiteralPath $bundleClient -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($report.client_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
            $report.client_sha256 -cne $sourceSha) { throw 'Invalid client bundle identity.' }
        Stage 'native_tun_lifecycle'
        Invoke-TheiaLifecycle $vm $peerVm $credential $name $bundle $LifecycleEvidence $report.client_sha256 (Split-Path -Parent $PSScriptRoot)
        $report.peer_guest_booted = $true
        $report.payload_verified = $true
        $report.tun_tested = $true
    }
    Stage 'complete'
    $report.result = 'passed'
} catch {
    $primaryError = $_
    # Do not publish exception text from credential or unattend operations.
    Write-Host "Guest probe failed at $($report.stage): $($_.FullyQualifiedErrorId)"
} finally {
    $clientToken = $null
    if ($null -ne $job) {
        try { Stop-Job -Job $job; Remove-Job -Job $job -Force }
        catch { $report.cleanup_errors += 'direct job' }
    }
    if ($workCreated) {
        # Exact random name was verified absent before creating any resources.
        foreach ($vmName in @($name,$peerName)) {
            try {
                $remaining = Get-VM | Where-Object Name -ceq $vmName
                if ($remaining) {
                    if ($remaining.State -ne 'Off') { Stop-VM -VM $remaining -TurnOff -Force }
                    Remove-VM -VM $remaining -Force
                }
                if (Get-VM | Where-Object Name -ceq $vmName) { throw 'VM remains.' }
            } catch { $report.cleanup_errors += 'VM' }
        }
        try {
            $remainingSwitch = Get-VMSwitch | Where-Object Name -ceq $name
            if ($remainingSwitch) { Remove-VMSwitch -VMSwitch $remainingSwitch -Force }
            if (Get-VMSwitch | Where-Object Name -ceq $name) { throw 'Switch remains.' }
        } catch { $report.cleanup_errors += 'switch' }
        try {
            if ($null -ne $mountedChild) { Dismount-VHD -Path $mountedChild }
            if ($report.cleanup_errors.Count -eq 0) {
                Remove-Item -LiteralPath $work -Recurse -Force
                if (Test-Path -LiteralPath $work) { throw 'Work directory remains.' }
            }
        } catch { $report.cleanup_errors += 'disk or work directory' }
    }
    $report.stage_seconds[$report.stage] = [math]::Round($stageClock.Elapsed.TotalSeconds,2)
    $report.cleanup_complete = $report.cleanup_errors.Count -eq 0
    if (!$report.cleanup_complete) { $report.result = 'failed' }
    $json = ConvertTo-Json -InputObject $report -Depth 4
    [IO.File]::WriteAllText($EvidencePath, $json, [Text.UTF8Encoding]::new($false))
    Write-Host $json
}
if ($null -ne $primaryError -or !$report.cleanup_complete) { throw 'Isolated guest probe failed; see stage evidence.' }
