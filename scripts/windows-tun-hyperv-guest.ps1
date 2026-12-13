# Disposable guest controller. Lifecycle runs only in the isolated guests.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$EvidencePath,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$TestedSha,
    [string]$LifecycleClient,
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
if ([bool]$LifecycleClient -ne [bool]$LifecycleEvidence) {
    throw 'Lifecycle requires both the exact client and evidence directory.'
}
$lifecycle = [bool]$LifecycleClient
if ($lifecycle) {
    $LifecycleClient = (Resolve-Path -LiteralPath $LifecycleClient).Path
    $LifecycleEvidence = [IO.Path]::GetFullPath($LifecycleEvidence)
    if (Test-Path -LiteralPath $LifecycleEvidence) { throw 'Lifecycle evidence already exists.' }
    . (Join-Path $PSScriptRoot 'windows-tun-hyperv-lifecycle.ps1')
}
$EvidencePath = [IO.Path]::GetFullPath($EvidencePath)
if (Test-Path -LiteralPath $EvidencePath) { throw 'Evidence must be a new file.' }
# Microsoft Evaluation Center en-US x64, Windows 11 Enterprise 26H2.
# KB5130867 publishes this exact SHA-256. A changed upstream ISO fails closed.
$url = 'https://go.microsoft.com/fwlink/?LinkId=2382600&clcid=0x409&country=us&culture=en-us'
$expected = 'BC3F24086EBADC94489066B5AD78089E2CF5C3491E90E790BB81A2B199C10E38'
$name = 'theia-ci-guest-'+[Guid]::NewGuid().ToString('N')
$peerName = $name+'-peer'
$work = Join-Path $env:RUNNER_TEMP $name
$bundle = Join-Path $work 'handoff'
$iso = Join-Path $work 'windows.iso'
$vhd = Join-Path $work 'guest.vhdx'
$report = [ordered]@{
    schema = 1; tested_sha = $TestedSha; run_id = $env:GITHUB_RUN_ID
    scope = $(if ($lifecycle) { 'isolated-windows-tun-lifecycle-payload' } else { 'isolated-windows-guest-infrastructure-only' })
    stage = 'preflight'; result = 'failed'; image_sha256 = $null
    private_switch_verified = $false; windows_guest_booted = $false
    powershell_direct_verified = $false; guest_build = $null
    tun_tested = $false; payload_verified = $false; client_sha256 = $null
    peer_guest_booted = $false; packet_capture_verified = $false; interactive_uac_verified = $false
    cleanup_complete = $false; cleanup_errors = @()
}
$primaryError = $null
$vm = $null
$peerVm = $null
$switch = $null
$workCreated = $false
$isoMounted = $false
$vhdMounted = $false
$job = $null
try {
    if ((Get-Service vmms).Status -ne 'Running') { throw 'Hyper-V unavailable.' }
    if ((Get-VM | Where-Object { $_.Name -cin @($name,$peerName) }) -or
        (Get-VMSwitch | Where-Object Name -ceq $name) -or
        (Test-Path -LiteralPath $work)) { throw 'Resource collision.' }
    [void][IO.Directory]::CreateDirectory($work)
    $workCreated = $true
    if ($lifecycle) {
        $report.stage = 'prepare_lifecycle_bundle'
        $report.client_sha256 = New-TheiaLifecycleBundle $bundle $LifecycleClient (Split-Path -Parent $PSScriptRoot)
        if ($report.client_sha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid client bundle identity.' }
    }
    $report.stage = 'download'
    # TLS-only redirects; never execute or mount content before hash verification.
    & curl.exe --fail --location --proto '=https' --proto-redir '=https' --max-redirs 5 --connect-timeout 30 --max-time 900 --max-filesize 10737418240 --output $iso $url
    if ($LASTEXITCODE -ne 0) { throw 'ISO download failed.' }
    $report.image_sha256 = (Get-FileHash -LiteralPath $iso -Algorithm SHA256).Hash
    if ($report.image_sha256 -cne $expected) { throw 'ISO SHA-256 mismatch.' }
    $report.stage = 'prepare_disk'
    $image = Mount-DiskImage -ImagePath $iso -PassThru
    $isoMounted = $true
    $volumes = @($image | Get-Volume)
    if ($volumes.Count -ne 1 -or !$volumes[0].DriveLetter) { throw 'Unexpected ISO layout.' }
    $source = Join-Path ($volumes[0].DriveLetter + ':\') 'sources\install.wim'
    if (!(Test-Path -LiteralPath $source)) { throw 'Missing install.wim.' }
    $editions = @(Get-WindowsImage -ImagePath $source | Where-Object ImageName -eq 'Windows 11 Enterprise Evaluation')
    if ($editions.Count -ne 1) { throw 'Unexpected evaluation image inventory.' }
    $null = New-VHD -Path $vhd -Dynamic -SizeBytes 64GB
    $attached = Mount-VHD -Path $vhd -Passthru
    $vhdMounted = $true
    $disks = @($attached | Get-Disk)
    if ($disks.Count -ne 1) { throw 'VHD disk identity ambiguous.' }
    $disk = $disks[0]
    if ($disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle -ne 'RAW' -or $disk.Size -ne 64GB) {
        throw 'Refusing to initialize unexpected disk.'
    }
    $disk = Initialize-Disk -InputObject $disk -PartitionStyle GPT -PassThru
    $efi = New-Partition -InputObject $disk -Size 260MB -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -AssignDriveLetter
    $null = $efi | Format-Volume -FileSystem FAT32 -Confirm:$false
    $null = New-Partition -InputObject $disk -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}'
    $os = New-Partition -InputObject $disk -UseMaximumSize -AssignDriveLetter
    $null = $os | Format-Volume -FileSystem NTFS -Confirm:$false
    $efi = Get-Partition -DiskNumber $disk.Number -PartitionNumber $efi.PartitionNumber
    $os = Get-Partition -DiskNumber $disk.Number -PartitionNumber $os.PartitionNumber
    if (!$efi.DriveLetter -or !$os.DriveLetter -or $efi.DriveLetter -eq $os.DriveLetter) {
        throw 'Guest partition drive-letter assignment failed.'
    }
    $efiRoot = $efi.DriveLetter + ':'
    $osRoot = $os.DriveLetter + ':\'
    $report.stage = 'apply_image'
    $null = Expand-WindowsImage -ImagePath $source -Index $editions[0].ImageIndex -ApplyPath $osRoot
    # Explicit /s targets ONLY the guest EFI partition and does not add a host UEFI entry.
    & bcdboot.exe (Join-Path $osRoot 'Windows') /s $efiRoot /f UEFI
    if ($LASTEXITCODE -ne 0) { throw 'Guest boot files failed.' }
    # Ephemeral local administrator for offline OOBE; never published or reused.
    $password = 'Aa1!'+[Guid]::NewGuid().ToString('N')
    $account = 'TheiaProbe'
    $panther = Join-Path $osRoot 'Windows\Panther'
    $null = New-Item -ItemType Directory -Path $panther -Force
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
    [IO.File]::WriteAllText((Join-Path $panther 'unattend.xml'), $unattend, [Text.UTF8Encoding]::new($false))
    $credential = [PSCredential]::new($account, (ConvertTo-SecureString $password -AsPlainText -Force))
    $password = $null
    $unattend = $null
    Dismount-VHD -Path $vhd
    $vhdMounted = $false
    Dismount-DiskImage -ImagePath $iso
    $isoMounted = $false
    Remove-Item -LiteralPath $iso -Force
    $report.stage = 'private_switch'
    $switch = New-VMSwitch -Name $name -SwitchType Private
    if ($switch.SwitchType -ne 'Private' -or
        @(Get-VMNetworkAdapter -ManagementOS | Where-Object SwitchName -eq $name).Count -ne 0) {
        throw 'Guest switch is not private.'
    }
    $clientDisk = $vhd
    if ($lifecycle) {
        $clientDisk = Join-Path $work 'client-child.vhdx'
        $peerDisk = Join-Path $work 'peer-child.vhdx'
        $null = New-VHD -Path $clientDisk -ParentPath $vhd -Differencing
        $null = New-VHD -Path $peerDisk -ParentPath $vhd -Differencing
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
    $report.stage = 'powershell_direct'
    Start-VM -VM $vm
    if ($lifecycle) { Start-VM -VM $peerVm }
    $nonce = [Guid]::NewGuid().ToString('N')
    $job = Start-Job -ArgumentList $vm.Id, $credential, $nonce -ScriptBlock {
        param($id, $cred, $challenge)
        $ErrorActionPreference = 'Stop'
        $clock = [Diagnostics.Stopwatch]::StartNew()
        do {
            try {
                Invoke-Command -VMId $id -Credential $cred -ArgumentList $challenge -ScriptBlock {
                    param($value)
                    $os = Get-CimInstance Win32_OperatingSystem
                    [pscustomobject]@{ nonce = $value; build = $os.BuildNumber; product_type = $os.ProductType; architecture = $os.OSArchitecture }
                } -ErrorAction Stop
                return
            } catch { Start-Sleep -Seconds 5 }
        } while ($clock.Elapsed.TotalSeconds -lt 600)
        throw 'PowerShell Direct readiness expired.'
    }
    if (!(Wait-Job -Job $job -Timeout 660)) { throw 'PowerShell Direct deadline exceeded.' }
    if ($job.State -ne 'Completed') { throw 'PowerShell Direct job failed.' }
    $reply = @(Receive-Job -Job $job -ErrorAction Stop)
    if ($reply.Count -ne 1 -or $reply[0].nonce -cne $nonce -or
        $reply[0].product_type -ne 1 -or $reply[0].architecture -ne '64-bit' -or
        [int]$reply[0].build -lt 22000) { throw 'Guest identity or challenge mismatch.' }
    $report.windows_guest_booted = $true
    $report.powershell_direct_verified = $true
    $report.guest_build = $reply[0].build
    if ($lifecycle) {
        $report.stage = 'native_tun_lifecycle'
        Invoke-TheiaLifecycle $vm $peerVm $credential $name $bundle $LifecycleEvidence $report.client_sha256 (Split-Path -Parent $PSScriptRoot)
        $report.peer_guest_booted = $true
        $report.payload_verified = $true
        $report.tun_tested = $true
    }
    $report.stage = 'complete'
    $report.result = 'passed'
} catch {
    $primaryError = $_
    # Do not publish exception text from credential or unattend operations.
    Write-Host "Guest probe failed at $($report.stage): $($_.FullyQualifiedErrorId)"
} finally {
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
            if ($vhdMounted) { Dismount-VHD -Path $vhd }
            if ($isoMounted) { Dismount-DiskImage -ImagePath $iso }
            if ($report.cleanup_errors.Count -eq 0) {
                Remove-Item -LiteralPath $work -Recurse -Force
                if (Test-Path -LiteralPath $work) { throw 'Work directory remains.' }
            }
        } catch { $report.cleanup_errors += 'disk or work directory' }
    }
    $report.cleanup_complete = $report.cleanup_errors.Count -eq 0
    if (!$report.cleanup_complete) { $report.result = 'failed' }
    $json = ConvertTo-Json -InputObject $report -Depth 4
    [IO.File]::WriteAllText($EvidencePath, $json, [Text.UTF8Encoding]::new($false))
    Write-Host $json
}
if ($null -ne $primaryError -or !$report.cleanup_complete) { throw 'Isolated guest probe failed; see stage evidence.' }
