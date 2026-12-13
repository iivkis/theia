# Cache only the verified, unbooted, credential-free Microsoft OS image.
# No project binaries, user accounts, unattend, TPM, VM or runtime state.
[CmdletBinding()]
param([switch]$VerifyOnly)
$ErrorActionPreference = 'Stop'
if ($env:CI -ne 'true' -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REF -ne 'refs/heads/main' -or
    $env:GITHUB_EVENT_NAME -notin @('push','workflow_dispatch') -or
    (git rev-parse HEAD).Trim() -cne $env:GITHUB_SHA) {
    throw 'Base image requires exact hosted main source.'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator required.' }
# Microsoft Evaluation Center en-US x64, Windows 11 Enterprise 26H2.
# KB5130867 publishes this exact SHA-256. A changed upstream ISO fails closed.
$url = 'https://go.microsoft.com/fwlink/?LinkId=2382600&clcid=0x409&country=us&culture=en-us'
$expected = 'BC3F24086EBADC94489066B5AD78089E2CF5C3491E90E790BB81A2B199C10E38'
$root = Join-Path $env:RUNNER_TEMP 'theia-clean-base-v1'
$base = Join-Path $root 'base.vhdx'
$manifestPath = Join-Path $root 'manifest.json'
$scriptSha = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
$clock = [Diagnostics.Stopwatch]::StartNew()
function Get-BaseDigest {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    # Read every byte, with a large sequential buffer. Do not rely on
    # timestamps, cache metadata or sampled blocks for image integrity.
    $stream = [IO.FileStream]::new($base,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read,1MB,[IO.FileOptions]::SequentialScan)
    try {
        $length = $stream.Length
        if ($length -le 0 -or $length -gt 32GB) { throw 'Invalid base digest input size.' }
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $digest = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')
            if ($stream.Position -ne $length -or $stream.Length -ne $length) { throw 'Base changed during digest.' }
        } finally { $sha.Dispose() }
    } finally { $stream.Dispose() }
    Write-Host "Base full SHA-256: seconds=$([math]::Round($timer.Elapsed.TotalSeconds,2)) bytes=$length"
    $digest
}
function Read-VerifiedBase {
    $dir = Get-Item -LiteralPath $root -Force
    if (!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe base cache directory.' }
    $entries = @(Get-ChildItem -LiteralPath $root -Force)
    if ($entries.Count -ne 2 -or @($entries | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -cnotin @('base.vhdx','manifest.json') }).Count -ne 0) {
        throw 'Unexpected base cache inventory.'
    }
    $file = Get-Item -LiteralPath $base -Force
    $metadata = Get-Item -LiteralPath $manifestPath -Force
    if ($metadata.Length -gt 4096 -or $file.Length -le 0 -or $file.Length -gt 32GB) { throw 'Invalid base cache size.' }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.schema -ne 1 -or $manifest.iso_sha256 -cne $expected -or
        $manifest.builder_sha256 -cne $scriptSha -or $manifest.base_sha256 -cnotmatch '^[A-F0-9]{64}$' -or
        $manifest.length -ne $file.Length -or $manifest.unbooted -ne $true -or
        (Get-BaseDigest) -cne $manifest.base_sha256) {
        throw 'Base cache identity mismatch; refusing to mount or boot.'
    }
    $metadataClock = [Diagnostics.Stopwatch]::StartNew()
    $disk = Get-VHD -Path $base
    Write-Host "Base VHDX metadata: seconds=$([math]::Round($metadataClock.Elapsed.TotalSeconds,2))"
    if ($disk.VhdFormat -ne 'VHDX' -or $disk.VhdType -ne 'Dynamic' -or
        $disk.Size -ne 64GB -or $disk.Attached -or $disk.ParentPath) {
        throw 'Unexpected base VHDX metadata.'
    }
    $manifest
}
$created = $false
if (Test-Path -LiteralPath $manifestPath) {
    $verified = Read-VerifiedBase
} else {
    if ($VerifyOnly) { throw 'Verified base missing.' }
    if (Test-Path -LiteralPath $root) {
        $dir = Get-Item -LiteralPath $root -Force
        if (!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -or @(Get-ChildItem -LiteralPath $root -Force).Count -ne 0) { throw 'Incomplete base cache.' }
    } else { [void][IO.Directory]::CreateDirectory($root) }
    $work = Join-Path $env:RUNNER_TEMP ('theia-base-'+[Guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $work) { throw 'Base work collision.' }
    [void][IO.Directory]::CreateDirectory($work)
    $iso = Join-Path $work 'windows.iso'
    $vhd = Join-Path $work 'base.vhdx'
    $isoMounted = $false
    $vhdMounted = $false
    try {
        Write-Host 'Base stage: download verified ISO'
        # TLS-only redirects; never execute or mount content before hash verification.
        & curl.exe --fail --location --proto '=https' --proto-redir '=https' --max-redirs 5 --connect-timeout 30 --max-time 900 --max-filesize 10737418240 --output $iso $url
        if ($LASTEXITCODE -ne 0) { throw 'ISO download failed.' }
        $isoHash = (Get-FileHash -LiteralPath $iso -Algorithm SHA256).Hash
        if ($isoHash -cne $expected) { throw 'ISO SHA-256 mismatch.' }
        Write-Host 'Base stage: partition new VHDX'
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
        Write-Host 'Base stage: apply clean Windows image'
        $null = Expand-WindowsImage -ImagePath $source -Index $editions[0].ImageIndex -ApplyPath $osRoot
        # Explicit /s targets ONLY the guest EFI partition and does not add a host UEFI entry.
        & bcdboot.exe (Join-Path $osRoot 'Windows') /s $efiRoot /f UEFI
        if ($LASTEXITCODE -ne 0) { throw 'Guest boot files failed.' }
        # No unattend, account or fixture has been written to this disk.
        Dismount-VHD -Path $vhd
        $vhdMounted = $false
        Dismount-DiskImage -ImagePath $iso
        $isoMounted = $false
        Move-Item -LiteralPath $vhd -Destination $base
        $manifest = [ordered]@{
            schema = 1; iso_sha256 = $expected; builder_sha256 = $scriptSha
            base_sha256 = (Get-BaseDigest)
            length = (Get-Item -LiteralPath $base).Length; unbooted = $true
        }
        [IO.File]::WriteAllText($manifestPath,(ConvertTo-Json -InputObject $manifest -Compress),[Text.UTF8Encoding]::new($false))
        $verified = Read-VerifiedBase
        $created = $true
    } finally {
        if ($vhdMounted) { Dismount-VHD -Path $vhd }
        if ($isoMounted) { Dismount-DiskImage -ImagePath $iso }
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
Write-Host "Verified pristine base: created=$created seconds=$([math]::Round($clock.Elapsed.TotalSeconds,1))"
if (!$VerifyOnly) {
    "created=$($created.ToString().ToLowerInvariant())" >> $env:GITHUB_OUTPUT
}
$verified
