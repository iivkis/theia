# Build an offline Windows template from operator-supplied licensed installation media.
# This does not boot Windows, create accounts, install Theia or change host networking.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][switch]$IsolatedVm,
    [Parameter(Mandatory=$true)][string]$Iso,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$IsoSha256,
    [Parameter(Mandatory=$true)][string]$Edition,
    [Parameter(Mandatory=$true)][string]$Vhdx
)
$ErrorActionPreference='Stop'
if (!$IsolatedVm -or $env:GITHUB_ACTIONS -eq 'true') { throw 'Offline disposable lab only.' }
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevation required.' }
$media=Get-Item -LiteralPath $Iso
if ($media.PSIsContainer -or $media.Extension -ne '.iso' -or
    ($media.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Standalone ISO required.' }
$Iso=$media.FullName
if ((Get-FileHash -LiteralPath $Iso -Algorithm SHA256).Hash.ToLowerInvariant() -cne $IsoSha256) {
    throw 'ISO digest mismatch.'
}
if ((Get-DiskImage -ImagePath $Iso).Attached) { throw 'Refusing already mounted media.' }
$Vhdx=[IO.Path]::GetFullPath($Vhdx)
if ([IO.Path]::GetExtension($Vhdx) -ne '.vhdx' -or (Test-Path -LiteralPath $Vhdx) -or
    (Test-Path -LiteralPath "$Vhdx.json")) { throw 'Fresh VHDX and manifest paths required.' }
$parent=Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($Vhdx))
if (!$parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Existing local template directory required.'
}
$isoMounted=$false
$vhdMounted=$false
try {
    $image=Mount-DiskImage -ImagePath $Iso -PassThru
    $isoMounted=$true
    $volumes=@($image | Get-Volume)
    if ($volumes.Count -ne 1 -or !$volumes[0].DriveLetter) { throw 'Unexpected installation media layout.' }
    $source=Join-Path ($volumes[0].DriveLetter+':\') 'sources\install.wim'
    if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw 'Expected install.wim media.' }
    $editions=@(Get-WindowsImage -ImagePath $source | Where-Object ImageName -ceq $Edition)
    if ($editions.Count -ne 1) { throw 'Exact edition not found.' }
    $null=New-VHD -Path $Vhdx -Dynamic -SizeBytes 64GB
    $attached=Mount-VHD -Path $Vhdx -Passthru
    $vhdMounted=$true
    $disks=@($attached | Get-Disk)
    if ($disks.Count -ne 1 -or $disks[0].IsBoot -or $disks[0].IsSystem -or
        $disks[0].PartitionStyle -ne 'RAW' -or $disks[0].Size -ne 64GB) {
        throw 'Refusing unexpected disk.'
    }
    $disk=Initialize-Disk -InputObject $disks[0] -PartitionStyle GPT -PassThru
    $efi=New-Partition -InputObject $disk -Size 260MB -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -AssignDriveLetter
    $null=$efi | Format-Volume -FileSystem FAT32 -Confirm:$false
    $null=New-Partition -InputObject $disk -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}'
    $os=New-Partition -InputObject $disk -UseMaximumSize -AssignDriveLetter
    $null=$os | Format-Volume -FileSystem NTFS -Confirm:$false
    $efi=Get-Partition -DiskNumber $disk.Number -PartitionNumber $efi.PartitionNumber
    $os=Get-Partition -DiskNumber $disk.Number -PartitionNumber $os.PartitionNumber
    if (!$efi.DriveLetter -or !$os.DriveLetter -or $efi.DriveLetter -eq $os.DriveLetter) {
        throw 'Guest partition letter assignment failed.'
    }
    $osRoot=$os.DriveLetter+':\'
    $null=Expand-WindowsImage -ImagePath $source -Index $editions[0].ImageIndex -ApplyPath $osRoot
    & bcdboot.exe (Join-Path $osRoot 'Windows') /s ($efi.DriveLetter+':') /f UEFI
    if ($LASTEXITCODE -ne 0) { throw 'Guest boot files failed.' }
} finally {
    try { if ($vhdMounted) { Dismount-VHD -Path $Vhdx } }
    finally { if ($isoMounted) { Dismount-DiskImage -ImagePath $Iso } }
}
$report=[ordered]@{
    schema=1; source_sha256=$IsoSha256; edition=$Edition
    vhdx_sha256=(Get-FileHash -LiteralPath $Vhdx -Algorithm SHA256).Hash.ToLowerInvariant()
    boot_verified=$false; oobe_complete=$false; native_tested=$false
}
[IO.File]::WriteAllText("$Vhdx.json",($report | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
Write-Host 'Offline disk prepared. Complete normal Windows OOBE and lab account setup before using PowerShell Direct; rehash the detached template after preparation.'
