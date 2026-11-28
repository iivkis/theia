# Explicit elevated offline installation of the standalone F-20 machine owner.
# Requires Windows PowerShell 5.1 x64. No capture, WFP, route or DNS changes.
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter(Mandatory=$true)][string]$TheiaExe,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$TheiaSha256,
    [Parameter(Mandatory=$true)][string]$WintunArchive,
    [Parameter(Mandatory=$true)][string]$Config,
    [string]$GeoSiteDat,
    [ValidatePattern('^[0-9a-fA-F]{64}
)
$ErrorActionPreference = 'Stop'
if (!$ConfirmInstall) { throw 'Explicit installation confirmation required.' }
if ($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess -or
    $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Windows PowerShell 5.1 x64 required.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }

function Resolve-Leaf([string]$Path) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a regular file.'
    }
    $parent = $file.Directory
    while ($null -ne $parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse ancestry rejected.' }
        $parent = $parent.Parent
    }
    $file.FullName
}
function Assert-Hash([string]$Path, [string]$Expected) {
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Expected) {
        throw "SHA256 mismatch: $Path"
    }
}
function New-ProtectedAcl([bool]$Directory) {
    $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() } else { [Security.AccessControl.FileSecurity]::new() }
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $acl
}
function Write-Protected([string]$Path, [byte[]]$Bytes) {
    # Root is new and inaccessible to unprivileged writers. Never overwrite.
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($Bytes, 0, $Bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
    [IO.File]::SetAccessControl($Path, (New-ProtectedAcl $false))
}
$exe = Resolve-Leaf $TheiaExe
$archive = Resolve-Leaf $WintunArchive
$configPath = Resolve-Leaf $Config
$geoCount = @(@($GeoSiteDat,$GeoSiteSha256,$GeoIpDat,$GeoIpSha256) | Where-Object { ![string]::IsNullOrWhiteSpace($_) }).Count
if ($geoCount -ne 0 -and $geoCount -ne 4) { throw 'Supply both GeoData files and both SHA256 digests, or none.' }
if ($geoCount -eq 4) {
    $GeoSiteDat = Resolve-Leaf $GeoSiteDat
    $GeoIpDat = Resolve-Leaf $GeoIpDat
    foreach ($dataFile in @($GeoSiteDat,$GeoIpDat)) {
        $size = (Get-Item -LiteralPath $dataFile).Length
        if ($size -le 0 -or $size -gt 32MB) { throw 'Invalid GeoData size.' }
    }
    Assert-Hash $GeoSiteDat $GeoSiteSha256
    Assert-Hash $GeoIpDat $GeoIpSha256
}
$official = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
Assert-Hash $exe $TheiaSha256
Assert-Hash $archive $official
if ((Get-Item -LiteralPath $exe).Length -gt 128MB -or
    (Get-Item -LiteralPath $archive).Length -gt 32MB -or
    (Get-Item -LiteralPath $configPath).Length -gt 1MB) { throw 'Input exceeds installation limit.' }
$root = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'TheiaF20'
if ((Test-Path -LiteralPath $root) -or (Get-Service -Name TheiaF20Owner -ErrorAction SilentlyContinue)) {
    throw 'Existing installation: refuse overwrite or service replacement. Recover/maintain existing owner first.'
}
$journal = 'HKLM:\SOFTWARE\TheiaF20MachineGuardV1'
if ((Test-Path -LiteralPath $journal) -and (Get-ItemProperty -LiteralPath $journal -Name RecoveryV1 -ErrorAction SilentlyContinue)) {
    throw 'Pending machine recovery. No installation changes made.'
}
if (!$PSCmdlet.ShouldProcess($root, 'Install protected demand-start TheiaF20Owner service')) { return }
[void][IO.Directory]::CreateDirectory($root, (New-ProtectedAcl $true))
try {
    $image = Join-Path $root 'theia.exe'
    $dll = Join-Path $root 'wintun.dll'
    $policy = Join-Path $root 'anti-dpi.toml'
    Write-Protected $image ([IO.File]::ReadAllBytes($exe))
    Assert-Hash $image $TheiaSha256
    Write-Protected $policy ([IO.File]::ReadAllBytes($configPath))
    if ($geoCount -eq 4) {
        $geoRoot = Join-Path $root 'geodata'
        [void][IO.Directory]::CreateDirectory($geoRoot, (New-ProtectedAcl $true))
        $site = Join-Path $geoRoot ($GeoSiteSha256.ToLowerInvariant()+'-geosite.dat')
        $ip = Join-Path $geoRoot ($GeoIpSha256.ToLowerInvariant()+'-geoip-lite.dat')
        Write-Protected $site ([IO.File]::ReadAllBytes($GeoSiteDat))
        Assert-Hash $site $GeoSiteSha256
        Write-Protected $ip ([IO.File]::ReadAllBytes($GeoIpDat))
        Assert-Hash $ip $GeoIpSha256
    }
    # Work from the copied, rehashed archive in the protected installation.
    $zip = Join-Path $root 'wintun.zip'
    Write-Protected $zip ([IO.File]::ReadAllBytes($archive))
    Assert-Hash $zip $official
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $reader = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $entry = $reader.GetEntry('wintun/bin/amd64/wintun.dll')
        if ($null -eq $entry -or $entry.Length -lt 4096 -or $entry.Length -gt 16MB) {
            throw 'Unexpected Wintun x64 archive entry.'
        }
        $input = $entry.Open()
        $memory = [IO.MemoryStream]::new()
        try {
            $input.CopyTo($memory)
            if ($memory.Length -ne $entry.Length) { throw 'Archive length mismatch.' }
            Write-Protected $dll ($memory.ToArray())
        } finally { $input.Dispose(); $memory.Dispose() }
        $license = $reader.GetEntry('wintun/LICENSE.txt')
        if ($null -eq $license -or $license.Length -le 0 -or $license.Length -gt 64KB) {
            throw 'Unexpected Wintun license entry.'
        }
        $input = $license.Open()
        $memory = [IO.MemoryStream]::new()
        try {
            $input.CopyTo($memory)
            if ($memory.Length -ne $license.Length) { throw 'License length mismatch.' }
            Write-Protected (Join-Path $root 'LICENSE-Wintun.txt') ($memory.ToArray())
        } finally { $input.Dispose(); $memory.Dispose() }
    } finally { $reader.Dispose() }
    if ((Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') {
        throw 'Wintun Authenticode validation failed.'
    }
    Remove-Item -LiteralPath $zip -Force
    [void][IO.Directory]::CreateDirectory((Join-Path $root 'ledger'), (New-ProtectedAcl $true))
    $random = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $lineage = [BitConverter]::ToString($random).Replace('-', '').ToLowerInvariant()
    $dllHash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = "version = 1"+[Environment]::NewLine+'dll_sha256 = "'+$dllHash+'"'+[Environment]::NewLine+'lineage = "'+$lineage+'"'+[Environment]::NewLine
    Write-Protected (Join-Path $root 'install.toml') ([Text.Encoding]::UTF8.GetBytes($manifest))
    # Validate only after copying and verifying the exact executable/config.
    & $image anti-dpi validate --config $policy
    if ($LASTEXITCODE -ne 0) { throw 'Invalid standalone configuration.' }
    $binary = '"'+$image+'" anti-dpi tun-owner-service'
    New-Service -Name TheiaF20Owner -BinaryPathName $binary -DisplayName 'Theia Anti-DPI TUN Owner' -StartupType Manual | Out-Null
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    & $sc sidtype TheiaF20Owner unrestricted
    if ($LASTEXITCODE -ne 0) { throw 'Service SID setup failed.' }
    & $sc sdset TheiaF20Owner 'O:BAG:BAD:P(A;;0x000f01ff;;;SY)(A;;0x000f01ff;;;BA)'
    if ($LASTEXITCODE -ne 0) { throw 'Service ACL setup failed.' }
    if ((Get-Service -Name TheiaF20Owner).Status -ne 'Stopped') { throw 'Unexpected service state.' }
    Write-Host "Installed without capture. Open elevated TUI using: $image anti-dpi tui --config $policy"
    Write-Host 'Select TUN, explicitly enroll the protected policy, then review Connect.'
} catch {
    # Do not delete unknown service state or recursively reset system files.
    # Preserve the protected installation for explicit administrative repair.
    throw "Installation incomplete; no Connect was requested. Inspect protected installation before retry: $_"
}
)][string]$GeoSiteSha256,
    [string]$GeoIpDat,
    [ValidatePattern('^[0-9a-fA-F]{64}
)
$ErrorActionPreference = 'Stop'
if (!$ConfirmInstall) { throw 'Explicit installation confirmation required.' }
if ($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess -or
    $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Windows PowerShell 5.1 x64 required.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }

function Resolve-Leaf([string]$Path) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a regular file.'
    }
    $parent = $file.Directory
    while ($null -ne $parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse ancestry rejected.' }
        $parent = $parent.Parent
    }
    $file.FullName
}
function Assert-Hash([string]$Path, [string]$Expected) {
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Expected) {
        throw "SHA256 mismatch: $Path"
    }
}
function New-ProtectedAcl([bool]$Directory) {
    $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() } else { [Security.AccessControl.FileSecurity]::new() }
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $acl
}
function Write-Protected([string]$Path, [byte[]]$Bytes) {
    # Root is new and inaccessible to unprivileged writers. Never overwrite.
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($Bytes, 0, $Bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
    [IO.File]::SetAccessControl($Path, (New-ProtectedAcl $false))
}
$exe = Resolve-Leaf $TheiaExe
$archive = Resolve-Leaf $WintunArchive
$configPath = Resolve-Leaf $Config
$official = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
Assert-Hash $exe $TheiaSha256
Assert-Hash $archive $official
if ((Get-Item -LiteralPath $exe).Length -gt 128MB -or
    (Get-Item -LiteralPath $archive).Length -gt 32MB -or
    (Get-Item -LiteralPath $configPath).Length -gt 1MB) { throw 'Input exceeds installation limit.' }
$root = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'TheiaF20'
if ((Test-Path -LiteralPath $root) -or (Get-Service -Name TheiaF20Owner -ErrorAction SilentlyContinue)) {
    throw 'Existing installation: refuse overwrite or service replacement. Recover/maintain existing owner first.'
}
$journal = 'HKLM:\SOFTWARE\TheiaF20MachineGuardV1'
if ((Test-Path -LiteralPath $journal) -and (Get-ItemProperty -LiteralPath $journal -Name RecoveryV1 -ErrorAction SilentlyContinue)) {
    throw 'Pending machine recovery. No installation changes made.'
}
if (!$PSCmdlet.ShouldProcess($root, 'Install protected demand-start TheiaF20Owner service')) { return }
[void][IO.Directory]::CreateDirectory($root, (New-ProtectedAcl $true))
try {
    $image = Join-Path $root 'theia.exe'
    $dll = Join-Path $root 'wintun.dll'
    $policy = Join-Path $root 'anti-dpi.toml'
    Write-Protected $image ([IO.File]::ReadAllBytes($exe))
    Assert-Hash $image $TheiaSha256
    Write-Protected $policy ([IO.File]::ReadAllBytes($configPath))
    # Work from the copied, rehashed archive in the protected installation.
    $zip = Join-Path $root 'wintun.zip'
    Write-Protected $zip ([IO.File]::ReadAllBytes($archive))
    Assert-Hash $zip $official
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $reader = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $entry = $reader.GetEntry('wintun/bin/amd64/wintun.dll')
        if ($null -eq $entry -or $entry.Length -lt 4096 -or $entry.Length -gt 16MB) {
            throw 'Unexpected Wintun x64 archive entry.'
        }
        $input = $entry.Open()
        $memory = [IO.MemoryStream]::new()
        try {
            $input.CopyTo($memory)
            if ($memory.Length -ne $entry.Length) { throw 'Archive length mismatch.' }
            Write-Protected $dll ($memory.ToArray())
        } finally { $input.Dispose(); $memory.Dispose() }
    } finally { $reader.Dispose() }
    if ((Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') {
        throw 'Wintun Authenticode validation failed.'
    }
    Remove-Item -LiteralPath $zip -Force
    [void][IO.Directory]::CreateDirectory((Join-Path $root 'ledger'), (New-ProtectedAcl $true))
    $random = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $lineage = [BitConverter]::ToString($random).Replace('-', '').ToLowerInvariant()
    $dllHash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = "version = 1"+[Environment]::NewLine+'dll_sha256 = "'+$dllHash+'"'+[Environment]::NewLine+'lineage = "'+$lineage+'"'+[Environment]::NewLine
    Write-Protected (Join-Path $root 'install.toml') ([Text.Encoding]::UTF8.GetBytes($manifest))
    # Validate only after copying and verifying the exact executable/config.
    & $image anti-dpi validate --config $policy
    if ($LASTEXITCODE -ne 0) { throw 'Invalid standalone configuration.' }
    $binary = '"'+$image+'" anti-dpi tun-owner-service'
    New-Service -Name TheiaF20Owner -BinaryPathName $binary -DisplayName 'Theia Anti-DPI TUN Owner' -StartupType Manual | Out-Null
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    & $sc sidtype TheiaF20Owner unrestricted
    if ($LASTEXITCODE -ne 0) { throw 'Service SID setup failed.' }
    & $sc sdset TheiaF20Owner 'O:BAG:BAD:P(A;;0x000f01ff;;;SY)(A;;0x000f01ff;;;BA)'
    if ($LASTEXITCODE -ne 0) { throw 'Service ACL setup failed.' }
    if ((Get-Service -Name TheiaF20Owner).Status -ne 'Stopped') { throw 'Unexpected service state.' }
    Write-Host "Installed without capture. Open elevated TUI using: $image anti-dpi tui --config $policy"
    Write-Host 'Select TUN, explicitly enroll the protected policy, then review Connect.'
} catch {
    # Do not delete unknown service state or recursively reset system files.
    # Preserve the protected installation for explicit administrative repair.
    throw "Installation incomplete; no Connect was requested. Inspect protected installation before retry: $_"
}
)][string]$GeoIpSha256,
    [Parameter(Mandatory=$true)][switch]$ConfirmInstall
)
$ErrorActionPreference = 'Stop'
if (!$ConfirmInstall) { throw 'Explicit installation confirmation required.' }
if ($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess -or
    $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Windows PowerShell 5.1 x64 required.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }

function Resolve-Leaf([string]$Path) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a regular file.'
    }
    $parent = $file.Directory
    while ($null -ne $parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse ancestry rejected.' }
        $parent = $parent.Parent
    }
    $file.FullName
}
function Assert-Hash([string]$Path, [string]$Expected) {
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Expected) {
        throw "SHA256 mismatch: $Path"
    }
}
function New-ProtectedAcl([bool]$Directory) {
    $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() } else { [Security.AccessControl.FileSecurity]::new() }
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $acl
}
function Write-Protected([string]$Path, [byte[]]$Bytes) {
    # Root is new and inaccessible to unprivileged writers. Never overwrite.
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($Bytes, 0, $Bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
    [IO.File]::SetAccessControl($Path, (New-ProtectedAcl $false))
}
$exe = Resolve-Leaf $TheiaExe
$archive = Resolve-Leaf $WintunArchive
$configPath = Resolve-Leaf $Config
$official = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
Assert-Hash $exe $TheiaSha256
Assert-Hash $archive $official
if ((Get-Item -LiteralPath $exe).Length -gt 128MB -or
    (Get-Item -LiteralPath $archive).Length -gt 32MB -or
    (Get-Item -LiteralPath $configPath).Length -gt 1MB) { throw 'Input exceeds installation limit.' }
$root = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'TheiaF20'
if ((Test-Path -LiteralPath $root) -or (Get-Service -Name TheiaF20Owner -ErrorAction SilentlyContinue)) {
    throw 'Existing installation: refuse overwrite or service replacement. Recover/maintain existing owner first.'
}
$journal = 'HKLM:\SOFTWARE\TheiaF20MachineGuardV1'
if ((Test-Path -LiteralPath $journal) -and (Get-ItemProperty -LiteralPath $journal -Name RecoveryV1 -ErrorAction SilentlyContinue)) {
    throw 'Pending machine recovery. No installation changes made.'
}
if (!$PSCmdlet.ShouldProcess($root, 'Install protected demand-start TheiaF20Owner service')) { return }
[void][IO.Directory]::CreateDirectory($root, (New-ProtectedAcl $true))
try {
    $image = Join-Path $root 'theia.exe'
    $dll = Join-Path $root 'wintun.dll'
    $policy = Join-Path $root 'anti-dpi.toml'
    Write-Protected $image ([IO.File]::ReadAllBytes($exe))
    Assert-Hash $image $TheiaSha256
    Write-Protected $policy ([IO.File]::ReadAllBytes($configPath))
    # Work from the copied, rehashed archive in the protected installation.
    $zip = Join-Path $root 'wintun.zip'
    Write-Protected $zip ([IO.File]::ReadAllBytes($archive))
    Assert-Hash $zip $official
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $reader = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $entry = $reader.GetEntry('wintun/bin/amd64/wintun.dll')
        if ($null -eq $entry -or $entry.Length -lt 4096 -or $entry.Length -gt 16MB) {
            throw 'Unexpected Wintun x64 archive entry.'
        }
        $input = $entry.Open()
        $memory = [IO.MemoryStream]::new()
        try {
            $input.CopyTo($memory)
            if ($memory.Length -ne $entry.Length) { throw 'Archive length mismatch.' }
            Write-Protected $dll ($memory.ToArray())
        } finally { $input.Dispose(); $memory.Dispose() }
    } finally { $reader.Dispose() }
    if ((Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') {
        throw 'Wintun Authenticode validation failed.'
    }
    Remove-Item -LiteralPath $zip -Force
    [void][IO.Directory]::CreateDirectory((Join-Path $root 'ledger'), (New-ProtectedAcl $true))
    $random = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $lineage = [BitConverter]::ToString($random).Replace('-', '').ToLowerInvariant()
    $dllHash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = "version = 1"+[Environment]::NewLine+'dll_sha256 = "'+$dllHash+'"'+[Environment]::NewLine+'lineage = "'+$lineage+'"'+[Environment]::NewLine
    Write-Protected (Join-Path $root 'install.toml') ([Text.Encoding]::UTF8.GetBytes($manifest))
    # Validate only after copying and verifying the exact executable/config.
    & $image anti-dpi validate --config $policy
    if ($LASTEXITCODE -ne 0) { throw 'Invalid standalone configuration.' }
    $binary = '"'+$image+'" anti-dpi tun-owner-service'
    New-Service -Name TheiaF20Owner -BinaryPathName $binary -DisplayName 'Theia Anti-DPI TUN Owner' -StartupType Manual | Out-Null
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    & $sc sidtype TheiaF20Owner unrestricted
    if ($LASTEXITCODE -ne 0) { throw 'Service SID setup failed.' }
    & $sc sdset TheiaF20Owner 'O:BAG:BAD:P(A;;0x000f01ff;;;SY)(A;;0x000f01ff;;;BA)'
    if ($LASTEXITCODE -ne 0) { throw 'Service ACL setup failed.' }
    if ((Get-Service -Name TheiaF20Owner).Status -ne 'Stopped') { throw 'Unexpected service state.' }
    Write-Host "Installed without capture. Open elevated TUI using: $image anti-dpi tui --config $policy"
    Write-Host 'Select TUN, explicitly enroll the protected policy, then review Connect.'
} catch {
    # Do not delete unknown service state or recursively reset system files.
    # Preserve the protected installation for explicit administrative repair.
    throw "Installation incomplete; no Connect was requested. Inspect protected installation before retry: $_"
}
