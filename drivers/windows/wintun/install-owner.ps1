# Explicit elevated installation of the standalone F-20 machine owner.
# Requires Windows PowerShell 5.1 x64. No capture, WFP, route or DNS changes.
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter(Mandatory=$true)][string]$TheiaExe,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$TheiaSha256,
    [string]$WintunArchive,
    [switch]$DownloadWintun,
    [string]$Config,
    [string]$ExpectedRoot,
    [byte[]]$ConfigBytes,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ConfigSha256,
    [byte[]]$GeoSiteBytes,
    [byte[]]$GeoIpBytes,
    [string]$GeoSiteDat,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$GeoSiteSha256,
    [string]$GeoIpDat,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$GeoIpSha256,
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
    $stream = [IO.FileStream]::new($Path, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::FullControl, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough, (New-ProtectedAcl $false))
    try { $stream.Write($Bytes, 0, $Bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
}
function Assert-BytesHash([byte[]]$Bytes, [string]$Expected) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $actual = [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '') }
    finally { $sha.Dispose() }
    if ($actual -ine $Expected) { throw 'Input SHA256 mismatch.' }
}
function Read-Bounded([string]$Path, [int]$Limit) {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt $Limit) { throw 'Input exceeds installation limit.' }
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $count = $stream.Read($bytes, $offset, $bytes.Length-$offset)
            if ($count -le 0) { throw 'Input changed during read.' }
            $offset += $count
        }
        if ($stream.ReadByte() -ne -1) { throw 'Input grew during read.' }
        return ,$bytes
    } finally { $stream.Dispose() }
}
function Fetch-PinnedWintun {
    # Fixed endpoint, no redirects, credentials, proxy fallback or version discovery.
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $request = [Net.HttpWebRequest]::Create('https://www.wintun.net/builds/wintun-0.14.1.zip')
    $request.AllowAutoRedirect = $false
    $request.Proxy = $null
    $request.UseDefaultCredentials = $false
    $request.Timeout = 20000
    $request.ReadWriteTimeout = 10000
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $response = $null
    $stream = $null
    $memory = [IO.MemoryStream]::new()
    try {
        $response = $request.GetResponse()
        if ([int]$response.StatusCode -ne 200 -or $response.ContentLength -gt 32MB) { throw 'Unexpected Wintun response.' }
        $stream = $response.GetResponseStream()
        $buffer = [byte[]]::new(65536)
        while ($true) {
            if ($clock.Elapsed.TotalSeconds -gt 60) { throw 'Wintun download timed out.' }
            $count = $stream.Read($buffer, 0, $buffer.Length)
            if ($count -eq 0) { break }
            if ($memory.Length + $count -gt 32MB) { throw 'Wintun download exceeds limit.' }
            $memory.Write($buffer, 0, $count)
        }
        if ($memory.Length -le 0 -or ($response.ContentLength -ge 0 -and $memory.Length -ne $response.ContentLength)) { throw 'Incomplete Wintun download.' }
        return ,($memory.ToArray())
    } finally {
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
        $memory.Dispose()
        $request.Abort()
    }
}
$exe = Resolve-Leaf $TheiaExe
if ([bool]$DownloadWintun -eq (![string]::IsNullOrWhiteSpace($WintunArchive))) { throw 'Choose the pinned download or an offline archive, not both.' }
if ($PSBoundParameters.ContainsKey('ConfigBytes')) {
    if (![string]::IsNullOrWhiteSpace($Config) -or [string]::IsNullOrWhiteSpace($ConfigSha256)) { throw 'Ambiguous policy input.' }
    Assert-BytesHash $ConfigBytes $ConfigSha256
} else {
    $ConfigBytes = Read-Bounded (Resolve-Leaf $Config) 1MB
}
if ($null -eq $ConfigBytes -or $ConfigBytes.Length -le 0 -or $ConfigBytes.Length -gt 1MB) { throw 'Invalid policy size.' }
$hasGeoBytes = $PSBoundParameters.ContainsKey('GeoSiteBytes') -or $PSBoundParameters.ContainsKey('GeoIpBytes')
$geoCount = @(@($GeoSiteDat,$GeoSiteSha256,$GeoIpDat,$GeoIpSha256) | Where-Object { ![string]::IsNullOrWhiteSpace($_) }).Count
if ($hasGeoBytes) {
    if ($null -eq $GeoSiteBytes -or $null -eq $GeoIpBytes -or $geoCount -ne 2 -or
        ![string]::IsNullOrWhiteSpace($GeoSiteDat) -or ![string]::IsNullOrWhiteSpace($GeoIpDat)) { throw 'Ambiguous GeoData input.' }
} elseif ($geoCount -eq 4) {
    $GeoSiteBytes = Read-Bounded (Resolve-Leaf $GeoSiteDat) 32MB
    $GeoIpBytes = Read-Bounded (Resolve-Leaf $GeoIpDat) 32MB
    $hasGeoBytes = $true
} elseif ($geoCount -ne 0) { throw 'Supply both GeoData files and digests, or none.' }
if ($hasGeoBytes) {
    foreach ($data in @($GeoSiteBytes.Length,$GeoIpBytes.Length)) {
        if ($data -le 0 -or $data -gt 32MB) { throw 'Invalid GeoData size.' }
    }
    Assert-BytesHash $GeoSiteBytes $GeoSiteSha256
    Assert-BytesHash $GeoIpBytes $GeoIpSha256
}
$official = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$exeBytes = Read-Bounded $exe 128MB
Assert-BytesHash $exeBytes $TheiaSha256
$root = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'TheiaF20'
if ($ExpectedRoot -and $root -ine $ExpectedRoot) { throw 'Protected installation path mismatch.' }
if ((Test-Path -LiteralPath $root) -or (Get-Service -Name TheiaF20Owner -ErrorAction SilentlyContinue)) {
    throw 'Existing installation: refuse overwrite or service replacement. Recover/maintain existing owner first.'
}
$journal = 'HKLM:\SOFTWARE\TheiaF20MachineGuardV1'
if ((Test-Path -LiteralPath $journal) -and (Get-ItemProperty -LiteralPath $journal -Name RecoveryV1 -ErrorAction SilentlyContinue)) {
    throw 'Pending machine recovery. No installation changes made.'
}
if (!$PSCmdlet.ShouldProcess($root, 'Install protected demand-start TheiaF20Owner service')) { return }
$archiveBytes = if ($DownloadWintun) { Fetch-PinnedWintun } else { Read-Bounded (Resolve-Leaf $WintunArchive) 32MB }
Assert-BytesHash $archiveBytes $official
# Recheck after the network wait. An unknown existing root is never reused.
if ((Test-Path -LiteralPath $root) -or (Get-Service -Name TheiaF20Owner -ErrorAction SilentlyContinue)) { throw 'Installation appeared during preparation.' }
if ((Test-Path -LiteralPath $journal) -and (Get-ItemProperty -LiteralPath $journal -Name RecoveryV1 -ErrorAction SilentlyContinue)) { throw 'Pending machine recovery.' }
$stage = $root + '.setup-' + [Guid]::NewGuid().ToString('N')
if (Test-Path -LiteralPath $stage) { throw 'Unexpected setup staging path.' }
[void][IO.Directory]::CreateDirectory($stage, (New-ProtectedAcl $true))
$published = $false
try {
    $image = Join-Path $stage 'theia.exe'
    $dll = Join-Path $stage 'wintun.dll'
    $policy = Join-Path $stage 'anti-dpi.toml'
    Write-Protected $image $exeBytes
    Assert-Hash $image $TheiaSha256
    Write-Protected $policy $ConfigBytes
    if ($ConfigSha256) { Assert-Hash $policy $ConfigSha256 }
    if ($hasGeoBytes) {
        $geoRoot = Join-Path $stage 'geodata'
        [void][IO.Directory]::CreateDirectory($geoRoot, (New-ProtectedAcl $true))
        $site = Join-Path $geoRoot ($GeoSiteSha256.ToLowerInvariant()+'-geosite.dat')
        $ip = Join-Path $geoRoot ($GeoIpSha256.ToLowerInvariant()+'-geoip-lite.dat')
        Write-Protected $site $GeoSiteBytes
        Assert-Hash $site $GeoSiteSha256
        Write-Protected $ip $GeoIpBytes
        Assert-Hash $ip $GeoIpSha256
    }
    # Work from the copied, rehashed archive in the protected installation.
    $zip = Join-Path $stage 'wintun.zip'
    Write-Protected $zip $archiveBytes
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
            Write-Protected (Join-Path $stage 'LICENSE-Wintun.txt') ($memory.ToArray())
        } finally { $input.Dispose(); $memory.Dispose() }
    } finally { $reader.Dispose() }
    if ((Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') {
        throw 'Wintun Authenticode validation failed.'
    }
    Remove-Item -LiteralPath $zip -Force
    [void][IO.Directory]::CreateDirectory((Join-Path $stage 'ledger'), (New-ProtectedAcl $true))
    $random = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $lineage = [BitConverter]::ToString($random).Replace('-', '').ToLowerInvariant()
    $dllHash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = "version = 1"+[Environment]::NewLine+'dll_sha256 = "'+$dllHash+'"'+[Environment]::NewLine+'lineage = "'+$lineage+'"'+[Environment]::NewLine
    Write-Protected (Join-Path $stage 'install.toml') ([Text.Encoding]::UTF8.GetBytes($manifest))
    # Publish only a complete, verified package; never overwrite a root.
    # The config's protected GeoData path already names the final root.
    [IO.Directory]::Move($stage, $root)
    $published = $true
    $image = Join-Path $root 'theia.exe'
    $policy = Join-Path $root 'anti-dpi.toml'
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
    # Before publication, remove only our known files from the fresh,
    # ACL-protected staging directory. Never recurse or follow a reparse point.
    # After publication, SCM state may be uncertain: retain exact installation.
    if (!$published -and (Test-Path -LiteralPath $stage)) {
        try {
            $stageItem = Get-Item -LiteralPath $stage -Force
            if ($stageItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected stage reparse point.' }
            foreach ($name in @('theia.exe','anti-dpi.toml','wintun.zip','wintun.dll','LICENSE-Wintun.txt','install.toml')) {
                $leaf = Join-Path $stage $name
                if (Test-Path -LiteralPath $leaf) { [IO.File]::Delete((Resolve-Leaf $leaf)) }
            }
            $geoRoot = Join-Path $stage 'geodata'
            if ($hasGeoBytes -and (Test-Path -LiteralPath $geoRoot)) {
                $geoItem = Get-Item -LiteralPath $geoRoot -Force
                if ($geoItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected GeoData reparse point.' }
                foreach ($name in @(($GeoSiteSha256.ToLowerInvariant()+'-geosite.dat'),($GeoIpSha256.ToLowerInvariant()+'-geoip-lite.dat'))) {
                    $leaf = Join-Path $geoRoot $name
                    if (Test-Path -LiteralPath $leaf) { [IO.File]::Delete((Resolve-Leaf $leaf)) }
                }
                [IO.Directory]::Delete($geoRoot,$false)
            }
            $ledger = Join-Path $stage 'ledger'
            if (Test-Path -LiteralPath $ledger) {
                $item = Get-Item -LiteralPath $ledger -Force
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected ledger reparse point.' }
                [IO.Directory]::Delete($ledger,$false)
            }
            [IO.Directory]::Delete($stage,$false)
        } catch { }
    }
    throw 'Installation incomplete; no Connect was requested. Existing service or unknown files were not reset.'
}
