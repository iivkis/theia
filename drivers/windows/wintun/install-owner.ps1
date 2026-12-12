# Explicit elevated installation of the Theia Anti-DPI TUN machine owner.
# Registered SCM, registry, installation-root and marker names are protected
# ownership identities. Keep their exact bytes in sync with native recovery.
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
    [switch]$RepairOnly,
    [switch]$DeferFinalize,
    [switch]$NativeReplace,
    [Parameter(Mandatory=$true)][switch]$ConfirmInstall
)
$ErrorActionPreference = 'Stop'
# Stable process result codes: never expose arbitrary exception text to the UI.
$phase = 20
$repairStep = 0
try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
try {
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
# Match the native exact_admin_acl policy, not the serialization of SDDL.
# Windows may set SE_DACL_AUTO_INHERITED (AI) during an atomic replacement
# without granting inherited access. Actual inherited/propagating ACEs,
# non-admin principals, and unprotected DACLs remain forbidden.
function Test-ProtectedDescriptor([Security.AccessControl.RawSecurityDescriptor]$Descriptor) {
    $admins = 'S-1-5-32-544'
    $system = 'S-1-5-18'
    if ($null -eq $Descriptor -or $null -eq $Descriptor.Owner -or
        $null -eq $Descriptor.Group -or
        $Descriptor.Owner.Value -cne $admins -or $Descriptor.Group.Value -cne $admins) { return $false }
    $required = [Security.AccessControl.ControlFlags]::DiscretionaryAclPresent -bor
        [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected
    if (($Descriptor.ControlFlags -band $required) -ne $required) { return $false }
    $dacl = $Descriptor.DiscretionaryAcl
    if ($null -eq $dacl -or $dacl.Count -ne 2) { return $false }
    $seenSystem = $false
    $seenAdmins = $false
    foreach ($ace in $dacl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or
            $ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or
            $ace.AceFlags -ne [Security.AccessControl.AceFlags]::None -or
            $ace.AccessMask -notin @(0x10000000, 0x001f01ff)) { return $false }
        if ($ace.SecurityIdentifier.Value -ceq $system -and !$seenSystem) {
            $seenSystem = $true
        } elseif ($ace.SecurityIdentifier.Value -ceq $admins -and !$seenAdmins) {
            $seenAdmins = $true
        } else { return $false }
    }
    return ($seenSystem -and $seenAdmins)
}

function Assert-ProtectedEntry([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force
    if ([bool]$item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected installation object.'
    }
    $parent = if ($Directory) { $item } else { $item.Directory }
    while ($null -ne $parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse ancestry rejected.' }
        $parent = $parent.Parent
    }
    $acl = Get-Acl -LiteralPath $Path
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if (!(Test-ProtectedDescriptor $descriptor)) {
        # Only a fixed component identifier may leave the privileged trace.
        $component = switch -CaseSensitive ($item.Name) {
            'TheiaAntiDpi' { 1 }
            'theia-client.exe' { 2 }
            'anti-dpi.toml' { 3 }
            'wintun.dll' { 4 }
            'LICENSE-Wintun.txt' { 5 }
            'setup-pending' { 6 }
            'install.toml' { 7 }
            'ledger' { 8 }
            'geodata' { 9 }
            'previous-theia-client.exe' { 10 }
            default { 0 }
        }
        try { [Console]::WriteLine("THEIA_SETUP_ACL_FAILURE $phase $component") } catch { }
        throw 'Installation ACL differs from the protected setup ACL.'
    }
}
function Assert-ExactNames([string]$Path, [string[]]$Names) {
    $actual = @(Get-ChildItem -LiteralPath $Path -Force | ForEach-Object { $_.Name })
    if ($actual.Count -ne $Names.Count) { throw 'Unexpected installation entries.' }
    foreach ($name in $Names) {
        if ($actual -cnotcontains $name) { throw 'Unexpected installation entry.' }
    }
}
# Validate the complete current stage before deleting any entry. An unexpected
# file, ACL, reparse point, or retained repair backup preserves the whole stage.
# Never recurse and never use this helper to sweep arbitrary old directories.
function Remove-SetupStage([string]$Path, [string[]]$GeoNames) {
    Assert-ProtectedEntry $Path $true
    $allowed = @('theia-client.exe','anti-dpi.toml','wintun.zip','wintun.dll','LICENSE-Wintun.txt','install.toml','setup-pending','stage-owner')
    $files = @()
    $dirs = @()
    foreach ($item in @(Get-ChildItem -LiteralPath $Path -Force)) {
        if ($allowed -ccontains $item.Name) {
            Assert-ProtectedEntry $item.FullName $false
            $files += $item.FullName
        } elseif ($item.Name -ceq 'ledger') {
            Assert-ProtectedEntry $item.FullName $true
            Assert-ExactNames $item.FullName @()
            $dirs += $item.FullName
        } elseif ($item.Name -ceq 'geodata' -and $GeoNames.Count -gt 0) {
            Assert-ProtectedEntry $item.FullName $true
            foreach ($geo in @(Get-ChildItem -LiteralPath $item.FullName -Force)) {
                if ($GeoNames -cnotcontains $geo.Name) { throw 'Unexpected staged GeoData.' }
                Assert-ProtectedEntry $geo.FullName $false
                $files += $geo.FullName
            }
            $dirs += $item.FullName
        } else {
            throw 'Unexpected setup stage entry; retained without cleanup.'
        }
    }
    $ownerMarker = Join-Path $Path 'stage-owner'
    foreach ($file in $files) { if ($file -cne $ownerMarker) { [IO.File]::Delete($file) } }
    foreach ($dir in $dirs) { [IO.Directory]::Delete($dir,$false) }
    if ($files -ccontains $ownerMarker) { [IO.File]::Delete($ownerMarker) }
    [IO.Directory]::Delete($Path,$false)
}

# Do not let Windows PowerShell convert native stderr into a terminating
# NativeCommandError before the actual process exit code is observed.
function Invoke-SetupNative([string]$Image, [string]$Arguments, [int]$Phase) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Image
    $start.Arguments = $Arguments
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(30000)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'Native setup command timed out.'
        }
        # Consume but never publish arbitrary native output.
        [void]$stdout.GetAwaiter().GetResult()
        [void]$stderr.GetAwaiter().GetResult()
        $code = $process.ExitCode
        try { [Console]::WriteLine("THEIA_SETUP_NATIVE $Phase $code") } catch { }
        return $code
    } finally { $process.Dispose() }
}

function Assert-RepairService([string]$Binary) {
    $services = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='TheiaAntiDpiOwner'")
    if ($services.Count -ne 1) { throw 'Cannot identify the partially created service.' }
    $service = $services[0]
    if ($service.PathName -cne $Binary -or $service.StartName -ne 'LocalSystem' -or
        $service.StartMode -ne 'Manual' -or $service.ServiceType -ne 'Own Process' -or
        $service.State -ne 'Stopped' -or $service.ProcessId -ne 0) {
        throw 'Existing service is not the expected stopped owner.'
    }
}
function Write-Protected([string]$Path, [byte[]]$Bytes) {
    # Root is new and inaccessible to unprivileged writers. Never overwrite.
    $stream = [IO.FileStream]::new($Path, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::FullControl, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough, (New-ProtectedAcl $false))
    try { $stream.Write($Bytes, 0, $Bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
}
# Windows PowerShell 5.1 can coerce a null string argument to an empty
# path. Use a real backup on the same protected volume instead. Neither
# this function nor its caller may replace a completed installation.
function Replace-PendingImage([string]$Source, [string]$Destination, [string]$Backup) {
    if ([string]::IsNullOrWhiteSpace($Backup) -or (Test-Path -LiteralPath $Backup)) {
        throw 'Expected a new protected backup path.'
    }
    [IO.File]::Replace($Source, $Destination, $Backup)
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
$root = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'TheiaAntiDpi'
if ($ExpectedRoot -and $root -ine $ExpectedRoot) { throw 'Protected installation path mismatch.' }
$phase = 30
try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
$repair = Test-Path -LiteralPath $root
if ($repair -ne [bool]$RepairOnly) { throw 'Installation state differs from the confirmed operation.' }
$markerName = 'setup-pending'
$markerBytes = [Text.Encoding]::ASCII.GetBytes('theia-anti-dpi-setup-v1')
if ($repair) {
    $phase = 31
    try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
    Assert-ProtectedEntry $root $true
    $marker = Join-Path $root $markerName
    Assert-ProtectedEntry $marker $false
    if ([Text.Encoding]::ASCII.GetString((Read-Bounded $marker 64)) -cne 'theia-anti-dpi-setup-v1') { throw 'Unknown setup marker.' }
} elseif (Get-Service -Name TheiaAntiDpiOwner -ErrorAction SilentlyContinue) {
    $phase = 36
    throw 'Existing service without a protected setup transaction.'
}
$journal = 'HKLM:\SOFTWARE\TheiaAntiDpiMachineGuardV1'
if ((Test-Path -LiteralPath $journal) -and (Get-ItemProperty -LiteralPath $journal -Name RecoveryV1 -ErrorAction SilentlyContinue)) {
    $phase = 33
    throw 'Pending machine recovery. No installation changes made.'
}
if (!$PSCmdlet.ShouldProcess($root, 'Install protected demand-start Theia Anti-DPI TUN service')) { return }
$phase = 21
try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
$archiveBytes = if ($DownloadWintun) { Fetch-PinnedWintun } else { Read-Bounded (Resolve-Leaf $WintunArchive) 32MB }
$phase = 22
try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
Assert-BytesHash $archiveBytes $official
# Recheck after the network wait. An unknown existing root is never reused.
$phase = 30
try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
if ($repair -ne (Test-Path -LiteralPath $root) -or (!$repair -and (Get-Service -Name TheiaAntiDpiOwner -ErrorAction SilentlyContinue))) { throw 'Installation changed during preparation.' }
if ((Test-Path -LiteralPath $journal) -and (Get-ItemProperty -LiteralPath $journal -Name RecoveryV1 -ErrorAction SilentlyContinue)) { $phase = 33; throw 'Pending machine recovery.' }
$phase = 23
try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
$stage = $root + '.setup-' + [Guid]::NewGuid().ToString('N')
if (Test-Path -LiteralPath $stage) { throw 'Unexpected setup staging path.' }
[void][IO.Directory]::CreateDirectory($stage, (New-ProtectedAcl $true))
$published = $false
try {
    # Only the native owner, holding a machine lease and a kill-on-close
    # job, creates a durable identity for subsequent orphan cleanup.
    if ($NativeReplace -and $DeferFinalize -and $env:THEIA_SETUP_OWNER_PID -cmatch '^[1-9][0-9]{0,9}$') {
        $stageId = $stage.Substring($root.Length + 7)
        $ownerMarker = "theia-setup-stage-v1 $stageId $($env:THEIA_SETUP_OWNER_PID) $PID"
        Write-Protected (Join-Path $stage 'stage-owner') ([Text.Encoding]::ASCII.GetBytes($ownerMarker))
    }
    $image = Join-Path $stage 'theia-client.exe'
    $backupImage = Join-Path $stage 'previous-theia-client.exe'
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
    $phase = 24
    try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
    if ((Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') {
        throw 'Wintun Authenticode validation failed.'
    }
    $phase = 23
    try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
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
    Write-Protected (Join-Path $stage $markerName) $markerBytes
    if ($repair) {
        $phase = 31
        try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
        # Compare against a freshly verified pinned package. Preserve the
        # original lineage, policy, ledger, driver and license. A pending
        # pre-activation installation may receive the new pinned EXE only
        # after all protected inventory checks below succeed.
        Assert-ProtectedEntry $root $true
        $files = @('theia-client.exe','anti-dpi.toml','wintun.dll','LICENSE-Wintun.txt',$markerName)
        $names = $files + @('install.toml','ledger')
        if ($hasGeoBytes) { $names += 'geodata' }
        Assert-ExactNames $root $names
        foreach ($name in $files) {
            $existing = Join-Path $root $name
            Assert-ProtectedEntry $existing $false
            if ($name -ne 'theia-client.exe') {
                $phase = if ($name -eq 'anti-dpi.toml') { 32 } elseif ($name -eq $markerName) { 31 } else { 35 }
                Assert-Hash $existing (Get-FileHash -LiteralPath (Join-Path $stage $name) -Algorithm SHA256).Hash
                $phase = 31
            }
        }
        $phase = 35
        $manifestPath = Join-Path $root 'install.toml'
        Assert-ProtectedEntry $manifestPath $false
        $oldManifest = [Text.Encoding]::UTF8.GetString((Read-Bounded $manifestPath 4096))
        if ($oldManifest -cnotmatch ('\Aversion = 1\r?\ndll_sha256 = "'+$dllHash+'"\r?\nlineage = "[0-9a-f]{64}"\r?\n\z')) {
            throw 'Installation manifest does not match the pinned driver.'
        }
        $phase = 34
        $ledgerPath = Join-Path $root 'ledger'
        Assert-ProtectedEntry $ledgerPath $true
        Assert-ExactNames $ledgerPath @()
        if ($hasGeoBytes) {
            $phase = 32
            $geoNames = @(($GeoSiteSha256.ToLowerInvariant()+'-geosite.dat'),($GeoIpSha256.ToLowerInvariant()+'-geoip-lite.dat'))
            $existingGeo = Join-Path $root 'geodata'
            Assert-ProtectedEntry $existingGeo $true
            Assert-ExactNames $existingGeo $geoNames
            foreach ($name in $geoNames) {
                $existing = Join-Path $existingGeo $name
                Assert-ProtectedEntry $existing $false
                Assert-Hash $existing (Get-FileHash -LiteralPath (Join-Path $geoRoot $name) -Algorithm SHA256).Hash
            }
        }
        # The marker, exact ACLs, exact package, empty ledger and absent
        # recovery intent establish a never-activated setup transaction.
        # Do not replace a completed or active installation, or a foreign SCM
        # service. A replacement is atomic and keeps the original marker.
        $existingImage = Join-Path $root 'theia-client.exe'
        $expectedBinary = '"'+$existingImage+'" anti-dpi tun-owner-service'
        $phase = 36
        if (Get-Service -Name TheiaAntiDpiOwner -ErrorAction SilentlyContinue) {
            Assert-RepairService $expectedBinary
        }
        if ((Test-Path -LiteralPath $journal) -and (Get-ItemProperty -LiteralPath $journal -Name RecoveryV1 -ErrorAction SilentlyContinue)) {
            throw 'Pending machine recovery.'
        }
        $phase = 37
        try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
        # Bind every native repair mutation to the current transaction,
        # after checking the original pending inventory and stopped owner.
        $stagedOwner = Join-Path $stage 'stage-owner'
        if (Test-Path -LiteralPath $stagedOwner) {
            Assert-ProtectedEntry $stagedOwner $false
            Write-Protected (Join-Path $root 'stage-owner') (Read-Bounded $stagedOwner 128)
        }
        $repairStep = 1
        try { [Console]::WriteLine("THEIA_SETUP_REPAIR_STEP $repairStep") } catch { }
        $oldImageHash = (Get-FileHash -LiteralPath $existingImage -Algorithm SHA256).Hash
        if ($oldImageHash -ine $TheiaSha256) {
            try {
                if ($NativeReplace) {
                    # Copy and pin the original before requesting a same-volume
                    # native rename. Do not merge old Windows file metadata.
                    $repairStep = 2
                    try { [Console]::WriteLine("THEIA_SETUP_REPAIR_STEP $repairStep") } catch { }
                    $oldBytes = Read-Bounded $existingImage 128MB
                    Assert-BytesHash $oldBytes $oldImageHash
                    Write-Protected $backupImage $oldBytes
                    Assert-ProtectedEntry $backupImage $false
                    Assert-Hash $backupImage $oldImageHash
                    $repairStep = 3
                    try { [Console]::WriteLine("THEIA_SETUP_REPAIR_STEP $repairStep") } catch { }
                    $stageId = $stage.Substring($root.Length + 7)
                    $swapRecord = "theia-repair-swap-v1 $($oldImageHash.ToLowerInvariant()) $($TheiaSha256.ToLowerInvariant())"
                    Write-Protected (Join-Path $stage 'repair-swap') ([Text.Encoding]::ASCII.GetBytes($swapRecord))
                    [Console]::WriteLine("THEIA_SETUP_SWAP $stageId $($oldImageHash.ToLowerInvariant()) $($TheiaSha256.ToLowerInvariant())")
                    $response = [Console]::In.ReadLine()
                    if ($response -cmatch '^THEIA_SETUP_SWAP_RESULT (-1|[0-9]{1,5})$') {
                        $nativeCode = [int]$Matches[1]
                    } else { throw 'Native swap result not confirmed.' }
                    if ($nativeCode -lt 0) { throw 'Native swap verification rejected.' }
                    if ($nativeCode -ne 0) { throw ([ComponentModel.Win32Exception]::new($nativeCode)) }
                } else {
                    $repairStep = 3
                    try { [Console]::WriteLine("THEIA_SETUP_REPAIR_STEP $repairStep") } catch { }
                    Replace-PendingImage $image $existingImage $backupImage
                }
                $repairStep = 4
                try { [Console]::WriteLine("THEIA_SETUP_REPAIR_STEP $repairStep") } catch { }
                Assert-ProtectedEntry $existingImage $false
                $repairStep = 5
                try { [Console]::WriteLine("THEIA_SETUP_REPAIR_STEP $repairStep") } catch { }
                Assert-Hash $existingImage $TheiaSha256
                $repairStep = 6
                try { [Console]::WriteLine("THEIA_SETUP_REPAIR_STEP $repairStep") } catch { }
                Assert-ProtectedEntry $backupImage $false
                Assert-Hash $backupImage $oldImageHash
            } catch {
                # ReplaceFile can fail after moving the original. Restore
                # only a verified original if the destination is absent.
                # Otherwise retain the protected backup for investigation.
                if (!(Test-Path -LiteralPath $existingImage) -and (Test-Path -LiteralPath $backupImage)) {
                    try {
                        Assert-ProtectedEntry $backupImage $false
                        Assert-Hash $backupImage $oldImageHash
                        [IO.File]::Move($backupImage, $existingImage)
                    } catch { }
                }
                throw
            }
            $repairStep = 7
            try { [Console]::WriteLine("THEIA_SETUP_REPAIR_STEP $repairStep") } catch { }
            # Native Repair keeps the verified backup and swap record until
            # the enclosing helper has verified the entire installed package.
            if (!$NativeReplace) { [IO.File]::Delete($backupImage) }
            try { [Console]::WriteLine("THEIA_SETUP_NATIVE 37 0") } catch { }
        }
    } else {
        [IO.Directory]::Move($stage, $root)
        $published = $true
        # The native finalizer removes stage-owner only after the whole job
        # has exited and exact installed readback succeeds.
    }
    $phase = 25
    try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
    $image = Join-Path $root 'theia-client.exe'
    $policy = Join-Path $root 'anti-dpi.toml'
    # Validate only after copying and verifying the exact executable/config.
    # Do not let PowerShell 5.1 reinterpret a diagnostic stderr warning
    # as a terminating configuration failure. Judge the actual exit code.
    $nativeExit = Invoke-SetupNative $image ('anti-dpi validate --config "'+$policy+'"') $phase
    if ($nativeExit -ne 0) { throw 'Invalid standalone configuration.' }
    $binary = '"'+$image+'" anti-dpi tun-owner-service'
    $phase = 26
    try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
    if ((Test-Path -LiteralPath $journal) -and (Get-ItemProperty -LiteralPath $journal -Name RecoveryV1 -ErrorAction SilentlyContinue)) { $phase = 33; throw 'Pending machine recovery.' }
    if (Get-Service -Name TheiaAntiDpiOwner -ErrorAction SilentlyContinue) {
        if (!$repair) { throw 'Service appeared during setup.' }
        Assert-RepairService $binary
    } else {
        New-Service -Name TheiaAntiDpiOwner -BinaryPathName $binary -DisplayName 'Theia Anti-DPI TUN Owner' -StartupType Manual | Out-Null
    }
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    $phase = 27
    try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
    $nativeExit = Invoke-SetupNative $sc 'sidtype TheiaAntiDpiOwner unrestricted' $phase
    if ($nativeExit -ne 0) { throw 'Service SID setup failed.' }
    $phase = 28
    try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
    $nativeExit = Invoke-SetupNative $image 'anti-dpi tun-setup-scm-security' $phase
    if ($nativeExit -ne 0) { throw 'Service ACL setup failed.' }
    $phase = 29
    try { [Console]::WriteLine("THEIA_SETUP_PHASE $phase") } catch { }
    Assert-RepairService $binary
    # The embedded helper retains the marker until native SCM, ACL and
    # package readback succeeds. Offline setup also leaves it on any error.
    if (!$DeferFinalize) { Remove-Item -LiteralPath (Join-Path $root $markerName) -Force }
    Write-Host 'Prepared without capture. Enroll the protected policy separately before Connect.'
} finally {
    # Before publication, remove only our known files from the fresh,
    # ACL-protected staging directory. Never recurse or follow a reparse point.
    # After publication, SCM state may be uncertain: retain exact installation.
    if (!$published -and (Test-Path -LiteralPath $stage)) {
        try {
            $geoNames = @()
            if ($hasGeoBytes) {
                $geoNames = @(($GeoSiteSha256.ToLowerInvariant()+'-geosite.dat'),($GeoIpSha256.ToLowerInvariant()+'-geoip-lite.dat'))
            }
            Remove-SetupStage $stage $geoNames
        } catch { }
    }
}
} catch {
    # Only numeric metadata crosses the privileged diagnostics boundary.
    # Never emit exception messages, paths, command arguments or file contents.
    $failure = $_
    try {
        $category = [int]$failure.CategoryInfo.Category
        # MethodInvocationException is a PowerShell wrapper; retain the
        # actual underlying HRESULT rather than the wrapper's generic code.
        $cause = $failure.Exception.GetBaseException()
        $hresult = [int]$cause.HResult
        $failure.Exception.Data['TheiaSetupHResult'] = $hresult
        $failure.Exception.Data['TheiaSetupCategory'] = $category
        $failure.Exception.Data['TheiaSetupRepairStep'] = [int]$repairStep
        if ($cause -is [ComponentModel.Win32Exception]) {
            $failure.Exception.Data['TheiaSetupWin32'] = [int]$cause.NativeErrorCode
        }
        $line = [int]$failure.InvocationInfo.ScriptLineNumber
        [Console]::WriteLine("THEIA_SETUP_ERROR $phase $category $hresult $line")
    } catch { }
    $failure.Exception.Data['TheiaSetupExit'] = $phase
    throw
}
