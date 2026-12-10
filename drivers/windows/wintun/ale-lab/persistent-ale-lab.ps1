# Persistent ALE system-isolation fixture for Anti-DPI. Only the two documentation addresses
# and TCP/UDP port 49003. Never use as a product or host-wide guard.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('Prepare','Verify','Run','Release')][string]$Mode,
    [Parameter(Mandatory=$true)][string]$JournalDirectory,
    [Parameter(Mandatory=$true)][string]$Helper,
    [Parameter(Mandatory=$true)][string]$HelperSha256,
    [string]$IntentSha256,
    [ValidateSet('4','6')][string]$Family,
    [string]$InterfaceGuid,
    [string]$Worker,
    [string]$WorkerSha256,
    [string]$AccountSid,
    [switch]$IsolatedVm,
    [switch]$ConfirmRelease,
    [switch]$RequireDifferentBoot,
    [switch]$IncludeBootTime
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$IsolatedVm) { throw 'Explicit isolated disposable VM and local console required.' }
if (($Mode -eq 'Release') -ne [bool]$ConfirmRelease) { throw 'Explicit confirmation required only for Release.' }
if ($IncludeBootTime -and $Mode -ne 'Prepare') { throw 'Boot configuration must be part of the immutable Prepare intent.' }
if ($RequireDifferentBoot -and $Mode -ne 'Verify') { throw 'Different boot is a Verify observation only.' }
if ($Mode -ne 'Run' -and ($Family -or $InterfaceGuid -or $Worker -or $WorkerSha256 -or $AccountSid)) {
    throw 'Worker and interface parameters are valid only for Run.'
}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator required.' }
$allowed=@('S-1-5-18','S-1-5-32-544')
function Assert-ProtectedDirectory([string]$Path) {
    $item=Get-Item -LiteralPath ([IO.Path]::GetFullPath($Path)) -Force
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Expected existing protected directory.' }
    $acl=Get-Acl -LiteralPath $item.FullName
    if (!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowed) { throw 'Unprotected directory.' }
    $seen=@()
    foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($ace.IdentityReference.Value -notin $allowed -or $ace.AccessControlType -ne 'Allow' -or
            $ace.IsInherited -or ($ace.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -ne [Security.AccessControl.FileSystemRights]::FullControl) { throw 'Unexpected directory ACL.' }
        $seen+=$ace.IdentityReference.Value
    }
    if (@($seen|Sort-Object -Unique).Count -ne 2) { throw 'Missing administrator or SYSTEM ACL.' }
    for ($p=$item; $null -ne $p; $p=$p.Parent) {
        if ($p.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse path rejected.' }
    }
    return $item.FullName
}
function Assert-Regular([string]$Path) {
    $f=Get-Item -LiteralPath $Path -Force
    if ($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Regular file required.' }
    $acl=Get-Acl -LiteralPath $f.FullName
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowed) { throw 'Unexpected file owner.' }
    foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($ace.IdentityReference.Value -notin $allowed -or $ace.AccessControlType -ne 'Allow') { throw 'Unexpected file ACL.' }
    }
    return $f
}
function Hash-Bytes([byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
}
function Write-Once([string]$Path,$Object) {
    $bytes=[Text.Encoding]::UTF8.GetBytes(($Object | ConvertTo-Json -Depth 5 -Compress))
    $f=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $f.Write($bytes,0,$bytes.Length); $f.Flush($true) } finally { $f.Dispose() }
    return (Hash-Bytes $bytes)
}
function Read-Pinned([IO.FileStream]$Stream,[string]$Expected) {
    if ($Expected -cnotmatch '^[a-f0-9]{64}$' -or $Stream.Length -lt 1 -or $Stream.Length -gt 8192) { throw 'Invalid pinned intent.' }
    $Stream.Position=0
    $bytes=[byte[]]::new([int]$Stream.Length)
    $offset=0
    while ($offset -lt $bytes.Length) {
        $n=$Stream.Read($bytes,$offset,$bytes.Length-$offset)
        if ($n -le 0) { throw 'Truncated intent.' }
        $offset+=$n
    }
    if ($Stream.ReadByte() -ne -1 -or (Hash-Bytes $bytes) -cne $Expected) { throw 'Intent mismatch.' }
    return ([Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json)
}

function CanonicalGuid([string]$Value) {
    $g=[Guid]::Parse($Value)
    if ($g -eq [Guid]::Empty) { throw 'Empty GUID.' }
    return $g.ToString('B')
}
function LeaseHash([IO.FileStream]$Stream) {
    $Stream.Position=0
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Stream)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose(); $Stream.Position=0 }
}
function Assert-WorkerItem([string]$Path,[bool]$Directory) {
    $item=Get-Item -LiteralPath ([IO.Path]::GetFullPath($Path)) -Force
    if ($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid worker staging item.'
    }
    $acl=Get-Acl -LiteralPath $item.FullName
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowed) { throw 'Worker staging owner is not privileged.' }
    $mutation=[Security.AccessControl.FileSystemRights]::Write -bor
        [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $allowed -and
            ($ace.FileSystemRights -band $mutation)) { throw 'Unprivileged worker staging write access.' }
    }
    return $item
}
$dir=Assert-ProtectedDirectory $JournalDirectory
$helperFile=Assert-Regular ([IO.Path]::GetFullPath($Helper))
$null=Assert-ProtectedDirectory $helperFile.DirectoryName
if ($helperFile.Extension -ine '.exe' -or $HelperSha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'Pinned helper executable required.' }
$helperLease=[IO.File]::Open($helperFile.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
    $hash=LeaseHash $helperLease
    if ($hash -cne $HelperSha256) { throw 'Helper hash mismatch.' }
    $machine=[string](Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid)
    $boot=([datetime](Get-CimInstance Win32_OperatingSystem).LastBootUpTime).ToUniversalTime().ToString('o')
    $intent=Join-Path $dir 'persistent-ale-intent.json'
    $lockPath=Join-Path $dir 'persistent-ale.lock'
    if (Test-Path -LiteralPath $lockPath) { $null=Assert-Regular $lockPath }
    $lock=[IO.File]::Open($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try {
        if ($Mode -eq 'Prepare') {
            if ($IntentSha256 -or (Test-Path -LiteralPath $intent)) { throw 'Existing intent or hash; explicit review required.' }
            $count=if ($IncludeBootTime) {16} else {8}
            $filters=@(1..$count | ForEach-Object { [Guid]::NewGuid().ToString('B') })
            $record=[ordered]@{
                Version=2;Machine=$machine;BootUtc=$boot;HelperSha256=$hash;BootTime=[bool]$IncludeBootTime
                IPv4='192.0.2.10';IPv6='2001:db8:7468:6569::10';Port=49003
                Sub=[Guid]::NewGuid().ToString('B');Marker=[Guid]::NewGuid().ToString('B');Filters=$filters
            }
            $IntentSha256=Write-Once $intent $record
            # Emit hash before persistent mutation. Never delete on error.
            Write-Host "Durable intent SHA256: $IntentSha256"
        }
        $null=Assert-Regular $intent
        $intentLease=[IO.File]::Open($intent,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            $r=Read-Pinned $intentLease $IntentSha256
            if ($r.Version -ne 2 -or $r.Machine -cne $machine -or $r.HelperSha256 -cne $hash -or
                $r.IPv4 -cne '192.0.2.10' -or $r.IPv6 -cne '2001:db8:7468:6569::10' -or $r.Port -ne 49003 -or
                $r.BootTime -isnot [bool]) { throw 'Intent scope/version mismatch.' }
            $count=if ($r.BootTime) {16} else {8}
            $variant=if ($r.BootTime) {'boot'} else {'persistent'}
            if (@($r.Filters).Count -ne $count) { throw 'Incorrect filter count.' }
            if ($RequireDifferentBoot -and $r.BootUtc -eq $boot) { throw 'Reboot has not been observed.' }
            $keys=@($r.Sub,$r.Marker)+@($r.Filters)
            $seen=@()
            foreach ($key in $keys) {
                if ((CanonicalGuid $key) -cne $key -or $key -cin $seen) { throw 'Noncanonical or duplicate object key.' }
                $seen+=$key
            }
            if ($Mode -eq 'Run') {
                if (!$Family -or !$InterfaceGuid -or !$Worker -or $WorkerSha256 -cnotmatch '^[a-f0-9]{64}$' -or
                    $AccountSid -cnotmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$') {
                    throw 'Explicit interface, ordinary test account and pinned worker required.'
                }
                $id=CanonicalGuid $InterfaceGuid
                $sid=[Security.Principal.SecurityIdentifier]::new($AccountSid)
                if ($sid.Value -cne $AccountSid) { throw 'Noncanonical account SID.' }
                $workerFile=Assert-WorkerItem $Worker $false
                $null=Assert-WorkerItem $workerFile.DirectoryName $true
                if ($workerFile.Extension -ine '.exe' -or $workerFile.FullName -match '["\r\n]') { throw 'Pinned worker executable required.' }
                for ($p=$workerFile.Directory; $null -ne $p; $p=$p.Parent) {
                    if ($p.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Worker ancestry reparse point.' }
                }
                # Operator must stage the worker under trusted ancestry;
                # the ordinary test SID may execute but not replace it.
                $workerLease=[IO.File]::Open($workerFile.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                try {
                    if ((LeaseHash $workerLease) -cne $WorkerSha256) { throw 'Worker hash mismatch.' }
                    $owner=[Diagnostics.Process]::GetCurrentProcess()
                    try {
                        $native=@('--persistent-run','--isolated-vm',$variant,$Family,$id,$workerFile.FullName,$sid.Value)+$keys+
                            @([string]$owner.Id,[string]$owner.StartTime.ToUniversalTime().ToFileTimeUtc())
                    } finally { $owner.Dispose() }
                    # Interactive local console only. The native watchdog
                    # ties permit lifetime to this exact wrapper process.
                    & $helperFile.FullName @native
                    if ($LASTEXITCODE -ne 0) { throw 'ALE session failed; retain persistent baseline and journal.' }
                } finally { $workerLease.Dispose() }
            }
            $operation=switch($Mode) {'Prepare' {'--persistent-install'} 'Release' {'--persistent-release'} default {'--persistent-inspect'}}
            $native=@($operation,'--isolated-vm',$variant)+$keys
            if ($Mode -eq 'Release') { $native+='--confirm-release' }
            $state=(& $helperFile.FullName @native)
            if ($LASTEXITCODE -ne 0) { throw 'Persistent ALE transaction failed or conflicted; retain journal.' }
            $expected=if ($Mode -eq 'Release') {'absent'} else {'exact'}
            if ($state -cne $expected) { throw 'Unexpected committed state; retain journal.' }
            $null=Read-Pinned $intentLease $IntentSha256
            [pscustomobject]@{
                Version=2;IntentSha256=$IntentSha256;State=$state;BootUtc=$boot;BootTimeConfigured=$r.BootTime
                DifferentBoot=($r.BootUtc -ne $boot);ConfiguredPersistentAle=($state -eq 'exact')
                BootTimeProtectionProven=$false;PhysicalAcceptance=$false;ProductReady=$false
            } | ConvertTo-Json
        } finally { $intentLease.Dispose() }
    } finally { $lock.Dispose() }
} finally { $helperLease.Dispose() }
