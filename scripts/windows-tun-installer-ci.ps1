# Mandatory disposable native installer E2E; never run on a developer PC.
param(
    [Parameter(Mandatory=$true)][string]$Image,
    [Parameter(Mandatory=$true)][string]$Harness,
    [Parameter(Mandatory=$true)][string]$ActorHarness
)
$ErrorActionPreference = 'Stop'
if ($env:CI -ne 'true' -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Requires disposable hosted CI runner.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Installer E2E requires real elevation.' }
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TheiaAntiDpi'
$bootstrap = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TheiaAntiDpiLogs'
$journal = 'HKLM:\SOFTWARE\TheiaAntiDpiMachineGuardV1'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$service = 'TheiaAntiDpiOwner'
if ((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $bootstrap) -or
    (Test-Path -LiteralPath $journal) -or (Get-Service -Name $service -ErrorAction SilentlyContinue)) {
    throw 'Refusing to touch pre-existing installation, recovery state or service.'
}
$work = Join-Path $env:RUNNER_TEMP ('theia-installer-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($work)
$old = Join-Path $work 'previous.exe'
$config = Join-Path $work 'anti-dpi.toml'
$marker = Join-Path $root 'setup-pending'
$foreign = Join-Path $root 'foreign-fixture'
function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Invoke-Helper([string]$Executable, [string]$Verb, [string]$ConfigDigest = '', [string]$ImageDigest = '') {
    if (!$ConfigDigest) { $ConfigDigest = Hash $config }
    if (!$ImageDigest) { $ImageDigest = Hash $Executable }
    $token = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($config)).TrimEnd('=').Replace('+','-').Replace('/','_')
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Executable
    $start.Arguments = "anti-dpi $Verb $token $ConfigDigest $ImageDigest"
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $proc = [Diagnostics.Process]::Start($start)
    try {
        if (!$proc.WaitForExit(90000)) { $proc.Kill(); $proc.WaitForExit(); throw 'Native installer timed out.' }
        return $proc.ExitCode
    } finally { $proc.Dispose() }
}
# Native reviewed maintenance uses the same fixed executable entry, no
# interactive UAC and no additional build on the disposable elevated runner.
function Invoke-Maintenance([string]$Executable, [string]$Operation, [string]$Pin = '') {
    $verb = if ($Pin) { 'tun-maintenance-commit' } else { 'tun-maintenance-preview' }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Executable
    $start.Arguments = "anti-dpi $verb $Operation $Pin"
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $proc = [Diagnostics.Process]::Start($start)
    try {
        $output = $proc.StandardOutput.ReadToEndAsync()
        if (!$proc.WaitForExit(30000) -or !$output.Wait(5000)) { throw 'Maintenance helper timeout.' }
        return @{ Code = $proc.ExitCode; Output = $output.Result }
    } finally {
        if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
        $proc.Dispose()
    }
}
function Get-MaintenancePin([string]$Executable, [string]$Operation) {
    $preview = Invoke-Maintenance $Executable $Operation
    if ($preview.Code -ne 0 -or $preview.Output -cnotmatch '(?m)^Confirm maintenance SHA256=([0-9a-f]{64})\s*$') {
        throw "Maintenance preview failed: $Operation ($($preview.Code))."
    }
    return $Matches[1]
}
# Exercise the exact IPC path used by Maintenance TUI (not merely the
# private CLI command). The hosted runner is already elevated; no UI
# automation or additional native build is required.
function Invoke-MaintenanceSession([string]$Executable, [string]$Operation, [string]$ExpectedPin, [switch]$Commit) {
    $nonce = [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $zero = '0' * 64
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Executable
    $start.Arguments = "anti-dpi tun-ui-session $Operation - $zero $(Hash $Executable) $nonce $PID $sid"
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $proc = [Diagnostics.Process]::Start($start)
    $pipe = $null
    $reader = $null
    $writer = $null
    try {
        $pipe = [IO.Pipes.NamedPipeClientStream]::new('.',('theia-anti-dpi-ui-'+$nonce),[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
        $pipe.Connect(10000)
        $utf8 = [Text.UTF8Encoding]::new($false)
        $reader = [IO.StreamReader]::new($pipe,$utf8,$false,1024,$true)
        $writer = [IO.StreamWriter]::new($pipe,$utf8,1024,$true)
        $writer.NewLine = "`n"
        $writer.AutoFlush = $true
        function MaintenanceExchange([string]$Request, [string]$Expected) {
            $writer.WriteLine($Request)
            $response = $reader.ReadLineAsync()
            if (!$response.Wait(30000) -or $response.Result -cne $Expected) {
                throw "Maintenance IPC exchange failed: $Operation / $($Request.Split(' ')[0])."
            }
        }
        MaintenanceExchange 'begin' 'prepared'
        MaintenanceExchange 'activate' "maintenance $ExpectedPin"
        MaintenanceExchange 'status' "maintenance $ExpectedPin"
        if ($Commit) { MaintenanceExchange "commit $ExpectedPin" 'maintenance done' }
        $pipe.Dispose()
        if (!$proc.WaitForExit(10000) -or $proc.ExitCode -ne 0) { throw 'Maintenance IPC helper failed to exit.' }
    } finally {
        if ($null -ne $writer) { try { $writer.Dispose() } catch {} }
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $pipe) { $pipe.Dispose() }
        if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
        $proc.Dispose()
    }
}
# Real elevated helper, kernel-pinned named pipe, stopped service.
# No interactive UAC is needed on this disposable already-elevated runner.
function Assert-ManagementSession([string]$Executable) {
    $nonce = [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $zero = '0' * 64
    $pin = '1' * 64
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Executable
    $start.Arguments = "anti-dpi tun-ui-session manage - $zero $(Hash $Executable) $nonce $PID $sid"
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $proc = [Diagnostics.Process]::Start($start)
    $pipe = $null
    $reader = $null
    $writer = $null
    try {
        $pipe = [IO.Pipes.NamedPipeClientStream]::new('.',('theia-anti-dpi-ui-'+$nonce),[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
        $pipe.Connect(10000)
        $utf8 = [Text.UTF8Encoding]::new($false)
        $reader = [IO.StreamReader]::new($pipe,$utf8,$false,1024,$true)
        $writer = [IO.StreamWriter]::new($pipe,$utf8,1024,$true)
        $writer.NewLine = "`n"
        $writer.AutoFlush = $true
        function Exchange([string]$Request, [string]$Expected) {
            $writer.WriteLine($Request)
            $response = $reader.ReadLineAsync()
            if (!$response.Wait(10000) -or $response.Result -cne $Expected) {
                throw "Management exchange failed for $($Request.Split(' ')[0])."
            }
        }
        Exchange 'begin' 'prepared'
        Exchange 'activate' 'state disconnected'
        Exchange "apply $pin $pin" 'error 41'
        Exchange "release $pin" 'error 40'
        Exchange "recover $pin" 'error 40'
        Exchange 'status' 'state disconnected'
        $pipe.Dispose()
        if (!$proc.WaitForExit(10000) -or $proc.ExitCode -ne 0) { throw 'Management helper did not exit after disconnect.' }
    } finally {
        if ($null -ne $writer) { try { $writer.Dispose() } catch {} }
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $pipe) { $pipe.Dispose() }
        if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
        $proc.Dispose()
    }
}
# Read OS state independently of the embedded installer's finalizer.
function Assert-AdminDacl([Security.AccessControl.RawSecurityDescriptor]$Descriptor, [int[]]$Masks, [string]$Label) {
    $present = [Security.AccessControl.ControlFlags]::DiscretionaryAclPresent
    if (($Descriptor.ControlFlags -band $present) -ne $present -or
        $null -eq $Descriptor.DiscretionaryAcl -or $Descriptor.DiscretionaryAcl.Count -ne 2) {
        throw "Unexpected DACL for $Label"
    }
    $principals = @()
    foreach ($entry in $Descriptor.DiscretionaryAcl) {
        if ($entry.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or
            $entry.AceFlags -ne [Security.AccessControl.AceFlags]::None -or
            $entry.AccessMask -notin $Masks) { throw "Unexpected ACE for $Label" }
        $principals += $entry.SecurityIdentifier.Value
    }
    if (($principals | Sort-Object) -join ',' -cne 'S-1-5-18,S-1-5-32-544') {
        throw "Unexpected ACL principals for $Label"
    }
}
function Assert-InstalledSecurity {
    $serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\TheiaAntiDpiOwner'
    if ((Get-ItemPropertyValue -LiteralPath $serviceKey -Name ServiceSidType) -ne 1) {
        throw 'SCM service SID was not restored to unrestricted.'
    }
    # Independent Windows service SID derivation: check the value the
    # WFP registrar pins, not just the SCM SID type flag.
    $sidOutput = @(& $sc showsid $service)
    if ($LASTEXITCODE -ne 0) { throw 'SCM service SID readback failed.' }
    $sidMatches = @([regex]::Matches(($sidOutput -join "`n"), 'S-1-5-80-(?:[0-9]+-){4}[0-9]+\b') | ForEach-Object { $_.Value })
    if ($sidMatches.Count -ne 1 -or $sidMatches[0] -cne 'S-1-5-80-1096888707-639464780-3898127199-824575990-260445926') {
        throw 'SCM-derived SID differs from the exact WFP owner identity.'
    }
    $sdOutput = @(& $sc sdshow $service)
    if ($LASTEXITCODE -ne 0) { throw 'SCM security descriptor readback failed.' }
    $sddl = @($sdOutput | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^(O:|G:|D:)' })
    if ($sddl.Count -ne 1) { throw 'Expected one native SCM security descriptor.' }
    $serviceSd = [Security.AccessControl.RawSecurityDescriptor]::new($sddl[0])
    Assert-AdminDacl $serviceSd @(0x000f01ff) 'SCM service'
    foreach ($name in @('', 'ledger', 'theia-client.exe', 'anti-dpi.toml', 'install.toml', 'wintun.dll', 'LICENSE-Wintun.txt')) {
        $path = if ($name) { Join-Path $root $name } else { $root }
        $item = Get-Item -LiteralPath $path -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected reparse point: $name" }
        $acl = Get-Acl -LiteralPath $path
        $sd = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
        if (!$acl.AreAccessRulesProtected -or $sd.Owner.Value -ne 'S-1-5-32-544' -or
            $sd.Group.Value -ne 'S-1-5-32-544') { throw "Unexpected protected ownership: $name" }
        Assert-AdminDacl $sd @(0x10000000, 0x001f01ff) $name
    }
}
# Machine trace files and session locks must be independently readable
# by administrators even when produced by the LocalSystem owner.
function Assert-ProtectedTraceFiles([string]$Directory) {
    $items = @(Get-ChildItem -LiteralPath $Directory -Force -File | Where-Object {
        $_.Name -ceq '.theia-trace-admission.lock' -or
        $_.Name -cmatch '^theia-[0-9]+-[0-9]+\.trace\.(?:lease|log(?:\.1)?)$'
    })
    if (!($items | Where-Object { $_.Name -cmatch '\.trace\.log$' }) -or
        !($items | Where-Object { $_.Name -cmatch '\.trace\.lease$' })) {
        throw 'Missing machine trace or lease evidence.'
    }
    foreach ($item in $items) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected trace reparse point.' }
        $acl = Get-Acl -LiteralPath $item.FullName
        $sd = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
        if (!$acl.AreAccessRulesProtected -or $sd.Owner.Value -ne 'S-1-5-32-544' -or
            $sd.Group.Value -ne 'S-1-5-32-544') { throw 'Unexpected machine trace ownership.' }
        Assert-AdminDacl $sd @(0x10000000, 0x001f01ff) 'machine trace'
        $read = [IO.File]::Open($item.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $read.Dispose()
    }
}
function Assert-MachineStateFile([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected machine state object.'
    }
    $acl = Get-Acl -LiteralPath $Path
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if (!$acl.AreAccessRulesProtected -or $sd.Owner.Value -ne 'S-1-5-32-544' -or
        $sd.Group.Value -ne 'S-1-5-32-544') { throw 'Unexpected machine state ownership.' }
    Assert-AdminDacl $sd @(0x10000000, 0x001f01ff) 'machine state'
    $read = [IO.File]::Open($item.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    $read.Dispose()
}
function Get-MachineStateFiles {
    Get-ChildItem -LiteralPath $root -Force -File | Where-Object {
        $_.Name -match '^\.anti-dpi-floor-[0-9a-f]{64}\.tun\.toml$' -or
        $_.Name -match '^\..+\.theia\.lock$'
    }
    # Include all ledger entries, not just files: unexpected directories
    # or aliases must also fail the independent protected-state check.
    Get-ChildItem -LiteralPath (Join-Path $root 'ledger') -Force
}
function Assert-MachineStateInventory {
    $files = @(Get-MachineStateFiles)
    if ($files.Count -lt 6) { throw 'Missing policy or ledger state inventory.' }
    foreach ($item in $files) {
        if ($item.Name -match '\.tmp$') { throw 'Unexpected leftover state temporary file.' }
        Assert-MachineStateFile $item.FullName
    }
}
function Get-MachineStateSnapshot {
    Assert-MachineStateInventory
    foreach ($item in @(Get-MachineStateFiles | Sort-Object -Property FullName)) {
        "$($item.FullName.Substring($root.Length + 1))=$(Hash $item.FullName)"
    }
}
function Assert-MachineStateSnapshot([string[]]$Expected, [string]$Operation) {
    $actual = @(Get-MachineStateSnapshot)
    if ($Expected.Count -ne $actual.Count -or
        ($Expected -join "`n") -cne ($actual -join "`n")) {
        throw "$Operation changed the protected machine-state inventory or bytes."
    }
}
# Common readback applies to both an initial installation and a restored
# enrolled package; only initial installation requires an empty ledger.
function Assert-InstalledPackage([string]$Expected) {
    if ((Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath (Join-Path $root 'stage-owner')) -or !(Test-Path -LiteralPath (Join-Path $root 'theia-client.exe'))) {
        throw 'Installer did not finalize the protected transaction.'
    }
    # Preserve the protected service image filename for existing repair/recovery contracts.
    if ((Hash (Join-Path $root 'theia-client.exe')) -ne (Hash $Expected)) { throw 'Installed EXE differs from approved image.' }
    $svc = Get-CimInstance Win32_Service -Filter "Name='TheiaAntiDpiOwner'"
    if ($null -eq $svc -or $svc.State -ne 'Stopped' -or $svc.ProcessId -ne 0 -or
        $svc.StartMode -ne 'Manual' -or $svc.StartName -ne 'LocalSystem') { throw 'Native SCM readback failed.' }
    if ($svc.PathName -cne ('"'+(Join-Path $root 'theia-client.exe')+'" anti-dpi tun-owner-service')) {
        throw 'SCM executable binding differs from the installed image.'
    }
    Assert-InstalledSecurity
    $ownerAcl = @(& $Harness --ignored --exact installed_owner_has_exact_native_security_descriptor --nocapture)
    if ($LASTEXITCODE -ne 0 -or ($ownerAcl -join "`n") -notmatch 'test installed_owner_has_exact_native_security_descriptor \.\.\. ok') {
        throw 'Independent native SCM owner/group/ACL test failed or did not run.'
    }
    $dll = Join-Path $root 'wintun.dll'
    if ((Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') { throw 'Installed Wintun signature is invalid.' }
    $manifest = [IO.File]::ReadAllText((Join-Path $root 'install.toml'))
    if ($manifest -cnotmatch ('\Aversion = 1\r?\ndll_sha256 = "'+(Hash $dll)+'"\r?\nlineage = "[0-9a-f]{64}"\r?\n\z')) {
        throw 'Manifest does not bind the installed Wintun image.'
    }
}
function Assert-Complete([string]$Expected) {
    Assert-InstalledPackage $Expected
    if (@(Get-ChildItem (Join-Path $root 'ledger') -Force).Count -ne 0) {
        throw 'Initial installation unexpectedly created ledger state.'
    }
    if (Test-Path -LiteralPath $journal) {
        throw 'Initial installation unexpectedly created a recovery namespace.'
    }
    Assert-NoCapture
}
# The installed image is used for actual CLI -> SCM -> LocalSystem
# publication and rejection paths, not a mock service or extracted functions.
function Invoke-InstalledCli([string]$Arguments) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $root 'theia-client.exe'
    $start.Arguments = $Arguments
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $proc = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (!$proc.WaitForExit(20000)) {
            $proc.Kill()
            $proc.WaitForExit()
            throw 'Installed CLI timed out; leave uncertain machine state for disposal.'
        }
        $stdoutText = $stdout.GetAwaiter().GetResult()
        [void]$stderr.GetAwaiter().GetResult()
        return [pscustomobject]@{ Code = $proc.ExitCode; Output = $stdoutText }
    } finally { $proc.Dispose() }
}
function Assert-NoCapture([switch]$Unregistered) {
    $svc = Get-CimInstance Win32_Service -Filter "Name='TheiaAntiDpiOwner'"
    if ($Unregistered) {
        if ($null -ne $svc) { throw 'Expected no native owner registration.' }
    } elseif ($null -eq $svc -or $svc.State -ne 'Stopped' -or $svc.ProcessId -ne 0) {
        throw 'Expected a stopped native owner.'
    }
    if ((Test-Path -LiteralPath $journal) -and
        (Get-ItemProperty -LiteralPath $journal -Name RecoveryV1 -ErrorAction SilentlyContinue)) {
        throw 'Unexpected durable capture/recovery intent; do not remove it.'
    }
    if (@(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -like 'Theia-*' }).Count -ne 0) {
        throw 'Unexpected Theia adapter after non-capture operation.'
    }
}
function OwnerTraceNames {
    $logs = Join-Path $root 'logs'
    if (Test-Path -LiteralPath $logs) {
        Get-ChildItem -LiteralPath $logs -Filter 'theia-*.trace.log' -File | ForEach-Object { $_.Name }
    }
}
function Assert-OwnerOperation([string[]]$Before, [string]$Action, [bool]$Success) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    $resultEvent = if ($Success) { 'operation_completed' } else { 'operation_failed' }
    do {
        $logs = Join-Path $root 'logs'
        foreach ($file in @(Get-ChildItem -LiteralPath $logs -Filter 'theia-*.trace.log' -File)) {
            if ($file.Name -in $Before) { continue }
            $lines = @(Get-Content -LiteralPath $file.FullName)
            if (($lines -match ('component=tun_owner event=operation_started .* operation='+[regex]::Escape($Action)+'(?: |$)')) -and
                ($lines -match ('component=tun_owner event='+$resultEvent+'(?: |$)'))) { return }
        }
        Start-Sleep -Milliseconds 100
    } while ($deadline.ElapsedMilliseconds -lt 5000)
    throw "Missing native owner trace for $Action ($resultEvent)"
}
function Assert-NoInstallation {
    if ((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $journal) -or
        (Get-Service -Name $service -ErrorAction SilentlyContinue)) {
        throw 'Rejected setup mutated the machine.'
    }
}
function Write-ProtectedFixtureFile([string]$Path, [string]$Contents) {
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $file = [IO.FileStream]::new($Path, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::FullControl, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough, $acl)
    try {
        $bytes = [Text.Encoding]::ASCII.GetBytes($Contents)
        $file.Write($bytes, 0, $bytes.Length)
        $file.Flush($true)
    } finally { $file.Dispose() }
}
function Write-PendingMarker([string]$Contents = 'theia-anti-dpi-setup-v1') {
    Write-ProtectedFixtureFile $marker $Contents
}
function New-StageFixture([uint32]$HelperPid, [uint32]$ChildPid, [string]$Kind) {
    $id = [Guid]::NewGuid().ToString('N')
    $path = $root + '.setup-' + $id
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    [void][IO.Directory]::CreateDirectory($path,$acl)
    $identity = if ($Kind -eq 'invalid') { 'invalid-owner' } else { "theia-setup-stage-v1 $id $HelperPid $ChildPid" }
    Write-ProtectedFixtureFile (Join-Path $path 'stage-owner') $identity
    if ($Kind -eq 'hardlink') {
        New-Item -ItemType HardLink -Path (Join-Path $path 'theia-client.exe') -Value $linkSource | Out-Null
    } else {
        Write-ProtectedFixtureFile (Join-Path $path 'theia-client.exe') 'partial image'
    }
    if ($Kind -eq 'foreign') { Write-ProtectedFixtureFile (Join-Path $path 'foreign') 'retain' }
    if ($Kind -eq 'backup') { Write-ProtectedFixtureFile (Join-Path $path 'previous-theia-client.exe') 'retain backup' }
    return $path
}
$primaryError = $null
$cleanupErrors = [Collections.Generic.List[string]]::new()
try {
    $Image = (Resolve-Path -LiteralPath $Image).Path
    $version = & $Image --version
    if ($LASTEXITCODE -ne 0 -or $version -cnotmatch '^theia-client ') { throw 'TUN fixture requires the client product image.' }
    Copy-Item -LiteralPath $Image -Destination $old
    # Valid PE overlay: exercises a real different approved image hash,
    # without building a second binary or installing a synthetic executable.
    $stream = [IO.File]::Open($old, [IO.FileMode]::Append, [IO.FileAccess]::Write)
    try { $stream.WriteByte(0x54); $stream.Flush($true) } finally { $stream.Dispose() }
    $example = Join-Path $PSScriptRoot '..\examples\anti-dpi.toml'
    $policy = [IO.File]::ReadAllText($example).Replace('ingress_mode = "system_proxy"', 'ingress_mode = "tun"')
    [IO.File]::WriteAllText($config, $policy, [Text.UTF8Encoding]::new($false))

    Write-Host 'Native installer E2E: stale approval and non-TUN policy rejected before publication'
    $zero = '0' * 64
    foreach ($case in @('policy', 'image')) {
        $code = if ($case -eq 'policy') { Invoke-Helper $Image 'tun-setup' $zero } else { Invoke-Helper $Image 'tun-setup' '' $zero }
        if ($code -ne 10) { throw "Invalid approval was not rejected: $case ($code)" }
        Assert-NoInstallation
    }
    [IO.File]::WriteAllText($config, [IO.File]::ReadAllText($example), [Text.UTF8Encoding]::new($false))
    $code = Invoke-Helper $Image 'tun-setup'
    if ($code -ne 10) { throw "Non-TUN policy was not rejected: $code" }
    Assert-NoInstallation
    [IO.File]::WriteAllText($config, $policy, [Text.UTF8Encoding]::new($false))

    Write-Host 'Native installer E2E: abandoned and foreign staging inventory'
    $cmd = Join-Path ([Environment]::SystemDirectory) 'cmd.exe'
    $deadA = Start-Process -FilePath $cmd -ArgumentList '/d /c exit /b 0' -NoNewWindow -PassThru
    $deadB = Start-Process -FilePath $cmd -ArgumentList '/d /c exit /b 0' -NoNewWindow -PassThru
    if (!$deadA.WaitForExit(5000) -or !$deadB.WaitForExit(5000) -or $deadA.Id -eq $deadB.Id) { throw 'Could not establish exited process identities.' }
    $abandoned = New-StageFixture $deadA.Id $deadB.Id 'owned'
    $retained = @{}
    $retained['live'] = New-StageFixture $PID $deadB.Id 'live'
    # Hardlinks must remain on the same volume; RUNNER_TEMP may be elsewhere.
    $linkSource = Join-Path $retained['live'] 'theia-client.exe'
    foreach ($kind in @('foreign','backup','invalid','hardlink')) {
        $retained[$kind] = New-StageFixture $deadA.Id $deadB.Id $kind
    }

    Write-Host 'Native installer E2E: clean install with official pinned Wintun'
    $code = Invoke-Helper $old 'tun-setup'
    if ($code -ne 0) {
        # A nonzero embedded helper exit remains a failure. Independently
        # observe the pending package and SCM before disposal, without
        # calling repair, starting the service or removing its marker.
        if (Test-Path -LiteralPath $marker -PathType Leaf) {
            try {
                Assert-InstalledSecurity
                Write-Host 'Pending native security readback: independent checks passed.'
            } catch {
                Write-Host "Pending native security readback failed: $($_.Exception.Message)"
            }
            $svc = Get-CimInstance Win32_Service -Filter "Name='TheiaAntiDpiOwner'"
            if ($null -ne $svc) {
                Write-Host "Pending SCM readback: stopped=$($svc.State -eq 'Stopped'), own_process=$($svc.ServiceType -eq 'Own Process'), system=$($svc.StartName -eq 'LocalSystem'), demand=$($svc.StartMode -eq 'Manual'), image_matches=$($svc.PathName -ceq ('"'+(Join-Path $root 'theia-client.exe')+'" anti-dpi tun-owner-service'))"
            }
        }
        throw "Clean install failed: $code"
    }
    Assert-Complete $old
    if (Test-Path -LiteralPath $abandoned) { throw 'Verified abandoned stage was not removed.' }
    foreach ($kind in $retained.Keys) {
        $stage = $retained[$kind]
        if (!(Test-Path -LiteralPath (Join-Path $stage 'stage-owner')) -or !(Test-Path -LiteralPath (Join-Path $stage 'theia-client.exe'))) {
            throw "Unverified stage was mutated: $kind"
        }
    }
    if ([IO.File]::ReadAllText($linkSource) -cne 'partial image' -or
        [IO.File]::ReadAllText((Join-Path $retained['foreign'] 'foreign')) -cne 'retain' -or
        [IO.File]::ReadAllText((Join-Path $retained['backup'] 'previous-theia-client.exe')) -cne 'retain backup') {
        throw 'Staging cleanup modified foreign or retained bytes.'
    }
    Assert-ProtectedTraceFiles $bootstrap
    $policyHash = Hash (Join-Path $root 'anti-dpi.toml')
    $manifestHash = Hash (Join-Path $root 'install.toml')
    $dllHash = Hash (Join-Path $root 'wintun.dll')

    Write-Host 'Native installer E2E: invalid protected transaction marker rejected'
    Write-PendingMarker 'invalid-marker'
    $result = Invoke-InstalledCli 'anti-dpi tun-setup-scm-security'
    if ($result.Code -eq 0) { throw 'SCM finalizer accepted an invalid setup marker.' }
    $code = Invoke-Helper $Image 'tun-setup-repair'
    if ($code -ne 31 -or [IO.File]::ReadAllText($marker) -cne 'invalid-marker' -or
        (Hash (Join-Path $root 'theia-client.exe')) -ne (Hash $old)) {
        throw "Invalid marker was not preserved: $code"
    }
    [IO.File]::Delete($marker)
    Assert-Complete $old

    # A completed-image CLI launch creates protected installed logs. Do not
    # run it before synthesizing a never-activated pending transaction.
    if (Test-Path -LiteralPath (Join-Path $root 'logs')) { throw 'Pending repair fixture already contains installed logs.' }
    # Simulate the precise persisted state of an interrupted pre-activation
    # install: all objects owned, stopped SCM, empty ledger, pending marker.
    Write-PendingMarker
    # Reproduce an interruption before sidtype succeeds. The existing
    # stopped service remains ours; recovery must really restore its SID.
    & $sc sidtype $service none | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not prepare interrupted SCM SID fixture.' }
    [IO.File]::WriteAllText($foreign, 'foreign')
    Write-Host 'Native installer E2E: unknown inventory rejected without mutation'
    $code = Invoke-Helper $Image 'tun-setup-repair'
    if ($code -ne 31 -or !(Test-Path -LiteralPath $marker) -or
        [IO.File]::ReadAllText($foreign) -cne 'foreign' -or
        (Hash (Join-Path $root 'theia-client.exe')) -ne (Hash $old)) {
        throw "Foreign inventory did not fail closed: $code"
    }
    Remove-Item -LiteralPath $foreign

    Write-Host 'Native installer E2E: repair with actual native EXE replacement'
    # Simulate the durable root identity left by a dead installer during
    # the partial SCM transaction. The original policy and driver survive.
    $staleId = [Guid]::NewGuid().ToString('N')
    $rootOwner = Join-Path $root 'stage-owner'
    Write-ProtectedFixtureFile $rootOwner "theia-setup-stage-v1 $staleId $PID $($deadB.Id)"
    $code = Invoke-Helper $Image 'tun-setup-repair'
    if ($code -ne 31 -or !(Test-Path -LiteralPath $rootOwner)) { throw "Live root transaction did not block repair: $code" }
    [IO.File]::Delete($rootOwner)
    Write-ProtectedFixtureFile $rootOwner "theia-setup-stage-v1 $staleId $($deadA.Id) $($deadB.Id)"
    # The swap record must match both the backup and the subsequently
    # verified installed image; an unrecorded or altered backup is retained.
    $verifiedBackup = New-StageFixture $deadA.Id $deadB.Id 'backup'
    $alteredBackup = New-StageFixture $deadA.Id $deadB.Id 'backup'
    foreach ($stage in @($verifiedBackup,$alteredBackup)) {
        [IO.File]::Delete((Join-Path $stage 'theia-client.exe'))
        $backupHash = Hash (Join-Path $stage 'previous-theia-client.exe')
        Write-ProtectedFixtureFile (Join-Path $stage 'repair-swap') "theia-repair-swap-v1 $backupHash $(Hash $Image)"
    }
    [IO.File]::AppendAllText((Join-Path $alteredBackup 'previous-theia-client.exe'), 'changed')
    $code = Invoke-Helper $Image 'tun-setup-repair'
    if ($code -ne 0) { throw "Repair failed: $code" }
    Assert-Complete $Image
    if (Test-Path -LiteralPath $verifiedBackup) { throw 'Verified interrupted swap backup was not retired.' }
    foreach ($stage in @($alteredBackup,$retained['backup'])) {
        if (!(Test-Path -LiteralPath (Join-Path $stage 'previous-theia-client.exe'))) { throw 'Unverified backup was discarded.' }
    }
    $version = Invoke-InstalledCli '--version'
    if ($version.Code -ne 0 -or $version.Output -cnotmatch '^theia-client ') { throw 'Installed SCM image is not the client product.' }
    if ((Hash (Join-Path $root 'anti-dpi.toml')) -ne $policyHash -or
        (Hash (Join-Path $root 'install.toml')) -ne $manifestHash -or
        (Hash (Join-Path $root 'wintun.dll')) -ne $dllHash) {
        throw 'Repair mutated original policy, lineage or driver.'
    }
    $deadA.Dispose()
    $deadB.Dispose()
    # Completed-installation rejection checks run last: the helper opens
    # protected installed logs for a completed installation, unlike pending setup.
    Write-Host 'Native installer E2E: completed installation cannot be repaired'
    $code = Invoke-Helper $old 'tun-setup-repair'
    if ($code -ne 31) { throw "Completed installation did not reject repair: $code" }
    Assert-Complete $Image
    Write-Host 'Native installer E2E: clean install over existing installation rejected'
    $code = Invoke-Helper $Image 'tun-setup'
    if ($code -ne 11) { throw "Existing installation was not rejected: $code" }
    Assert-Complete $Image
    $result = Invoke-InstalledCli 'anti-dpi tun-setup-scm-security'
    if ($result.Code -eq 0) { throw 'SCM finalizer accepted a completed installation.' }
    Assert-Complete $Image

    Write-Host 'Native installer E2E: management-only IPC without selected policy'
    Assert-ManagementSession $Image
    Assert-Complete $Image
    if ((Hash (Join-Path $root 'anti-dpi.toml')) -ne $policyHash -or
        (Hash (Join-Path $root 'install.toml')) -ne $manifestHash -or
        (Hash (Join-Path $root 'wintun.dll')) -ne $dllHash) {
        throw 'Management-only session changed installed state.'
    }

    Assert-ProtectedTraceFiles (Join-Path $root 'logs')
    Write-Host 'Native installer E2E: protected diagnostic export'
    $exportFixture = Join-Path (Join-Path $root 'logs') 'trace-export-fixture'
    if (Test-Path -LiteralPath $exportFixture) { throw 'Unexpected export fixture directory.' }
    $exportAcl = [Security.AccessControl.DirectorySecurity]::new()
    $exportAcl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    [void][IO.Directory]::CreateDirectory($exportFixture,$exportAcl)
    $exportTest = 'diagnostics::tests::native_protected_export_preserves_acl_and_refuses_aliases'
    $exportStart = [Diagnostics.ProcessStartInfo]::new()
    $exportStart.FileName = $ActorHarness
    $exportStart.Arguments = "--ignored --exact $exportTest"
    $exportStart.UseShellExecute = $false
    $exportStart.CreateNoWindow = $true
    $exportStart.RedirectStandardOutput = $true
    $exportProc = [Diagnostics.Process]::Start($exportStart)
    try {
        $exportOutput = $exportProc.StandardOutput.ReadToEndAsync()
        if (!$exportProc.WaitForExit(15000) -or !$exportOutput.Wait(5000)) { throw 'Protected export fixture timeout.' }
        Write-Host $exportOutput.Result
        if ($exportProc.ExitCode -ne 0 -or [regex]::Matches($exportOutput.Result,[regex]::Escape("test $exportTest ... ok")).Count -ne 1) {
            throw 'Protected export test failed or did not run.'
        }
        [IO.Directory]::Delete($exportFixture,$false)
    } finally {
        if (!$exportProc.HasExited) { $exportProc.Kill(); $exportProc.WaitForExit() }
        $exportProc.Dispose()
    }
    Write-Host 'Native protected diagnostic export PASS'
    Write-Host 'Native installer E2E: verify actual Wintun ABI'
    # Reuse the exact-SHA compiled test executable; no extra Cargo build.
    $abi = @(& $Harness --ignored --exact installed_wintun_loads_native_abi_and_rejects_wrong_digest --nocapture)
    if ($LASTEXITCODE -ne 0 -or ($abi -join "`n") -notmatch 'test installed_wintun_loads_native_abi_and_rejects_wrong_digest \.\.\. ok') {
        throw 'Verified native Wintun ABI test failed or did not run.'
    }

    # Standalone adapter/ring/UDP smoke on the already-disposable runner.
    # The test uses only an owned adapter with a documentation subnet;
    # no owner activation, global filters, default route or DNS writes.
    Assert-NoCapture
    function Get-SmokeDefaultRoutes {
        @(Get-NetRoute -PolicyStore ActiveStore | Where-Object {
            $_.DestinationPrefix -in @('0.0.0.0/0','::/0')
        } | ForEach-Object {
            '{0}|{1}|{2}' -f $_.DestinationPrefix,$_.InterfaceIndex,$_.NextHop
        } | Sort-Object)
    }
    $defaultBefore = @(Get-SmokeDefaultRoutes)
    if (@($defaultBefore | Where-Object { $_ -like '0.0.0.0/0|*' }).Count -eq 0) {
        throw 'Native smoke requires a known runner control-plane default route.'
    }
    $smokeClock = [Diagnostics.Stopwatch]::StartNew()
    Write-Host 'Native Wintun smoke: create adapter, exchange IPv4/IPv6 UDP on ring, close and verify cleanup'
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Harness
    $start.Arguments = '--ignored --exact installed_wintun_native_adapter_and_ring_lifecycle --nocapture'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $proc = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (!$proc.WaitForExit(60000)) {
            $proc.Kill()
            $proc.WaitForExit()
            throw 'Native Wintun smoke timed out.'
        }
        $out = $stdout.GetAwaiter().GetResult()
        $err = $stderr.GetAwaiter().GetResult()
        Write-Host $out
        if ($err) { Write-Host $err }
        if ($proc.ExitCode -ne 0 -or $out -notmatch 'test installed_wintun_native_adapter_and_ring_lifecycle \.\.\. ok' -or
            $err -notmatch 'native Wintun UDP roundtrip PASS' -or
            $err -notmatch 'native Wintun host-prefix inventory PASS' -or
            $err -notmatch 'native Wintun IPv6 UDP roundtrip PASS' -or
            $err -notmatch 'native Wintun allocation exhaustion and session cancellation PASS count=[1-9][0-9]* ms=[0-9]+' -or
            $err -notmatch 'native Wintun production send rejects saturated ring PASS') {
            throw 'Native Wintun adapter/ring smoke failed or did not run.'
        }
        foreach ($family in @('IPv4','IPv6')) {
            $pressure = [regex]::Escape("native Wintun $family UDP controlled backpressure retry PASS")
            if ([regex]::Matches($err,$pressure).Count -ne 1) {
                throw 'Native UDP controlled backpressure evidence missing or duplicated.'
            }
            foreach ($scenario in @('DNS UDP concurrent flows','DNS UDP bounded burst','DNS UDP cancellation recovery','DNS TCP retransmission half-close','TCP refused reset','production stack UDP concurrent carrier','production pump TCP concurrent carrier')) {
                $marker = [regex]::Escape("native peer $family $scenario PASS ms=") + '\d+'
                if ([regex]::Matches($err,$marker).Count -ne 1) {
                    throw 'Native peer scenario evidence missing or duplicated.'
                }
            }
        }
    } finally { $proc.Dispose() }
    # The exact library unit harness owns the production Actor and the
    # genuinely saturated native Ring. No runtime test hook is exposed.
    $actorClock = [Diagnostics.Stopwatch]::StartNew()
    $start.FileName = $ActorHarness
    $actorTest = 'local_proxy::standalone::tun_actor::cleanup_tests::native_full_actor_saturated_ring_cancellation'
    $start.Arguments = "--ignored --exact $actorTest --nocapture"
    $proc = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (!$proc.WaitForExit(60000)) {
            $proc.Kill()
            $proc.WaitForExit()
            throw 'Native actor pressure fixture timed out.'
        }
        $out = $stdout.GetAwaiter().GetResult()
        $err = $stderr.GetAwaiter().GetResult()
        Write-Host $out
        if ($err) { Write-Host $err }
        $testMarker = [regex]::Escape("test $actorTest ... ok")
        if ($proc.ExitCode -ne 0 -or [regex]::Matches($out,$testMarker).Count -ne 1) {
            throw 'Native actor pressure fixture failed or did not run.'
        }
        foreach ($family in @('IPv4','IPv6','dual-stack')) {
            $marker = [regex]::Escape("native actor $family saturated ring cancellation PASS count=") + '[1-9][0-9]*'
            if ([regex]::Matches($err,$marker).Count -ne 1) {
                throw 'Native actor pressure evidence missing or duplicated.'
            }
        }
        foreach ($scenario in @('dual-stack same-session retry','IPv4 saturated ring revocation','IPv6 saturated ring revocation')) {
            $marker = [regex]::Escape("native actor $scenario PASS count=") + '[1-9][0-9]*'
            if ([regex]::Matches($err,$marker).Count -ne 1) {
                throw 'Native actor retry/revocation evidence missing or duplicated.'
            }
        }
        Write-Host "Native actor pressure PASS: seconds=$($actorClock.Elapsed.TotalSeconds)"
    } finally { $proc.Dispose() }
    # Device removal can settle asynchronously. Never remove an unknown
    # interface or alter host routing to make this check pass.
    $cleanupClock = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $inventoryComplete = $false
        try {
            $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
            $inventoryComplete = $true
        } catch {
            # CIM can enumerate an adapter whose registry key was just deleted.
            # An incomplete inventory is not evidence that the adapter is gone.
            if ($_.FullyQualifiedErrorId -cne 'Windows System Error 1018,Get-NetAdapter') { throw }
            Write-Host 'Native Wintun cleanup: adapter inventory invalidated by registry deletion (1018); retrying.'
        }
        if ($inventoryComplete -and @($adapters | Where-Object { $_.Name -like 'Theia-*' }).Count -eq 0) {
            break
        }
        if ($cleanupClock.ElapsedMilliseconds -ge 15000) { throw 'Native Wintun adapter cleanup did not settle.' }
        Start-Sleep -Milliseconds 250
    }
    $defaultAfter = @(Get-SmokeDefaultRoutes)
    if ($defaultAfter.Count -eq 0 -or ($defaultBefore -join "`n") -cne ($defaultAfter -join "`n")) {
        throw 'Native Wintun smoke changed runner default-route identity.'
    }
    if (@(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object { $_.IPAddress -in @('192.0.2.1','192.0.2.2') }).Count -ne 0 -or
        @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -in @('192.0.2.0/30','192.0.2.1/32','192.0.2.2/32','192.0.2.3/32') }).Count -ne 0 -or
        @(Get-NetIPAddress -AddressFamily IPv6 -PolicyStore ActiveStore | Where-Object { $_.IPAddress -in @('2001:db8:7468:6569::1','2001:db8:7468:6569::2') }).Count -ne 0 -or
        @(Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -in @('2001:db8:7468:6569::/126','2001:db8:7468:6569::1/128','2001:db8:7468:6569::2/128','2001:db8:7468:6569::3/128') }).Count -ne 0) {
        throw 'Native Wintun smoke left fixture address or route state.'
    }
    Assert-NoCapture
    Write-Host "Native Wintun smoke PASS: seconds=$([math]::Round($smokeClock.Elapsed.TotalSeconds,2))"

    # The fixture has no resolver and no direct egress consent. Enrollment
    # and Apply are real SCM operations but must not activate Wintun or WFP.
    Assert-NoCapture
    $installedPolicy = Join-Path $root 'anti-dpi.toml'
    $arg = '--config "'+$installedPolicy+'"'
    Write-Host 'Native owner E2E: review installed policy and reject unenrolled Connect'
    $preview = Invoke-InstalledCli ('anti-dpi enroll '+$arg)
    if ($preview.Code -ne 0 -or !($preview.Output -cmatch '(?m)^Confirm policy SHA256=([0-9a-f]{64})\s*$')) {
        throw 'Installed CLI did not expose a reviewed policy digest.'
    }
    $pin = $Matches[1]
    # Even a rejected Connect could leave durable state. The disposable
    # runner owns installation disposal, never the test's finally block.
    $before = @(OwnerTraceNames)
    $result = Invoke-InstalledCli ('anti-dpi connect '+$arg+' --confirm '+$pin)
    if ($result.Code -eq 0) { throw 'Unenrolled policy connected.' }
    Assert-OwnerOperation $before 'connect' $false
    Assert-NoCapture
    if (@(Get-ChildItem (Join-Path $root 'ledger') -Force).Count -ne 0) {
        throw 'Rejected unreviewed connection created a ledger.'
    }

    Write-Host 'Native owner E2E: publish policy through real LocalSystem service'
    $before = @(OwnerTraceNames)
    $result = Invoke-InstalledCli ('anti-dpi enroll '+$arg+' --confirm '+$pin)
    if ($result.Code -ne 0) { throw "Native enrollment failed: $($result.Code)" }
    Assert-OwnerOperation $before 'enroll' $true
    Assert-NoCapture
    $ledgerFloor = Join-Path $root 'ledger\ledger-floor.toml'
    $ledgerSlot = Join-Path $root 'ledger\ledger-0.toml'
    $floors = @(Get-ChildItem -LiteralPath $root -Force -File | Where-Object { $_.Name -match '^\.anti-dpi-floor-[0-9a-f]{64}\.tun\.toml$' })
    if ($floors.Count -ne 1 -or !(Test-Path -LiteralPath $ledgerFloor -PathType Leaf) -or
        !(Test-Path -LiteralPath $ledgerSlot -PathType Leaf)) {
        throw 'Native publication did not create its durable ledger and policy floor.'
    }
    Assert-MachineStateInventory
    $floorHash = Hash $floors[0].FullName
    $ledgerHash = Hash $ledgerFloor
    $slotHash = Hash $ledgerSlot

    $before = @(OwnerTraceNames)
    $result = Invoke-InstalledCli ('anti-dpi apply '+$arg+' --confirm '+$pin)
    if ($result.Code -ne 0) { throw "Native apply failed: $($result.Code)" }
    Assert-OwnerOperation $before 'apply' $true
    Assert-NoCapture
    $before = @(OwnerTraceNames)
    $result = Invoke-InstalledCli ('anti-dpi connect '+$arg+' --confirm '+$pin)
    if ($result.Code -eq 0) { throw 'Owner connected without egress consent or resolver.' }
    Assert-OwnerOperation $before 'connect' $false
    Assert-NoCapture
    if ((Hash $installedPolicy) -ne $policyHash -or (Hash $floors[0].FullName) -ne $floorHash -or
        (Hash $ledgerFloor) -ne $ledgerHash -or (Hash $ledgerSlot) -ne $slotHash) {
        throw 'Apply or rejected Connect unexpectedly mutated the approved state.'
    }
    $result = Invoke-InstalledCli ('anti-dpi status '+$arg)
    if ($result.Code -ne 0 -or $result.Output -notmatch 'TUN disconnected; no recorded machine protection') {
        throw 'CLI did not report the disconnected native owner.'
    }
    $result = Invoke-InstalledCli 'anti-dpi tun-recover'
    if ($result.Code -ne 0 -or $result.Output -notmatch 'No recorded TUN owner transaction') {
        throw 'Recovery preview did not report the absent machine intent.'
    }
    $result = Invoke-InstalledCli ('anti-dpi tun-recover --confirm '+('0'*64))
    if ($result.Code -eq 0) { throw 'Unbound recovery confirmation succeeded.' }
    Assert-NoCapture
    Assert-MachineStateInventory

    # Capture the complete enrolled state before any maintenance. Unlike
    # first-install Repair, update and reinstall must retain every entry.
    $maintenanceState = @(Get-MachineStateSnapshot)
    Write-Host 'Native maintenance E2E: protected file aliases are refused'
    # Hardlinks share the exact same ACL; ACL validation alone cannot
    # distinguish a single protected pathname from an aliased object.
    foreach ($target in @($installedPolicy, $ledgerFloor, (Join-Path $root 'install.toml'))) {
        $alias = Join-Path $root 'fixture-maintenance-hardlink'
        $original = Hash $target
        try {
            [void](New-Item -ItemType HardLink -Path $alias -Target $target)
            if ((Invoke-Maintenance $old 'update').Code -eq 0) {
                throw 'Maintenance approved an aliased protected file.'
            }
            if ((Hash $target) -ne $original -or (Hash $alias) -ne $original -or
                (Test-Path -LiteralPath (Join-Path $root 'update-pending'))) {
                throw 'Rejected alias mutated protected state.'
            }
        } finally {
            # Remove only this disposable fixture's own alias, not its target.
            if (Test-Path -LiteralPath $alias) { [IO.File]::Delete($alias) }
        }
        Assert-NoCapture
    }
    Assert-MachineStateSnapshot $maintenanceState 'Hardlink refusal'
    Write-Host 'Native maintenance E2E: update an enrolled owner without resetting its state'
    $updatePin = Get-MaintenancePin $old 'update'
    $stale = Invoke-Maintenance $old 'update' ('1'*64)
    if ($stale.Code -ne 10 -or (Hash (Join-Path $root 'theia-client.exe')) -ne (Hash $Image) -or
        (Test-Path -LiteralPath (Join-Path $root 'update-pending'))) {
        throw 'Stale update confirmation mutated the installed package.'
    }
    $wrongOperation = Invoke-Maintenance $old 'uninstall' $updatePin
    if ($wrongOperation.Code -ne 10) { throw 'Update approval authorized unregistration.' }
    # Exercise the reviewed TUI IPC route for Update as well as the
    # existing Uninstall/Reinstall paths. Preview alone must not mutate
    # the installed image, protected state, or maintenance markers.
    Invoke-MaintenanceSession $old 'update' $updatePin
    if ((Hash (Join-Path $root 'theia-client.exe')) -ne (Hash $Image) -or
        (Test-Path -LiteralPath (Join-Path $root 'update-pending'))) {
        throw 'Declined update IPC mutated installed state.'
    }
    Assert-MachineStateSnapshot $maintenanceState 'Declined update'
    Invoke-MaintenanceSession $old 'update' $updatePin -Commit
    if ((Hash (Join-Path $root 'theia-client.exe')) -ne (Hash $old)) {
        throw 'Native enrolled update IPC did not install the reviewed image.'
    }
    foreach ($name in @('update-pending','update-new.exe','update-previous.exe')) {
        if (Test-Path -LiteralPath (Join-Path $root $name)) { throw "Unfinalized update artifact: $name" }
    }
    Assert-NoCapture
    $result = Invoke-InstalledCli ('anti-dpi status '+$arg)
    if ($result.Code -ne 0 -or $result.Output -notmatch 'TUN disconnected; no recorded machine protection') {
        throw 'Update did not preserve the stopped owner.'
    }
    # Simulate interruption after the durable marker but before the file
    # copies. Only the exact reviewed new image can resume this operation.
    $preview = Invoke-Maintenance $Image 'update'
    if ($preview.Code -ne 0 -or $preview.Output -cnotmatch '(?m)^Machine state SHA256=([0-9a-f]{64})\s*$') {
        throw 'Update preview did not bind machine state.'
    }
    $stateHash = $Matches[1]
    if ($preview.Output -cnotmatch '(?m)^Confirm maintenance SHA256=([0-9a-f]{64})\s*$') {
        throw 'Update preview did not provide confirmation.'
    }
    $resumePin = $Matches[1]
    Write-ProtectedFixtureFile (Join-Path $root 'update-pending') "theia-update-v1 $(Hash $old) $(Hash $Image) $stateHash"
    if ((Invoke-Maintenance $old 'update').Code -eq 0 -or (Invoke-Maintenance $Image 'uninstall').Code -eq 0) {
        throw 'Pending update accepted wrong image or unregistration.'
    }
    if ((Get-MaintenancePin $Image 'update') -cne $resumePin) { throw 'Update review drifted after interruption.' }
    # The marker owns these exact staging filenames; a crash during a
    # write leaves a prefix that can be reconstructed without guessing.
    $partial = Join-Path $root 'update-new.exe'
    $sourceStream = [IO.File]::OpenRead($Image)
    try {
        $prefix = [byte[]]::new(64)
        if ($sourceStream.Read($prefix,0,$prefix.Length) -ne $prefix.Length) { throw 'Fixture image too short.' }
    } finally { $sourceStream.Dispose() }
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $partialStream = [IO.FileStream]::new($partial,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough,$acl)
    try { $partialStream.Write($prefix,0,$prefix.Length); $partialStream.Flush($true) } finally { $partialStream.Dispose() }
    $result = Invoke-Maintenance $Image 'update' $resumePin
    if ($result.Code -ne 0 -or (Hash (Join-Path $root 'theia-client.exe')) -ne (Hash $Image)) {
        throw "Second exact update failed: $($result.Code)"
    }
    if ((Hash $installedPolicy) -ne $policyHash -or (Hash $floors[0].FullName) -ne $floorHash -or
        (Hash $ledgerFloor) -ne $ledgerHash -or (Hash $ledgerSlot) -ne $slotHash -or
        (Hash (Join-Path $root 'install.toml')) -ne $manifestHash -or (Hash (Join-Path $root 'wintun.dll')) -ne $dllHash) {
        throw 'Update changed durable machine state.'
    }
    Assert-NoCapture
    Assert-MachineStateSnapshot $maintenanceState 'Update'

    Write-Host 'Native maintenance E2E: uninstall and reinstall the exact enrolled package'
    $uninstallPin = Get-MaintenancePin $Image 'uninstall'
    if ((Invoke-Maintenance $Image 'uninstall' ('1'*64)).Code -ne 10) { throw 'Stale uninstall was accepted.' }
    Invoke-MaintenanceSession $Image 'uninstall' $uninstallPin
    if ((Test-Path -LiteralPath (Join-Path $root 'uninstall-state')) -or
        !(Get-Service -Name $service -ErrorAction SilentlyContinue) -or
        (Hash (Join-Path $root 'theia-client.exe')) -ne (Hash $Image)) {
        throw 'Declined maintenance IPC mutated installed state.'
    }
    Invoke-MaintenanceSession $Image 'uninstall' $uninstallPin -Commit
    Assert-NoCapture -Unregistered
    Assert-MachineStateSnapshot $maintenanceState 'Uninstall'
    foreach ($name in @('theia-client.exe','wintun.dll')) {
        if (Test-Path -LiteralPath (Join-Path $root $name)) { throw "Active runtime file survived uninstall: $name" }
    }
    $retiredExe = Join-Path $root 'retained-client.exe'
    $retiredDll = Join-Path $root 'retained-wintun.dll'
    if ((Hash $retiredExe) -ne (Hash $Image) -or (Hash $retiredDll) -ne $dllHash) { throw 'Retired package is not exact.' }
    if ((Invoke-Maintenance $Image 'uninstall' $uninstallPin).Code -ne 10) { throw 'Completed uninstall reused a stale confirmation.' }
    $restorePin = Get-MaintenancePin $Image 'reinstall'
    # Resume after an interruption between restoring the two components.
    [IO.File]::Move($retiredExe, (Join-Path $root 'theia-client.exe'))
    if ((Invoke-Maintenance $Image 'reinstall' $restorePin).Code -ne 10) { throw 'Reinstall accepted an obsolete layout confirmation.' }
    Invoke-MaintenanceSession $Image 'reinstall' (Get-MaintenancePin $Image 'reinstall') -Commit
    Assert-InstalledPackage $Image
    Assert-NoCapture
    foreach ($name in @('uninstall-state','retained-client.exe','retained-wintun.dll')) {
        if (Test-Path -LiteralPath (Join-Path $root $name)) { throw "Reinstall left retirement state: $name" }
    }
    if ((Hash $installedPolicy) -ne $policyHash -or (Hash $floors[0].FullName) -ne $floorHash -or
        (Hash $ledgerFloor) -ne $ledgerHash -or (Hash $ledgerSlot) -ne $slotHash -or
        (Hash (Join-Path $root 'install.toml')) -ne $manifestHash -or (Hash (Join-Path $root 'wintun.dll')) -ne $dllHash) {
        throw 'Uninstall/reinstall changed durable machine state.'
    }
    Assert-MachineStateSnapshot $maintenanceState 'Reinstall'

    if ((Invoke-Maintenance $Image 'unregister').Code -ne 10) { throw 'Obsolete partial removal entry was accepted.' }
    Assert-NoCapture
    Assert-ProtectedTraceFiles (Join-Path $root 'logs')
    Write-Host 'Native installer E2E passed.'
} catch {
    $primaryError = $_
    # Report the original assertion before any best-effort artifact operation.
    Write-Host "Native installer E2E failed: $($_.Exception.Message)"
    Write-Host $_.ScriptStackTrace
} finally {
    # Never rewrite source ACLs or copy their security metadata. Read only
    # regular trace segments, into a newly created CI-owned output file.
    foreach ($directory in @($bootstrap, (Join-Path $root 'logs'))) {
        try {
            if (!(Test-Path -LiteralPath $directory) -or !$env:THEIA_TRACE_DIR) { continue }
            $item = Get-Item -LiteralPath $directory -Force
            if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Unexpected trace directory.'
            }
            [void][IO.Directory]::CreateDirectory($env:THEIA_TRACE_DIR)
            foreach ($file in @(Get-ChildItem -LiteralPath $directory -File)) {
                if ($file.Name -cnotmatch '^theia-[0-9]+-[0-9]+\.trace\.log(?:\.1)?$') { continue }
                try {
                    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected trace reparse point.' }
                    $source = [IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                    try {
                        if ($source.Length -gt 25MB) { throw 'Unexpected trace size.' }
                        $prefix = if ($directory -eq $bootstrap) { 'bootstrap-' } else { 'installed-' }
                        $destination = Join-Path $env:THEIA_TRACE_DIR ($prefix+$file.Name)
                        $output = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                        try {
                            $remaining = $source.Length
                            $buffer = [byte[]]::new(65536)
                            while ($remaining -gt 0) {
                                $read = $source.Read($buffer, 0, [int][Math]::Min($remaining, $buffer.Length))
                                if ($read -le 0) { throw 'Trace changed during export.' }
                                $output.Write($buffer, 0, $read)
                                $remaining -= $read
                            }
                        } finally { $output.Dispose() }
                    } finally { $source.Dispose() }
                } catch {
                    $cleanupErrors.Add("Trace export $($file.Name): $($_.Exception.Message)")
                }
            }
        } catch { $cleanupErrors.Add("Trace directory export: $($_.Exception.Message)") }
    }
    # This job already requires a pristine disposable GitHub-hosted runner.
    # Do not delete the installed owner, recovery state, protected log/lease
    # files or a possibly live service. Runner disposal owns that lifecycle.
    try { Remove-Item -LiteralPath $work -Recurse -Force } catch {
        $cleanupErrors.Add("Fixture cleanup: $($_.Exception.Message)")
    }
}
foreach ($failure in $cleanupErrors) { Write-Warning $failure }
if ($null -ne $primaryError) { throw $primaryError }
if ($cleanupErrors.Count -ne 0) { throw 'Native installer artifact export or fixture cleanup failed.' }
