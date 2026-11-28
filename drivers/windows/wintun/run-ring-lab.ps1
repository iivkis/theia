# Run only in a disposable, isolated Windows x64 VM using an elevated
# x64 Visual Studio Native Tools PowerShell. No network download.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Archive,
    [Parameter(Mandatory=$true)][switch]$IsolatedVm,
    [switch]$Stack,
    [switch]$CaptureSettings
)
$ErrorActionPreference = 'Stop'
if (!$IsolatedVm) { throw 'Explicit isolated VM acknowledgment required' }
if ($Stack -and $CaptureSettings) { throw 'Select one isolated fixture per invocation.' }
if (![Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'x64 PowerShell required'
}
$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run elevated inside a disposable VM'
}
$archivePath = (Resolve-Path -LiteralPath $Archive).Path
# Official archive checksum published at https://www.wintun.net/ (0.14.1).
$expected = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
if ((Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
    throw 'Unapproved Wintun archive'
}
$root = Join-Path ([IO.Path]::GetTempPath()) ('theia-wintun-lab-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    Expand-Archive -LiteralPath $archivePath -DestinationPath $root
    $dll = Join-Path $root 'wintun\bin\amd64\wintun.dll'
    $include = Join-Path $root 'wintun\include'
    if ((Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') {
        throw 'Wintun signature not validated; no activation'
    }
    $compiler = (Get-Command cl.exe -ErrorAction Stop).Source
    $source = Join-Path $PSScriptRoot 'ring-lab.cpp'
    $exe = Join-Path $root 'ring-lab.exe'
    $obj = Join-Path $root 'ring-lab.obj'
    $flags = @()
    $stackDll = $null
    if ($Stack) {
        $stackRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..\spikes\wintun-stack')).Path
        $manifest = Join-Path $stackRoot 'Cargo.toml'
        $cargo = (Get-Command cargo.exe -ErrorAction Stop).Source
        # The candidate is separate from the product lockfile. Resolve only
        # from a pre-populated offline Cargo cache; preserve the generated lock
        # and build identity for review before any production dependency choice.
        & $cargo test --offline --manifest-path $manifest --target x86_64-pc-windows-msvc --target-dir (Join-Path $root 'target')
        if ($LASTEXITCODE -ne 0) { throw 'Stack fixture tests failed' }
        & $cargo build --offline --release --locked --manifest-path $manifest --target x86_64-pc-windows-msvc --target-dir (Join-Path $root 'target')
        if ($LASTEXITCODE -ne 0) { throw 'Stack fixture build failed' }
        $stackDll = Join-Path $root 'target\x86_64-pc-windows-msvc\release\theia_wintun_stack_lab.dll'
        Write-Host ('Stack DLL SHA256: ' + (Get-FileHash -LiteralPath $stackDll -Algorithm SHA256).Hash)
        Write-Host ('Stack lock SHA256: ' + (Get-FileHash -LiteralPath (Join-Path $stackRoot 'Cargo.lock') -Algorithm SHA256).Hash)
        $flags += '/DTHEIA_STACK_LAB'
    }
    & $compiler @flags /nologo /std:c++17 /EHsc /W4 /DUNICODE /D_UNICODE "/I$include" "/Fo$obj" "/Fe$exe" $source /link Ws2_32.lib Iphlpapi.lib Ole32.lib
    if ($LASTEXITCODE -ne 0) { throw 'Native Gate B harness compile failed' }
    Write-Host ('Windows build: ' + [Environment]::OSVersion.Version)
    Write-Host ('Wintun DLL SHA256: ' + (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash)
    if ($Stack) { & $exe $dll --isolated-vm $stackDll }
    elseif ($CaptureSettings) { & $exe $dll --isolated-vm --capture-settings }
    else { & $exe $dll --isolated-vm }
    if ($LASTEXITCODE -ne 0) { throw 'Wintun primitive test failed' }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
