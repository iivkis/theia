# Build from an elevated x64 Visual Studio Native Tools PowerShell inside
# the disposable isolated VM. Output directory must already be protected.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [switch]$IsolatedVm
)
$ErrorActionPreference='Stop'
if (!$IsolatedVm -or ![Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'Explicit isolated x64 VM required.'
}
$dir=(Resolve-Path -LiteralPath $OutputDirectory).Path
$compiler=(Get-Command cl.exe -ErrorAction Stop).Source
$helper=Join-Path $dir 'ale-guard-lab.exe'
$probe=Join-Path $dir 'carrier-probe.exe'
& $compiler /nologo /std:c++17 /EHsc /W4 "/Fo$(Join-Path $dir 'ale-guard-lab.obj')" "/Fe$helper" (Join-Path $PSScriptRoot 'ale-guard-lab.cpp')
if ($LASTEXITCODE -ne 0) { throw 'ALE helper build failed.' }
& $compiler /nologo /std:c++17 /EHsc /W4 "/Fo$(Join-Path $dir 'carrier-probe.obj')" "/Fe$probe" (Join-Path $PSScriptRoot 'carrier-probe.cpp')
if ($LASTEXITCODE -ne 0) { throw 'Carrier probe build failed.' }
foreach ($variant in @('persistent','boot','machine-boot')) {
    & $helper --persistent-self-test --isolated-vm $variant
    if ($LASTEXITCODE -ne 0) { throw "Persistent ALE abort-only transaction failed: $variant" }
}
Get-FileHash -LiteralPath $helper,$probe -Algorithm SHA256
