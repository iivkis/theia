# M4.2e: CI-only credentialed launch of the exact native test harness.
# The alternate user executes native Rust/Win32 code, not PowerShell or C# JIT.
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($env:THEIA_CROSS_SID_USERNAME) -or
    [string]::IsNullOrWhiteSpace($env:THEIA_CROSS_SID_PASSWORD)) {
    throw 'CI did not provision the second Windows logon'
}
$harness = $env:THEIA_CROSS_SID_HARNESS
if (-not [IO.Path]::IsPathFullyQualified($harness) -or
    -not (Test-Path -LiteralPath $harness -PathType Leaf)) {
    throw 'Missing exact native cross-SID harness'
}
$secret = ConvertTo-SecureString $env:THEIA_CROSS_SID_PASSWORD -AsPlainText -Force
$credential = [pscredential]::new($env:THEIA_CROSS_SID_USERNAME, $secret)
# Do not copy account credentials into the alternate user's environment.
Remove-Item Env:THEIA_CROSS_SID_PASSWORD -ErrorAction Stop
$basename = 'theia-cross-sid-' + [guid]::NewGuid().ToString('N')
$stdout = Join-Path $env:RUNNER_TEMP ($basename + '.out')
$stderr = Join-Path $env:RUNNER_TEMP ($basename + '.err')
$child = $null
try {
    [Console]::Error.WriteLine('Cross-SID: launching native harness under alternate logon')
    $child = Start-Process -FilePath $harness -Credential $credential -ArgumentList @('--ignored', '--exact', 'cross_sid_native_child', '--nocapture') -WorkingDirectory $env:WINDIR -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    [Console]::Error.WriteLine('Cross-SID: alternate process started')
    if (-not $child.WaitForExit(45000)) {
        throw 'Second-SID native kernel probe timed out'
    }
    $out = [IO.File]::ReadAllText($stdout)
    $err = [IO.File]::ReadAllText($stderr)
    if ($child.ExitCode -ne 0 -or -not $out.Contains('CROSS_SID_KERNEL_DENY_OK') -or
        $out -notmatch 'test result: ok\. 1 passed; 0 failed') {
        throw "Second-SID kernel probe failed: exit=$($child.ExitCode); stdout=$out; stderr=$err"
    }
    Write-Output 'CROSS_SID_KERNEL_DENY_OK'
}
finally {
    if ($null -ne $child) {
        try {
            if (-not $child.HasExited) { $child.Kill(); $null = $child.WaitForExit(5000) }
        }
        finally { $child.Dispose() }
    }
    Remove-Item $stdout, $stderr -Force -ErrorAction SilentlyContinue
}
