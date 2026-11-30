# Host capability diagnostic only. Never starts Theia or boots Windows.
# Creates only a new diskless VM and a Private switch on a disposable runner.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$EvidencePath,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$TestedSha
)
$ErrorActionPreference = 'Stop'
if ($env:CI -ne 'true' -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REF -ne 'refs/heads/main' -or
    $env:GITHUB_EVENT_NAME -notin @('workflow_dispatch','push')) {
    throw 'Probe requires an extended main workflow on a disposable hosted runner.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Hyper-V probe requires an elevated hosted runner.'
}
$EvidencePath = [IO.Path]::GetFullPath($EvidencePath)
if (Test-Path -LiteralPath $EvidencePath) { throw 'Evidence must be a new file.' }
$id = [Guid]::NewGuid().ToString('N')
$name = 'theia-ci-probe-'+$id
$work = Join-Path $env:RUNNER_TEMP $name
$report = [ordered]@{
    schema = 1
    tested_sha = $TestedSha
    run_id = $env:GITHUB_RUN_ID
    scope = 'diskless-hyperv-host-capability-only'
    stage = 'preflight'
    result = 'failed'
    host_available = $false
    private_switch_verified = $false
    diskless_vm_running = $false
    windows_guest_booted = $false
    powershell_direct_verified = $false
    tun_tested = $false
    cleanup_complete = $false
    error = $null
    cleanup_errors = @()
}
$primaryError = $null
$switchCreated = $false
$vmCreated = $false
try {
    $report.stage = 'hyperv_commands'
    foreach ($cmd in @('Get-VMHost','Get-VM','New-VM','Set-VM','Start-VM','Stop-VM','Remove-VM',
                       'Get-VMSwitch','New-VMSwitch','Remove-VMSwitch','Get-VMNetworkAdapter','Get-VMHardDiskDrive')) {
        if (!(Get-Command $cmd -ErrorAction SilentlyContinue)) {
            throw "Required Hyper-V cmdlet unavailable: $cmd"
        }
    }
    $report.stage = 'hyperv_host'
    if ((Get-Service -Name vmms).Status -ne 'Running') {
        throw 'Hyper-V Virtual Machine Management service is not running. No host configuration changes attempted.'
    }
    $null = Get-VMHost
    $report.host_available = $true
    if ((Get-VM | Where-Object { $_.Name -ceq $name }) -or
        (Get-VMSwitch | Where-Object { $_.Name -ceq $name }) -or
        (Test-Path -LiteralPath $work)) {
        throw 'Unexpected probe resource collision.'
    }
    [void][IO.Directory]::CreateDirectory($work)
    $report.stage = 'private_switch'
    $switchCreated = $true
    $switch = New-VMSwitch -Name $name -SwitchType Private
    $switch = Get-VMSwitch -Name $name
    if ($switch.SwitchType -ne 'Private' -or
        @(Get-VMNetworkAdapter -ManagementOS | Where-Object { $_.SwitchName -eq $name }).Count -ne 0) {
        throw 'Switch is not isolated from host networking.'
    }
    $report.private_switch_verified = $true
    $report.stage = 'diskless_vm'
    $vmCreated = $true
    $vm = New-VM -Name $name -Generation 2 -MemoryStartupBytes 512MB -NoVHD -SwitchName $name -Path $work
    Set-VM -VM $vm -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled
    $adapters = @(Get-VMNetworkAdapter -VM $vm)
    if ($adapters.Count -ne 1 -or $adapters[0].SwitchName -ne $name -or
        @(Get-VMHardDiskDrive -VM $vm).Count -ne 0) {
        throw 'Unexpected VM network or disk attachment.'
    }
    $report.stage = 'start_vm'
    Start-VM -VM $vm
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        $current = Get-VM -Id $vm.Id
        if ($current.State -eq 'Running' -and $current.Uptime.TotalSeconds -ge 3) {
            $report.diskless_vm_running = $true
            break
        }
        Start-Sleep -Milliseconds 250
    } while ($deadline.Elapsed.TotalSeconds -lt 15)
    if (!$report.diskless_vm_running) { throw 'Diskless VM did not stay running.' }
    $report.stage = 'complete'
    $report.result = 'passed'
} catch {
    $primaryError = $_
    $report.error = $_.Exception.Message
    Write-Host "Hyper-V probe failed at $($report.stage): $($report.error)"
} finally {
    # Never touch pre-existing guests, virtual switches, host routes, or WFP.
    if ($vmCreated) {
        try {
            $remaining = Get-VM | Where-Object { $_.Name -ceq $name }
            if ($null -ne $remaining) {
                if ($remaining.State -ne 'Off') { Stop-VM -VM $remaining -TurnOff -Force }
                Remove-VM -VM $remaining -Force
            }
        } catch { $report.cleanup_errors += "VM: $($_.Exception.Message)" }
    }
    if ($switchCreated) {
        try {
            $remainingSwitch = Get-VMSwitch | Where-Object { $_.Name -ceq $name }
            if ($null -ne $remainingSwitch) { Remove-VMSwitch -VMSwitch $remainingSwitch -Force }
        } catch { $report.cleanup_errors += "Switch: $($_.Exception.Message)" }
    }
    try {
        if ($vmCreated -or $switchCreated) {
            if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
        }
        if ($vmCreated -and (Get-VM | Where-Object { $_.Name -ceq $name })) {
            throw 'Probe VM still exists.'
        }
        if ($switchCreated -and (Get-VMSwitch | Where-Object { $_.Name -ceq $name })) {
            throw 'Probe switch still exists.'
        }
    } catch { $report.cleanup_errors += "Readback: $($_.Exception.Message)" }
    $report.cleanup_complete = $report.cleanup_errors.Count -eq 0
    if (!$report.cleanup_complete) { $report.result = 'failed' }
    $json = ConvertTo-Json -InputObject $report -Depth 4
    [IO.File]::WriteAllText($EvidencePath, $json, [Text.UTF8Encoding]::new($false))
    Write-Host $json
}
if ($null -ne $primaryError) { throw $primaryError }
if (!$report.cleanup_complete) { throw 'Probe cleanup failed.' }
Write-Host 'Diskless Hyper-V probe passed. No Windows guest, PowerShell Direct or TUN was tested.'
