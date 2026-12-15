# Invoked only by the disposable Hyper-V guest controller. The controller
# never changes its own routes, DNS, firewall or WFP. Both guests have one
# private-switch NIC; fixture addresses cannot reach the public Internet.
# The verified product binary is attached separately after the producer joins.
function New-TheiaLifecycleBundle([string]$Root, [string]$Repository) {
    $ErrorActionPreference = 'Stop'
    $guest = Join-Path $Root 'client'
    $peer = Join-Path $Root 'peer'
    $pythonRoot = Join-Path $Root 'python'
    foreach ($dir in @($guest,$peer,$pythonRoot)) {
        [void][IO.Directory]::CreateDirectory($dir)
    }
    $source = Join-Path $Repository 'drivers\windows\wintun'
    foreach ($file in @('test-owner-vm.ps1','install-owner.ps1')) {
        Copy-Item -LiteralPath (Join-Path $source $file) -Destination $guest
    }
    foreach ($file in @('owner-peer.py','owner-doh.py','pktmon-qualification.py')) {
        Copy-Item -LiteralPath (Join-Path $source $file) -Destination $peer
    }
    $archive = Join-Path $guest 'wintun.zip'
    & curl.exe --fail --proto '=https' --connect-timeout 20 --max-time 60 --max-filesize 33554432 --output $archive https://www.wintun.net/builds/wintun-0.14.1.zip
    if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51') {
        throw 'Official Wintun archive could not be verified.'
    }
    # Reuse setup-python on the controller; no guest package downloads.
    $base = (& python -c 'import sys; print(sys.base_prefix)').Trim()
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath (Join-Path $base 'python.exe'))) {
        throw 'Missing staged Python runtime.'
    }
    $pythonClock = [Diagnostics.Stopwatch]::StartNew()
    foreach ($file in @('python.exe','python3.dll','python312.dll','vcruntime140.dll','vcruntime140_1.dll','DLLs','Lib')) {
        Copy-Item -LiteralPath (Join-Path $base $file) -Destination $pythonRoot -Recurse
    }
    & python -m pip install --disable-pip-version-check --only-binary=:all: --no-deps --target (Join-Path $pythonRoot 'deps') h2==4.2.0 hpack==4.1.0 hyperframe==6.1.0 | Write-Host
    if ($LASTEXITCODE -ne 0) { throw 'Independent DoH dependencies unavailable.' }
    Write-Host "Fixture Python staging: seconds=$([math]::Round($pythonClock.Elapsed.TotalSeconds,2))"
    $pythonClock.Restart()
    # Native ZipFile avoids per-entry PowerShell pipeline overhead. Fastest
    # retains the complete runtime and pinned dependencies with the same
    # archive root layout expected by the isolated guest.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $pythonArchive = Join-Path $peer 'python.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($pythonRoot, $pythonArchive, [IO.Compression.CompressionLevel]::Fastest, $false)
    Write-Host "Fixture Python archive: seconds=$([math]::Round($pythonClock.Elapsed.TotalSeconds,2)) bytes=$((Get-Item -LiteralPath $pythonArchive).Length)"
    Remove-Item -LiteralPath $pythonRoot -Recurse -Force

    # Ephemeral private CA: only its public certificate is imported into the
    # disposable client guest. No trust store changes on the controller.
    $openssl = Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe'
    if (!(Test-Path -LiteralPath $openssl)) { throw 'Missing fixture OpenSSL.' }
    $caKey = Join-Path $Root 'ca.key'
    $ca = Join-Path $Root 'ca.pem'
    $leafKey = Join-Path $peer 'leaf.key'
    $leaf = Join-Path $peer 'leaf.pem'
    $csr = Join-Path $Root 'leaf.csr'
    $ext = Join-Path $Root 'leaf.ext'
    & $openssl req -x509 -newkey rsa:2048 -nodes -days 2 -sha256 -subj '/CN=Theia isolated test CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout $caKey -out $ca
    if ($LASTEXITCODE -ne 0) { throw 'Fixture CA generation failed.' }
    & $openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=resolver.theia-fixture.com' -keyout $leafKey -out $csr
    if ($LASTEXITCODE -ne 0) { throw 'Fixture TLS request failed.' }
    [IO.File]::WriteAllText($ext, "basicConstraints=critical,CA:FALSE"+[Environment]::NewLine+"keyUsage=critical,digitalSignature,keyEncipherment"+[Environment]::NewLine+"extendedKeyUsage=serverAuth"+[Environment]::NewLine+"subjectAltName=DNS:resolver.theia-fixture.com"+[Environment]::NewLine)
    & $openssl x509 -req -in $csr -CA $ca -CAkey $caKey -CAcreateserial -days 2 -sha256 -extfile $ext -out $leaf
    if ($LASTEXITCODE -ne 0) { throw 'Fixture TLS certificate failed.' }
    & $openssl x509 -in $ca -outform DER -out (Join-Path $guest 'root.cer')
    if ($LASTEXITCODE -ne 0) { throw 'Fixture CA export failed.' }
    Remove-Item -LiteralPath $caKey -Force

    # Public-class synthetic addresses are needed by production ACLs. They
    # exist ONLY on the two guests' verified private switch, with no uplink.
    $policy = @'
schema_version = 1
[anti_dpi]
id = "isolated-tun-ci"
revision = 1
ingress_mode = "tun"
rules = []
[anti_dpi.proxy]
http_listen = "127.0.0.1:8080"
socks5_listen = "127.0.0.1:1080"
[anti_dpi.consent]
direct_egress = true
direct_dpi = false
direct_dpi_stun = false
[anti_dpi.resolver]
hostname = "resolver.theia-fixture.com"
bootstrap = ["11.77.1.2"]
[management]
ipc = "auto"
log_level = "info"
[ui]
language = "ru"
'@
    [IO.File]::WriteAllText((Join-Path $guest 'config.toml'), $policy, [Text.UTF8Encoding]::new($false))
}

function Open-TheiaGuestSession($Vm, $Credential) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        try {
            return New-PSSession -VMId $Vm.Id -Credential $Credential -ErrorAction Stop
        } catch { Start-Sleep -Seconds 5 }
    } while ($clock.Elapsed.TotalSeconds -lt 600)
    throw 'PowerShell Direct guest session unavailable.'
}

# PowerShell Direct may refuse Copy-Item -FromSession on a failed job or
# transport. Read only the fixed fixture evidence files, with a byte bound
# and an independently checked SHA-256, through the existing guest session.
function Receive-TheiaFixtureEvidence($Session, [string]$File, [string]$Destination) {
    $record = Invoke-Command -Session $Session -ErrorAction Stop -ArgumentList $File -ScriptBlock {
        param($Name)
        if ($Name -notin @('startup.json','guest-setup.json','guest-lifecycle.stdout','guest-lifecycle.stderr','tun-service-evidence.json','echo-guest.jsonl','dns-guest.jsonl','standalone-guest.jsonl','echo-peer.jsonl','dns-peer.jsonl','doh.jsonl','echo-peer.jsonl.stderr','dns-peer.jsonl.stderr','doh.stderr','peer-exit.json','pktmon-qualification.json')) {
            throw 'Unexpected evidence filename.'
        }
        $path = Join-Path 'C:\theia-fixture' $Name
        $item = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 1MB) {
            throw 'Unexpected fixture evidence object.'
        }
        # Peer processes may still hold their JSONL files open on failure.
        # Read a bounded snapshot without requiring exclusive writer access.
        $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try {
            if ($stream.Length -gt 1MB) { throw 'Fixture evidence exceeds bound.' }
            $length = [int]$stream.Length
            $bytes = [byte[]]::new($length)
            $offset = 0
            while ($offset -lt $length) {
                $read = $stream.Read($bytes, $offset, $length-$offset)
                if ($read -eq 0) { throw 'Fixture evidence shortened during transfer.' }
                $offset += $read
            }
        } finally { $stream.Dispose() }
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            [pscustomobject]@{
                length = $bytes.Length
                sha256 = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
                data = [Convert]::ToBase64String($bytes)
            }
        } finally { $sha.Dispose() }
    }
    if ($record.length -lt 0 -or $record.length -gt 1MB -or $record.data.Length -gt 1398104 -or $record.sha256 -cnotmatch '^[0-9a-f]{64}$') {
        throw 'Invalid evidence transfer envelope.'
    }
    $bytes = [Convert]::FromBase64String([string]$record.data)
    if ($bytes.Length -ne $record.length) { throw 'Evidence transfer length mismatch.' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
        if ($digest -cne $record.sha256) { throw 'Evidence transfer digest mismatch.' }
    } finally { $sha.Dispose() }
    [IO.File]::WriteAllBytes((Join-Path $Destination $File), $bytes)
}

# Called only from the authenticated disposable client guest session after
# the child exits. No ACL, service, Guard, routing or trust mutation.
function Save-TheiaServiceEvidence($Session) {
    Invoke-Command -Session $Session -ErrorAction Stop -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $snapshot = [ordered]@{ schema = 1; scm = $null; events = @(); sources = 0; read_errors = 0 }
        $service = Get-CimInstance Win32_Service -Filter "Name='TheiaAntiDpiOwner'"
        if ($null -ne $service) {
            $snapshot.scm = [ordered]@{ state = [string]$service.State; exit_code = [uint32]$service.ExitCode; service_code = [uint32]$service.ServiceSpecificExitCode; pid = [uint32]$service.ProcessId }
        }
        $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
        $dirs = @((Join-Path $programFiles 'TheiaAntiDpi\logs'),(Join-Path $programFiles 'TheiaAntiDpiLogs'))
        $records = [Collections.Generic.List[object]]::new()
        foreach ($dir in $dirs) {
            if (!(Test-Path -LiteralPath $dir -PathType Container)) { continue }
            $parent = Get-Item -LiteralPath $dir -Force
            $trusted = $true
            while ($null -ne $parent) {
                if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { $trusted = $false; break }
                $parent = $parent.Parent
            }
            if (!$trusted) { $snapshot.read_errors++; continue }
            $files = @(Get-ChildItem -LiteralPath $dir -File -Force |
                Where-Object { $_.Name -cmatch '^theia-[0-9]{1,10}-[0-9]{1,30}\.trace\.log(?:\.1)?$' -and !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
                Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 16)
            foreach ($file in $files) {
                try {
                    $stream = [IO.File]::Open($file.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                    try {
                        # Bound each tail and total source count. Never copy
                        # arbitrary file bytes into CI artifacts.
                        $start = [Math]::Max([long]0,$stream.Length-65536)
                        $null = $stream.Seek($start,[IO.SeekOrigin]::Begin)
                        $buffer = [byte[]]::new([int][Math]::Min([long]65536,$stream.Length-$start))
                        $read = 0
                        while ($read -lt $buffer.Length) {
                            $n = $stream.Read($buffer,$read,$buffer.Length-$read)
                            if ($n -eq 0) { break }
                            $read += $n
                        }
                        $lines = [Text.Encoding]::UTF8.GetString($buffer,0,$read).Split([char]10)
                        $snapshot.sources++
                    } finally { $stream.Dispose() }
                    foreach ($line in $lines) {
                        if ($line -notmatch '\bcomponent=(tun_service|tun_owner|tun_runtime|tun_recovery|diagnostics)\s+event=([a-z0-9_]{1,64})(?:\s|$)') { continue }
                        $row = [ordered]@{ component=$Matches[1]; event=$Matches[2] }
                        foreach ($key in @('unix_ms','pid','seq','phase','os_code','service_code','operation','duration_ms','address_family','dad_state','dns_port','scope_id','dns_count','prefix_length','prefix_origin','suffix_origin','route_protocol','route_origin','next_hop_family','on_link','published','loopback','index_match','destination_class','route_notifications','interface_notifications','address_notifications','received_packets','injected_packets','created_flows','rejected_flows','invalid_frames','unsupported_frames','pressure_frames','closed_frames','worker_failed','job_not_live','job_expired','tcp_step_failed','udp_step_failed','dns_step_failed','output_denied','ring_full','udp_upload_queued','udp_pass_carrier_rx','udp_reply_dequeued','udp_reply_staged','udp_reply_injected','dns_queries','dns_prepared','dns_published','dns_max_prepare_ms','dns_max_publish_ms','dns_max_queue_ms','dns_max_worker_ms','dns_max_observe_ms','max_ingress_ms','max_capture_check_ms','max_ready_selection_ms','max_jobs_ms','max_output_ms','tcp_admitted','tcp_max_admit_ms','tcp_upload_bytes','tcp_download_bytes','tcp_staged_bytes','tcp_injected_bytes','max_tick_ms','slow_ticks')) {
                            if ($line -match ('(?:^|\s)'+$key+'=([0-9]{1,20})(?:\s|$)')) { $row[$key] = $Matches[1] }
                        }
                        foreach ($key in @('stage','category','guard','device','phase','capture')) {
                            if ($line -match ('(?:^|\s)'+$key+'=([a-z0-9_]{1,64})(?:\s|$)')) { $row[$key] = $Matches[1] }
                        }
                        $records.Add($row)
                    }
                } catch { $snapshot.read_errors++ }
            }
        }
        $snapshot.events = @($records | Sort-Object { [decimal]($_.unix_ms) },{ [decimal]($_.pid) },{ [decimal]($_.seq) } | Select-Object -Last 512)
        $json = ConvertTo-Json -InputObject $snapshot -Depth 5 -Compress
        [IO.File]::WriteAllText('C:\theia-fixture\tun-service-evidence.json',$json,[Text.UTF8Encoding]::new($false))
    }
}

function Invoke-TheiaLifecycle($ClientVm, $PeerVm, $Credential, [string]$SwitchName,
                               [string]$Bundle, [string]$Evidence, [string]$ImageSha,
                               [string]$Repository) {
    $ErrorActionPreference = 'Stop'
    $switch = Get-VMSwitch -Name $SwitchName
    if ($switch.SwitchType -ne 'Private' -or
        @(Get-VMNetworkAdapter -ManagementOS | Where-Object SwitchName -eq $SwitchName).Count -ne 0) {
        throw 'Refusing fixture outside a private switch.'
    }
    $clientNic = @(Get-VMNetworkAdapter -VM $ClientVm)
    $peerNic = @(Get-VMNetworkAdapter -VM $PeerVm)
    $attachments = @(Get-VM | Get-VMNetworkAdapter | Where-Object SwitchName -eq $SwitchName)
    if ($ClientVm.Id -eq $PeerVm.Id -or $clientNic.Count -ne 1 -or $peerNic.Count -ne 1 -or
        $clientNic[0].SwitchName -ne $SwitchName -or $peerNic[0].SwitchName -ne $SwitchName -or
        $attachments.Count -ne 2 -or $clientNic[0].MacAddress -eq $peerNic[0].MacAddress) {
        throw 'Unexpected isolated VM attachments.'
    }
    if (Test-Path -LiteralPath $Evidence) { throw 'Evidence directory must be new.' }
    [void][IO.Directory]::CreateDirectory($Evidence)
    $client = $null
    $peer = $null
    $job = $null
    $pktmonInvoked = $false
    try {
        $client = Open-TheiaGuestSession $ClientVm $Credential
        $peer = Open-TheiaGuestSession $PeerVm $Credential
        $configure = {
            param($Mac, [bool]$IsPeer)
            $ErrorActionPreference = 'Stop'
            $os = Get-CimInstance Win32_OperatingSystem
            if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000 -or $env:GITHUB_ACTIONS -eq 'true') {
                throw 'Expected an isolated Windows desktop guest.'
            }
            $all = @(Get-NetAdapter | Where-Object Status -eq 'Up')
            $nic = @($all | Where-Object { ($_.MacAddress -replace '-') -ieq $Mac })
            if ($all.Count -ne 1 -or $nic.Count -ne 1) { throw 'Unexpected guest NIC inventory.' }
            $index = $nic[0].ifIndex
            Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Disabled -Forwarding Disabled
            Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6 -RouterDiscovery Disabled -Forwarding Disabled
            if (@(Get-NetRoute -InterfaceIndex $index | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0')).Count -ne 0) {
                throw 'Unexpected pre-existing default route.'
            }
            if ($IsPeer) {
                New-NetIPAddress -InterfaceIndex $index -IPAddress '11.77.0.1' -PrefixLength 24 | Out-Null
                New-NetIPAddress -InterfaceIndex $index -IPAddress '2001:4860:77:1::1' -PrefixLength 64 | Out-Null
                New-NetIPAddress -InterfaceIndex $index -IPAddress '11.77.1.2' -PrefixLength 32 | Out-Null
                New-NetIPAddress -InterfaceIndex $index -IPAddress '2001:4860:77:2::2' -PrefixLength 128 | Out-Null
                # Peer-local addresses and ports only, not a firewall bypass
                # on the product guest or on the CI controller.
                foreach ($protocol in @('TCP','UDP')) {
                    $ports = if ($protocol -eq 'TCP') { @(53,443,49003) } else { @(53,49003) }
                    New-NetFirewallRule -DisplayName "Theia fixture $protocol" -Direction Inbound -Action Allow -Protocol $protocol -LocalAddress @('11.77.1.2','2001:4860:77:2::2') -RemoteAddress @('11.77.0.10','2001:4860:77:1::10') -LocalPort $ports | Out-Null
                }
            } else {
                New-NetIPAddress -InterfaceIndex $index -IPAddress '11.77.0.10' -PrefixLength 24 | Out-Null
                New-NetIPAddress -InterfaceIndex $index -IPAddress '2001:4860:77:1::10' -PrefixLength 64 | Out-Null
                New-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -NextHop '11.77.0.1' | Out-Null
                New-NetRoute -InterfaceIndex $index -DestinationPrefix '::/0' -NextHop '2001:4860:77:1::1' | Out-Null
            }
            $expected = if ($IsPeer) { @('11.77.0.1','2001:4860:77:1::1','11.77.1.2','2001:4860:77:2::2') } else { @('11.77.0.10','2001:4860:77:1::10') }
            $clock = [Diagnostics.Stopwatch]::StartNew()
            do {
                $addresses = @(Get-NetIPAddress -InterfaceIndex $index | Where-Object AddressState -eq 'Preferred')
                if (@($expected | Where-Object { $_ -notin $addresses.IPAddress }).Count -eq 0) { break }
                Start-Sleep -Milliseconds 250
            } while ($clock.Elapsed.TotalSeconds -lt 20)
            if (@($expected | Where-Object { $_ -notin $addresses.IPAddress }).Count -ne 0) {
                throw 'Guest fixture addresses not ready.'
            }
            $null = New-Item -ItemType Directory -Path 'C:\theia-fixture'
            return $index
        }
        $peerIndex = Invoke-Command -Session $peer -ScriptBlock $configure -ArgumentList $peerNic[0].MacAddress,$true
        $clientIndex = Invoke-Command -Session $client -ScriptBlock $configure -ArgumentList $clientNic[0].MacAddress,$false
        if ([int]$peerIndex -le 0 -or [int]$clientIndex -le 0) { throw 'Invalid guest interface indices.' }
        Copy-Item -Path (Join-Path $Bundle 'peer\*') -Destination 'C:\theia-fixture' -ToSession $peer -Recurse
        Copy-Item -Path (Join-Path $Bundle 'client\*') -Destination 'C:\theia-fixture' -ToSession $client -Recurse
        Invoke-Command -Session $peer -ScriptBlock {
            $ErrorActionPreference = 'Stop'
            Set-Location C:\theia-fixture
            Expand-Archive -LiteralPath python.zip -DestinationPath python
            $env:PYTHONPATH = 'C:\theia-fixture\python\deps'
            $python = 'C:\theia-fixture\python\python.exe'
            & $python -c 'import ssl,h2; assert ssl.HAS_TLSv1_3'
            if ($LASTEXITCODE -ne 0) { throw 'Offline peer Python failed.' }
            $global:theiaFixtureProcesses = @()
            foreach ($port in @(49003,53)) {
                $log = if ($port -eq 53) { 'dns-peer.jsonl' } else { 'echo-peer.jsonl' }
                $process = Start-Process -FilePath $python -WorkingDirectory 'C:\theia-fixture' -ArgumentList @('owner-peer.py','serve','--isolated-fixture','--ipv4','11.77.1.2','--ipv6','2001:4860:77:2::2','--port',"$port",'--log',$log,'--seconds','900','--stop-file','stop') -PassThru -RedirectStandardOutput "$log.stdout" -RedirectStandardError "$log.stderr"
                # Open and retain the original process handle while it is
                # running. A PID or complete marker cannot prove exit zero.
                $null = $process.Handle
                $global:theiaFixtureProcesses += @{ name=$log; process=$process }
            }
            $process = Start-Process -FilePath $python -WorkingDirectory 'C:\theia-fixture' -ArgumentList @('owner-doh.py','--isolated-fixture','--allow-background-nxdomain','--bind','11.77.1.2','--resolver','resolver.theia-fixture.com','--domain','origin.theia-fixture.com','--answer4','11.77.1.2','--answer6','2001:4860:77:2::2','--cert','leaf.pem','--key','leaf.key','--log','doh.jsonl','--stop-file','stop','--seconds','900') -PassThru -RedirectStandardOutput 'doh.stdout' -RedirectStandardError 'doh.stderr'
            $null = $process.Handle
            $global:theiaFixtureProcesses += @{ name='doh.jsonl'; process=$process }
            $clock = [Diagnostics.Stopwatch]::StartNew()
            do {
                if (@($global:theiaFixtureProcesses | Where-Object { $_.process.HasExited }).Count -ne 0) { throw 'Peer process exited before readiness.' }
                $ready = @('echo-peer.jsonl','dns-peer.jsonl','doh.jsonl') | Where-Object {
                    (Test-Path -LiteralPath $_) -and (Get-Content -LiteralPath $_ -TotalCount 1) -match '"kind"\s*:\s*"ready"'
                }
                if (@($ready).Count -eq 3) { return }
                Start-Sleep -Milliseconds 200
            } while ($clock.Elapsed.TotalSeconds -lt 30)
            throw 'Independent peer readiness expired.'
        }
        # Experimental observer only. The existing peer and lifecycle
        # verifiers remain authoritative; never turn a candidate into a
        # qualified backend merely because the application tests pass.
        try {
            Invoke-Command -Session $peer -ErrorAction Stop -ScriptBlock {
                $ErrorActionPreference = 'Stop'
                Set-Location C:\theia-fixture
                & .\python\python.exe .\pktmon-qualification.py start --isolated-fixture
                if ($LASTEXITCODE -ne 0) { throw 'Pktmon pilot start process failed.' }
            }
            $pktmonInvoked = $true
        } catch {
            Write-Host "Pktmon qualification inconclusive: start process ($($_.FullyQualifiedErrorId))"
        }
        $scriptSha = (Get-FileHash -LiteralPath (Join-Path $Bundle 'client\test-owner-vm.ps1') -Algorithm SHA256).Hash
        $installSha = (Get-FileHash -LiteralPath (Join-Path $Bundle 'client\install-owner.ps1') -Algorithm SHA256).Hash
        $rootSha = (Get-FileHash -LiteralPath (Join-Path $Bundle 'client\root.cer') -Algorithm SHA256).Hash
        $job = Invoke-Command -Session $client -AsJob -ArgumentList $ImageSha,([int]$clientIndex),$scriptSha,$installSha,$rootSha -ScriptBlock {
            param($ExpectedSha,$Index,$ScriptSha,$InstallSha,$RootSha)
            $ErrorActionPreference = 'Stop'
            Set-Location C:\theia-fixture
            if ((Get-FileHash -LiteralPath theia-client.exe -Algorithm SHA256).Hash -ine $ExpectedSha) { throw 'Client transfer digest mismatch.' }
            # Run the unmodified binary before installing the test CA, Wintun
            # or any runtime redistributable. Capture loader and process errors
            # separately from version-output mismatches; no retry or fallback.
            $startup = [ordered]@{
                schema = 1; sha256 = $ExpectedSha; stage = 'create_process'
                exit_code = $null; exit_hex = $null; win32_error = $null
                timed_out = $false; version_verified = $false
                stdout = ''; stderr = ''; result = 'failed'
                runtime_files = @{}
            }
            $exe = 'C:\theia-fixture\theia-client.exe'
            $stdout = 'C:\theia-fixture\startup.stdout'
            $stderr = 'C:\theia-fixture\startup.stderr'
            $process = $null
            try {
                foreach ($dll in @('vcruntime140.dll','vcruntime140_1.dll','msvcp140.dll','ucrtbase.dll')) {
                    $startup.runtime_files[$dll] = Test-Path -LiteralPath (Join-Path "$env:SystemRoot\System32" $dll)
                }
                $process = Start-Process -FilePath $exe -ArgumentList '--version' -WorkingDirectory 'C:\theia-fixture' -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
                $null = $process.Handle
                $startup.stage = 'wait_process'
                if (!$process.WaitForExit(15000)) {
                    $startup.timed_out = $true
                    $process.Kill()
                    $null = $process.WaitForExit(5000)
                    throw 'Clean client version deadline expired.'
                }
                $startup.exit_code = $process.ExitCode
                $startup.exit_hex = '0x{0:X8}' -f ([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$process.ExitCode),0))
                $startup.stage = 'verify_version'
                if ($startup.exit_code -ne 0) { throw "Clean client exit $($startup.exit_hex)." }
                if ((Get-Item -LiteralPath $stdout).Length -gt 4096) { throw 'Unexpected version output size.' }
                $version = [IO.File]::ReadAllText($stdout).Trim()
                if ($version -cnotmatch '^theia-client [0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?$') {
                    throw 'Clean client version output mismatch.'
                }
                $startup.version_verified = $true
                $startup.result = 'passed'
            } catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause -is [ComponentModel.Win32Exception]) { $startup.win32_error = $cause.NativeErrorCode }
                throw
            } finally {
                foreach ($entry in @(@{key='stdout';path=$stdout},@{key='stderr';path=$stderr})) {
                    if (Test-Path -LiteralPath $entry.path) {
                        $item = Get-Item -LiteralPath $entry.path
                        $startup[$entry.key] = if ($item.Length -le 4096) { [IO.File]::ReadAllText($entry.path) } else { '[output exceeds bound]' }
                    }
                }
                if ($null -ne $process) { $process.Dispose() }
                [IO.File]::WriteAllText('C:\theia-fixture\startup.json', (ConvertTo-Json -InputObject $startup -Depth 4), [Text.UTF8Encoding]::new($false))
                Write-Host "Clean startup: stage=$($startup.stage) exit=$($startup.exit_hex) win32=$($startup.win32_error) timeout=$($startup.timed_out) verified=$($startup.version_verified)"
            }
            $setup = [ordered]@{
                schema = 1; sha256 = $ExpectedSha; stage = 'verify_guest_token'
                elevated = $false; script_verified = $false; ca_verified = $false
                policy = @{}; category = $null; hresult = $null; line = $null
                exit_code = $null; result = 'failed'
            }
            $worker = $null
            try {
                $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
                $setup.elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                if (!$setup.elevated -or ![Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
                    throw 'Fixture requires an elevated 64-bit Windows PowerShell guest session.'
                }
                $setup.stage = 'verify_local_scripts'
                foreach ($entry in @(@{name='test-owner-vm.ps1';sha=$ScriptSha},@{name='install-owner.ps1';sha=$InstallSha},@{name='root.cer';sha=$RootSha})) {
                    $file = Get-Item -LiteralPath (Join-Path 'C:\theia-fixture' $entry.name)
                    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                        (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ine $entry.sha) {
                        throw 'Fixture handoff identity mismatch.'
                    }
                    if ($entry.name -like '*.ps1' -and @(Get-Item -LiteralPath $file.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue).Count -ne 0) {
                        throw 'Unexpected remote-origin mark on local fixture script.'
                    }
                }
                $setup.script_verified = $true
                foreach ($scope in @(Get-ExecutionPolicy -List)) { $setup.policy[$scope.Scope.ToString()] = $scope.ExecutionPolicy.ToString() }
                $setup.stage = 'import_fixture_ca'
                $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new('C:\theia-fixture\root.cer')
                try {
                    $installed = Import-Certificate -FilePath 'C:\theia-fixture\root.cer' -CertStoreLocation Cert:\LocalMachine\Root -ErrorAction Stop
                    if ($installed.Thumbprint -cne $cert.Thumbprint -or
                        !(Test-Path -LiteralPath ("Cert:\LocalMachine\Root\"+$cert.Thumbprint))) {
                        throw 'Fixture CA readback mismatch.'
                    }
                    $setup.ca_verified = $true
                } finally { $cert.Dispose() }
                $setup.stage = 'execute_local_lifecycle'
                # The stock desktop may use Restricted by default. Allow
                # only local, exact-hash scripts in this one child process.
                # MachinePolicy/UserPolicy still take precedence. No global
                # policy, UAC, driver integrity or ACL change.
                $powershell = Join-Path $PSHOME 'powershell.exe'
                $arguments = @('-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File','C:\theia-fixture\test-owner-vm.ps1','-IsolatedVm','-TheiaExe','C:\theia-fixture\theia-client.exe','-TheiaSha256',$ExpectedSha,'-WintunArchive','C:\theia-fixture\wintun.zip','-Config','C:\theia-fixture\config.toml','-TestPeer','11.77.1.2','-TestPeerV6','2001:4860:77:2::2','-TestPort','49003','-PhysicalInterfaceIndex',"$Index",'-EvidencePath','C:\theia-fixture\echo-guest.jsonl','-DnsEvidencePath','C:\theia-fixture\dns-guest.jsonl','-DnsFixtureDomain','origin.theia-fixture.com','-StandaloneEvidencePath','C:\theia-fixture\standalone-guest.jsonl')
                $worker = Start-Process -FilePath $powershell -ArgumentList $arguments -WorkingDirectory 'C:\theia-fixture' -NoNewWindow -PassThru -RedirectStandardOutput 'C:\theia-fixture\guest-lifecycle.stdout' -RedirectStandardError 'C:\theia-fixture\guest-lifecycle.stderr'
                $null = $worker.Handle
                if (!$worker.WaitForExit(600000)) {
                    $worker.Kill()
                    $null = $worker.WaitForExit(5000)
                    throw 'Local lifecycle deadline expired.'
                }
                $setup.exit_code = $worker.ExitCode
                if ($setup.exit_code -ne 0) { throw "Local lifecycle process failed (exit=$($setup.exit_code))." }
                $setup.result = 'passed'
            } catch {
                $setup.category = [int]$_.CategoryInfo.Category
                $setup.hresult = [int]$_.Exception.GetBaseException().HResult
                $setup.line = [int]$_.InvocationInfo.ScriptLineNumber
                throw
            } finally {
                if ($null -ne $worker) { $worker.Dispose() }
                [IO.File]::WriteAllText('C:\theia-fixture\guest-setup.json', (ConvertTo-Json -InputObject $setup -Depth 4), [Text.UTF8Encoding]::new($false))
                Write-Host "Guest setup: stage=$($setup.stage) elevated=$($setup.elevated) scripts=$($setup.script_verified) CA=$($setup.ca_verified) category=$($setup.category) hresult=$($setup.hresult) exit=$($setup.exit_code)"
            }
        }
        if (!(Wait-Job -Job $job -Timeout 660)) { throw 'Native TUN lifecycle deadline expired.' }
        Receive-Job -Job $job -ErrorAction Stop | Write-Host
        if ($job.State -ne 'Completed') { throw 'Guest lifecycle failed.' }
        Invoke-Command -Session $peer -ScriptBlock {
            $ErrorActionPreference = 'Stop'
            Set-Location C:\theia-fixture
            [IO.File]::WriteAllText('C:\theia-fixture\stop','stop')
            $statuses = @()
            foreach ($entry in $global:theiaFixtureProcesses) {
                $process = $entry.process
                $status = [ordered]@{ name=$entry.name; exited=$false; exit_code=$null; hresult=$null }
                try {
                    $status.exited = $process.WaitForExit(20000)
                    if ($status.exited) { $status.exit_code = $process.ExitCode }
                } catch {
                    $status.hresult = [int]$_.Exception.GetBaseException().HResult
                } finally {
                    $process.Dispose()
                }
                $statuses += [pscustomobject]$status
            }
            [IO.File]::WriteAllText('C:\theia-fixture\peer-exit.json', (ConvertTo-Json -InputObject $statuses -Depth 3), [Text.UTF8Encoding]::new($false))
            foreach ($status in $statuses) {
                Write-Host "Independent peer exit: name=$($status.name) exited=$($status.exited) exit=$($status.exit_code) hresult=$($status.hresult)"
            }
            if ($statuses.Count -ne 3 -or @($statuses | Where-Object {
                !$_.exited -or $null -eq $_.exit_code -or $_.exit_code -ne 0 -or $null -ne $_.hresult
            }).Count -ne 0) {
                throw 'Independent peer did not complete successfully.'
            }
        }
        foreach ($file in @('startup.json','guest-setup.json','echo-guest.jsonl','dns-guest.jsonl','standalone-guest.jsonl')) {
            Receive-TheiaFixtureEvidence $client $file $Evidence
        }
        $startup = Get-Content -LiteralPath (Join-Path $Evidence 'startup.json') -Raw | ConvertFrom-Json
        if ($startup.result -cne 'passed' -or !$startup.version_verified -or $startup.sha256 -cne $ImageSha -or $startup.exit_code -ne 0) {
            throw 'Clean startup evidence rejected.'
        }
        $setup = Get-Content -LiteralPath (Join-Path $Evidence 'guest-setup.json') -Raw | ConvertFrom-Json
        if ($setup.result -cne 'passed' -or !$setup.elevated -or !$setup.script_verified -or !$setup.ca_verified -or $setup.sha256 -cne $ImageSha -or $setup.exit_code -ne 0) {
            throw 'Guest setup evidence rejected.'
        }
        foreach ($file in @('echo-peer.jsonl','dns-peer.jsonl','doh.jsonl','peer-exit.json')) {
            Receive-TheiaFixtureEvidence $peer $file $Evidence
        }
        & python (Join-Path $Repository 'drivers\windows\wintun\owner-peer.py') verify-payload-lifecycle --echo-guest (Join-Path $Evidence 'echo-guest.jsonl') --echo-peer (Join-Path $Evidence 'echo-peer.jsonl') --dns-guest (Join-Path $Evidence 'dns-guest.jsonl') --dns-peer (Join-Path $Evidence 'dns-peer.jsonl') --doh (Join-Path $Evidence 'doh.jsonl') --standalone-guest (Join-Path $Evidence 'standalone-guest.jsonl') --sha256 $ImageSha
        if ($LASTEXITCODE -ne 0) { throw 'Independent lifecycle payload evidence rejected.' }
        # The input is the already verified, bounded guest log, not a new
        # generated matrix. Analysis runs in the peer; no ETL/PCAPNG leaves it.
        $pilot = [ordered]@{
            schema=1; outcome='inconclusive'; stage='start-process'
            qualified=$false; loss_accounting_verified=$false
        }
        if ($pktmonInvoked) {
            try {
                Copy-Item -LiteralPath (Join-Path $Evidence 'echo-guest.jsonl') -Destination 'C:\theia-fixture\pktmon-echo-guest.jsonl' -ToSession $peer
                Invoke-Command -Session $peer -ErrorAction Stop -ScriptBlock {
                    $ErrorActionPreference = 'Stop'
                    Set-Location C:\theia-fixture
                    & .\python\python.exe .\pktmon-qualification.py finish --isolated-fixture
                    if ($LASTEXITCODE -ne 0) { throw 'Pktmon pilot finish process failed.' }
                }
                Receive-TheiaFixtureEvidence $peer 'pktmon-qualification.json' $Evidence
                $candidate = Get-Content -LiteralPath (Join-Path $Evidence 'pktmon-qualification.json') -Raw | ConvertFrom-Json
                if ($candidate.schema -ne 1 -or $candidate.qualified -ne $false -or
                    $candidate.loss_accounting_verified -ne $false -or
                    $candidate.outcome -notin @('inconclusive','positive-controls-observed')) {
                    throw 'Invalid diagnostic observer report.'
                }
                if ($candidate.outcome -eq 'positive-controls-observed' -and
                    (!$candidate.capture_started -or !$candidate.capture_stopped -or
                    $candidate.control_interface_count -ne 1 -or
                    (Compare-Object @('IPv4-tcp','IPv4-udp','IPv6-tcp','IPv6-udp') @($candidate.positive_controls)))) {
                    throw 'Invalid positive-control observation.'
                }
                $pilot = $candidate
            } catch {
                $pilot.stage = 'finish-process'
                Write-Host "Pktmon qualification inconclusive: finish process ($($_.FullyQualifiedErrorId))"
            }
        }
        [IO.File]::WriteAllText((Join-Path $Evidence 'pktmon-qualification.json'),
            (ConvertTo-Json -InputObject $pilot -Depth 20 -Compress),[Text.UTF8Encoding]::new($false))
        Write-Host "PKTMON_QUALIFICATION_OBSERVATION: outcome=$($pilot.outcome) stage=$($pilot.stage) qualified=false"
    } finally {
        if ($null -ne $job) {
            if ($job.State -notin @('Completed','Failed','Stopped')) { Stop-Job -Job $job }
            Remove-Job -Job $job -Force
        }
        # Preserve partial evidence, including peer errors, without exporting
        # fixture certificates, credentials, or protected machine settings.
        foreach ($entry in @(@{ session=$client; vm=$ClientVm; names=@('startup.json','guest-setup.json','guest-lifecycle.stdout','guest-lifecycle.stderr','tun-service-evidence.json','echo-guest.jsonl','dns-guest.jsonl','standalone-guest.jsonl') },@{ session=$peer; vm=$PeerVm; names=@('echo-peer.jsonl','dns-peer.jsonl','doh.jsonl','echo-peer.jsonl.stderr','dns-peer.jsonl.stderr','doh.stderr','peer-exit.json','pktmon-qualification.json') })) {
            if ($null -ne $entry.session) {
                Remove-PSSession -Session $entry.session -ErrorAction SilentlyContinue
                $collection = $null
                try {
                    # A failed remote job may poison its session. Use a fresh
                    # bounded connection for the final evidence collection.
                    $collection = New-PSSession -VMId $entry.vm.Id -Credential $Credential -ErrorAction Stop
                    if ($entry.vm.Id -eq $ClientVm.Id) {
                        try { Save-TheiaServiceEvidence $collection } catch { Write-Host "Service evidence unavailable ($($_.FullyQualifiedErrorId))" }
                    }
                    foreach ($file in $entry.names) {
                        if (Test-Path -LiteralPath (Join-Path $Evidence $file)) { continue }
                        try {
                            Receive-TheiaFixtureEvidence $collection $file $Evidence
                        } catch { Write-Host "Partial evidence unavailable: $file ($($_.FullyQualifiedErrorId))" }
                    }
                } catch {
                    Write-Host "Evidence collection session unavailable ($($_.FullyQualifiedErrorId))"
                } finally {
                    if ($null -ne $collection) { Remove-PSSession -Session $collection -ErrorAction SilentlyContinue }
                }
            }
        }
        # Exact VM disposal is owned by the outer controller, even on failure.
    }
}
