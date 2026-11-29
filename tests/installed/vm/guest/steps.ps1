# One step of the release demonstration, run in the guest by tests/installed/vm/demo.py: elevated, except
# `install-wizard`, which runs at the signed-in user's own level in their session.
# Check ids follow azhukova/1405's journeys.yaml where a journey row exists (connect-full-tunnel,
# disconnect-and-load-directly, uninstall-and-load-directly); the rest are named for the bar.
param(
    [Parameter(Mandatory)][ValidateSet('baseline', 'install-wizard', 'install', 'connect', 'reboot-prepare', 'reboot-check', 'routing', 'uninstall', 'collect-logs')][string]$Step,
    [string]$Plugin = '',
    [int]$Cycles = 5,
    [ValidateSet('', 'connected', 'disconnected')][string]$Expect = '',
    [string[]]$ServerIps = @(),
    # How the package was installed: `wizard` (install-wizard ran before), or `quiet` (`install` runs msiexec /qn).
    [ValidateSet('wizard', 'quiet')][string]$InstallMode = 'wizard',
    # Extra msiexec properties for a quiet install, comma-separated (`NAME=VALUE,NAME=VALUE`).
    [string]$MsiProperties = ''
)
Import-Module (Join-Path $PSScriptRoot 'Demo.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'Uia.psm1') -Force
$ErrorActionPreference = 'Stop'

# Machine state, compared before the install and after the uninstall ===================================================

# Hole's WFP provider and sublayer (crates/tun-engine/src/routing/failclosed/windows.rs PROVIDER_GUID, SUBLAYER_GUID).
$HoleWfpKeys = @('a3f1c2d4-5b6e-47a8-9c0d-1e2f3a4b5c6d', 'b4e2d3c5-6c7f-58b9-ad1e-2f3a4b5c6d7e')

function Get-WfpDump {
    $state = Join-Path $Root 'wfp-state.xml'
    $filters = Join-Path $Root 'wfp-filters.xml'
    Push-Location $Root
    try {
        netsh wfp show state file=$state | Out-Null
        netsh wfp show filters file=$filters | Out-Null
    } finally { Pop-Location }
    $stateText = Get-Content -Raw $state
    # `key name` of each item in a section, leaving out Microsoft's: Windows adds and replaces its own between boots.
    $section = {
        param($name, $key)
        if ($stateText -notmatch "(?s)<$name\b[^>]*>(.*?)</$name>") { return }
        foreach ($item in [regex]::Matches($Matches[1], "(?s)<item>(.*?)</item>")) {
            $body = $item.Groups[1].Value
            $k = if ($body -match "<$key>\{([^}]+)\}</$key>") { $Matches[1] } else { '?' }
            $n = if ($body -match '<name>([^<]*)</name>') { $Matches[1] } else { '' }
            if ($n -notlike 'Microsoft*') { "$k $n" }
        }
    }
    return [pscustomobject]@{
        Providers = @(& $section 'providers' 'providerKey' | Sort-Object -Unique)
        Sublayers = @(& $section 'subLayers' 'subLayerKey' | Sort-Object -Unique)
        Text = $stateText + (Get-Content -Raw $filters)
    }
}

function Get-RunEntries {
    $keys = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    foreach ($key in $keys) {
        if (-not (Test-Path $key)) { continue }
        $item = Get-ItemProperty $key
        foreach ($p in $item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) { "$key\$($p.Name) = $($p.Value)" }
    }
}

function Get-MachineSnapshot {
    $wfp = Get-WfpDump
    return [ordered]@{
        routes = @(Get-NetRoute | ForEach-Object { "$($_.DestinationPrefix) via $($_.NextHop) on $($_.InterfaceAlias)" } | Sort-Object -Unique)
        persistent_routes = @(Get-NetRoute -PolicyStore PersistentStore -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DestinationPrefix) via $($_.NextHop)" } | Sort-Object -Unique)
        adapters = @(Get-NetAdapter -IncludeHidden | ForEach-Object { "$($_.Name) [$($_.InterfaceDescription)]" } | Sort-Object -Unique)
        net_devices = @(Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | ForEach-Object { "$($_.FriendlyName) [$($_.InstanceId)]" } | Sort-Object -Unique)
        dns = @(Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses } | ForEach-Object { "$($_.InterfaceAlias)/$($_.AddressFamily): $($_.ServerAddresses -join ',')" } | Sort-Object -Unique)
        nrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Namespace) -> $($_.NameServers -join ',')" } | Sort-Object -Unique)
        wfp_providers = $wfp.Providers
        wfp_sublayers = $wfp.Sublayers
        run_entries = @(Get-RunEntries | Sort-Object -Unique)
        scheduled_tasks = @(Get-ScheduledTask | Where-Object TaskName -ne 'DemoStartHole' | ForEach-Object { "$($_.TaskPath)$($_.TaskName)" } | Sort-Object -Unique)
        # Services that name Hole or run a file of its install folder. All services would also list the ones Windows
        # adds by itself during a run (Defender's, the per-user instances renamed at each sign-in).
        services = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -match 'hole' -or $_.PathName -match '\\hole\\' } | ForEach-Object { "$($_.Name): $($_.PathName)" } | Sort-Object -Unique)
    }
}

# Items `$After` holds that `$Before` did not, per category.
function Compare-Snapshot($Before, $After, [string]$Category) {
    $old = @($Before[$Category])
    @($After[$Category] | Where-Object { $old -notcontains $_ })
}

# Steps ===============================================================================================================

function Step-Baseline {
    $vm = Get-SeenAddress 'https://api.ipify.org'
    if (-not $vm) { throw "the guest cannot reach the internet before the install: $(Get-LastCurlError)" }
    Set-DemoState vm_ip $vm
    # One comma-separated argument: `pwsh -File` passes an array parameter as a single string.
    Set-DemoState server_ips @($ServerIps -join ',' -split ',' | Where-Object { $_ })
    Set-DevToolsPort
    # Windows Installer writes a verbose log of every install and uninstall to the %TEMP% of whoever runs it, wizard
    # and Settings included (collected by Step-CollectLogs).
    $installer = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'
    New-Item -Force $installer | Out-Null
    Set-ItemProperty $installer -Name Logging -Value 'voicewarmupx'
    $snapshot = Get-MachineSnapshot
    Set-DemoState baseline $snapshot
    Write-Info "baseline: $(($snapshot.Keys | ForEach-Object { "$_=$(@($snapshot[$_]).Count)" }) -join ' ')"
    Write-Check 'setup.direct-before-install' $true "exit=$(Format-Address $vm)"
}

# Open the MSI the way a person does: Explorer opens it, as on a double-click, and the wizard is clicked through with
# the mouse, taking every default. UAC's prompt takes no input from the user's desktop, on the secure desktop or off it,
# so the step passes it only when the guest's policy (printed) elevates an administrator without one.
function Step-InstallWizard {
    $msi = Join-Path $Root 'hole.msi'
    $uac = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $silent = if ($uac.ConsentPromptBehaviorAdmin -eq 0) { ': an administrator elevates without a prompt' } else { '' }
    Write-Info "UAC policy: EnableLUA=$($uac.EnableLUA) ConsentPromptBehaviorAdmin=$($uac.ConsentPromptBehaviorAdmin) PromptOnSecureDesktop=$($uac.PromptOnSecureDesktop)$silent"
    Write-Info "the wizard's driver: $(whoami) at $(Get-IntegrityLevel $PID) in session $((Get-Process -Id $PID).SessionId)"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Start-Process explorer.exe -ArgumentList "`"$msi`""
    $client = $null
    while (-not $client -and $clock.Elapsed.TotalSeconds -lt $UiBound) {
        $client = Get-CimInstance Win32_Process -Filter "Name='msiexec.exe'" | Where-Object { $_.CommandLine -like "*$msi*" } | Select-Object -First 1
        if (-not $client) { Start-Sleep -Milliseconds 300 }
    }
    if (-not $client) { Write-Check 'install.wizard-opens' $false "no msiexec for $msi within $UiBound s"; return }
    $process = Get-Process -Id $client.ProcessId
    [void]$process.Handle # held, so the exit code can be read once it has exited
    $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($client.ParentProcessId)"
    Write-Check 'install.wizard-opens' $true "msiexec pid $($client.ProcessId) integrity $(Get-IntegrityLevel $client.ProcessId), parent $(if ($parent) { $parent.Name } else { 'exited' }): $($client.CommandLine)"

    $last = ''
    $page = ''
    $changed = $clock.Elapsed.TotalSeconds
    $failed = $null
    $consent = @()
    while (-not $process.HasExited) {
        foreach ($c in Get-CimInstance Win32_Process -Filter "Name='consent.exe'") {
            if ($consent -notcontains $c.ProcessId) { $consent += $c.ProcessId; Write-Info "UAC's consent.exe ran: pid $($c.ProcessId) in session $($c.SessionId), $([Math]::Round($clock.Elapsed.TotalSeconds))s in" }
        }
        $window = Get-ProcessWindows @($client.ProcessId) | Where-Object { $_.Current.Name -eq 'Hole Setup' } | Select-Object -First 1
        # A page being replaced can vanish under the walk; the next round reads the new one.
        $controls = if ($window) { @(try { Get-WindowControls $window } catch { }) } else { @() }
        $signature = ($controls | ForEach-Object { "$($_.Class):$($_.Name):$($_.Enabled)" }) -join '|'
        if (-not $controls -or $signature -eq $last) {
            if ($clock.Elapsed.TotalSeconds - $changed -gt $InstallBound) { Write-Check 'install.wizard' $false "the wizard stayed on one page for $InstallBound s: '$page'"; return }
            Start-Sleep -Milliseconds 300
            continue
        }
        $last = $signature
        $changed = $clock.Elapsed.TotalSeconds
        $page = ($controls | Where-Object { $_.Class -eq 'Static' -and $_.Name -and $_.Name -notlike 'WixUI_*' } | ForEach-Object Name) -join ' / '
        if ($page -match 'ended prematurely|interrupted') { $failed = $page }
        $accept = $controls | Where-Object { $_.Class -eq 'Button' -and $_.Name -eq 'I accept the terms in the License Agreement' }
        $press = if ($accept -and -not [DemoWin]::IsChecked([IntPtr]$accept.Element.Current.NativeWindowHandle)) { $accept } else {
            foreach ($name in 'Install', 'Finish', 'Next') { $controls | Where-Object { $_.Class -eq 'Button' -and $_.Name -eq $name -and $_.Enabled } | Select-Object -First 1 }
        }
        $press = @($press)[0]
        # The progress page changes its text as it goes, with nothing to click.
        if (-not $press) { continue }
        Write-Info "page '$page': clicking '$($press.Name)', $([Math]::Round($clock.Elapsed.TotalSeconds))s in"
        Push-Control $window $press
    }
    Write-Check 'install.wizard' ($process.ExitCode -eq 0 -and -not $failed) "msiexec exit $($process.ExitCode) after $([Math]::Round($clock.Elapsed.TotalSeconds))s$(if ($failed) { "; the wizard ended on '$failed'" }); consent.exe runs: $($consent.Count)"
}

function Step-Install {
    if ($InstallMode -eq 'quiet') {
        $msi = Join-Path $Root 'hole.msi'
        $log = Join-Path $Root 'install.log'
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $properties = @($MsiProperties -split ',' | Where-Object { $_ })
        $p = Start-Process msiexec.exe -ArgumentList (@('/i', "`"$msi`"", '/qn', '/l*v', "`"$log`"") + $properties) -Wait -PassThru
        Write-Check 'install.msiexec' ($p.ExitCode -eq 0) "msiexec /i /qn $($properties -join ' ') exit $($p.ExitCode) after $([Math]::Round($clock.Elapsed.TotalSeconds))s"
    }
    $service = Get-Service HoleBridge -ErrorAction SilentlyContinue
    Write-Check 'install.service-running' ($service -and $service.Status -eq 'Running') "HoleBridge: $(if ($service) { "$($service.Status), $($service.StartType)" } else { 'absent' })"
    $version = (& $HoleExe version 2>&1 | Select-Object -First 1)
    Write-Info "installed: $version"
    # The app the installer's LaunchApp started, looked at before anything here could start one.
    if ($MsiProperties -notmatch '(^|,)SUPPRESS_LAUNCH=') {
        $deadline = (Get-Date).AddSeconds($UiBound)
        while (-not (Get-AppProcesses) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300 }
        $launched = @(Get-AppProcesses)
        Write-Check 'install.launch-app' ($launched.Count -gt 0) $(if ($launched) { "LaunchApp started $($launched.Count) app process(es)" } else { "no app process within $UiBound s of the install" })
        foreach ($app in $launched) { Write-Info "LaunchApp's $(Format-AppProcess $app)" }
    }

    $target = Wait-Dashboard
    Write-Check 'install.dashboard-opens' ([bool]$target) $(if ($target) { 'the dashboard page answered after the app was started' } else { "no dashboard page within $UiBound s" })
    foreach ($app in Get-AppProcesses) { Write-Info (Format-AppProcess $app) }
    if (-not $target) { return }
    $marks = Get-LogMarks
    $paths = @(Get-ChildItem (Join-Path $Root 'configs') -Filter *.json | ForEach-Object FullName)
    # What a file dropped on the window does (ui/main.ts's drop handler).
    [void](Invoke-HoleCommand import_dropped_files @{ paths = $paths })
    $deadline = (Get-Date).AddSeconds($UiBound)
    do {
        $config = Invoke-HoleCommand get_config
        $plugins = @($config.servers | ForEach-Object { $_.plugin })
        if ($plugins.Count -ge $paths.Count) { break }
        Start-Sleep -Milliseconds 300
    } while ((Get-Date) -lt $deadline)
    $dialogs = Get-AppDialogs
    Write-Check 'install.import-configs' ($plugins.Count -eq $paths.Count -and -not $dialogs) "imported $($plugins.Count) of $($paths.Count) server(s), plugins: $($plugins -join ', ')$(if ($dialogs) { "; dialogs: $($dialogs -join ', ')" })"
    Write-LogCheck 'install.logs' $marks
}

# Select the imported server whose plugin is `$Name`, as clicking its row in the dashboard does.
function Select-Server([string]$Name) {
    $config = Invoke-HoleCommand get_config
    $entry = $config.servers | Where-Object plugin -eq $Name | Select-Object -First 1
    if (-not $entry) { throw "no imported server uses the plugin $Name" }
    if ($config.selected_server -ne $entry.id) { Update-Settings "c.selected_server = '$($entry.id)';" }
}

# The host routes (/32, /128) the baseline did not have and that leave by a physical interface, not the tunnel: the
# bypass that keeps the tunnel's own traffic to the server off the tunnel. Only counts and interfaces are printed,
# never the address.
function Get-ServerBypassRoutes {
    $baseline = @((Get-DemoState).baseline.routes)
    @(Get-NetRoute -ErrorAction SilentlyContinue | Where-Object {
        $_.DestinationPrefix -match '/(32|128)$' -and $_.InterfaceAlias -notlike 'hole*' -and
        $baseline -notcontains "$($_.DestinationPrefix) via $($_.NextHop) on $($_.InterfaceAlias)"
    })
}

function Format-BypassRoutes($Routes) {
    if (-not $Routes) { return 'absent' }
    "present ($(@($Routes).Count) route(s), via $((@($Routes) | ForEach-Object InterfaceAlias | Sort-Object -Unique) -join ', '))"
}

# Connect, check the exit and the status, and return whether it connected.
function Test-Connect([string]$Id) {
    $marks = Get-LogMarks
    $t = Switch-Power
    Write-Check "$Id.transition" ($t.Word -eq 'Connected') "status '$($t.Word)' after $($t.Seconds)s"
    $exit = Get-ExitLabel
    Write-Check "$Id.exit" ($exit -eq 'server') "exit=$exit"
    $status = Invoke-HoleCommand get_proxy_status
    Write-Check "$Id.status" ($status.running -and -not $status.error -and (Get-StatusWord) -eq 'Connected') "word='$(Get-StatusWord)' running=$($status.running) error=$($status.error)"
    $bypass = Get-ServerBypassRoutes
    Write-Check "$Id.server-bypass-route" ($bypass.Count -gt 0) "the server /32: $(Format-BypassRoutes $bypass)"
    $toasts = @(Get-NewToasts | Where-Object { $_ -like '*toast-error*' })
    Write-Check "$Id.no-error-toast" ($toasts.Count -eq 0) $(if ($toasts) { $toasts -join ' || ' } else { 'none' })
    Write-LogCheck "$Id.logs" $marks
    return ($t.Word -eq 'Connected')
}

function Test-Disconnect([string]$Id) {
    $marks = Get-LogMarks
    $t = Switch-Power
    Write-Check "$Id.transition" ($t.Word -eq 'Disconnected') "status '$($t.Word)' after $($t.Seconds)s"
    $exit = Get-ExitLabel
    Write-Check "$Id.exit" ($exit -eq 'vm') "exit=$exit"
    $status = Invoke-HoleCommand get_proxy_status
    Write-Check "$Id.status" (-not $status.running -and (Get-StatusWord) -eq 'Disconnected') "word='$(Get-StatusWord)' running=$($status.running) error=$($status.error)"
    # No stale state: the plugin processes have exited and the tunnel's split routes are gone.
    $plugins = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -in 'ex-ray.exe', 'galoshes.exe' })
    Write-Check "$Id.no-plugin-process" ($plugins.Count -eq 0) $(if ($plugins) { ($plugins | ForEach-Object { "$($_.Name) pid $($_.ProcessId)" }) -join ', ' } else { 'none' })
    $split = @(Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in '0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1' })
    $bypass = Get-ServerBypassRoutes
    Write-Check "$Id.no-server-bypass-route" ($bypass.Count -eq 0) "the server /32: $(Format-BypassRoutes $bypass)"
    Write-Check "$Id.no-split-route" ($split.Count -eq 0) $(if ($split) { ($split | ForEach-Object { "$($_.DestinationPrefix) on $($_.InterfaceAlias)" }) -join ', ' } else { 'none' })
    $toasts = @(Get-NewToasts | Where-Object { $_ -like '*toast-error*' })
    Write-Check "$Id.no-error-toast" ($toasts.Count -eq 0) $(if ($toasts) { $toasts -join ' || ' } else { 'none' })
    Write-LogCheck "$Id.logs" $marks
}

# Bring the connection to `$Want` ('Connected' or 'Disconnected') if it is not there.
function Set-Connection([string]$Want) {
    if ((Get-StatusWord) -eq $Want) { return }
    $t = Switch-Power
    if ($t.Word -ne $Want) { throw "could not reach '$Want': status '$($t.Word)'" }
}

function Step-Connect {
    if (-not (Wait-Dashboard)) { Write-Check "connect[$Plugin].dashboard" $false "no dashboard page within $UiBound s"; return }
    Set-Connection 'Disconnected'
    Select-Server $Plugin
    for ($i = 1; $i -le $Cycles; $i++) {
        $ok = Test-Connect "connect-full-tunnel[$Plugin]#$i"
        if (-not $ok) { Set-Connection 'Disconnected'; continue }
        Test-Disconnect "disconnect-and-load-directly[$Plugin]#$i"
    }
}

function Step-RebootPrepare {
    if (-not (Wait-Dashboard)) { Write-Check "reboot-$Expect.prepare" $false "no dashboard page within $UiBound s"; return }
    # Start on login: the dashboard's toggle. On startup: left at the shipped default, which restores the last state.
    $on = Invoke-Js 'document.getElementById("toggle-start-on-login").getAttribute("aria-checked")'
    if ($on -ne 'true') { [void](Invoke-Js 'document.getElementById("toggle-start-on-login").click(), true') }
    $deadline = (Get-Date).AddSeconds($UiBound)
    while (-not (Invoke-HoleCommand get_autostart) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300 }
    $config = Invoke-HoleCommand get_config
    $autostart = Invoke-HoleCommand get_autostart
    Write-Check "reboot-$Expect.settings" ($autostart -eq $true) "start on login=$autostart, on startup=$($config.on_startup)"
    Write-Info "autostart entries: $((Get-RunEntries | Where-Object { $_ -match 'hole' }) -join '; ')"
    foreach ($app in Get-AppProcesses) { Write-Info (Format-AppProcess $app) }
    Select-Server $(if ($Plugin) { $Plugin } else { 'galoshes' })
    Set-Connection $(if ($Expect -eq 'connected') { 'Connected' } else { 'Disconnected' })
    Write-Info "before reboot: status '$(Get-StatusWord)', exit=$(Get-ExitLabel)"
    Set-DemoState boot_before ((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o'))
}

function Step-RebootCheck {
    $id = "reboot-$Expect"
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')
    Write-Check "$id.rebooted" ($boot -ne (Get-DemoState).boot_before) "boot time $boot"
    $service = Get-Service HoleBridge -ErrorAction SilentlyContinue
    Write-Check "$id.service" ($service -and $service.Status -eq 'Running') "HoleBridge: $(if ($service) { $service.Status } else { 'absent' })"
    # Start on login is on: the app should come up by itself in the user's session.
    $deadline = (Get-Date).AddSeconds($UiBound)
    while (-not (Get-AppProcesses) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    $apps = Get-AppProcesses
    foreach ($app in $apps) { Write-Info (Format-AppProcess $app) }
    Write-Check "$id.app-started-on-login" ($apps.Count -gt 0) $(if ($apps) { "hole.exe pid $($apps[0].ProcessId): $($apps[0].CommandLine)" } else { "no app process within $UiBound s of the check starting" })
    $exit = Get-ExitLabel
    $wantExit = if ($Expect -eq 'connected') { 'server' } else { 'vm' }
    Write-Check "$id.network" ($exit -eq $wantExit) "exit=$exit, expected $wantExit"
    # Reading the status needs the dashboard open; with the app already running this is the person opening it.
    if (-not (Wait-Dashboard)) { Write-Check "$id.dashboard" $false "no dashboard page within $UiBound s"; return }
    $word = Get-StatusWord
    $wantWord = if ($Expect -eq 'connected') { 'Connected' } else { 'Disconnected' }
    $status = Invoke-HoleCommand get_proxy_status
    Write-Check "$id.status" ($word -eq $wantWord) "word='$word' running=$($status.running) error=$($status.error), expected '$wantWord'"
    if ($word -eq 'Connected') {
        Test-Disconnect "$id.disconnect"
        [void](Test-Connect "$id.connect")
    } elseif ($word -eq 'Disconnected') {
        [void](Test-Connect "$id.connect")
        Test-Disconnect "$id.disconnect"
    }
    Set-Connection 'Disconnected'
}

# The routing bar: each rule's matching host and its sibling, by whose exit address an echo service reports.
function Step-Routing {
    if (-not (Wait-Dashboard)) { Write-Check "routing[$Plugin].dashboard" $false "no dashboard page within $UiBound s"; return }
    Set-Connection 'Disconnected'
    Select-Server $Plugin
    Set-Connection 'Connected'
    $marks = Get-LogMarks
    # Before the rules: every probe goes through the server, and the block target loads.
    $probes = @(
        @{ Name = 'wildcard-match'; Url = 'https://ipv4.icanhazip.com'; Trace = $false; With = 'vm' },
        @{ Name = 'wildcard-sibling'; Url = 'https://icanhazip.com'; Trace = $false; With = 'server' },
        @{ Name = 'exact-match'; Url = 'https://api4.ipify.org'; Trace = $false; With = 'vm' },
        @{ Name = 'exact-sibling'; Url = 'https://api.ipify.org'; Trace = $false; With = 'server' },
        @{ Name = 'subnet-match'; Url = 'https://1.0.0.1/cdn-cgi/trace'; Trace = $true; With = 'vm' },
        @{ Name = 'subnet-sibling'; Url = 'https://1.1.1.1/cdn-cgi/trace'; Trace = $true; With = 'server' }
    )
    foreach ($p in $probes) {
        $exit = Get-ExitLabel $p.Url -Trace:$p.Trace
        Write-Check "routing[$Plugin].before.$($p.Name)" ($exit -eq 'server') "$($p.Url) exit=$exit (no rule yet)"
    }
    $blockUrl = 'https://ifconfig.me/ip'
    $exit = Get-ExitLabel $blockUrl
    Write-Check "routing[$Plugin].before.block-target" ($exit -eq 'server') "$blockUrl exit=$exit (no rule yet)"

    # The rules, in the dashboard's filter list after its locked default row.
    Update-Settings @'
c.filters = [c.filters[0],
  { address: '*.icanhazip.com', matching: 'wildcard', action: 'bypass' },
  { address: 'api4.ipify.org', matching: 'exactly', action: 'bypass' },
  { address: '1.0.0.0/24', matching: 'subnet', action: 'bypass' },
  { address: 'ifconfig.me', matching: 'exactly', action: 'block' }];
'@
    $status = Invoke-HoleCommand get_proxy_status
    Write-Check "routing[$Plugin].rules-accepted" ($status.running -and @($status.invalid_filters).Count -eq 0) "running=$($status.running) invalid_filters=$(@($status.invalid_filters) -join ',')"
    foreach ($p in $probes) {
        $exit = Get-ExitLabel $p.Url -Trace:$p.Trace
        Write-Check "routing[$Plugin].$($p.Name)" ($exit -eq $p.With) "$($p.Url) exit=$exit, expected $($p.With)"
    }
    $seen = Get-SeenAddress $blockUrl
    Write-Check "routing[$Plugin].block" (-not $seen) $(if ($seen) { "$blockUrl answered, exit=$(Format-Address $seen)" } else { "$blockUrl failed: $(Get-LastCurlError)" })
    # Reconnect: the rules hold for a fresh start too, not just a live reload.
    Set-Connection 'Disconnected'
    Set-Connection 'Connected'
    foreach ($p in $probes | Where-Object { $_.With -eq 'vm' }) {
        $exit = Get-ExitLabel $p.Url -Trace:$p.Trace
        Write-Check "routing[$Plugin].after-reconnect.$($p.Name)" ($exit -eq $p.With) "$($p.Url) exit=$exit, expected $($p.With)"
    }
    $toasts = @(Get-NewToasts | Where-Object { $_ -like '*toast-error*' })
    Write-Check "routing[$Plugin].no-error-toast" ($toasts.Count -eq 0) $(if ($toasts) { $toasts -join ' || ' } else { 'none' })
    Write-LogCheck "routing[$Plugin].logs" $marks
    Update-Settings 'c.filters = [c.filters[0]];'
    Set-Connection 'Disconnected'
}

# Uninstall from Settings > Apps, driven in the user's session by settings-uninstall.ps1. False when Settings could
# not be driven to the confirming click; the caller then falls back to msiexec.
function Invoke-SettingsUninstall([string]$ProductCode) {
    $log = Join-Path $Root 'settings-uninstall.log'
    $stop = Join-Path $Root 'settings-uninstall.stop'
    Remove-Item $log, $stop -ErrorAction SilentlyContinue
    $user = Get-DemoUser
    $task = 'DemoSettingsUninstall'
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File $Root\settings-uninstall.ps1 -Log $log -StopFile $stop"
    $principal = New-ScheduledTaskPrincipal -UserId $user.Qualified -LogonType Interactive -RunLevel Highest
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Start-ScheduledTask -TaskName $task
    try {
        # The driver bounds each of its own waits and always ends its log with DONE or FAILED once it has confirmed.
        while ($clock.Elapsed.TotalSeconds -lt 600) {
            $lines = @(if (Test-Path $log) { Get-Content $log })
            if ($lines -contains 'FAILED') { Write-Info "Settings could not be driven: $(($lines | Where-Object { $_ -notlike '  *' }) -join ' / ') (the window's elements are in settings-uninstall.log)"; return $false }
            if ($lines -contains 'confirmed Uninstall') { break }
            Start-Sleep -Milliseconds 500
        }
        if (-not ((Test-Path $log) -and (Get-Content $log) -contains 'confirmed Uninstall')) { Write-Info 'Settings did not reach the confirming click within 600 s'; return $false }
        # The uninstall has ended once the product is unregistered and no msiexec run for it is left.
        while ($clock.Elapsed.TotalSeconds -lt 900) {
            $registered = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$ProductCode"
            $running = @(Get-CimInstance Win32_Process -Filter "Name='msiexec.exe'" | Where-Object { $_.CommandLine -match [regex]::Escape($ProductCode) })
            if (-not $registered -and -not $running) { break }
            Start-Sleep -Milliseconds 500
        }
        New-Item -ItemType File $stop | Out-Null
        $deadline = (Get-Date).AddSeconds(60)
        while (-not ((Get-Content $log) -match '^(DONE|FAILED)$') -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300 }
        $registered = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$ProductCode"
        $answered = @(Get-Content $log | Where-Object { $_ -like 'pressed OK*' })
        Write-Check 'uninstall.from-settings' (-not $registered) "$(if ($registered) { 'still registered' } else { 'unregistered' }) after $([Math]::Round($clock.Elapsed.TotalSeconds))s; dialogs answered: $(if ($answered) { $answered -join ' || ' } else { 'none' })"
        return $true
    } finally {
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    }
}

# Uninstall with msiexec at the UI level Settings uses (basic UI), answering Restart Manager's close-applications
# dialog with its default, OK.
function Invoke-MsiexecUninstall([string]$ProductCode) {
    $log = Join-Path $Root 'uninstall.log'
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process msiexec.exe -ArgumentList '/x', $ProductCode, '/qb', '/l*v', "`"$log`"" -PassThru
    $clicked = @()
    while (-not $p.HasExited -and $clock.Elapsed.TotalSeconds -lt 300) {
        $ids = [uint32[]]@(Get-Process msiexec -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
        [void][DemoWin]::ClickIn($ids, 'Automatically close applications and attempt to restart them after setup is complete.')
        $result = [DemoWin]::ClickIn($ids, 'OK')
        if ($result) { $clicked += $result }
        Start-Sleep -Milliseconds 500
    }
    if (-not $p.HasExited) { Write-Check 'uninstall.msiexec' $false "msiexec still running after 300s; clicked: $($clicked -join ', ')"; return }
    Write-Check 'uninstall.msiexec' ($p.ExitCode -eq 0) "msiexec /x /qb exit $($p.ExitCode) after $([Math]::Round($clock.Elapsed.TotalSeconds))s; dialogs answered: $(if ($clicked) { $clicked -join ', ' } else { 'none' })"
}

function Step-Uninstall {
    Remove-DemoTasks
    $entry = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' | ForEach-Object { Get-ItemProperty $_.PSPath } | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'Hole' } | Select-Object -First 1
    if (-not $entry) { Write-Check 'uninstall.registered' $false 'Hole is not in the installed-programs list'; return }
    Write-Info "uninstall string: $($entry.UninstallString); app processes running: $((Get-AppProcesses).Count)"
    if (-not (Invoke-SettingsUninstall $entry.PSChildName)) { Invoke-MsiexecUninstall $entry.PSChildName }

    $procs = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -in 'hole.exe', 'ex-ray.exe', 'galoshes.exe' })
    Write-Check 'uninstall.no-process' ($procs.Count -eq 0) $(if ($procs) { ($procs | ForEach-Object { "$($_.Name) pid $($_.ProcessId) session $($_.SessionId)" }) -join ', ' } else { 'none' })
    $service = Get-Service HoleBridge -ErrorAction SilentlyContinue
    Write-Check 'uninstall.no-service' (-not $service) $(if ($service) { "HoleBridge $($service.Status)" } else { 'HoleBridge absent' })
    $folder = 'C:\Program Files\hole'
    Write-Check 'uninstall.no-install-folder' (-not (Test-Path $folder)) $(if (Test-Path $folder) { "left: $((Get-ChildItem $folder -Recurse -Force | ForEach-Object FullName | Select-Object -First 5) -join ', ')" } else { 'gone' })
    $data = 'C:\ProgramData\hole'
    Write-Info "state folder $data`: $(if (Test-Path $data) { (Get-ChildItem $data -Force | ForEach-Object Name) -join ', ' } else { 'gone' })"

    $before = (Get-DemoState).baseline
    $after = Get-MachineSnapshot
    $checks = [ordered]@{
        'uninstall.no-adapter' = 'adapters'; 'uninstall.no-net-device' = 'net_devices'; 'uninstall.no-route' = 'routes'
        'uninstall.no-persistent-route' = 'persistent_routes'; 'uninstall.no-dns-change' = 'dns'; 'uninstall.no-nrpt-rule' = 'nrpt'
        'uninstall.no-wfp-provider' = 'wfp_providers'; 'uninstall.no-wfp-sublayer' = 'wfp_sublayers'
        'uninstall.no-run-entry' = 'run_entries'; 'uninstall.no-scheduled-task' = 'scheduled_tasks'; 'uninstall.no-new-service' = 'services'
    }
    foreach ($id in $checks.Keys) {
        # A host route left behind may be the server's: its address is never printed.
        $added = @(Compare-Snapshot $before $after $checks[$id] | ForEach-Object { $_ -replace '^\S+/(32|128) ', 'a host /$1 ' })
        Write-Check $id ($added.Count -eq 0) $(if ($added) { "added since the baseline: $($added -join '; ')" } else { "nothing added since the baseline ($($checks[$id]))" })
    }
    $wfpText = (Get-WfpDump).Text
    $holeKeys = @($HoleWfpKeys | Where-Object { $wfpText -match $_ })
    Write-Check 'uninstall.no-hole-wfp-object' ($holeKeys.Count -eq 0) $(if ($holeKeys) { "WFP still references Hole's provider/sublayer: $($holeKeys -join ', ')" } else { "neither Hole's WFP provider nor its sublayer is present" })
    $removedDns = @(Compare-Snapshot $after $before 'dns')
    Write-Check 'uninstall.dns-restored' ($removedDns.Count -eq 0) $(if ($removedDns) { "baseline DNS settings missing: $($removedDns -join '; ')" } else { 'every baseline DNS setting is present' })

    $exit = Get-ExitLabel
    Write-Check 'uninstall-and-load-directly.exit' ($exit -eq 'vm') "exit=$exit, no reboot"
    $name = "hole-demo-$([guid]::NewGuid().ToString('N').Substring(0, 12)).github.io"
    try {
        $answer = Resolve-DnsName $name -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object Type -eq 'A' | Select-Object -First 1
        Write-Check 'uninstall-and-load-directly.lookup' ([bool]$answer) "$name -> $($answer.IPAddress)"
    } catch { Write-Check 'uninstall-and-load-directly.lookup' $false "$name failed: $($_.Exception.Message)" }
}

# Copy Hole's logs and the installer logs into C:\demo\collected\<Plugin> (the argument names the moment).
function Step-CollectLogs {
    $dest = Join-Path $Root "collected\$Plugin"
    New-Item -ItemType Directory -Force $dest | Out-Null
    $user = Get-DemoUser
    # Windows Installer's own logs (the Logging policy Step-Baseline sets), by the user's processes and by the service.
    $installerLogs = @("C:\Users\$($user.Name)\AppData\Local\Temp", 'C:\Windows\Temp' | ForEach-Object { Get-ChildItem $_ -Filter 'MSI*.LOG' -File -ErrorAction SilentlyContinue | ForEach-Object FullName })
    $sources = @('C:\ProgramData\hole\logs', (Split-Path (Get-GuiLog)), (Join-Path $Root 'install.log'), (Join-Path $Root 'uninstall.log'), (Join-Path $Root 'settings-uninstall.log')) + $installerLogs
    foreach ($s in $sources | Where-Object { Test-Path $_ }) {
        $name = ($s -replace '[:\\]+', '_').Trim('_')
        Copy-Item -Recurse -Force $s (Join-Path $dest $name)
    }
    Write-Info "collected logs: $((Get-ChildItem -Recurse -File $dest | ForEach-Object Name) -join ', ')"
}

switch ($Step) {
    'baseline' { Step-Baseline }
    'install-wizard' { Step-InstallWizard }
    'install' { Step-Install }
    'connect' { Step-Connect }
    'reboot-prepare' { Step-RebootPrepare }
    'reboot-check' { Step-RebootCheck }
    'routing' { Step-Routing }
    'uninstall' { Step-Uninstall }
    'collect-logs' { Step-CollectLogs }
}
