# Shared functions of the release demonstration's guest steps (tests/installed/vm/demo.py runs them over SSH, elevated).
#
# Every check prints one line: `PASS <id> <evidence>` or `FAIL <id> <evidence>`; `INFO` lines are context. The dashboard
# runs in the signed-in user's session; these functions reach it through WebView2's DevTools port, which WebView2's
# AdditionalBrowserArguments policy opens for `hole.exe` (Set-DevToolsPort), and act on it as its own page does.

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$script:Root = 'C:\demo'
$script:StateFile = Join-Path $Root 'state.json'
$script:HoleExe = 'C:\Program Files\hole\bin\hole.exe'
$script:BridgeLog = 'C:\ProgramData\hole\logs\bridge.log'
$script:DevToolsPort = 9222
# Failure bounds: each is how long a step waits for the product before it reports a FAIL, never a proof of state.
$script:TransitionBound = 90
$script:UiBound = 60
$script:CurlBound = 20
# A wizard page that does not change for this long: an install's progress page is the slowest.
$script:InstallBound = 900

# Output ===============================================================================================================

function Write-Check([string]$Id, [bool]$Ok, [string]$Evidence) {
    $word = if ($Ok) { 'PASS' } else { 'FAIL' }
    [Console]::Out.WriteLine("$word $Id $Evidence")
}

# Straight to the console, not the pipeline: a step function's return value never swallows a line.
function Write-Info([string]$Text) { [Console]::Out.WriteLine("INFO $Text") }

# Run state, shared between steps and across reboots -------------------------------------------------------------------

function Get-DemoState {
    if (-not (Test-Path $StateFile)) { return @{} }
    $parsed = Get-Content -Raw $StateFile | ConvertFrom-Json -AsHashtable
    return $parsed
}

function Set-DemoState([string]$Key, $Value) {
    $state = Get-DemoState
    $state[$Key] = $Value
    $state | ConvertTo-Json -Depth 20 | Set-Content -Encoding utf8 $StateFile
}

# The exit address: which machine a request leaves the internet from ----------------------------------------------------

# The IPv4 address an echo service saw, or `$null` with the error in `$script:LastCurlError`.
function Get-SeenAddress([string]$Url, [switch]$Trace) {
    $out = & curl.exe -4 -s -S --max-time $CurlBound $Url 2>&1
    if ($LASTEXITCODE -ne 0) {
        $script:LastCurlError = "curl exit $LASTEXITCODE`: $(($out | Out-String).Trim())"
        return $null
    }
    $text = ($out | Out-String).Trim()
    if ($Trace) {
        # Cloudflare's /cdn-cgi/trace: one `key=value` per line, the client address under `ip`.
        $line = $text -split "`n" | Where-Object { $_ -like 'ip=*' } | Select-Object -First 1
        if (-not $line) { $script:LastCurlError = "no ip= line in: $text"; return $null }
        return $line.Substring(3).Trim()
    }
    return $text
}

# A label for an address: `server` (the Postern server's exit), `vm` (the guest's own), or the address itself.
function Format-Address([string]$Address) {
    if (-not $Address) { return "none ($script:LastCurlError)" }
    $state = Get-DemoState
    if ($state.ContainsKey('server_ips') -and $state.server_ips -contains $Address) { return 'server' }
    if ($state.ContainsKey('vm_ip') -and $state.vm_ip -eq $Address) { return 'vm' }
    return $Address
}

function Get-LastCurlError { $script:LastCurlError }

function Get-ExitLabel([string]$Url = 'https://api.ipify.org', [switch]$Trace) {
    return Format-Address (Get-SeenAddress $Url -Trace:$Trace)
}

# Logs: what each log gained during a step -----------------------------------------------------------------------------

function Get-GuiLog {
    $user = Get-DemoUser
    return "C:\Users\$($user.Name)\AppData\Local\hole\logs\gui.log"
}

function Get-LogMarks {
    $marks = @{}
    foreach ($path in @($BridgeLog, (Get-GuiLog))) {
        $marks[$path] = if (Test-Path $path) { (Get-Item $path).Length } else { 0 }
    }
    return $marks
}

# The log records each log gained since `$Marks`: objects with File, Level, Target and Text (the header and the first
# lines of the record's fields).
function Get-LogRecords($Marks) {
    $records = @()
    foreach ($path in $Marks.Keys) {
        if (-not (Test-Path $path)) { continue }
        $stream = [System.IO.File]::Open($path, 'Open', 'Read', 'ReadWrite,Delete')
        try {
            $start = [Math]::Min([int64]$Marks[$path], $stream.Length)
            [void]$stream.Seek($start, 'Begin')
            $text = [System.IO.StreamReader]::new($stream).ReadToEnd()
        } finally { $stream.Dispose() }
        $current = $null
        foreach ($line in $text -split "\r?\n") {
            if ($line -cmatch '^\d{4}-\d\d-\d\dT\S+\s+(ERROR|WARN|INFO|DEBUG|TRACE)\s+(\S+?):(?:\s|$)') {
                $current = [pscustomobject]@{ File = (Split-Path -Leaf $path); Level = $Matches[1]; Target = $Matches[2]; Lines = [System.Collections.Generic.List[string]]::new() }
                $current.Lines.Add($line.Trim())
                $records += $current
            } elseif ($current -and $current.Lines.Count -lt 6 -and $line.Trim()) {
                $current.Lines.Add($line.Trim())
            }
        }
    }
    foreach ($r in $records) { $r | Add-Member -NotePropertyName Text -NotePropertyValue ($r.Lines -join ' | ') }
    return $records
}

# FAIL on an ERROR record either log gained since `$Marks`; WARN records of Hole's own code (not a plugin's relayed
# output, which `garter::binary` logs at WARN) are listed as INFO.
function Write-LogCheck([string]$Id, $Marks) {
    $records = @(Get-LogRecords $Marks)
    $errors = @($records | Where-Object Level -eq 'ERROR')
    $warns = @($records | Where-Object { $_.Level -eq 'WARN' -and $_.Target -ne 'garter::binary' })
    foreach ($w in $warns | Select-Object -First 5) { Write-Info "$Id warn: $($w.File): $($w.Text)" }
    if ($warns.Count -gt 5) { Write-Info "$Id warn: $($warns.Count - 5) more WARN record(s)" }
    $evidence = if ($errors.Count) { "$($errors.Count) ERROR record(s): $(($errors | Select-Object -First 2 | ForEach-Object { "$($_.File): $($_.Text)" }) -join ' || ')" } else { "no ERROR record ($($warns.Count) WARN)" }
    Write-Check $Id ($errors.Count -eq 0) $evidence
}

# The signed-in user and their session ---------------------------------------------------------------------------------

function Get-DemoUser {
    $name = (Get-CimInstance Win32_ComputerSystem).UserName
    if (-not $name) { throw 'nobody is signed in at the console' }
    $short = $name.Split('\')[-1]
    return [pscustomobject]@{ Qualified = $name; Name = $short }
}

# Start the installed app in the user's session as a person does from the Start menu. A second start while it runs
# opens the dashboard (the single-instance handoff).
function Start-HoleApp {
    $user = Get-DemoUser
    $task = 'DemoStartHole'
    $action = New-ScheduledTaskAction -Execute $HoleExe
    $principal = New-ScheduledTaskPrincipal -UserId $user.Qualified -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
    Start-ScheduledTask -TaskName $task
}

function Remove-DemoTasks { Get-ScheduledTask -TaskName 'DemoStartHole' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false }

# The integrity level of a process's token: Medium for an app a person starts, High for an elevated one.
function Get-IntegrityLevel([int]$ProcessId) {
    if (-not ('DemoToken' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class DemoToken {
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetTokenInformation(IntPtr t, int cls, IntPtr buf, uint len, out uint ret);
  [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthority(IntPtr sid, uint n);
  [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
  // The RID of the token's mandatory label (0x2000 Medium, 0x3000 High), or -1.
  public static long Level(uint pid) {
    IntPtr p = OpenProcess(0x1000, false, pid); if (p == IntPtr.Zero) return -1;
    IntPtr t; if (!OpenProcessToken(p, 0x8, out t)) { CloseHandle(p); return -1; }
    uint need; GetTokenInformation(t, 25, IntPtr.Zero, 0, out need);
    IntPtr buf = Marshal.AllocHGlobal((int)need);
    try {
      if (!GetTokenInformation(t, 25, buf, need, out need)) return -1;
      IntPtr sid = Marshal.ReadIntPtr(buf);
      int count = Marshal.ReadByte(GetSidSubAuthorityCount(sid));
      return (uint)Marshal.ReadInt32(GetSidSubAuthority(sid, (uint)(count - 1)));
    } finally { Marshal.FreeHGlobal(buf); CloseHandle(t); CloseHandle(p); }
  }
}
'@
    }
    $rid = [DemoToken]::Level([uint32]$ProcessId)
    switch ($rid) { 0x1000 { 'Low' } 0x2000 { 'Medium' } 0x2100 { 'Medium+' } 0x3000 { 'High' } 0x4000 { 'System' } default { "rid $rid" } }
}

# The app processes in the user's session (not the service's).
function Get-AppProcesses { @(Get-CimInstance Win32_Process -Filter "Name='hole.exe'" | Where-Object { $_.SessionId -ne 0 }) }

# An app process, its token's integrity level and its parent: who started it, at which level.
function Format-AppProcess($App) {
    $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($App.ParentProcessId)"
    $by = if ($parent) { "$($parent.Name) pid $($parent.ProcessId) integrity $(Get-IntegrityLevel $parent.ProcessId) session $($parent.SessionId) ($($parent.CommandLine))" } else { "pid $($App.ParentProcessId), exited" }
    "app pid $($App.ProcessId) integrity $(Get-IntegrityLevel $App.ProcessId), parent $by`: $($App.CommandLine)"
}

# The dashboard, through DevTools ==============================================================================================

function Set-DevToolsPort {
    # WebView2 appends the policy's arguments to the app's own for every `hole.exe` that starts after it is set. The
    # `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` user variable did not reach an app started by the Task Scheduler.
    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments'
    New-Item -Force $key | Out-Null
    Set-ItemProperty $key -Name 'hole.exe' -Value "--remote-debugging-port=$DevToolsPort"
}

function Get-DashboardTarget {
    try { $targets = Invoke-RestMethod -TimeoutSec 5 "http://127.0.0.1:$DevToolsPort/json/list" } catch { return $null }
    return $targets | Where-Object { $_.type -eq 'page' -and $_.url -like 'http://tauri.localhost/*' } | Select-Object -First 1
}

# Wait until the dashboard page answers, opening it as a person does when it is not open. Returns $null after the bound.
function Wait-Dashboard {
    $deadline = (Get-Date).AddSeconds($UiBound)
    $opened = $false
    while ((Get-Date) -lt $deadline) {
        $target = Get-DashboardTarget
        if ($target) {
            try {
                $ready = Invoke-Js 'window.__holeUiReady ? window.__holeUiReady().then(r => r.ok) : false' -Target $target
                if ($ready) { Start-ToastRecorder; return $target }
            } catch { }
        } elseif (-not $opened) {
            Start-HoleApp
            $opened = $true
        }
        Start-Sleep -Milliseconds 500
    }
    return $null
}

function Receive-WsMessage([System.Net.WebSockets.ClientWebSocket]$Ws) {
    $buffer = [byte[]]::new(1MB)
    $all = [System.IO.MemoryStream]::new()
    do {
        $segment = [ArraySegment[byte]]::new($buffer)
        $r = $Ws.ReceiveAsync($segment, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
        $all.Write($buffer, 0, $r.Count)
    } while (-not $r.EndOfMessage)
    return [Text.Encoding]::UTF8.GetString($all.ToArray())
}

# Evaluate `$Expression` in the dashboard page and return its value (a promise is awaited). Throws on a JS exception.
function Invoke-Js([string]$Expression, $Target = $null) {
    if (-not $Target) { $Target = Get-DashboardTarget }
    if (-not $Target) { throw 'no dashboard page is open' }
    $ws = [System.Net.WebSockets.ClientWebSocket]::new()
    try {
        [void]$ws.ConnectAsync([uri]$Target.webSocketDebuggerUrl, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
        $request = @{ id = 1; method = 'Runtime.evaluate'; params = @{ expression = $Expression; awaitPromise = $true; returnByValue = $true } } | ConvertTo-Json -Depth 5 -Compress
        $bytes = [Text.Encoding]::UTF8.GetBytes($request)
        [void]$ws.SendAsync([ArraySegment[byte]]::new($bytes), 'Text', $true, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
        while ($true) {
            $reply = Receive-WsMessage $ws | ConvertFrom-Json -AsHashtable
            if ($reply['id'] -eq 1) { break }
        }
    } finally { $ws.Dispose() }
    if ($reply.ContainsKey('error')) { throw "DevTools: $($reply.error.message)" }
    $result = $reply.result
    if ($result.ContainsKey('exceptionDetails')) {
        $detail = $result.exceptionDetails
        $text = if ($detail.ContainsKey('exception') -and $detail.exception.ContainsKey('description')) { $detail.exception.description } else { $detail.text }
        throw "page: $text"
    }
    if ($result.result.ContainsKey('value')) { return $result.result.value }
    return $null
}

# Call one of the dashboard's own Tauri commands, as its page does, with the arguments in `$Arguments`.
function Invoke-HoleCommand([string]$Command, [hashtable]$Arguments = @{}) {
    # The arguments travel as a JS string literal of their JSON, so no character in them is read as JS.
    $literal = ConvertTo-Json -Compress (ConvertTo-Json -Compress -Depth 20 $Arguments)
    $json = Invoke-Js "window.__TAURI_INTERNALS__.invoke('$Command', JSON.parse($literal)).then(v => JSON.stringify(v === undefined ? null : v))"
    if ($null -eq $json) { return $null }
    return $json | ConvertFrom-Json -AsHashtable -Depth 30
}

# Change the person's settings the way the dashboard saves them: read the config, let `$Edit` (JS operating on `c`)
# change it, save the UI-owned fields, apply filters to a running proxy, and reload the page so it shows what was saved.
function Update-Settings([string]$Edit) {
    $js = @"
(async () => {
  const I = window.__TAURI_INTERNALS__.invoke;
  const c = await I('get_config');
  $Edit
  const settings = {
    servers: c.servers.map(({ id, name, server, server_port, method, password, plugin, plugin_opts }) =>
      ({ id, name, server, server_port, method, password, plugin, plugin_opts })),
    selected_server: c.selected_server, local_port: c.local_port, filters: c.filters, on_startup: c.on_startup,
    theme: c.theme, proxy_server_enabled: c.proxy_server_enabled, proxy_socks5: c.proxy_socks5,
    proxy_http: c.proxy_http, dns: c.dns, local_port_http: c.local_port_http,
    diagnostic_plugin_tap: c.diagnostic_plugin_tap,
  };
  await I('save_config', { settings });
  await I('reload_proxy_filters');
  setTimeout(() => location.reload(), 0);
  return true;
})()
"@
    [void](Invoke-Js $js)
    # The reload replaces the page; wait for the new one to say it is ready.
    $deadline = (Get-Date).AddSeconds($UiBound)
    while ((Get-Date) -lt $deadline) {
        try {
            $state = Invoke-Js 'document.readyState === "complete" && window.__holeUiReady ? window.__holeUiReady().then(r => r.ok) : false'
            if ($state) { Start-ToastRecorder; return }
        } catch { }
        Start-Sleep -Milliseconds 300
    }
    throw "the dashboard did not come back ready within $UiBound s of a settings reload"
}

# What the dashboard says the connection is: the status word next to the power button.
function Get-StatusWord { Invoke-Js 'document.getElementById("status-word").textContent.trim()' }

# Record every toast the page shows from now on, so one that has faded is still seen. A reload forgets them.
function Start-ToastRecorder {
    [void](Invoke-Js @'
(() => {
  if (window.__demoToasts) return true;
  window.__demoToasts = [];
  new MutationObserver(ms => { for (const m of ms) for (const n of m.addedNodes)
    if (n.classList && n.classList.contains('toast')) window.__demoToasts.push(n.className + ': ' + n.textContent.trim());
  }).observe(document.body, { childList: true, subtree: true });
  return true;
})()
'@)
}

# The toasts shown since the last call (or since the recorder started), and forget them.
function Get-NewToasts {
    $json = Invoke-Js 'JSON.stringify((window.__demoToasts || []).splice(0))'
    return @($json | ConvertFrom-Json)
}

# The titles of the app's windows other than the dashboard: a native dialog it raised.
function Get-AppDialogs {
    @(Get-Process hole -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -ne 0 -and $_.MainWindowTitle -and $_.MainWindowTitle -ne 'Hole Dashboard' } | ForEach-Object MainWindowTitle)
}

# The words the status shows once a transition has ended.
$script:SettledWords = @('Connected', 'Disconnected', 'Connection failed', 'Disconnect failed')

# Click the power button and wait for the status to settle on a word other than the one it had. Returns the word and
# the seconds it took; the word is `timed out` after the bound.
function Switch-Power {
    $before = Get-StatusWord
    $clock = [Diagnostics.Stopwatch]::StartNew()
    [void](Invoke-Js 'document.getElementById("power-btn").click(), true')
    while ($clock.Elapsed.TotalSeconds -lt $TransitionBound) {
        $word = try { Get-StatusWord } catch { $null }
        if ($word -and $SettledWords -contains $word -and $word -ne $before) {
            return [pscustomobject]@{ Word = $word; Seconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1) }
        }
        Start-Sleep -Milliseconds 100
    }
    return [pscustomobject]@{ Word = "timed out (still '$(Get-StatusWord)')"; Seconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1) }
}

Export-ModuleMember -Function * -Variable Root, HoleExe, BridgeLog, TransitionBound, UiBound, InstallBound
