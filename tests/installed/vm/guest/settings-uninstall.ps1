# Runs in the signed-in user's session (Windows PowerShell 5.1, started by a scheduled task): uninstall Hole from
# Settings > Apps > Installed apps the way a person does: search for it, More options, Uninstall, confirm Uninstall.
# Then it answers Windows Installer's dialogs with their default (OK) until -StopFile exists. Writes what it did to
# -Log and the word DONE or FAILED as the last line. It runs elevated: the installer's windows are elevated, and UI
# Automation cannot press a button of a window above its own integrity level.
param([Parameter(Mandatory)][string]$Log, [Parameter(Mandatory)][string]$StopFile, [int]$BoundSeconds = 120)
$ErrorActionPreference = 'Stop'
$CloseApps = 'Automatically close applications and attempt to restart them after setup is complete.'
function Say($line) { Add-Content -LiteralPath $Log -Value $line }
try {
    Import-Module (Join-Path $PSScriptRoot 'Uia.psm1') -Force
    $AE = [System.Windows.Automation.AutomationElement]
    $Scope = [System.Windows.Automation.TreeScope]
    $root = $AE::RootElement
    function Named($name) { New-Object System.Windows.Automation.PropertyCondition($AE::NameProperty, $name) }
    # Failure bound on each element appearing: Settings is a separate app that may never show it.
    function Until($what, [scriptblock]$probe) {
        $deadline = (Get-Date).AddSeconds($BoundSeconds)
        while ((Get-Date) -lt $deadline) {
            $value = & $probe
            if ($value) { return $value }
            Start-Sleep -Milliseconds 500
        }
        throw "gave up after $BoundSeconds s waiting for $what"
    }
    function Invoke-Element($element) {
        $pattern = $null
        if ($element.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) { $pattern.Invoke(); return }
        if ($element.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$pattern)) { $pattern.Expand(); return }
        throw "'$($element.Current.Name)' can be neither invoked nor expanded"
    }

    Start-Process 'ms-settings:appsfeatures'
    $window = Until 'the Settings window' { $root.FindFirst($Scope::Children, (Named 'Settings')) }
    Say 'settings window open'
    # The installed-apps list's own filter box (the window's other Edit is the find-a-setting search).
    $search = Until 'the app search box' {
        $window.FindFirst($Scope::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, 'SystemSettings_StorageSense_AppSizesListFilter_DisplayStringValue')))
    }
    $value = $null
    [void]$search.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$value)
    $value.SetValue('Hole')
    Say "searched in '$($search.Current.Name)'"
    # The app's row holds a More options button; its name, as Settings gives it, mentions the app.
    $more = Until "Hole's More options button" {
        $window.FindAll($Scope::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, 'AppOptionsButton'))) | Where-Object {
            $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
            $parent = $walker.GetParent($_)
            $parent -and ($parent.FindAll($Scope::Descendants, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.Name -eq 'Hole' })
        } | Select-Object -First 1
    }
    Invoke-Element $more
    Say 'opened More options'
    $item = Until 'the Uninstall menu item' {
        $root.FindAll($Scope::Descendants, (Named 'Uninstall')) | Where-Object { $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::MenuItem } | Select-Object -First 1
    }
    Invoke-Element $item
    Say 'chose Uninstall'
    $confirm = Until 'the confirming Uninstall button' {
        $root.FindAll($Scope::Descendants, (Named 'Uninstall')) | Where-Object { $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button } | Select-Object -First 1
    }
    Invoke-Element $confirm
    Say 'confirmed Uninstall'
    # Windows Installer's controls are not UI Automation buttons: press them with the window message a click sends.
    while (-not (Test-Path $StopFile)) {
        $ids = [uint32[]]@(Get-Process msiexec -ErrorAction SilentlyContinue | ForEach-Object Id)
        # Restart Manager's dialog: its OK does nothing until a choice is made; take the one the person is offered first.
        [void][DemoWin]::ClickIn($ids, $CloseApps)
        $pressed = [DemoWin]::ClickIn($ids, 'OK')
        if ($pressed) { Say "pressed OK in '$pressed'" }
        Start-Sleep -Milliseconds 500
    }
    Say 'DONE'
} catch {
    Say "error: $($_.Exception.Message)"
    Say 'FAILED'
}
