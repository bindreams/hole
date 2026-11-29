# Pressing controls of another program's windows, as a person at the desktop does. Shared by the guest scripts that
# drive Windows Installer's dialogs and Settings; works in Windows PowerShell 5.1 and PowerShell 7.
#
# Windows Installer's dialogs are plain Win32 controls that UI Automation sees only as panes with no Invoke or Toggle
# pattern. UI Automation finds them (name, class, enabled state, rectangle); a click is a real mouse click at the
# control's centre (Push-Control), or the message a click sends (`[DemoWin]::ClickIn`).

Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
if (-not ('DemoWin' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class DemoWin {
  delegate bool Proc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(Proc p, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, Proc p, IntPtr l);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr w, StringBuilder l);
  [DllImport("user32.dll")] static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] static extern uint SendInput(uint n, Input[] inputs, int size);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [StructLayout(LayoutKind.Sequential)] struct MouseInput { public int dx, dy; public uint data, flags, time; public IntPtr extra; }
  [StructLayout(LayoutKind.Sequential)] struct Input { public uint type; public MouseInput mi; }
  static string Text(IntPtr h) { var b = new StringBuilder(1024); SendMessageW(h, 0x000D, (IntPtr)b.Capacity, b); return b.ToString().Replace("&", ""); }
  // Clicks the control named `label` in a visible window of the processes; returns the window's title, or null.
  public static string ClickIn(uint[] pids, string label) {
    string done = null;
    EnumWindows((h, l) => {
      uint pid; GetWindowThreadProcessId(h, out pid);
      if (Array.IndexOf(pids, pid) < 0 || !IsWindowVisible(h)) return true;
      string title = Text(h);
      EnumChildWindows(h, (c, l2) => {
        if (done != null) return false;
        if (Text(c) == label) { SendMessageW(c, 0x00F5, IntPtr.Zero, IntPtr.Zero); done = title; return false; }
        return true; }, IntPtr.Zero);
      return done == null; }, IntPtr.Zero);
    return done;
  }
  // Whether a check box is ticked (BM_GETCHECK).
  public static bool IsChecked(IntPtr h) { return SendMessageW(h, 0x00F0, IntPtr.Zero, IntPtr.Zero) == (IntPtr)1; }
  // A left click at screen point (x, y); false when Windows took none of the input (UIPI drops input to a window above
  // the caller's integrity level without saying so, so a true here is not proof that the window got the click).
  public static bool Click(int x, int y) {
    SetCursorPos(x, y);
    var inputs = new Input[2];
    inputs[0].mi.flags = 0x0002; // MOUSEEVENTF_LEFTDOWN
    inputs[1].mi.flags = 0x0004; // MOUSEEVENTF_LEFTUP
    return SendInput(2, inputs, Marshal.SizeOf(typeof(Input))) == 2;
  }
}
'@
}

$script:AE = [System.Windows.Automation.AutomationElement]
$script:Scope = [System.Windows.Automation.TreeScope]

# The top-level windows of the processes `$ProcessIds`, as UI Automation elements.
function Get-ProcessWindows([int[]]$ProcessIds) {
    @($AE::RootElement.FindAll($Scope::Children, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $ProcessIds -contains $_.Current.ProcessId })
}

# The Win32 controls of `$Window`: objects with Name, Class (`Button`, `Static`, ...), Enabled and the element itself.
function Get-WindowControls($Window) {
    @($Window.FindAll($Scope::Descendants, [System.Windows.Automation.Condition]::TrueCondition) | ForEach-Object {
        [pscustomobject]@{ Name = $_.Current.Name; Class = $_.Current.ClassName; Enabled = $_.Current.IsEnabled; Element = $_ }
    })
}

# Bring the control's window to the front and click the control's centre with the mouse.
function Push-Control($Window, $Control) {
    [void][DemoWin]::SetForegroundWindow([IntPtr]$Window.Current.NativeWindowHandle)
    $r = $Control.Element.Current.BoundingRectangle
    if (-not [DemoWin]::Click([int]($r.X + $r.Width / 2), [int]($r.Y + $r.Height / 2))) { throw "Windows took no input for the click on '$($Control.Name)'" }
}

Export-ModuleMember -Function Get-ProcessWindows, Get-WindowControls, Push-Control
