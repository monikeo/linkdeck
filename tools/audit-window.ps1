# SPDX-License-Identifier: GPL-3.0-only
# Checks every screen the way a screen reader sees it, at several widths: each control needs a name, no two
# buttons on a screen may share one, nothing may be cut off at the side, and the title starts at the same place
# on every screen. It opens every "Show details of" first. The window takes no focus. Run it with the made-up agent (`cargo run -p ld-ui --example stage`).
param(
    [Parameter(Mandatory)] [string]$Exe,
    [int[]]$Widths = @(380, 700, 1240, 1440),
    [int]$Height = 900,
    [switch]$Closed
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Win {
  [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr v);
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr w);
  [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr w, IntPtr after, int x, int y, int cx, int cy, uint f);
  public static void Aware() { SetProcessDpiAwarenessContext(new IntPtr(-4)); }
  public static void Place(IntPtr w, int width, int height) { double s = GetDpiForWindow(w) / 96.0; SetWindowPos(w, new IntPtr(1), 24, 24, (int)(width * s), (int)(height * s), 0x10); }
}
'@
[Win]::Aware()
$A = [Windows.Automation.AutomationElement]; $T = [Windows.Automation.ControlType]
$below = [Windows.Automation.TreeScope]::Descendants
$controls = New-Object Windows.Automation.PropertyCondition $A::IsControlElementProperty, $true
$pages = 'Devices', 'Wi-Fi', 'Bluetooth', 'Sound', 'Ethernet', 'Traffic', 'Health', 'Tools', 'Settings'
$names = @{ 'Devices' = 'devices'; 'Wi-Fi' = 'wifi' }
$cache = New-Object Windows.Automation.CacheRequest
foreach ($p in $A::NameProperty, $A::ControlTypeProperty, $A::BoundingRectangleProperty, $A::IsKeyboardFocusableProperty, $A::IsOffscreenProperty, $A::IsEnabledProperty, $A::ClassNameProperty) { $cache.Add($p) }
$cache.AutomationElementMode = 'Full'

$faults = 0; $seen = 0; $starts = @{}
foreach ($page in $pages) {
    $id = $page.ToLower().Replace('-', '')
    $p = Start-Process $Exe -ArgumentList "--page=$id", '--no-focus', '--theme=light' -PassThru
    try {
        $root = $null
        foreach ($try in 1..80) {
            Start-Sleep -Milliseconds 100
            $mine = New-Object Windows.Automation.AndCondition @((New-Object Windows.Automation.PropertyCondition $A::ProcessIdProperty, $p.Id), (New-Object Windows.Automation.PropertyCondition $A::ClassNameProperty, 'WinUIDesktopWin32WindowClass'))
            $root = $A::RootElement.FindAll('Children', $mine) | Where-Object { $_.Current.Name -like '*LinkDeck*' -and $_.Current.BoundingRectangle.Width -gt 0 -and $_.FindFirst($below, (New-Object Windows.Automation.PropertyCondition $A::NameProperty, $page)) } | Select-Object -First 1
            if ($root) { break }
        }
        if (-not $root) { "${page}: the window did not open"; $faults++; continue }
        $handle = [IntPtr]$root.Current.NativeWindowHandle
        $opened = $false
        foreach ($w in $Widths) {
            [Win]::Place($handle, $w, $Height); Start-Sleep -Milliseconds 500
            if (-not $opened -and -not $Closed) {
                foreach ($b in $root.FindAll($below, (New-Object Windows.Automation.PropertyCondition $A::ControlTypeProperty, $T::Button))) {
                    if ($b.Current.Name -like 'Show details of*') { try { $b.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() } catch { }; Start-Sleep -Milliseconds 60 }
                }
                Start-Sleep -Milliseconds 700; $opened = $true
            }
            $act = $cache.Activate()
            $found = @($root.FindAll($below, $controls)); $act.Dispose()
            $edge = $root.Current.BoundingRectangle
            $seen += $found.Count
            $buttons = @{}
            foreach ($e in $found) {
                $c = $e.Cached; $kind = $c.ControlType.ProgrammaticName.Replace('ControlType.', '')
                if ($kind -in 'ScrollBar', 'Thumb', 'TitleBar', 'Pane', 'Window', 'Custom', 'Group' -or $c.ClassName -eq 'ScrollViewer') { continue }
                if ($c.IsKeyboardFocusable -and -not $c.Name) { "$page $($w): a $kind without a name ($($c.ClassName))"; $faults++ }
                if ($kind -eq 'Button' -and $c.Name) { $buttons[$c.Name] = 1 + $buttons[$c.Name] }
                $r = $c.BoundingRectangle
                if (-not $r.IsEmpty -and $r.Width -gt 0 -and ($r.Right -gt $edge.Right + 1 -or $r.Left -lt $edge.Left - 1)) { "$page $($w): cut off at the side: $kind '$($c.Name)'"; $faults++ }
            }
            # Windows trims a rectangle at the edge of what holds it, so a tab that is cut off ends where its bar ends.
            $bar = $found | Where-Object { $_.Cached.ClassName -like '*SelectorBar' } | Select-Object -First 1
            if ($bar) { foreach ($e in $found) { if ($e.Cached.ClassName -like '*SelectorBarItem' -and ($e.Cached.IsOffscreen -or $e.Cached.BoundingRectangle.Right -ge $bar.Cached.BoundingRectangle.Right - 1)) { "$page $($w): the tab '$($e.Cached.Name)' is cut off"; $faults++ } } }
            $title = $found | Where-Object { $_.Cached.Name -eq $page -and $_.Cached.ControlType -eq $T::Text } | Sort-Object { $_.Cached.BoundingRectangle.Height } | Select-Object -Last 1
            if ($title) {
                $x = [int]($title.Cached.BoundingRectangle.Left - $edge.Left)
                if (-not $starts.ContainsKey($w)) { $starts[$w] = $x } elseif ([Math]::Abs($starts[$w] - $x) -gt 3) { "$page $($w): the title starts at $x, on the first screen at $($starts[$w])"; $faults++ }
            } else { "$page $($w): no title found"; $faults++ }
            foreach ($n in $buttons.Keys) { if ($buttons[$n] -gt 1) { "$page $($w): $($buttons[$n]) buttons are called '$n'"; $faults++ } }
        }
    }
    finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; [void]$p.WaitForExit(5000) }
}
"$seen controls checked on $($pages.Count) screens at $($Widths -join ', ') wide: $faults faults"
if ($faults) { exit 1 }
