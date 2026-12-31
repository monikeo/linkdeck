# SPDX-License-Identifier: GPL-3.0-only
# Takes pictures of LinkDeck's screens at given sizes. It does not disturb whoever works at the PC: the
# window takes no focus and stays behind the others, and the mouse is not used. Screens are chosen the way a
# screen reader chooses them. Only the window started here is stopped. An agent must be running, and the
# made-up one (`cargo run -p ld-ui --example stage`) keeps real network names out of the pictures.
param(
    [Parameter(Mandatory)] [string]$Exe,
    [Parameter(Mandatory)] [string]$Out,
    [string[]]$Pages = @('Devices', 'Wi-Fi', 'Bluetooth', 'Sound', 'Ethernet', 'Traffic', 'Health', 'Tools', 'Settings'),
    # Client sizes in units of 1/96 inch.
    [string[]]$Sizes = @('1240x800'),
    [ValidateSet('light', 'dark', 'system')] [string]$Theme = 'system',
    # Names of buttons, tabs or boxes to use on each page before the picture, in this order.
    [string[]]$Press = @(),
    # The time between two of them, for a button that appears only after a search.
    [int]$Between = 200,
    [string]$Type = '',
    [switch]$Flyout,
    # Also puts the sizes of each screen side by side. `Name` is added to the names of these pictures.
    [switch]$Sheets,
    [string]$Name = '',
    [int]$Settle = 900,
    # How far down to scroll before the picture, from 0 to 100.
    [int]$Down = 0,
    [switch]$Tree,
    # Puts the window in front, for a picture with the real backdrop.
    [switch]$Front,
    # Draws the window as on a display at 100%, whatever this display uses. Only for the window started here.
    [switch]$At100
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing
Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @'
using System; using System.Drawing; using System.Runtime.InteropServices; using System.Text; using System.Collections.Generic;
public static class Shoot {
  [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr v);
  [DllImport("user32.dll")] static extern bool EnumWindows(Each e, IntPtr l);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr w, out uint pid);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr w, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr w);
  [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr w, int i);
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr w);
  [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr w, out RECT r);
  [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr w, out RECT r);
  [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr w, IntPtr after, int x, int y, int cx, int cy, uint f);
  [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr w, int a, out RECT r, int n);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  delegate bool Each(IntPtr w, IntPtr l);
  [DllImport("user32.dll")] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr v);
  public static void Unaware() { SetThreadDpiAwarenessContext(new IntPtr(-1)); Plain = true; }
  public static void Aware() { SetProcessDpiAwarenessContext(new IntPtr(-4)); }
  // The flyout is a tool window, and the main window is not.
  public static IntPtr Find(int pid, bool flyout) { IntPtr hit = IntPtr.Zero; EnumWindows((w, l) => { uint p; GetWindowThreadProcessId(w, out p); if (p != pid || !IsWindowVisible(w)) return true; var s = new StringBuilder(80); GetClassName(w, s, 80); if (s.ToString() != "WinUIDesktopWin32WindowClass") return true; if (((GetWindowLong(w, -20) & 0x80) != 0) != flyout) return true; hit = w; return false; }, IntPtr.Zero); return hit; }
  [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr w, IntPtr dc, uint f);
  public static bool Front, Plain;
  public static void Back(IntPtr w) { SetWindowPos(w, new IntPtr(Front ? -1 : 1), 0, 0, 0, 0, 0x13); }
  public static void Place(IntPtr w, double width, double height) { double s = GetDpiForWindow(w) / 96.0; RECT a, c; GetWindowRect(w, out a); GetClientRect(w, out c); int ex = (a.R - a.L) - c.R, ey = (a.B - a.T) - c.B; SetWindowPos(w, new IntPtr(Front ? -1 : 1), 24, 24, (int)(width * s) + ex, (int)(height * s) + ey, 0x10); }
  // Several pictures side by side at half size, to look at a screen in all its widths at once.
  public static void Sheet(string[] files, string path, double scale) { var all = new List<Bitmap>(); int x = 0, h = 0; foreach (var f in files) { var b = new Bitmap(f); all.Add(b); x += (int)(b.Width * scale) + 16; h = Math.Max(h, (int)(b.Height * scale)); } using (var s = new Bitmap(x - 16, h)) { using (var g = Graphics.FromImage(s)) { g.Clear(Color.Gray); g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic; int at = 0; foreach (var b in all) { g.DrawImage(b, at, 0, (int)(b.Width * scale), (int)(b.Height * scale)); at += (int)(b.Width * scale) + 16; b.Dispose(); } } s.Save(path); } }
  public static void Save(IntPtr w, string path) { RECT r; if (Plain) GetWindowRect(w, out r); else DwmGetWindowAttribute(w, 9, out r, 16); using (var b = new Bitmap(r.R - r.L, r.B - r.T)) { using (var g = Graphics.FromImage(b)) { if (Front) g.CopyFromScreen(r.L, r.T, 0, 0, b.Size); else { RECT a; GetWindowRect(w, out a); using (var full = new Bitmap(a.R - a.L, a.B - a.T)) { using (var p = Graphics.FromImage(full)) { var dc = p.GetHdc(); PrintWindow(w, dc, 2); p.ReleaseHdc(dc); } g.DrawImageUnscaled(full, a.L - r.L, a.T - r.T); } } } b.Save(path); } }
}
'@
if ($At100) { $env:__COMPAT_LAYER = 'DPIUNAWARE'; [Shoot]::Unaware() } else { [Shoot]::Aware() }
[Shoot]::Front = $Front
$null = New-Item -ItemType Directory -Force $Out
$A = [Windows.Automation.AutomationElement]; $all = [Windows.Automation.TreeScope]::Descendants
function Find-Named($root, [string]$name) {
    $root.FindFirst($all, (New-Object Windows.Automation.AndCondition @((New-Object Windows.Automation.PropertyCondition $A::NameProperty, $name), (New-Object Windows.Automation.PropertyCondition $A::IsControlElementProperty, $true), (New-Object Windows.Automation.OrCondition @((New-Object Windows.Automation.PropertyCondition $A::IsInvokePatternAvailableProperty, $true), (New-Object Windows.Automation.PropertyCondition $A::IsSelectionItemPatternAvailableProperty, $true))))))
}
function Use-Named($root, [string]$name) {
    $e = Find-Named $root $name
    if (-not $e) { "  there is no '$name'"; return }
    $p = $null
    if ($e.TryGetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern, [ref]$p)) { $p.Select() }
    elseif ($e.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$p)) { $p.Invoke() }
}
function Move-Down($root) {
    $c = New-Object Windows.Automation.PropertyCondition $A::IsScrollPatternAvailableProperty, $true
    foreach ($e in $root.FindAll($all, $c)) {
        $p = $e.GetCurrentPattern([Windows.Automation.ScrollPattern]::Pattern)
        if ($p.Current.VerticallyScrollable) { $p.SetScrollPercent([Windows.Automation.ScrollPattern]::NoScroll, $Down) }
    }
}
function Show-Tree($e, [int]$depth) {
    $c = $e.Current; $line = "{0}{1} `"{2}`"" -f ('  ' * $depth), $c.ControlType.ProgrammaticName.Replace('ControlType.', ''), $c.Name
    if ($c.IsKeyboardFocusable) { $line += ' [tab]' }; if (-not $c.IsEnabled) { $line += ' [off]' }; $line
    $w = [Windows.Automation.TreeWalker]::ControlViewWalker; $x = $w.GetFirstChild($e)
    while ($x) { Show-Tree $x ($depth + 1); $x = $w.GetNextSibling($x) }
}

$start = @("--theme=$Theme", '--no-focus') + $(if (-not $Flyout) { '--page=devices' })
$p = Start-Process $Exe -ArgumentList $start -PassThru
try {
    $w = [IntPtr]::Zero; $t = [Diagnostics.Stopwatch]::StartNew()
    while ($w -eq [IntPtr]::Zero -and $t.ElapsedMilliseconds -lt 15000) { Start-Sleep -Milliseconds 50; $w = [Shoot]::Find($p.Id, $Flyout) }
    if ($w -eq [IntPtr]::Zero) { "The window did not appear."; return }
    [Shoot]::Back($w); $root = $A::FromHandle($w); Start-Sleep -Milliseconds 700
    if ($Flyout) {
        if ($Type) { $box = $root.FindFirst($all, (New-Object Windows.Automation.PropertyCondition $A::ControlTypeProperty, ([Windows.Automation.ControlType]::Edit))); $box.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue($Type) }
        foreach ($b in $Press) { Use-Named $root $b }
        Start-Sleep -Milliseconds $Settle
        [Shoot]::Save($w, "$Out\flyout-$Theme$Name.png"); "flyout-$Theme$Name.png"
        if ($Tree) { Show-Tree $root 0 }
        return
    }
    foreach ($page in $Pages) {
        # The list of screens is there only in a wide window.
        [Shoot]::Place($w, 1240, 800); Start-Sleep -Milliseconds 250
        # Large text folds the list away. Then a second start asks the open window for the page.
        if (Find-Named $root 'Tools') { Use-Named $root $page } else { Start-Process $Exe -ArgumentList "--page=$($page.ToLower().Replace('-', ''))" -Wait }
        Start-Sleep -Milliseconds 200
        foreach ($b in $Press) { Use-Named $root $b; Start-Sleep -Milliseconds $Between }
        $made = @()
        foreach ($size in $Sizes) {
            $x, $y = $size -split 'x'; [Shoot]::Place($w, [double]$x, [double]$y); if ($Down) { Start-Sleep -Milliseconds 300; Move-Down $root }; Start-Sleep -Milliseconds $Settle
            $file = "{0}-{1}-{2}.png" -f $page.ToLower().Replace('-', ''), $size, $Theme
            [Shoot]::Save($w, "$Out\$file"); $made += "$Out\$file"
        }
        if ($Sheets) { $file = "sheet-{0}-{1}{2}.png" -f $page.ToLower().Replace('-', ''), $Theme, $Name; [Shoot]::Sheet([string[]]$made, "$Out\$file", 48 * 2 / [Shoot]::GetDpiForWindow($w)) }
        $file
        if ($Tree) { Show-Tree $root 0 }
    }
} finally {
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
}
