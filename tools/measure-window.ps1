# SPDX-License-Identifier: GPL-3.0-only
# Measures the LinkDeck window from the outside: cold start, warm opening, memory and idle CPU.
#
# "On screen" means the pixels changed where the flyout opens. The screen is read again and again,
# so each time is accurate to about one frame (16.7 ms at 60 Hz). Only read-only calls are used,
# and only the window started here is stopped.
param(
    [Parameter(Mandatory)] [string]$Exe,
    [string[]]$With = @(),
    [int]$Cold = 5,
    [int]$Warm = 20,
    [switch]$ColdOnly,
    # Only the smoothness of a screen that scrolls. Run the made-up agent with `many beat=20` for it.
    [switch]$SmoothOnly,
    [string]$Page = 'devices',
    # Runs LinkDeck and this script ahead of other programs, for a PC that is busy with something else.
    [switch]$Ahead,
    [string]$Picture = ''
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @'
using System; using System.Diagnostics; using System.Drawing; using System.Runtime.InteropServices; using System.Text; using System.Threading;
public static class Look {
  [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr v);
  [DllImport("user32.dll")] static extern bool EnumWindows(Each e, IntPtr l);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr w, out uint pid);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr w, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr w);
  [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr w, out RECT r);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] static extern bool PostMessage(IntPtr w, uint m, IntPtr a, IntPtr b);
  [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr w, int a, out int v, int n);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  delegate bool Each(IntPtr w, IntPtr l);
  // Starts the program without the detour through the shell, which costs time of its own.
  public static Process Run(string exe, string args) { return Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = false }); }
  public static void Aware() { SetProcessDpiAwarenessContext(new IntPtr(-4)); }
  public static IntPtr Find(int pid) { IntPtr hit = IntPtr.Zero; EnumWindows((w, l) => { uint p; GetWindowThreadProcessId(w, out p); if (p != pid) return true; var s = new StringBuilder(80); GetClassName(w, s, 80); if (s.ToString() != "WinUIDesktopWin32WindowClass") return true; hit = w; return false; }, IntPtr.Zero); return hit; }
  [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr w, int i);
  [DllImport("user32.dll")] static extern IntPtr SendMessageTimeout(IntPtr w, uint m, IntPtr a, IntPtr b, uint f, uint ms, out IntPtr r);
  // The main window. The flyout is a tool window.
  public static IntPtr Big(int pid) { IntPtr hit = IntPtr.Zero; EnumWindows((w, l) => { uint p; GetWindowThreadProcessId(w, out p); if (p != pid || !IsWindowVisible(w) || (GetWindowLong(w, -20) & 0x80) != 0) return true; var s = new StringBuilder(80); GetClassName(w, s, 80); if (s.ToString() != "WinUIDesktopWin32WindowClass") return true; hit = w; return false; }, IntPtr.Zero); return hit; }
  // Asks the window's thread again and again for an answer, and notes how long each one took.
  public static System.Threading.Tasks.Task<double[]> Watch(IntPtr w, int ms) { return System.Threading.Tasks.Task.Factory.StartNew(() => { var all = new System.Collections.Generic.List<double>(); var t = Stopwatch.StartNew(); while (t.ElapsedMilliseconds < ms) { IntPtr r; double at = t.Elapsed.TotalMilliseconds; SendMessageTimeout(w, 0, IntPtr.Zero, IntPtr.Zero, 0, 2000, out r); all.Add(t.Elapsed.TotalMilliseconds - at); Thread.Sleep(2); } return all.ToArray(); }, System.Threading.Tasks.TaskCreationOptions.LongRunning); }
  public static bool Seen(IntPtr w) { int c; DwmGetWindowAttribute(w, 14, out c, 4); return w != IntPtr.Zero && IsWindowVisible(w) && c == 0; }
  public static Rectangle Place(IntPtr w) { RECT r; GetWindowRect(w, out r); return Rectangle.FromLTRB(r.L, r.T, r.R, r.B); }
  public static void Hide(IntPtr w) { PostMessage(w, 0x8000 + 0x4C2, IntPtr.Zero, IntPtr.Zero); }
  public static Bitmap Grab(Rectangle r) { var b = new Bitmap(r.Width, r.Height); using (var g = Graphics.FromImage(b)) g.CopyFromScreen(r.Location, Point.Empty, r.Size); return b; }
  // Every sixth pixel of the area, read in one go.
  public static int[] Points(Rectangle r) { using (var b = Grab(r)) { var d = b.LockBits(new Rectangle(0, 0, r.Width, r.Height), System.Drawing.Imaging.ImageLockMode.ReadOnly, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
    var row = new int[r.Width]; var v = new int[(r.Width / 6) * (r.Height / 6)]; int k = 0;
    for (int y = 0; y < r.Height / 6; y++) { Marshal.Copy(d.Scan0 + y * 6 * d.Stride, row, 0, r.Width); for (int x = 0; x < r.Width / 6; x++) v[k++] = row[x * 6]; }
    b.UnlockBits(d); return v; } }
  public static double Cost(Rectangle r) { var t = Stopwatch.StartNew(); for (int i = 0; i < 20; i++) Points(r); return t.Elapsed.TotalMilliseconds / 20; }  static double Alike(int[] a, int[] b) { int n = 0; for (int i = 0; i < a.Length; i++) if (Math.Abs((a[i] & 255) - (b[i] & 255)) < 12 && Math.Abs((a[i] >> 8 & 255) - (b[i] >> 8 & 255)) < 12) n++; return (double)n / a.Length; }
  static int Light(int c) { return (c & 255) + (c >> 8 & 255) + (c >> 16 & 255); }
  // The share of the finished picture's text, icons and buttons that is there. The background is
  // left out, because its tint changes with the wallpaper and with the focus.
  static double There(int[] now, int[] finished) { var count = new int[766]; foreach (var c in finished) count[Light(c)]++; int back = Array.IndexOf(count, Max(count)); int all = 0, hit = 0;
    for (int i = 0; i < now.Length; i++) { int f = Light(finished[i]); if (Math.Abs(f - back) < 90) continue; all++; if (Math.Abs(Light(now[i]) - f) < 60) hit++; } return all == 0 ? 0 : (double)hit / all; }
  static int Max(int[] v) { int m = 0; foreach (var x in v) if (x > m) m = x; return m; }
  // Milliseconds from `start` until the strip first changes, and until it shows the finished picture.
  public static double[] UntilDrawn(Rectangle strip, int[] finished, Action start, int limit) {
    var before = Points(strip); var t = Stopwatch.StartNew(); start(); double first = -1;
    while (t.ElapsedMilliseconds < limit) { var now = Points(strip); double at = t.Elapsed.TotalMilliseconds;
      if (first < 0 && Alike(now, before) < 0.9) first = at;
      if (There(now, finished) > 0.95) return new[] { first < 0 ? at : first, at }; }
    return new[] { first, -1 }; }}
'@
[Look]::Aware()
if ($Ahead) { (Get-Process -Id $PID).PriorityClass = 'High' }
function Set-Ahead($p) { if ($Ahead) { try { $p.PriorityClass = 'High' } catch { } } }
function Middle($v) { $s = @($v | Where-Object { $_ -ge 0 } | Sort-Object); $s[[int][Math]::Floor(($s.Count - 1) / 2)] }
function Best($v) { $s = @($v | Where-Object { $_ -ge 0 } | Sort-Object); $s[[int][Math]::Floor(($s.Count - 1) / 4)] }
function Worst($v) { ($v | Measure-Object -Maximum).Maximum }
function Memory([int]$id) {
    $p = Get-CimInstance Win32_PerfRawData_PerfProc_Process -Filter "IDProcess=$id"
    [pscustomobject]@{ Private = $p.WorkingSetPrivate / 1MB; Commit = $p.PrivateBytes / 1MB; All = $p.WorkingSet / 1MB }
}
function Wait-For([scriptblock]$what, [int]$ms) { $t = [Diagnostics.Stopwatch]::StartNew(); while ($t.ElapsedMilliseconds -lt $ms) { if (& $what) { return $true }; Start-Sleep -Milliseconds 15 }; $false }
# Uses the window as a person would, through the same door as a screen reader, so the mouse stays put.
function Use-Window([IntPtr]$w) {
    $root = [Windows.Automation.AutomationElement]::FromHandle($w); $all = [Windows.Automation.TreeScope]::Descendants
    $can = { param($what) $root.FindAll($all, (New-Object Windows.Automation.PropertyCondition $what, $true)) }
    foreach ($e in (& $can ([Windows.Automation.AutomationElement]::IsScrollPatternAvailableProperty))) {
        $s = $e.GetCurrentPattern([Windows.Automation.ScrollPattern]::Pattern)
        if ($s.Current.VerticallyScrollable) { foreach ($at in 25, 50, 75, 100, 50, 0) { $s.SetScrollPercent(-1, $at); Start-Sleep -Milliseconds 120 } }
    }
    foreach ($e in (& $can ([Windows.Automation.AutomationElement]::IsValuePatternAvailableProperty))) {
        $v = $e.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern)
        if (-not $v.Current.IsReadOnly) { foreach ($x in 'de', 'device 1', '') { $v.SetValue($x); Start-Sleep -Milliseconds 150 } }
    }
}
function Stop-Window($p) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }; $p.WaitForExit(3000) | Out-Null }

# A window draws a new frame every 16.7 ms at 60 Hz. Its own thread has to answer within that time, or a change
# comes a frame late. Scrolling itself runs in the compositor and goes on even then.
if ($SmoothOnly) {
    $p = Start-Process $Exe -ArgumentList (@("--page=$Page", '--no-focus') + $With) -PassThru; Set-Ahead $p
    if (-not (Wait-For { $script:w = [Look]::Big($p.Id); $script:w -ne [IntPtr]::Zero } 15000)) { "The window did not appear."; Stop-Window $p; return }
    Start-Sleep -Milliseconds 2500
    $root = [Windows.Automation.AutomationElement]::FromHandle($w)
    $s = $root.FindAll([Windows.Automation.TreeScope]::Descendants, (New-Object Windows.Automation.PropertyCondition ([Windows.Automation.AutomationElement]::IsScrollPatternAvailableProperty), $true)) |
        ForEach-Object { $_.GetCurrentPattern([Windows.Automation.ScrollPattern]::Pattern) } | Where-Object { $_.Current.VerticallyScrollable } | Select-Object -First 1
    foreach ($moving in $false, $true) {
        if ($moving -and -not $s) { 'nothing to scroll here'; break }
        $c = (Get-Process -Id $p.Id).TotalProcessorTime.TotalMilliseconds
        $look = [Look]::Watch($w, 6000); $t = [Diagnostics.Stopwatch]::StartNew()
        while ($t.ElapsedMilliseconds -lt 6000) { if ($moving) { $s.SetScrollPercent(-1, 50 - 50 * [Math]::Cos($t.Elapsed.TotalSeconds * 2)) }; Start-Sleep -Milliseconds 12 }
        $all = @($look.Result | Sort-Object); $q = Get-Process -Id $p.Id
        $late = @($all | Where-Object { $_ -gt 16.7 }).Count
        "{0}: answers in {1:n1} ms (median), {2:n1} ms (99 of 100), worst {3:n0} ms; {4} of {5} later than one frame; CPU {6:n1}% of one core" -f $(if ($moving) { 'scrolling' } else { 'standing still' }), (Middle $all), $all[[int]($all.Count * 0.99) - 1], $all[-1], $late, $all.Count, (($q.TotalProcessorTime.TotalMilliseconds - $c) / $t.ElapsedMilliseconds * 100)
    }
    $m = Memory $p.Id; "memory with this screen open: {0:n1} MB private in use, {1:n1} MB committed" -f $m.Private, $m.Commit
    Stop-Window $p; return
}

# Where will it open? One start answers that.
$p = Start-Process $Exe -ArgumentList (@('--no-focus') + $With) -PassThru
if (-not (Wait-For { [Look]::Seen([Look]::Find($p.Id)) } 15000)) { "The window did not appear."; Stop-Window $p; return }
Start-Sleep -Milliseconds 900
$at = [Look]::Place([Look]::Find($p.Id)); "window at $at"
$strip = New-Object Drawing.Rectangle ($at.X, $at.Y, $at.Width, 480); $finished = [Look]::Points($strip)
if ($Picture) { $b = [Look]::Grab($at); $b.Save($Picture); $b.Dispose() }
Stop-Window $p; Start-Sleep -Milliseconds 400
"reading the screen once takes {0:n1} ms" -f [Look]::Cost($strip)

$first = @(); $done = @()
1..$Cold | ForEach-Object {
    $script:p = $null
    $t = [Look]::UntilDrawn($strip, $finished, [Action] { $script:p = [Look]::Run($Exe, ((@('--no-focus') + $With) -join ' ')); Set-Ahead $script:p }, 6000)
    $first += $t[0]; $done += $t[1]; if ($t[1] -lt 0) { "a run that never showed the finished picture" }; Stop-Window $script:p; Start-Sleep -Milliseconds 400
}
$busy = (Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime
"cold start: finished in {0:n0} ms (best quarter {1:n0}, worst {2:n0}), first pixels {3:n0} ms, {4} runs, PC {5}% busy" -f (Middle $done), (Best $done), (Worst $done), (Middle $first), $Cold, $busy

if ($ColdOnly) { return }

$p = Start-Process $Exe -ArgumentList (@('--hidden', '--no-focus') + $With) -PassThru; Set-Ahead $p
$null = Wait-For { [Look]::Find($p.Id) -ne [IntPtr]::Zero } 8000; Start-Sleep -Milliseconds 1500
$w = [Look]::Find($p.Id); "prepared out of sight: seen = $([Look]::Seen($w)), took the focus = $([Look]::GetForegroundWindow() -eq $w)"
$m = Memory $p.Id; "memory, never opened: {0:n1} MB private in use, {1:n1} MB committed" -f $m.Private, $m.Commit
$signal = [Threading.EventWaitHandle]::OpenExisting('Local\LinkDeck.show')
$first = @(); $done = @()
1..$Warm | ForEach-Object {
    $t = [Look]::UntilDrawn($strip, $finished, [Action] { $null = $signal.Set() }, 2000); $first += $t[0]; $done += $t[1]
    [Look]::Hide($w); $null = Wait-For { -not [Look]::Seen($w) } 1000; Start-Sleep -Milliseconds 420
}
"warm opening: the very first {0:n0} ms; after that median {1:n0} ms, worst {2:n0} ms; finished median {3:n0} ms, {4} runs" -f $first[0], (Middle $first[1..($Warm - 1)]), (Worst $first[1..($Warm - 1)]), (Middle $done[1..($Warm - 1)]), $Warm
$null = $signal.Set(); $null = Wait-For { [Look]::Seen($w) } 1000; Start-Sleep -Milliseconds 1500
$m = Memory $p.Id; "memory, open: {0:n1} MB private in use, {1:n1} MB committed, {2:n1} MB with shared" -f $m.Private, $m.Commit, $m.All
Use-Window $w; Start-Sleep -Milliseconds 500; $m = Memory $p.Id; "memory, after scrolling and searching: {0:n1} MB private in use, {1:n1} MB committed" -f $m.Private, $m.Commit
[Look]::Hide($w); Start-Sleep -Milliseconds 500
$c = (Get-Process -Id $p.Id).TotalProcessorTime.TotalMilliseconds; Start-Sleep 8; $q = Get-Process -Id $p.Id; $q.Refresh()
$m = Memory $p.Id; "hidden for 8 s: CPU {0:n1} ms, {1:n1} MB private in use, {2} threads" -f ($q.TotalProcessorTime.TotalMilliseconds - $c), $m.Private, $q.Threads.Count
Stop-Window $p
