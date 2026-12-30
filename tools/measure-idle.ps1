# SPDX-License-Identifier: GPL-3.0-only
# Counts how often idle programs wake up: context switches, CPU time and memory over a quiet period.
#   .\tools\measure-idle.ps1 -Kinds bluetooth,radio        one copy of the ld-win example per kind
#   .\tools\measure-idle.ps1 -Id 1234                      a program that runs already
param([string]$Exe, [string[]]$Kinds = @(), [int[]]$Id = @(), [int]$Settle = 8, [int]$Seconds = 30, [switch]$Threads)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class Switches {
  [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int c, IntPtr p, int n, out int need);
  [DllImport("ntdll.dll")] static extern int NtQueryInformationThread(IntPtr t, int c, out long v, int n, IntPtr need);
  [DllImport("kernel32.dll")] static extern IntPtr OpenThread(uint access, bool inherit, int id);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll")] static extern int GetThreadDescription(IntPtr t, out IntPtr text);
  // The name a thread gave itself, or the module it started in.
  public static string Name(int pid, long id) {
    IntPtr t = OpenThread(0x1840, false, (int)id), text; long start; if (t == IntPtr.Zero) return "ended";
    try {
      if (GetThreadDescription(t, out text) >= 0) { string s = Marshal.PtrToStringUni(text); if (!string.IsNullOrEmpty(s)) return s; }
      if (NtQueryInformationThread(t, 9, out start, 8, IntPtr.Zero) == 0)
        foreach (System.Diagnostics.ProcessModule m in System.Diagnostics.Process.GetProcessById(pid).Modules)
          if (start >= m.BaseAddress.ToInt64() && start < m.BaseAddress.ToInt64() + m.ModuleMemorySize) return m.ModuleName + "+0x" + (start - m.BaseAddress.ToInt64()).ToString("X");
      return "?";
    } finally { CloseHandle(t); }
  }
  // Thread number -> context switches, for the processes asked about. Offsets are those of 64-bit Windows.
  public static Dictionary<int, Dictionary<long, long[]>> Read(int[] ids) {
    int size = 4 << 20, need; IntPtr p; var want = new HashSet<int>(ids);
    while (true) { p = Marshal.AllocHGlobal(size); int rc = NtQuerySystemInformation(5, p, size, out need); if (rc == 0) break; Marshal.FreeHGlobal(p); if (rc != unchecked((int)0xC0000004)) throw new Exception("0x" + rc.ToString("X")); size = need + (1 << 20); }
    var all = new Dictionary<int, Dictionary<long, long[]>>();
    for (long at = p.ToInt64(); ; ) {
      int next = Marshal.ReadInt32((IntPtr)at), n = Marshal.ReadInt32((IntPtr)(at + 4)), pid = (int)Marshal.ReadInt64((IntPtr)(at + 0x50));
      if (want.Contains(pid)) { var t = new Dictionary<long, long[]>(); for (int i = 0; i < n; i++) { long x = at + 0x100 + i * 0x50L; t[Marshal.ReadInt64((IntPtr)(x + 0x30))] = new long[] { (uint)Marshal.ReadInt32((IntPtr)(x + 0x40)), Marshal.ReadInt64((IntPtr)x) + Marshal.ReadInt64((IntPtr)(x + 8)) }; } all[pid] = t; }
      if (next == 0) break; at += next;
    }
    Marshal.FreeHGlobal(p); return all;
  }
}
'@

$started = @()
try {
    $names = @{}
    foreach ($k in $Kinds) { $p = Start-Process $Exe -ArgumentList $k -PassThru -WindowStyle Hidden; $started += $p; $names[$p.Id] = $k }
    foreach ($i in $Id) { $names[$i] = (Get-Process -Id $i).ProcessName }
    $ids = [int[]]$names.Keys
    Start-Sleep $Settle
    $a = [Switches]::Read($ids); $clock = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep $Seconds
    $b = [Switches]::Read($ids); $minutes = $clock.Elapsed.TotalMinutes
    foreach ($i in $ids | Sort-Object { $names[$_] }) {
        if (-not $b.ContainsKey($i)) { "{0,-12} ended early" -f $names[$i]; continue }
        $rows = foreach ($t in $b[$i].Keys) { $old = if ($a[$i].ContainsKey($t)) { $a[$i][$t] } else { 0, 0 }; [pscustomobject]@{ Thread = $t; PerMinute = ($b[$i][$t][0] - $old[0]) / $minutes; Cpu = ($b[$i][$t][1] - $old[1]) / 1e7 } }
        $cpu = ($rows | Measure-Object Cpu -Sum).Sum / $clock.Elapsed.TotalSeconds / [Environment]::ProcessorCount * 100
        "{0,-12} {1,7:N0} wake-ups a minute  {2:N4}% of the PC  {3,3} threads  {4:N1} MB" -f $names[$i], ($rows | Measure-Object PerMinute -Sum).Sum, $cpu, @($rows).Count, ((Get-Process -Id $i).PrivateMemorySize64 / 1MB)
        if ($Threads) { $rows | Where-Object PerMinute -gt 0 | Sort-Object PerMinute -Descending | Select-Object -First 5 | ForEach-Object { "    {0,6:N0} a minute: {1}" -f $_.PerMinute, [Switches]::Name($i, $_.Thread) } }
    }
} finally { $started | ForEach-Object { if (-not $_.HasExited) { Stop-Process -Id $_.Id -Force } } }
