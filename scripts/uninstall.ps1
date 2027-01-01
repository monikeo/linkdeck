# SPDX-License-Identifier: GPL-3.0-only
<#
.SYNOPSIS
Removes LinkDeck and leaves the PC as it was before: name servers, block rules, services, Start menu entry.

.PARAMETER DeleteData
Also deletes the history and settings of the person who runs the script. Without it they stay, for a later install.
#>
[CmdletBinding()]
param([switch]$DeleteData)
$ErrorActionPreference = 'Stop'

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # "Installed apps" starts this without administrator rights, so it asks for them itself.
    $again = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($DeleteData) { $again += ' -DeleteData' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $again
    return
}

# A folder in use cannot be deleted.
Set-Location $env:SystemRoot
$folder = Join-Path $env:ProgramFiles 'LinkDeck'
$broker = Join-Path $folder 'ld-broker.exe'

if (Test-Path (Join-Path $folder 'ld.exe')) {
    # Changing a setting starts LinkDeck when it does not run, and that would make a data folder for somebody who
    # never used it. So it is asked only when there is something to switch off.
    $starts = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).LinkDeck
    if ($starts) { & (Join-Path $folder 'ld.exe') settings set start_with_windows false | Out-Null }
    # When LinkDeck does not run, `ld` says so as an error. With "Stop", Windows PowerShell could end this script
    # there, before anything is removed.
    $ErrorActionPreference = 'Continue'
    & (Join-Path $folder 'ld.exe') quit 2>$null | Out-Null
    $ErrorActionPreference = 'Stop'
}
if (Test-Path $broker) {
    # This gives the name servers back first. If it fails, nothing is deleted, so it can run again.
    & $broker uninstall
    if ($LASTEXITCODE) { throw 'The services could not be removed, so LinkDeck stays installed. Restart the PC and try again.' }
}

foreach ($try in 1..20) {
    $busy = @(Get-Process ld, 'ld-*' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith("$folder\", 'OrdinalIgnoreCase') })
    if (-not $busy) { break }
    Start-Sleep -Milliseconds 250
}
if ($busy) { throw "LinkDeck still runs for a signed-in user ($(($busy.Name | Sort-Object -Unique) -join ', ')). Quit it from its icon beside the clock, then start this script again." }

$entry = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\LinkDeck.lnk'
if (Test-Path -LiteralPath $entry) { Remove-Item -LiteralPath $entry -Force }
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LinkDeck'
if (Test-Path $key) { Remove-Item $key -Recurse -Force }

$env_key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
$path = $env_key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
$kept = ($path -split ';' | Where-Object { $_ -ne $folder }) -join ';'
if ($kept -ne $path) { $env_key.SetValue('Path', $kept, 'ExpandString') }
$env_key.Close()

# Only the files that the installer put there. Anything else in the folder belongs to somebody.
$ours = 'ld-ui.exe', 'ld-agent.exe', 'ld.exe', 'ld-broker.exe', 'ld-guard.exe', 'LICENSE', 'uninstall.ps1'
foreach ($f in $ours) { $p = Join-Path $folder $f; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force } }
# What an update left: the files of the version before, its notes, and its working folder.
foreach ($f in $ours) { Remove-Item (Join-Path $folder "$f.old?") -Force -ErrorAction SilentlyContinue }
foreach ($f in 'update.undo', 'update.lock') { Remove-Item (Join-Path $folder $f) -Force -ErrorAction SilentlyContinue }
$rest = Join-Path $folder 'update'
if (Test-Path -LiteralPath $rest) { Remove-Item -LiteralPath $rest -Recurse -Force }
if ((Test-Path $folder) -and -not (Get-ChildItem $folder -Force)) { Remove-Item $folder -Force }

$data = Join-Path $env:LOCALAPPDATA 'LinkDeck'
if ($DeleteData -and (Test-Path $data)) { Remove-Item -LiteralPath $data -Recurse -Force }
Write-Output "LinkDeck is removed.$(if (-not $DeleteData -and (Test-Path $data)) { " Your history and settings are still in $data." })"
