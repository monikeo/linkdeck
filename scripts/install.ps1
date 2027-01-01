# SPDX-License-Identifier: GPL-3.0-only
<#
.SYNOPSIS
Installs LinkDeck, or updates it.

.DESCRIPTION
Without options it needs an administrator. It copies the programs to Program Files, installs the two services,
and adds LinkDeck to the Start menu and to "Installed apps". The guard service stays off until you turn it on.

With -Portable it copies the programs to a folder you choose and changes nothing else. No administrator is
needed. Actions that need the services then say so.

.PARAMETER From
The folder with the built programs. Without it, the script looks beside itself and then in the build folder.

.PARAMETER Portable
The folder for a portable copy.

.PARAMETER AddToPath
Adds LinkDeck to the end of the PATH of this PC, so "ld" works in every terminal. If a compiler on this PC also
brings an "ld", the earlier one in the PATH wins.
#>
[CmdletBinding()]
param([string]$From, [string]$Portable, [switch]$AddToPath)
$ErrorActionPreference = 'Stop'

$programs = 'ld-ui.exe', 'ld-agent.exe', 'ld.exe', 'ld-broker.exe', 'ld-guard.exe'
$small = $programs[0..2]
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LinkDeck'
$menu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'

function Test-Set($folder, $names) { $folder -and -not ($names | Where-Object { -not (Test-Path -LiteralPath (Join-Path $folder $_)) }) }

$needed = if ($Portable) { $small } else { $programs }
$places = if ($From) { @($From) } else {
    $root = Split-Path $PSScriptRoot -Parent
    $built = if (Get-Command cargo -ErrorAction SilentlyContinue) {
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $about = cargo metadata --no-deps --offline --format-version 1 --manifest-path (Join-Path $root 'Cargo.toml') 2>$null
        $ErrorActionPreference = $old
        if ($about) { Join-Path ($about | ConvertFrom-Json).target_directory 'release' }
    }
    @($PSScriptRoot, $root, $built, (Join-Path $root 'target\release'))
}
$source = $places | Where-Object { Test-Set $_ $needed } | Select-Object -First 1
if (-not $source) { throw "The programs are not there. Build them first: cargo build --release --workspace. Looked in: $(($places | Where-Object { $_ }) -join ', ')" }
$source = (Resolve-Path -LiteralPath $source).ProviderPath

if ($Portable) {
    New-Item -ItemType Directory -Force $Portable | Out-Null
    foreach ($p in $small) { Copy-Item -LiteralPath (Join-Path $source $p) -Destination $Portable -Force }
    Write-Output "LinkDeck is in $((Resolve-Path -LiteralPath $Portable).ProviderPath). Start ld-ui.exe there."
    return
}

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This needs an administrator. Open a terminal with "Run as administrator" and start the script again, or use -Portable FOLDER.'
}
if ([Environment]::OSVersion.Version.Build -lt 19044) { throw 'LinkDeck needs Windows 10 version 21H2 or later, or Windows 11.' }

$folder = Join-Path $env:ProgramFiles 'LinkDeck'
New-Item -ItemType Directory -Force $folder | Out-Null

# The new files go beside the old ones first. A full disk or a broken download then stops the update before
# anything has changed.
foreach ($p in $programs) { Copy-Item -LiteralPath (Join-Path $source $p) -Destination (Join-Path $folder "$p.new") -Force }

$guard = Get-Service LinkDeckGuard -ErrorAction SilentlyContinue
$guarding = $guard -and $guard.Status -eq 'Running'
try {
    if (Test-Path (Join-Path $folder 'ld.exe')) {
        # When LinkDeck does not run, `ld` says so as an error, and "Stop" could end the update there.
        $ErrorActionPreference = 'Continue'
        & (Join-Path $folder 'ld.exe') quit 2>$null | Out-Null
        $ErrorActionPreference = 'Stop'
    }
    foreach ($s in 'LinkDeckGuard', 'LinkDeckBroker') {
        if (Get-Service $s -ErrorAction SilentlyContinue) { Stop-Service $s -Force }
    }
    $busy = @()
    foreach ($try in 1..20) {
        # Only ours: the path of every program on the PC takes seconds, and websites do not open meanwhile.
        $busy = @(Get-Process ld, 'ld-*' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith("$folder\", 'OrdinalIgnoreCase') })
        if (-not $busy) { break }
        Start-Sleep -Milliseconds 250
    }
    if ($busy) { throw "LinkDeck still runs for a signed-in user ($(($busy.Name | Sort-Object -Unique) -join ', ')). Quit it from its icon beside the clock, then start this script again." }
    # An update from the window that a power cut stopped would otherwise bring its old files back later.
    Remove-Item (Join-Path $folder 'update.undo') -Force -ErrorAction SilentlyContinue
    foreach ($p in $programs) { Move-Item -LiteralPath (Join-Path $folder "$p.new") -Destination (Join-Path $folder $p) -Force }
    # Before the guard starts again, because Windows gives it its rights at the start.
    & (Join-Path $folder 'ld-broker.exe') install
    if ($LASTEXITCODE) { throw 'The services were not installed.' }
}
finally {
    Remove-Item (Join-Path $folder '*.new') -Force -ErrorAction SilentlyContinue
    # Website lookups go through the guard while it is on, so it must never stay stopped.
    if ($guarding) { Start-Service LinkDeckGuard }
}

foreach ($extra in 'uninstall.ps1', '..\LICENSE', 'LICENSE') {
    $file = Join-Path $PSScriptRoot $extra
    if (Test-Path -LiteralPath $file) { Copy-Item -LiteralPath $file -Destination $folder -Force }
}

$write = Start-Process (Join-Path $folder 'ld-ui.exe') -ArgumentList "`"--start-entry=$menu`"" -Wait -PassThru
if ($write.ExitCode) { Write-Warning 'The Start menu entry was not written. Everything else works.' }

$version = (Get-Item (Join-Path $folder 'ld-ui.exe')).VersionInfo.ProductVersion
$kb = [int]((Get-ChildItem $folder -File | Measure-Object Length -Sum).Sum / 1KB)
New-Item $key -Force | Out-Null
$text = @{
    DisplayName     = 'LinkDeck'
    DisplayVersion  = $version
    DisplayIcon     = (Join-Path $folder 'ld-ui.exe')
    Publisher       = 'The LinkDeck project'
    InstallLocation = $folder
    UninstallString = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $folder 'uninstall.ps1')`""
}
foreach ($n in $text.Keys) { New-ItemProperty $key -Name $n -Value $text[$n] -PropertyType String -Force | Out-Null }
foreach ($n in @{ NoModify = 1; NoRepair = 1; EstimatedSize = $kb }.GetEnumerator()) { New-ItemProperty $key -Name $n.Key -Value $n.Value -PropertyType DWord -Force | Out-Null }

if ($AddToPath) {
    # The raw text keeps parts such as %SystemRoot% as they are.
    $env_key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
    $path = $env_key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    if (($path -split ';') -notcontains $folder) { $env_key.SetValue('Path', "$($path.TrimEnd(';'));$folder", 'ExpandString') }
    $env_key.Close()
}

Write-Output "LinkDeck $version is installed. Open it from the Start menu."
