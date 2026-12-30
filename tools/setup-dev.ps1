# SPDX-License-Identifier: GPL-3.0-only
# Prepares a PC that has only the x86_64-pc-windows-gnu Rust toolchain: no Visual Studio, no MinGW.
# It writes helper files to ~\.cache\linkdeck-tools and a git-ignored .cargo\config.toml.
# With Visual Studio's build tools installed you do not need this script. See docs\building.md.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$cache = Join-Path $env:USERPROFILE '.cache'
$tools = Join-Path $cache 'linkdeck-tools'
New-Item -ItemType Directory -Force $tools | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding $false

$hostLine = (rustc -vV | Select-String '^host: ').ToString()
if ($hostLine -notmatch 'windows-gnu$') { throw "This script is only for the windows-gnu toolchain. Yours is $hostLine." }

# 1. A stand-in for dlltool, built from source in this folder.
rustc -O --edition 2024 (Join-Path $PSScriptRoot 'gnu-dlltool.rs') -o (Join-Path $tools 'dlltool.exe')
if ($LASTEXITCODE) { throw 'The helper did not compile.' }

# 2. An import library for the SQLite that Windows ships, so no C compiler is needed.
cargo fetch --manifest-path (Join-Path $root 'Cargo.toml')
$registry = Join-Path $env:USERPROFILE '.cargo\registry\src'
$bindings = Get-ChildItem $registry -Directory | ForEach-Object { Get-ChildItem $_.FullName -Directory -Filter 'libsqlite3-sys-*' } |
    Sort-Object LastWriteTime | Select-Object -Last 1 | ForEach-Object { Get-ChildItem (Join-Path $_.FullName 'bindgen-bindings') -Filter 'bindgen_3*.rs' } | Select-Object -First 1
$names = [regex]::Matches([IO.File]::ReadAllText($bindings.FullName), 'pub fn (sqlite3_\w+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
$def = Join-Path $tools 'winsqlite3.def'
[IO.File]::WriteAllText($def, "EXPORTS`n" + (($names | ForEach-Object { "    $_" }) -join "`n") + "`n", $utf8)
& (Join-Path $tools 'dlltool.exe') -d $def -D winsqlite3.dll -l (Join-Path $tools 'libsqlite3.a') -m 'i386:x86-64'
if ($LASTEXITCODE) { throw 'The SQLite import library was not made.' }

# 3. Tell cargo about both, and keep build output out of synced folders.
$t = $tools.Replace('\', '/')
$config = @"
# Written by tools/setup-dev.ps1. Local to this PC and git-ignored.
[build]
target-dir = "$($cache.Replace('\', '/'))/linkdeck-target"
jobs = 8

[env]
SQLITE3_LIB_DIR = "$t"

[target.x86_64-pc-windows-gnu]
linker = "rust-lld"
rustflags = ["-Cdlltool=$t/dlltool.exe", "-Clinker-flavor=ld.lld"]
"@
New-Item -ItemType Directory -Force (Join-Path $root '.cargo') | Out-Null
[IO.File]::WriteAllText((Join-Path $root '.cargo\config.toml'), $config, $utf8)
Write-Output "Ready. Try: cargo test"
