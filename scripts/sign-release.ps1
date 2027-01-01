# SPDX-License-Identifier: GPL-3.0-only
<#
.SYNOPSIS
Signs the checksums of a draft release, so LinkDeck can install it with one click. For the maintainer only.

.DESCRIPTION
GitHub builds a release, but it does not have the key. So nobody who gets into the GitHub account alone can send
programs to the PCs that update themselves.

With -NewKey it makes the key once, in Windows' own key store of the person who runs the script. The key never
leaves that store, and Windows asks for permission each time it is used. The script prints the public half, which
belongs into crates\ld-core\src\update.rs. If the PC is lost, the key is lost too: then a new one goes into a new
version, and everybody installs that version by hand.

With a tag such as v0.2.0 it downloads the files of that draft, checks that GitHub built them from the commit that
carries the tag on this PC, and that the checksums fit. Then it signs the list and adds the signature to the
draft. Publish the draft afterwards. Run it from the clone in which you made the tag.

.PARAMETER Tag
The tag of the draft release.

.PARAMETER NewKey
Makes the key. It stops if there is one already.
#>
[CmdletBinding(DefaultParameterSetName = 'Sign')]
param(
    [Parameter(Mandatory, Position = 0, ParameterSetName = 'Sign')][ValidatePattern('^v\d+\.\d+\.\d+$')][string]$Tag,
    [Parameter(Mandatory, ParameterSetName = 'Key')][switch]$NewKey
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Core
$keyName = 'LinkDeck releases'
$repo = 'monikeo/linkdeck'
$there = [Security.Cryptography.CngKey]::Exists($keyName)

# The last 64 bytes of the public blob are the two numbers that LinkDeck compares with.
function Get-PublicHalf($key) {
    $blob = $key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    -join ($blob[8..71] | ForEach-Object { $_.ToString('x2') })
}

if ($NewKey) {
    if ($there) { throw "There is a key called '$keyName' already. Its public half is $(Get-PublicHalf ([Security.Cryptography.CngKey]::Open($keyName)))" }
    $how = New-Object Security.Cryptography.CngKeyCreationParameters
    $how.KeyUsage = [Security.Cryptography.CngKeyUsages]::Signing
    $how.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
    $how.UIPolicy = New-Object Security.Cryptography.CngUIPolicy([Security.Cryptography.CngUIProtectionLevels]::ProtectKey, $keyName, 'Signs new versions of LinkDeck.')
    $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, $keyName, $how)
    Write-Output 'The key is made. Put this public half into KEY in crates\ld-core\src\update.rs:'
    Write-Output (Get-PublicHalf $key)
    return
}

if (-not $there) { throw 'This Windows account has no key for releases. Make one with -NewKey.' }
# The tag on GitHub could have been moved to other source. The one in this clone says what was meant.
$commit = git -C $PSScriptRoot rev-parse --verify --quiet "refs/tags/$Tag^{commit}"
if ($LASTEXITCODE -or $commit -notmatch '^[0-9a-f]{40}$') { throw "This clone has no tag $Tag. Make the tag here, and push it from here." }
$folder = Join-Path ([IO.Path]::GetTempPath()) "linkdeck-sign-$([guid]::NewGuid().ToString('n'))"
New-Item -ItemType Directory $folder | Out-Null
try {
    gh release download $Tag --repo $repo --dir $folder
    if ($LASTEXITCODE) { throw 'The draft could not be downloaded.' }
    # Exactly these bytes are checked and signed.
    $list = [IO.File]::ReadAllBytes((Join-Path $folder 'SHA256SUMS.txt'))
    $wanted = 'arm64', 'source', 'x64' | ForEach-Object { "LinkDeck-$Tag-$_.zip" }
    $sums = @{}
    foreach ($line in [Text.Encoding]::UTF8.GetString($list).TrimEnd("`n").Split("`n")) {
        # A line that only LinkDeck understands, and not this script, would be signed without a check.
        if ($line -cnotmatch '^([0-9a-f]{64}) [ *](?:\./)?(\S+)\z') { throw "The list has an odd line: $line" }
        if ($wanted -cnotcontains $Matches[2] -or $sums[$Matches[2]]) { throw "The list names $($Matches[2]), which does not belong there." }
        $sums[$Matches[2]] = $Matches[1]
    }
    foreach ($name in $wanted) {
        $zip = Join-Path $folder $name
        if (-not $sums[$name] -or -not (Test-Path -LiteralPath $zip)) { throw "$name is missing in the draft or in its list." }
        if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $sums[$name]) { throw "$name has another checksum than the list says." }
        gh attestation verify $zip --repo $repo --source-ref "refs/tags/$Tag" --source-digest $commit --signer-workflow "$repo/.github/workflows/release.yml" | Out-Null
        if ($LASTEXITCODE) { throw "GitHub does not confirm that it built $name from commit $commit." }
    }
    $signer = New-Object Security.Cryptography.ECDsaCng([Security.Cryptography.CngKey]::Open($keyName))
    $signer.HashAlgorithm = [Security.Cryptography.CngAlgorithm]::Sha256
    $signature = Join-Path $folder 'SHA256SUMS.txt.sig'
    [IO.File]::WriteAllBytes($signature, $signer.SignData($list))
    gh release upload $Tag $signature --repo $repo --clobber
    if ($LASTEXITCODE) { throw 'The signature could not be added to the draft.' }
    Write-Output "$Tag is signed. Look at the draft once more, and then publish it."
}
finally {
    Remove-Item -LiteralPath $folder -Recurse -Force
}