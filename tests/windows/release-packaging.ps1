#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ReleaseDirectory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$verify = Join-Path $repo 'scripts\windows\verify-release.ps1'
$release = (Get-Item -LiteralPath $ReleaseDirectory).FullName
$manifest = [IO.File]::ReadAllText((Join-Path $release 'checksums.txt'))
$null = & $verify -ReleaseDirectory $release -IntegrityOnly -WarningAction SilentlyContinue
$archiveName = $manifest.Trim().Substring(66)
$archive = Join-Path $release $archiveName

Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    $names = @($zip.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
    foreach ($required in @('shellhub-agent.exe', 'install.ps1', 'update.ps1', 'uninstall.ps1',
        'scripts/windows/common.ps1', 'scripts/windows/verify-release.ps1', 'LICENSE.md',
        'docs/windows/README.md', 'docs/windows/installation.md', 'release.json', 'contents.sha256')) {
        if ($names -cnotcontains $required) { throw ('Missing archive entry: ' + $required) }
    }
    foreach ($name in $names) {
        if ($name -match '(^/|^[A-Za-z]:|(^|/)\.\.(/|$)|(^|/)(config\.env|device\.key|\.env|\.local)(/|$)|\.pfx$)') {
            throw ('Unexpected private or unsafe archive entry: ' + $name)
        }
    }
    if (@($names | Select-Object -Unique).Count -ne $names.Count) { throw 'Duplicate archive entries.' }
    $contentEntry = $zip.Entries | Where-Object { $_.FullName -ceq 'contents.sha256' }
    $reader = New-Object IO.StreamReader($contentEntry.Open())
    try { $contents = $reader.ReadToEnd() } finally { $reader.Dispose() }
    $listed = @()
    foreach ($line in @($contents.TrimEnd("`r", "`n") -split '\r?\n')) {
        if ($line -cnotmatch '^([0-9a-f]{64})  (.+)$') { throw 'Invalid content hash entry.' }
        $expected = $Matches[1]; $name = $Matches[2]
        $entry = @($zip.Entries | Where-Object { $_.FullName.Replace('\', '/') -ceq $name })
        if ($entry.Count -ne 1) { throw ('Content entry missing or duplicated: ' + $name) }
        $stream = $entry[0].Open(); $sha = [Security.Cryptography.SHA256]::Create()
        try { $actual = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
        finally { $stream.Dispose(); $sha.Dispose() }
        if ($actual -cne $expected) { throw ('Content hash mismatch: ' + $name) }
        $listed += $name
    }
    if ($listed.Count -ne $names.Count - 1 -or @($listed | Select-Object -Unique).Count -ne $listed.Count) {
        throw 'Content manifest does not cover every payload file exactly once.'
    }
} finally { $zip.Dispose() }

function Assert-ReleaseRejected([scriptblock]$Action, [string]$Reason) {
    try { $null = & $Action } catch {
        if ($_.Exception.Message -like ('*' + $Reason + '*')) { return }
        throw
    }
    throw ('Unsafe release accepted: ' + $Reason)
}

$fixture = Join-Path ([IO.Path]::GetTempPath()) ('ShellHub-Release-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $fixture
$copy = Join-Path $fixture $archiveName
$checksumFile = Join-Path $fixture 'checksums.txt'
$utf8 = New-Object Text.UTF8Encoding($false)
try {
    [IO.File]::Copy($archive, $copy, $false)
    [IO.File]::WriteAllText($checksumFile, $manifest, $utf8)
    Assert-ReleaseRejected { & $verify -ReleaseDirectory $fixture -CertificateIdentity 'https://github.com/example/project/.github/workflows/windows-release.yml@refs/tags/example' } 'Missing Sigstore bundle'
    Assert-ReleaseRejected { & $verify -ReleaseDirectory $fixture } 'Pin the expected publisher'
    $stream = [IO.File]::Open($copy, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $null = $stream.Seek(-1, [IO.SeekOrigin]::End)
        $value = $stream.ReadByte()
        $null = $stream.Seek(-1, [IO.SeekOrigin]::End)
        $stream.WriteByte([byte]($value -bxor 255))
    } finally { $stream.Dispose() }
    Assert-ReleaseRejected { & $verify -ReleaseDirectory $fixture -IntegrityOnly -WarningAction SilentlyContinue } 'Archive SHA256 mismatch'
    [IO.File]::WriteAllText($checksumFile, ('a' * 64) + '  ../outside.zip' + "`n", $utf8)
    Assert-ReleaseRejected { & $verify -ReleaseDirectory $fixture -IntegrityOnly -WarningAction SilentlyContinue } 'Expected exactly one'
    [IO.File]::WriteAllText($checksumFile, $manifest + $manifest, $utf8)
    Assert-ReleaseRejected { & $verify -ReleaseDirectory $fixture -IntegrityOnly -WarningAction SilentlyContinue } 'Expected exactly one'
} finally {
    foreach ($file in @($copy, $checksumFile)) { if (Test-Path -LiteralPath $file) { [IO.File]::Delete($file) } }
    [IO.Directory]::Delete($fixture, $false)
}
Write-Output 'Release packaging checks passed: payload hashes, required files, private-file exclusion, tampering, traversal, duplicate manifest and missing signature.'
