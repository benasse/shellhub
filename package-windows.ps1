#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$')]
    [string]$Version,
    [string]$BinaryPath = '',
    [string]$OutputDirectory = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = $PSScriptRoot
if (!$BinaryPath) { $BinaryPath = Join-Path $repo 'artifacts\windows\shellhub-agent.exe' }
if (!$OutputDirectory) { $OutputDirectory = Join-Path $repo 'artifacts\windows\releases' }
$binary = (Get-Item -LiteralPath $BinaryPath -ErrorAction Stop).FullName
$release = Join-Path ([IO.Path]::GetFullPath($OutputDirectory)) $Version
if (Test-Path -LiteralPath $release) { throw 'Release directory already exists; preserve it and choose a new output directory or version.' }

$start = New-Object Diagnostics.ProcessStartInfo
$start.FileName = $binary
$start.Arguments = '-version'
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
$probe = New-Object Diagnostics.Process
$probe.StartInfo = $start
try {
    $null = $probe.Start()
    $stdout = $probe.StandardOutput.ReadToEndAsync()
    $stderr = $probe.StandardError.ReadToEndAsync()
    if (!$probe.WaitForExit(10000)) { $probe.Kill(); throw 'Binary version probe timed out.' }
    if ($probe.ExitCode -ne 0 -or $stdout.Result.Trim() -cne ('ShellHub Agent Windows ' + $Version)) {
        throw 'Binary version does not match the requested release. Rebuild with build-windows.ps1 -Version.'
    }
} finally { $probe.Dispose() }

$files = @(
    'install.ps1', 'update.ps1', 'uninstall.ps1', 'LICENSE.md',
    'scripts/windows/common.ps1', 'scripts/windows/verify-release.ps1',
    '.github/workflows-disabled/windows-release.yml',
    'docs/windows/README.md', 'docs/windows/installation.md', 'docs/windows/security.md',
    'docs/windows/usage.md', 'docs/windows/releasing.md',
    'docs/windows/implementation/README.md', 'docs/windows/implementation/phase-0.md',
    'docs/windows/implementation/phase-1.md', 'docs/windows/implementation/phase-2.md',
    'docs/windows/implementation/phase-3.md', 'docs/windows/implementation/phase-4.md',
    'docs/windows/implementation/phase-5.md', 'docs/windows/implementation/phase-6.md',
    'docs/windows/implementation/qualification.md',
    'tests/windows/ansible/inventory.example.yml', 'tests/windows/ansible/qualify.yml',
    'tests/windows/ansible/parallel.yml', 'tests/windows/ansible/service_fixture_windows.go',
    'tests/windows/acl-security.ps1', 'tests/windows/password-auth.ps1',
    'tests/windows/release-packaging.ps1',
    'tests/windows/password-probe/main.go'
)
foreach ($file in $files) {
    if (!(Test-Path -LiteralPath (Join-Path $repo $file) -PathType Leaf)) { throw ('Missing package input: ' + $file) }
}
Push-Location $repo
try {
    $commit = (& git rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Cannot identify the source commit.' }
    $dirty = @(& git status --porcelain --untracked-files=normal).Count -ne 0
    if ($LASTEXITCODE -ne 0) { throw 'Cannot identify the working tree state.' }
} finally { Pop-Location }

$null = New-Item -ItemType Directory -Path $release
$stage = Join-Path $release 'package'
$null = New-Item -ItemType Directory -Path $stage
foreach ($file in $files) {
    $destination = Join-Path $stage $file
    $null = New-Item -ItemType Directory -Force -Path ([IO.Path]::GetDirectoryName($destination))
    [IO.File]::Copy((Join-Path $repo $file), $destination, $false)
}
[IO.File]::Copy($binary, (Join-Path $stage 'shellhub-agent.exe'), $false)
$utf8 = New-Object Text.UTF8Encoding($false)
$readme = @'
# ShellHub Windows support package

This development extension adds Windows support through AI-assisted development.
See [Windows support](docs/windows/README.md) for scope and known limitations,
[installation](docs/windows/installation.md) for lifecycle commands and
[release verification](docs/windows/releasing.md#verify-a-release) for signature checks.

Verify checksums.txt with its Sigstore bundle and the expected publisher identity,
then verify the ZIP checksum before running this package. This archive alone does
not establish who published it. Cosign does not add Windows Authenticode signatures.
The tests directory contains qualification sources for a deliberately prepared bench.
'@
[IO.File]::WriteAllText((Join-Path $stage 'README.md'), $readme + "`n", $utf8)
$metadata = [ordered]@{
    project = 'ShellHub Windows support'
    version = $Version
    platform = 'windows/amd64'
    sourceCommit = $commit
    workingTreeDirty = $dirty
    binarySHA256 = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
    qualification = 'development candidate; see docs/windows/README.md'
}
[IO.File]::WriteAllText((Join-Path $stage 'release.json'), ($metadata | ConvertTo-Json) + "`n", $utf8)
$contentHashes = @(Get-ChildItem -LiteralPath $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
    $relative = $_.FullName.Substring($stage.Length + 1).Replace('\', '/')
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $relative
})
[IO.File]::WriteAllLines((Join-Path $stage 'contents.sha256'), $contentHashes, $utf8)
$name = 'shellhub-agent-windows-amd64-' + $Version + '.zip'
$archive = Join-Path $release $name
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($stage, $archive)
$checksum = '{0}  {1}' -f (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant(), $name
[IO.File]::WriteAllText((Join-Path $release 'checksums.txt'), $checksum + "`n", $utf8)
Write-Output ('Prepared UNSIGNED candidate: ' + $archive)
Write-Output 'Publish only the ZIP, checksums.txt and its verified Sigstore bundle after signing.'
