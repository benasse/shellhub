#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ReleaseDirectory,
    [string]$CertificateIdentity,
    [string]$CertificateOIDCIssuer = 'https://token.actions.githubusercontent.com',
    [switch]$IntegrityOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$directory = (Get-Item -LiteralPath $ReleaseDirectory -ErrorAction Stop).FullName
$checksums = Join-Path $directory 'checksums.txt'
if (!$IntegrityOnly) {
    if (!$CertificateIdentity -or !$CertificateOIDCIssuer) { throw 'Pin the expected publisher certificate identity and OIDC issuer.' }
    $bundle = Join-Path $directory 'checksums.txt.sigstore.json'
    if (!(Test-Path -LiteralPath $bundle -PathType Leaf)) { throw 'Missing Sigstore bundle; this is not a signed release.' }
    $null = Get-Command cosign -CommandType Application -ErrorAction Stop
    & cosign verify-blob --bundle $bundle --certificate-identity $CertificateIdentity --certificate-oidc-issuer $CertificateOIDCIssuer $checksums
    if ($LASTEXITCODE -ne 0) { throw 'Release signature verification failed.' }
} else {
    Write-Warning 'Integrity-only check: publisher authenticity has NOT been verified.'
}
$lines = @([IO.File]::ReadAllLines($checksums))
if ($lines.Count -ne 1 -or $lines[0] -cnotmatch '^([0-9a-f]{64})  (shellhub-agent-windows-amd64-[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?\.zip)$') {
    throw 'Expected exactly one SHA256 entry for a versioned Windows AMD64 ZIP.'
}
$expected = $Matches[1]
$archive = Join-Path $directory $Matches[2]
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected) { throw 'Archive SHA256 mismatch.' }
if ($IntegrityOnly) { Write-Output 'Archive integrity verified; signature NOT checked.' }
else { Write-Output 'Publisher signature and archive SHA256 verified. Extract into a new directory.' }
