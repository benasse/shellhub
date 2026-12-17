# Building, packaging and release verification

Windows support is a development extension, so use a separate prerelease version,
for example `0.33.0-windows.1`. Do not present an unqualified local binary as an
official ShellHub release. The [qualification record](implementation/README.md)
lists the remaining compatibility work.

## Build and package locally

From a source checkout, using Go for Windows:

```powershell
.\build-windows.ps1 -Version '0.33.0-windows.1'
.\package-windows.ps1 -Version '0.33.0-windows.1'
.\tests\windows\release-packaging.ps1 -ReleaseDirectory '.\artifacts\windows\releases\0.33.0-windows.1'
```

Use `-UseWSL -Distribution Debian` on the build command when Go is installed in WSL.
The build is CGO-free `windows/amd64` with trimmed source paths. Package creation
checks the executable's reported version and copies an explicit file allowlist,
excluding configuration, device keys, private inventories and unrelated artifacts.
Only package a binary built from trusted source: packaging runs its `-version` probe.

Output is under `artifacts/windows/releases/<version>/`:

- `shellhub-agent-windows-amd64-<version>.zip`
- `checksums.txt`, containing the final archive's SHA256
- `package/`, a local staging directory; do not upload this directory separately

The ZIP contains the executable, lifecycle scripts and their helper, documentation,
license, qualification sources, a content hash manifest and `release.json`.
Metadata records the source commit and whether the working tree was dirty; a dirty
candidate is for local review, not a reproducible release from a clean tag. Existing
release directories are refused instead of being overwritten. Packaging alone creates
an **unsigned candidate**; a SHA256 file is not proof of publisher identity.

## GitHub signing workflow

The prepared [workflow](../../.github/workflows-disabled/windows-release.yml) is
disabled. No GitHub Actions job is enabled or launched by local packaging.

When the project is ready for its own publishing identity:

1. Review the workflow and move it to `.github/workflows/windows-release.yml` in
   the project's repository. Keep third-party actions pinned and review their versions.
2. Commit the reviewed source and use a protected tag such as
   `windows-v0.33.0-windows.1`. Configure repository permissions and tag protection
   before treating that repository as a trusted publisher.
3. Manually dispatch the workflow on that exact tag with the matching version.
4. The Windows job runs static/compilation checks, selected isolated tests, builds
   and packages. It does not run the real-relay or dedicated-account qualification suite.
5. The signing job receives only the archive/checksums, uses GitHub OIDC with Cosign
   to sign `checksums.txt`, then verifies the signature and archive checksum.
6. It creates a **draft prerelease** containing the ZIP, checksum file and
   `checksums.txt.sigstore.json`. Download and verify those exact artifacts, complete
   the required qualification and review the release notes before publication.

This follows the mechanism used by the retained ShellHub Linux release workflow:
short-lived keyless signing, with no long-lived private signing key in repository
secrets. The public certificate binds the signing identity, and Sigstore records
the signing event in a transparency log. The fork uses its own repository identity;
it must not claim the upstream ShellHub workflow's identity.

See [Cosign blob signing](https://docs.sigstore.dev/cosign/signing/signing_with_blobs/)
and [keyless signing](https://docs.sigstore.dev/cosign/signing/overview/).

## Verify a release

Install Cosign through a trusted channel. Obtain the ZIP, `checksums.txt` and
`checksums.txt.sigstore.json` from the same release. Determine the expected repository,
workflow path and tag independently of those downloaded files.

In Windows PowerShell, from a trusted source checkout:

```powershell
.\scripts\windows\verify-release.ps1 -ReleaseDirectory 'C:\Downloads\windows-release' `
  -CertificateIdentity 'https://github.com/OWNER/REPOSITORY/.github/workflows/windows-release.yml@refs/tags/windows-v0.33.0-windows.1'
```

The helper pins the exact certificate identity and defaults to GitHub's OIDC issuer.
It verifies the signature before trusting the manifest, requires a single safe
versioned ZIP entry and checks the archive SHA256. A missing bundle, wrong identity,
wrong issuer, failed signature or modified archive is an error. It does not extract
or execute the package. Do not bootstrap trust by running an unverified script from
inside an unverified ZIP; use the trusted checkout or the direct Cosign command:

```powershell
cosign verify-blob --bundle .\checksums.txt.sigstore.json `
  --certificate-identity 'https://github.com/OWNER/REPOSITORY/.github/workflows/windows-release.yml@refs/tags/windows-v0.33.0-windows.1' `
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' .\checksums.txt
if ($LASTEXITCODE -ne 0) { throw 'Signature verification failed' }
```

After the direct command, also compare the ZIP's SHA256 against the authenticated
manifest. Verifying only the manifest signature does not check the ZIP's bytes.
On Linux, follow successful signature verification with
`sha256sum --check --strict checksums.txt`. Only then extract to a fresh directory
and follow the [installation guide](installation.md).

For **local candidate integrity checks only**, the helper accepts `-IntegrityOnly`.
This deliberately warns that no publisher was authenticated and never falls back
to that mode automatically when signature verification fails.

## Authenticode is separate

Cosign authenticates the archive through its signed checksum manifest. It does not
mark `shellhub-agent.exe` or PowerShell scripts as signed in Windows, establish
SmartScreen reputation, or override antivirus/execution policy. This initial release
path does not require an Authenticode certificate. If Authenticode is added later,
sign and timestamp the executable/scripts **before** computing content hashes and
building/signing the ZIP. See [Microsoft's signing documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature).
