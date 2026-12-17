# Installation and lifecycle

Start with the [support scope](README.md). Use an elevated **64-bit Windows
PowerShell 5.1** session for the lifecycle scripts. No Microsoft OpenSSH service
is required by the agent.

## Verify and extract the package

Download the release ZIP, `checksums.txt` and `checksums.txt.sigstore.json` together.
Follow [release verification](releasing.md#verify-a-release) before extracting or
executing anything. An unsigned local candidate is not a signed release.

Extract the verified ZIP into a new directory. Its root contains
`shellhub-agent.exe`, `install.ps1`, `update.ps1`, `uninstall.ps1`,
`scripts/windows/common.ps1`, the verification script, documentation and license.
Run the following examples from that extracted directory.

Windows execution policy may require unblocking the verified files or a process-only
policy change. Do not change a machine-wide policy for this package; Group Policy
may take precedence. Cosign verification does not provide an Authenticode signature.
See Microsoft's [Unblock-File](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/unblock-file?view=powershell-5.1)
and [execution policy](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-executionpolicy?view=powershell-5.1) documentation.

```powershell
Get-ChildItem -LiteralPath . -Recurse -File | Unblock-File
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
```

Only unblock the already verified package. An antivirus refusal needs investigation;
these commands do not bypass antivirus protection.

## Install with a dedicated local account

```powershell
$binaryHash = (Get-FileHash -LiteralPath '.\shellhub-agent.exe' -Algorithm SHA256).Hash
.\install.ps1 -ServerAddress 'https://shellhub.example.com' `
  -TenantID '<tenant-id>' -Username 'shellhub-agent' -SHA256 $binaryHash
```

The hash above is useful only after verifying the containing release. Computing a
hash of an untrusted download does not establish its authenticity.

The installer creates a managed local administrator account, generates its secret,
initializes its profile and supplies its credentials to the Service Control Manager.
It does not disclose the secret or write it to `config.env`. A fresh install refuses
pre-existing unmanaged accounts, services or target directories, even empty directories.
Custom directory parents must already exist and pass the trust checks.

| Item | Default |
| --- | --- |
| Service and event source | `ShellHubAgent` |
| Local account and SSH login | `shellhub-agent` |
| Executable | `C:\Program Files\ShellHub\shellhub-agent.exe` |
| Configuration | `C:\ProgramData\ShellHub\config.env` |
| Key and identity | `C:\ProgramData\ShellHub\device.key` and `device.key.identity` |
| Installation manifest | `C:\ProgramData\ShellHub\installation.json` |
| File log | `C:\ProgramData\ShellHub\agent.log` |
| Transport | V2 |

The service uses automatic startup without delayed start. Recovery restarts the
service after 5, 15 and 60 seconds, repeating the last delay; the failure counter
resets after 24 hours. It never requests a machine reboot. `Running` means local
configuration and identity checks passed, not that enrollment or connectivity succeeded.
The agent retries its outgoing connection when the network is unavailable.

Accept the device according to the namespace policy and authorize access for the
fixed login. [Usage examples](usage.md) describe connecting through the relay.

## Configuration and migration

`-ServiceName`, `-InstallDirectory`, `-DataDirectory`, `-TransportVersion` and
`-PreferredHostname` allow separate managed installations. `-NoStart` prepares a
service without starting it. The service reads only its protected configuration
file; inherited `SHELLHUB_*` environment variables do not override it.

```dotenv
SHELLHUB_SERVER_ADDRESS=https://shellhub.example.com
SHELLHUB_TENANT_ID=<tenant-id>
SHELLHUB_TRANSPORT_VERSION=2
SHELLHUB_PRIVATE_KEY=C:\ProgramData\ShellHub\device.key
SHELLHUB_WINDOWS_USERNAME=shellhub-agent
```

Only the dedicated local Windows account is supported. Passwords do not belong
in this file. Duplicate/unknown settings, non-HTTPS URLs
and a key path outside the configuration directory are rejected in service mode.

For migration, stop the old agent, prepare the destination with `-NoStart`, then
transfer the existing key, `.identity` and any tenant file into the protected data
directory before first startup. Keep the intended tenant/hostname, validate ACLs
and the account SID, and verify reconnection before removing the old service.
Never run two instances with the same device identity. Retain the old configuration
for rollback; do not delete an exposed identity to make installation succeed.

Console mode remains available for development. It uses system configuration as a
fallback to explicit environment values, validates the same fixed process account,
and requires protected key/configuration files. It does not create an alternate SSH login.

## Update and rollback

Verify the new release first, then run its scripts from its extracted directory:

```powershell
$binaryHash = (Get-FileHash -LiteralPath '.\shellhub-agent.exe' -Algorithm SHA256).Hash
.\update.ps1 -BinaryPath '.\shellhub-agent.exe' -SHA256 $binaryHash
```

The updater checks both binaries before stopping the service, stages the candidate
in the protected install directory, disables recovery temporarily and replaces the
executable. If the candidate fails its startup check, it restores the previous
binary and service recovery. Successful updates retain a previous executable and
preserve the account, configuration and device identity. The startup check does
not prove server connectivity or functional compatibility; qualify those separately.

Interrupted updates leave candidate/rollback files for inspection and block a new
update until reviewed. Reinstalling the same binary is idempotent; use `update.ps1`
to replace a different binary.

## Logs and removal

```powershell
Get-Service ShellHubAgent
Get-Content 'C:\ProgramData\ShellHub\agent.log' -Tail 30
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='ShellHubAgent'} -MaxEvents 20
.\uninstall.ps1
```

File logs rotate at 8 MiB with one `.1` backup. Application event IDs 1/2/3 report
information/warnings/errors. Authentication outcomes, PIDs and session lifecycle
are logged without command contents or passwords.

Removal stops/deletes the managed service and removes the managed local account's
service-logon right. It preserves binaries, account, configuration, identity,
profiles, data and event source by default. `-RemoveAccount` deletes only the
managed local account; `-RemoveEventSource` removes only the managed event source.
No recursive data purge is performed. The installer and removal scripts manage
only their dedicated local account.
