# Windows support for ShellHub

This project adds a native Windows agent to ShellHub through AI-assisted development.
It extends the existing Go agent, outgoing transport and SSH authorization protocol.
The upstream code, history and license are retained. The agent is functional and
in use in test environments and a limited production deployment. This is a
project-maintained extension; it does not imply official upstream Windows support
or qualification for every production environment.

## Supported features

| Feature | Implementation and qualification |
| --- | --- |
| Device registration and persistent identity | Native Windows paths, device key and identity persistence; registration checked with transports V1 and V2 |
| Outgoing ShellHub connection | HTTPS/WSS with certificate validation; no inbound agent listener; end-to-end sessions primarily qualified on V2 |
| SSH public-key authentication | Fresh signed ShellHub API authorization for the configured login |
| Windows password authentication | Password verification for the dedicated local account; requires server and client support for this method |
| Interactive terminal | Windows PowerShell 5.1 over ConPTY, resizing and Ctrl+C |
| SSH exec and scripts | Unicode, stdin, exit codes and separate stdout/stderr with a compatible relay |
| File transfer | Embedded SFTP and modern SCP clients using SFTP; NTFS permissions apply |
| TCP forwarding | OpenSSH `-L` and `-D`, including concurrent TCP connections |
| Windows service | Native Service Control Manager integration, recovery, file and event logging |
| Installation and updates | Dedicated local account; protected directories, identity preservation and startup-failure rollback |
| Ansible over SSH | Qualified modules: `win_ping`, `win_whoami`, `win_command`, `win_shell`, `win_copy`, `win_file`, `win_regedit` and `win_service` |

## Windows version compatibility

The following versions are **theoretically compatible**, based on the Windows APIs
used by the agent. This is a compatibility assessment, not an end-to-end support
certification for each release or edition. All entries refer to **x64/AMD64** builds.

| Windows version | Theoretical compatibility | Qualification in this project |
| --- | --- | --- |
| Windows 10 version 1809 and later, including 22H2 and corresponding LTSC editions | Meets the ConPTY API minimum | Not qualified |
| Windows 11, version 21H2 and later | Provides the required Windows and ConPTY APIs | Tested on build 26300 only; other builds/editions remain unqualified |
| Windows Server 2019 | Meets the server-side ConPTY API minimum | Not qualified |
| Windows Server 2022 | Provides the required Windows and ConPTY APIs | Confirmed working by the project maintainer on Standard edition, build 20348; other editions/builds remain unqualified |
| Windows Server 2025 | Provides the required Windows and ConPTY APIs | Not qualified |

Go's documented Windows baseline is Windows 10 / Server 2016 or later. The
interactive terminal raises this project's theoretical minimum to **Windows 10
1809 or Windows Server 2019**, because it calls `CreatePseudoConsole`.

The complete installation also requires 64-bit Windows PowerShell 5.1, the
`Microsoft.PowerShell.LocalAccounts` module, the .NET Framework facilities used
by the scripts, and a dedicated local administrator account. Server Core is a
candidate only where these prerequisites are available; it has not been qualified
separately. Domain controllers and Nano Server are outside this installation model.
Windows 7/8/8.1, Windows 10 before 1809 and Server 2016 or earlier are outside the
full agent/terminal target. No native 32-bit or ARM64 package is currently produced.

The detailed test records cover Windows 11 build 26300, AMD64, PowerShell 5.1.
The [implementation history](implementation/README.md) records the test boundaries.

## How it works

1. The agent generates or loads its device key and persistent identity, then registers
   with the configured ShellHub instance over HTTPS.
2. It maintains an outgoing connection. SSH clients and the browser terminal reach
   the device through the ShellHub relay, without an inbound Windows SSH listener.
3. SSH authentication permits only the exact short login configured for the account
   running the agent. Keys use ShellHub authorization; passwords, when offered, are
   checked by Windows for that same identity.
4. PowerShell, SFTP and outgoing forwarded TCP connections all run as this fixed
   local account. Its resolved local SID must match the process SID.
5. Each PowerShell process starts suspended, joins a Windows Job Object and then
   runs. Closing the session terminates its child processes. Channel contexts stay
   independent when multiple sessions share a connection.

All Windows sessions currently require an effectively elevated administrator account;
SYSTEM is rejected. Authorizing access therefore grants the privileges of that fixed
account. Key revocation blocks new key-authenticated connections, but does not close
existing sessions or disable a valid Windows password.

## Linux and Windows comparison

This compares the repository's standard Linux host mode with this Windows implementation.

| Area | Linux host mode | Windows implementation |
| --- | --- | --- |
| Public keys | ShellHub authorization for the requested login and device | Same protocol, restricted to the fixed process account |
| Passwords | Local backend using `/etc/shadow` | `LogonUserW` against the dedicated local account |
| Session accounts | Multiple host accounts where identity switching is available | One account per agent instance; no impersonation |
| Command identity | Requested UID, GID and supplementary groups where available | Always the agent service account and its privileges |
| Agent privileges | Usually root for shadow access and identity switching | Effective administrator privileges required; SYSTEM rejected |
| Active Directory | This backend does not automatically provide PAM/SSSD integration | Outside the scope of this branch; local account required |
| SSH login | Linux username | Exact short SAM login; no domain prefix or UPN alias |
| Shell | User's configured shell | System Windows PowerShell 5.1; ConPTY for terminals |
| SFTP permissions | Session user's Unix permissions | Fixed account's NTFS permissions; no chroot boundary |
| TCP `-L` and `-D` | Available from the target host | Available from the Windows host |
| TCP `-R` | Not enabled in this repository's host configuration | Not enabled |
| SSH agent forwarding | Implemented by the Linux host mode | Explicitly rejected, along with X11 forwarding |
| Service startup | Daemon can start as root without a target user's password | Dedicated local service account with a generated secret stored by the Service Control Manager |

## Current limits

- No Active Directory account support, multi-user identity switching, standard-user session mode, gMSA installer,
  S4U task installer, legacy SCP (`scp -O`), HTTP proxy, MSI or automatic updater.
- The [Windows compatibility matrix](#windows-version-compatibility) distinguishes
  API-based compatibility from tested or confirmed environments. Windows 10,
  Server 2019/2025 and other untested editions/builds still need qualification;
  complete lifecycle coverage remains to be established on Server 2022 Standard.
- Reboot, Windows Update, Ansible asynchronous jobs and delegated network credentials
  require separate qualification on disposable machines.
- Some Go SFTP client transfers stalled through the older relay. OpenSSH results
  do not prove compatibility for every client or packet size.
- A signed release archive is verified separately with Cosign. It does not give
  the executable or scripts a Windows Authenticode signature.

## Guides

- [Installation, updates and removal](installation.md)
- [Accounts, authentication and filesystem security](security.md)
- [SSH, SFTP, forwarding and Ansible](usage.md)
- [Building, packaging and release verification](releasing.md)
- [Implementation phases and qualification history](implementation/README.md)
